package PillarUser;

# Pillar cPanel end-user plugin: REST client + account scoping helpers.
#
# Security model
# --------------
# The Pillar agent filters results server-side by `owner` / `vhost`, but this
# module never trusts that. Every record that reaches a template is re-checked
# against the *calling* cPanel account:
#
#   * assert_own_path() is the single security boundary. It rejects relative
#     paths, NUL/newline injection, any `..` component, and any path whose
#     symlink-resolved form escapes /home/<user>.
#   * filter_own() drops records whose `owner` differs from the caller or whose
#     path fails assert_own_path().
#
# The API token is never returned to callers and never rendered: every error
# string passes through redact().

use strict;
use warnings;

use File::Basename ();
use File::Spec ();
use Scalar::Util qw(blessed);

use HTTP::Tiny;
use JSON::PP ();

our $VERSION = '0.1.0';

my $DEFAULT_API_URL   = 'http://127.0.0.1:8410/api/v1';
my $DEFAULT_TIMEOUT   = 5;
my $DEFAULT_HOME_ROOT = '/home';
my $MAX_SYMLINK_HOPS  = 40;
my $MAX_ERROR_BODY    = 160;

my $USERNAME_RE = qr/\A[a-zA-Z0-9_.-]+\z/;
my $VHOST_RE    = qr/\A[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?\z/;
my $ID_RE       = qr/\A[A-Za-z0-9_-]{1,64}\z/;

# ---------------------------------------------------------------------------
# construction / configuration
# ---------------------------------------------------------------------------

sub new {
    my ($class, %opts) = @_;

    my $self = bless {
        api_url      => $DEFAULT_API_URL,
        api_token    => '',
        timeout      => $DEFAULT_TIMEOUT,
        home_root    => $DEFAULT_HOME_ROOT,
        config_file  => undef,
        config_error => undef,
        http         => undef,
    }, $class;

    my @candidates;
    push @candidates, $opts{config_file}
        if defined $opts{config_file} && length $opts{config_file};
    push @candidates, '/etc/pillar/user.conf';

    my $mod_dir = File::Basename::dirname(__FILE__);
    push @candidates, File::Spec->catfile($mod_dir, 'pillar_user.conf');
    push @candidates, File::Spec->catfile($mod_dir, File::Spec->updir, File::Spec->updir, 'pillar_user.conf');

    my @errors;
    for my $file (@candidates) {
        next unless -f $file;
        my ($cfg, $err) = _parse_conf($file);
        if ($err) {
            push @errors, $err;
            next;
        }
        $self->{config_file} = $file;
        $self->{api_url} = $cfg->{api_url}
            if defined $cfg->{api_url} && length $cfg->{api_url};
        $self->{api_token} = $cfg->{api_token} if defined $cfg->{api_token};
        $self->{timeout} = $cfg->{timeout} + 0
            if defined $cfg->{timeout} && _is_positive_number($cfg->{timeout});
        last;
    }
    $self->{config_error} = join('; ', @errors) if @errors && !defined $self->{config_file};

    # Environment overrides the config file.
    $self->{api_url} = $ENV{PILLAR_API_URL}
        if defined $ENV{PILLAR_API_URL} && length $ENV{PILLAR_API_URL};
    $self->{api_token} = $ENV{PILLAR_API_TOKEN} if defined $ENV{PILLAR_API_TOKEN};

    # Explicit constructor options win over everything (used by tests).
    $self->{api_url} = $opts{api_url}
        if defined $opts{api_url} && length $opts{api_url};
    $self->{api_token} = $opts{api_token} if defined $opts{api_token};
    $self->{timeout} = $opts{timeout} + 0
        if defined $opts{timeout} && _is_positive_number($opts{timeout});
    $self->{home_root} = $opts{home_root}
        if defined $opts{home_root} && length $opts{home_root};
    $self->{http} = $opts{http} if defined $opts{http};
    $self->{http} = $opts{ua} if !defined $self->{http} && defined $opts{ua};

    $self->{api_url} =~ s{/+\z}{};
    $self->{home_root} =~ s{/+\z}{};

    return $self;
}

sub _is_positive_number {
    my ($v) = @_;
    return 0 unless defined $v;
    return 0 unless $v =~ /\A\d+(?:\.\d+)?\z/;
    return $v > 0 ? 1 : 0;
}

sub _parse_conf {
    my ($file) = @_;
    my %cfg;
    open my $fh, '<', $file or return (\%cfg, "cannot read $file: $!");
    while (my $line = <$fh>) {
        chomp $line;
        $line =~ s/\r\z//;
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq '' || $line =~ /\A[#;]/;
        my ($key, $value) = split /\s*=\s*/, $line, 2;
        next unless defined $value;
        $key = lc $key;
        $key =~ s/\s+//g;
        next unless length $key;
        $value =~ s/\A["']//;
        $value =~ s/["']\z//;
        $cfg{$key} = $value;
    }
    close $fh;
    return (\%cfg, undef);
}

sub config_file  { $_[0]->{config_file} }
sub config_error { $_[0]->{config_error} }
sub api_url      { $_[0]->{api_url} }
sub timeout      { $_[0]->{timeout} }

sub token_configured {
    my ($self) = @_;
    return (defined $self->{api_token} && length $self->{api_token}) ? 1 : 0;
}

# ---------------------------------------------------------------------------
# redaction / formatting helpers
# ---------------------------------------------------------------------------

# redact($text, $secret) or $obj->redact($text).
# Always scrubs the configured token plus generic credential shapes so that a
# token can never reach a log line, an error banner or a rendered page.
sub redact {
    my $first = shift;
    my ($text, $secret);

    if (blessed $first) {
        $secret = $first->{api_token};
        $text   = shift;
    }
    else {
        $text   = $first;
        $secret = shift;
    }

    return '' unless defined $text;
    $text = "$text";

    if (defined $secret && length $secret) {
        $text =~ s/\Q$secret\E/<redacted>/g;
    }
    $text =~ s/(Bearer\s+)\S+/${1}<redacted>/gi;
    $text =~ s/((?:api[_-]?token|token|authorization)\s*[=:]\s*)\S+/${1}<redacted>/gi;

    return $text;
}

sub _redact {
    my ($self, $text) = @_;
    return redact($text, $self->{api_token});
}

sub escape_html {
    my ($s) = @_;
    # Accept both `escape_html($s)` and `$obj->escape_html($s)`, matching
    # fmt_ts()/fmt_bytes(). The CGI calls it fully qualified; tests and future
    # callers may use method syntax.
    $s = $_[1] if blessed $s;
    return '' unless defined $s;
    $s = "$s";
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#39;/g;
    return $s;
}

sub fmt_ts {
    my ($epoch) = @_;
    $epoch = $_[1] if blessed $epoch;
    return "\x{2014}" unless defined $epoch && $epoch =~ /\A\d+\z/ && $epoch > 0;
    my @t = gmtime($epoch);
    return sprintf('%04d-%02d-%02d %02d:%02d:%02d UTC',
        $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
}

sub fmt_bytes {
    my ($n) = @_;
    $n = $_[1] if blessed $n;
    return "\x{2014}" unless defined $n && $n =~ /\A\d+\z/;
    return "$n B" if $n < 1024;
    my @units = qw(B KiB MiB GiB TiB PiB);
    my $i = 0;
    my $v = $n + 0;
    while ($v >= 1024 && $i < $#units) {
        $v /= 1024;
        $i++;
    }
    return sprintf('%.1f %s', $v, $units[$i]);
}

# ---------------------------------------------------------------------------
# account scoping
# ---------------------------------------------------------------------------

sub current_user {
    my $self = shift;

    my $user = $ENV{REMOTE_USER};

    if (!defined $user || $user eq '') {
        my $loaded = eval { require Cpanel::Sys::User; 1 };
        if ($loaded && Cpanel::Sys::User->can('get_current_user')) {
            $user = eval { Cpanel::Sys::User::get_current_user() };
        }
    }

    if (!defined $user || $user eq '') {
        $user = getpwuid($<);
    }

    return undef unless defined $user;
    $user =~ s/\A\s+//;
    $user =~ s/\s+\z//;
    return undef unless $user =~ $USERNAME_RE;

    return $user;
}

sub home_dir {
    my ($self, $user) = @_;
    if (!blessed $self) {
        $user = $self;
        $self = undef;
    }

    $user = current_user() if !defined $user;
    return undef unless defined $user && $user =~ $USERNAME_RE;
    return undef if $user eq '.' || $user eq '..';
    # A customer plugin must never resolve to the root account's home.
    return undef if $user eq 'root';

    my $root = (defined $self && defined $self->{home_root})
        ? $self->{home_root}
        : $DEFAULT_HOME_ROOT;
    $root =~ s{/+\z}{};

    return "$root/$user";
}

# THE security boundary. Returns 1 only when $path is provably inside
# /home/<user>/ after lexical normalisation *and* symlink resolution.
sub assert_own_path {
    my ($self, $path, $user) = @_;
    if (!blessed $self) {
        $user = $path;
        $path = $self;
        $self = undef;
    }

    return 0 unless defined $path && length $path;
    return 0 if $path =~ /\0/;
    return 0 if $path =~ /[\r\n]/;
    return 0 unless $path =~ m{\A/};

    my $home = blessed($self) ? $self->home_dir($user) : home_dir($user);
    return 0 unless defined $home;

    # Reject traversal outright rather than relying on normalisation alone.
    for my $component (split m{/}, $path, -1) {
        return 0 if $component eq '..';
    }

    my $lexical = _normalize($path);
    return 0 unless defined $lexical;
    my $home_lexical = _normalize($home);
    return 0 unless defined $home_lexical;
    return 0 unless _under($lexical, $home_lexical);

    # Symlink resolution: a link inside the home directory may point anywhere.
    my ($resolved) = _resolve_symlinks($lexical);
    return 0 unless defined $resolved;
    my ($home_resolved) = _resolve_symlinks($home_lexical);
    return 0 unless defined $home_resolved;
    return 0 unless _under($resolved, $home_resolved);

    return 1;
}

sub _under {
    my ($child, $parent) = @_;
    return 0 unless defined $child && defined $parent;
    return 1 if $child eq $parent;
    return index($child, "$parent/") == 0 ? 1 : 0;
}

sub _normalize {
    my ($path) = @_;
    return undef unless defined $path && $path =~ m{\A/};
    my @out;
    for my $component (split m{/}, $path, -1) {
        next if $component eq '' || $component eq '.';
        if ($component eq '..') {
            pop @out;
            next;
        }
        push @out, $component;
    }
    return '/' . join('/', @out);
}

# Resolve every symlink component-by-component. Returns ($resolved, $error).
# Non-existent trailing components are kept lexically, which is safe: every
# existing prefix has already been resolved.
sub _resolve_symlinks {
    my ($path) = @_;
    return (undef, 'invalid path') unless defined $path && $path =~ m{\A/};

    my @queue = split m{/}, $path, -1;
    my @out;
    my $hops = 0;

    while (@queue) {
        my $component = shift @queue;
        next if $component eq '' || $component eq '.';
        if ($component eq '..') {
            pop @out;
            next;
        }

        push @out, $component;
        my $current = '/' . join('/', @out);
        next unless -l $current;

        return (undef, 'too many symlink levels') if ++$hops > $MAX_SYMLINK_HOPS;

        my $target = readlink $current;
        return (undef, 'unreadable symlink') unless defined $target;

        pop @out;
        @out = () if $target =~ m{\A/};
        unshift @queue, split m{/}, $target, -1;
    }

    return ('/' . join('/', @out), undef);
}

# Defence in depth: drop records that do not belong to $user.
sub filter_own {
    my ($self, $records, $user) = @_;
    if (!blessed $self) {
        $user    = $records;
        $records = $self;
        $self    = undef;
    }

    return [] unless ref $records eq 'ARRAY';

    my @kept;
    for my $record (@$records) {
        next unless ref $record eq 'HASH';

        if (defined $record->{owner} && $record->{owner} ne '') {
            next unless defined $user && $record->{owner} eq $user;
        }

        my $path = $record->{original_path};
        $path = $record->{path} if !defined $path;
        next unless defined $path;

        my $ok = blessed($self)
            ? $self->assert_own_path($path, $user)
            : assert_own_path($path, $user);
        next unless $ok;

        push @kept, $record;
    }

    return \@kept;
}

# Domains hosted on this account. Used to scope the WAF log.
sub own_domains {
    my ($self, $user) = @_;
    if (!blessed $self) {
        $user = $self;
        $self = undef;
    }

    $user = current_user() if !defined $user;
    return [] unless defined $user && $user =~ $USERNAME_RE;

    my (%seen, @domains);
    my $add = sub {
        my ($domain) = @_;
        return unless defined $domain;
        $domain = lc $domain;
        $domain =~ s/\A\s+//;
        $domain =~ s/\s+\z//;
        $domain =~ s/\.\z//;
        return unless $domain =~ $VHOST_RE;
        return if $seen{$domain}++;
        push @domains, $domain;
    };

    my $loaded = eval { require Cpanel::DomainLookup; 1 };
    if ($loaded && Cpanel::DomainLookup->can('get_domains')) {
        my @found = eval { Cpanel::DomainLookup::get_domains($user) };
        $add->($_) for @found;
    }

    if (!@domains && open my $fh, '<', '/etc/userdatadomains') {
        while (my $line = <$fh>) {
            my @fields = split /:/, $line;
            next unless @fields >= 2;
            next unless defined $fields[1] && $fields[1] eq $user;
            $add->($fields[0]);
        }
        close $fh;
    }

    if (!@domains && defined $ENV{PILLAR_OWN_DOMAINS}) {
        $add->($_) for split /,/, $ENV{PILLAR_OWN_DOMAINS};
    }

    return \@domains;
}

# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

sub _ua {
    my ($self) = @_;
    return $self->{http} if $self->{http};
    my $ua = HTTP::Tiny->new(
        timeout    => $self->{timeout},
        agent      => "PillarUser/$VERSION",
        verify_SSL => 1,
    );
    $self->{http} = $ua;
    return $ua;
}

sub _urlencode {
    my ($s) = @_;
    return '' unless defined $s;
    $s = "$s";
    $s =~ s/([^A-Za-z0-9\-._~])/sprintf('%%%02X', ord($1))/ge;
    return $s;
}

sub _url {
    my ($self, $path, $query) = @_;
    my $base = $self->{api_url};
    $path = "/$path" unless $path =~ m{\A/};
    my $url = $base . $path;

    if (ref $query eq 'HASH' && %$query) {
        my @pairs;
        for my $key (sort keys %$query) {
            my $value = $query->{$key};
            next unless defined $value;
            push @pairs, _urlencode($key) . '=' . _urlencode($value);
        }
        $url .= '?' . join('&', @pairs) if @pairs;
    }

    return $url;
}

sub _short_error_body {
    my ($body) = @_;
    return '' unless defined $body && length $body;
    $body =~ s/\s+/ /g;
    $body =~ s/\A\s+//;
    $body =~ s/\s+\z//;
    return '' if $body eq '';
    $body = substr($body, 0, $MAX_ERROR_BODY);
    return ": $body";
}

sub _request {
    my ($self, $method, $path, $query, $payload) = @_;

    my $url = $self->_url($path, $query);

    my %headers = (accept => 'application/json');
    if (defined $payload) {
        my $json = eval { JSON::PP::encode_json($payload) };
        return (0, 'Could not encode the request body') if $@ || !defined $json;
        $headers{'content-type'} = 'application/json';
        $payload = $json;
    }
    if (defined $self->{api_token} && length $self->{api_token}) {
        $headers{authorization} = 'Bearer ' . $self->{api_token};
    }

    my $ua = eval { $self->_ua };
    if (!$ua) {
        my $err = $@ || 'unknown error';
        return (0, $self->_redact("Pillar agent client unavailable: $err"));
    }

    my $response = eval {
        $method eq 'GET'
            ? $ua->get($url, { headers => \%headers })
            : $ua->post($url, { headers => \%headers, content => $payload });
    };
    if ($@) {
        return (0, $self->_redact("Could not reach the Pillar agent: $@"));
    }
    return (0, 'No response from the Pillar agent') unless ref $response;

    my $status = $response->{status} // 0;
    my $body   = $response->{content} // '';

    if ($status == 599) {
        return (0, $self->_redact("Pillar agent unreachable ($body)"));
    }
    if ($status < 200 || $status >= 300) {
        my $reason = $response->{reason} // 'error';
        my $detail = _short_error_body($body);
        return (0, $self->_redact("Pillar agent returned HTTP $status ($reason)$detail"));
    }

    return (1, {}) if $body eq '';

    my $data = eval { JSON::PP::decode_json($body) };
    if ($@ || !defined $data) {
        return (0, 'Pillar agent returned malformed JSON');
    }

    return (1, $data);
}

sub api_get {
    my ($self, $path, %query) = @_;
    return $self->_request('GET', $path, \%query, undef);
}

sub api_post {
    my ($self, $path, $payload) = @_;
    $payload = {} unless defined $payload;
    return $self->_request('POST', $path, undef, $payload);
}

# ---------------------------------------------------------------------------
# API wrappers (all scoped to $user)
# ---------------------------------------------------------------------------

sub _clamp_limit {
    my ($n) = @_;
    return 50 unless defined $n && $n =~ /\A\d+\z/;
    $n += 0;
    return 1   if $n < 1;
    return 200 if $n > 200;
    return $n;
}

sub health {
    my ($self) = @_;
    my ($ok, $data) = $self->api_get('/health');
    return (0, $data) unless $ok;
    return (1, {
        status  => (ref $data eq 'HASH' ? ($data->{status}  // 'unknown') : 'unknown'),
        version => (ref $data eq 'HASH' ? ($data->{version} // '')        : ''),
    });
}

sub findings {
    my ($self, $user, %q) = @_;
    return (0, 'No account context available') unless defined $user && $user =~ $USERNAME_RE;

    my %query = (owner => $user, limit => _clamp_limit($q{limit}));
    if (defined $q{verdict} && $q{verdict} =~ /\A(?:malicious|suspicious|clean)\z/) {
        $query{verdict} = $q{verdict};
    }

    my ($ok, $data) = $self->api_get('/findings', %query);
    return (0, $data) unless $ok;

    my $list = (ref $data eq 'HASH' && ref $data->{findings} eq 'ARRAY')
        ? $data->{findings}
        : [];

    return (1, { findings => $self->filter_own($list, $user) });
}

sub quarantine {
    my ($self, $user) = @_;
    return (0, 'No account context available') unless defined $user && $user =~ $USERNAME_RE;

    my ($ok, $data) = $self->api_get('/quarantine', owner => $user);
    return (0, $data) unless $ok;

    my $list = (ref $data eq 'HASH' && ref $data->{records} eq 'ARRAY')
        ? $data->{records}
        : [];

    my $own = $self->filter_own($list, $user);
    my @active = grep { !defined $_->{restored_at} } @$own;

    return (1, { records => \@active });
}

sub restore {
    my ($self, $user, $id) = @_;
    return (0, 'No account context available') unless defined $user && $user =~ $USERNAME_RE;
    return (0, 'Invalid quarantine id') unless defined $id && $id =~ $ID_RE;

    my ($ok, $data) = $self->quarantine($user);
    return (0, $data) unless $ok;

    my ($record) = grep { defined $_->{id} && $_->{id} eq $id } @{ $data->{records} };
    return (0, 'Quarantine record not found for your account') unless $record;

    my $original = $record->{original_path};
    return (0, 'Refusing to restore a file outside your home directory')
        unless $self->assert_own_path($original, $user);

    my ($posted, $result) = $self->api_post("/quarantine/$id/restore", {});
    return (0, $result) unless $posted;

    my $restored_to = ref $result eq 'HASH' ? $result->{restored_to} : undef;
    if (defined $restored_to && !$self->assert_own_path($restored_to, $user)) {
        return (0, 'Agent reported a restore target outside your home directory');
    }

    return (1, { id => $id, restored_to => $restored_to });
}

sub waf_events {
    my ($self, $vhost, %q) = @_;
    return (0, 'No domain selected') unless defined $vhost && length $vhost;

    $vhost = lc $vhost;
    return (0, 'Invalid domain name') unless $vhost =~ $VHOST_RE;

    my $user = defined $q{user} ? $q{user} : $self->current_user();
    my $domains = $self->own_domains($user);

    if (@$domains) {
        my %allowed = map { $_ => 1 } @$domains;
        return (0, 'That domain is not hosted on your account') unless $allowed{$vhost};
    }

    my ($ok, $data) = $self->api_get('/waf/events',
        vhost => $vhost,
        limit => _clamp_limit($q{limit}),
    );
    return (0, $data) unless $ok;

    my $events = (ref $data eq 'HASH' && ref $data->{events} eq 'ARRAY')
        ? $data->{events}
        : [];

    my @kept = grep {
        ref $_ eq 'HASH'
            && (!defined $_->{vhost} || lc($_->{vhost} // '') eq $vhost)
    } @$events;

    return (1, { events => \@kept, scoped => (@$domains ? 1 : 0) });
}

sub scan {
    my ($self, $user, $path, $mode) = @_;
    return (0, 'No account context available') unless defined $user && $user =~ $USERNAME_RE;
    return (0, 'A path inside your home directory is required')
        unless defined $path && length $path;
    return (0, 'Refusing to scan a path outside your home directory')
        unless $self->assert_own_path($path, $user);

    $mode = 'detect-only'
        unless defined $mode && $mode =~ /\A(?:detect-only|active)\z/;

    my ($ok, $data) = $self->api_post('/scan', { path => $path, mode => $mode });
    return (0, $data) unless $ok;

    my %out = (scanned => 0, clean => 0, suspicious => 0, malicious => 0);
    if (ref $data eq 'HASH') {
        for my $key (keys %out) {
            $out{$key} = $data->{$key} + 0
                if defined $data->{$key} && $data->{$key} =~ /\A\d+\z/;
        }
    }

    my $results = (ref $data eq 'HASH' && ref $data->{results} eq 'ARRAY')
        ? $data->{results}
        : [];
    $out{results} = [
        grep {
            ref $_ eq 'HASH'
                && (!defined $_->{path} || $self->assert_own_path($_->{path}, $user))
        } @$results
    ];

    return (1, \%out);
}

1;

__END__

=head1 NAME

PillarUser - Pillar cPanel end-user plugin API client and account scoping.

=head1 SYNOPSIS

    use PillarUser;

    my $pillar = PillarUser->new();
    my $user   = $pillar->current_user();

    my ($ok, $data) = $pillar->findings($user, limit => 50);
    my ($ok2, $err) = $pillar->scan($user, "/home/$user/public_html", 'detect-only');

=head1 SECURITY

C<assert_own_path> is the plugin's security boundary. It rejects relative
paths, NUL and newline injection, any C<..> component, and any path whose
symlink-resolved form leaves C</home/$user>. C<filter_own> applies it to every
record returned by the agent, so a compromised or buggy agent cannot leak
another account's data into a customer's page.

The API token is never returned to callers; every error string is passed
through C<redact>.

=cut
