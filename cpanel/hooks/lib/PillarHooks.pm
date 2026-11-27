package PillarHooks;

# Pillar cPanel Standardized Hooks -- shared logic.
#
# This module is the only place that talks to the Pillar agent from a hook
# script.  It is written for a stock cPanel server: HTTP::Tiny, JSON::PP,
# File::Path, File::Spec and Sys::Syslog are all core Perl, so nothing has to
# be installed from CPAN.
#
# Design rules the hook scripts rely on:
#
#   * Nothing here ever dies.  Every public function returns
#     (1, $data) or (0, $human_readable_error).  A hook that dies or exits
#     non-zero can abort the cPanel operation that triggered it, so the
#     scripts wrap every call in eval and always exit 0.
#   * The API token is never logged, never put in a URL and never returned.
#     Every error string passes through redact() before it leaves the module.
#   * The API timeout is short (3s by default).  A hook runs inside
#     postwwwacct / prekillacct and must not stall account provisioning.
#   * Paths discovered from user-writable caches are validated before they are
#     handed to the agent: a hosting user must not be able to make Pillar
#     watch /etc by editing their own userdata cache.

use strict;
use warnings;

our $VERSION = '0.1.0';

use File::Basename ();
use File::Path ();
use File::Spec ();
use HTTP::Tiny;
use JSON::PP ();

my $DEFAULT_API_URL  = 'http://127.0.0.1:8410/api/v1';
my $DEFAULT_TIMEOUT  = 3;
my $SYSTEM_CONFIG    = '/etc/pillar/hooks.conf';
my $DEFAULT_HOME     = '/home';
my $DEFAULT_STATE    = '/var/lib/pillar/hooks';
my $DEFAULT_LOG      = '/var/log/pillar/hooks.log';
my $AGENT_NAME       = "Pillar-Hooks/$VERSION";
my $REDACTED         = '[REDACTED]';
my $MAX_USERDATA     = 262_144;    # 256 KiB per userdata file is plenty
my $USERNAME_RE      = qr/\A[a-zA-Z0-9_.-]+\z/;

# Forward declaration: without it, calls to log(...) below resolve to
# CORE::log and fail to compile.
sub logmsg;

my %CONFIG = (
    api_url    => $DEFAULT_API_URL,
    api_token  => '',
    timeout    => $DEFAULT_TIMEOUT,
    home_root  => $DEFAULT_HOME,
    state_dir  => $DEFAULT_STATE,
    log_file   => $DEFAULT_LOG,
    syslog     => 1,
    config_file => undef,
    http       => undef,
    json       => JSON::PP->new->utf8->canonical,
    loaded     => 0,
    syslog_ok  => undef,           # undef = not tried yet
    warned     => {},
);

# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

# Override configuration.  Used by the tests and by anything that needs to
# point the hooks at a staging agent.  Passing http => $mock replaces
# HTTP::Tiny entirely.
sub configure {
    my (%opts) = @_;
    _ensure_loaded();

    for my $key (qw(api_url api_token timeout home_root state_dir log_file config_file)) {
        next unless exists $opts{$key};
        next unless defined $opts{$key};
        $CONFIG{$key} = $opts{$key};
    }

    if ( exists $opts{syslog} ) {
        $CONFIG{syslog}    = $opts{syslog} ? 1 : 0;
        $CONFIG{syslog_ok} = undef;
    }

    if ( exists $opts{timeout} && defined $opts{timeout} ) {
        $CONFIG{timeout} = $DEFAULT_TIMEOUT
            unless $CONFIG{timeout} =~ /\A\d+\z/ && $CONFIG{timeout} > 0;
    }

    $CONFIG{api_url} =~ s{/+\z}{} if defined $CONFIG{api_url};
    $CONFIG{api_url} = $DEFAULT_API_URL unless length $CONFIG{api_url};

    # A new endpoint or timeout invalidates a cached HTTP::Tiny object.
    $CONFIG{http} = undef if exists $opts{api_url} || exists $opts{timeout};
    $CONFIG{http} = $opts{http} if exists $opts{http};

    $CONFIG{loaded} = 1;
    return 1;
}

# Restore built-in defaults and forget any loaded config file.  Tests call
# this between cases.
sub reset_config {
    %CONFIG = (
        api_url     => $DEFAULT_API_URL,
        api_token   => '',
        timeout     => $DEFAULT_TIMEOUT,
        home_root   => $DEFAULT_HOME,
        state_dir   => $DEFAULT_STATE,
        log_file    => $DEFAULT_LOG,
        syslog      => 1,
        config_file => undef,
        http        => undef,
        json        => JSON::PP->new->utf8->canonical,
        loaded      => 0,
        syslog_ok   => undef,
        warned      => {},
    );
    return 1;
}

sub api_url   { _ensure_loaded(); return $CONFIG{api_url} }
sub timeout   { _ensure_loaded(); return $CONFIG{timeout} }
sub home_root { _ensure_loaded(); return $CONFIG{home_root} }
sub log_file  { _ensure_loaded(); return $CONFIG{log_file} }

sub token_configured {
    _ensure_loaded();
    return length( $CONFIG{api_token} ) ? 1 : 0;
}

sub _config_candidates {
    my @candidates;
    push @candidates, $ENV{PILLAR_HOOKS_CONF} if defined $ENV{PILLAR_HOOKS_CONF};

    # Installed layout: lib/PillarHooks.pm lives in
    # /usr/local/cpanel/3rdparty/pillar/lib, so a co-located hooks.conf is
    # /usr/local/cpanel/3rdparty/pillar/lib/hooks.conf.
    my $here = File::Basename::dirname( File::Spec->rel2abs(__FILE__) );
    push @candidates, File::Spec->catfile( $here, 'hooks.conf' );

    # Development layout: <repo>/cpanel/hooks/hooks.conf, one level up.
    push @candidates, File::Spec->catfile( $here, '..', 'hooks.conf' );

    push @candidates, $SYSTEM_CONFIG;
    return @candidates;
}

sub _read_config {
    my ($path) = @_;
    open my $fh, '<', $path or return undef;
    my %cfg;
    while ( my $line = <$fh> ) {
        $line =~ s/\r?\n\z//;
        next if $line =~ /\A\s*(?:#|;|\z)/;
        next unless $line =~ /\A\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*\z/;
        my ( $key, $value ) = ( $1, $2 );
        $value =~ s/\A(["'])(.*)\1\z/$2/;
        $cfg{$key} = $value;
    }
    close $fh;
    return \%cfg;
}

sub _ensure_loaded {
    return 1 if $CONFIG{loaded};
    $CONFIG{loaded} = 1;

    my ($file) = grep { defined $_ && -r $_ && !-d $_ } _config_candidates();
    $CONFIG{config_file} = $file;

    if ( defined $file ) {
        my $cfg = _read_config($file);
        if ($cfg) {
            $CONFIG{api_url} = $cfg->{api_url}
                if defined $cfg->{api_url} && length $cfg->{api_url};
            $CONFIG{api_token} = $cfg->{api_token}
                if defined $cfg->{api_token};
            $CONFIG{timeout} = $cfg->{timeout}
                if defined $cfg->{timeout}
                && $cfg->{timeout} =~ /\A\d+\z/
                && $cfg->{timeout} > 0;
            $CONFIG{home_root} = $cfg->{home_root}
                if defined $cfg->{home_root} && length $cfg->{home_root};
            $CONFIG{state_dir} = $cfg->{state_dir}
                if defined $cfg->{state_dir} && length $cfg->{state_dir};
            $CONFIG{log_file} = $cfg->{log_file}
                if defined $cfg->{log_file} && length $cfg->{log_file};
        }
    }

    # Environment wins over the file: this is how a hook is pointed at a
    # staging agent without editing /etc/pillar/hooks.conf.
    $CONFIG{api_url} = $ENV{PILLAR_API_URL}
        if defined $ENV{PILLAR_API_URL} && length $ENV{PILLAR_API_URL};
    $CONFIG{api_token} = $ENV{PILLAR_API_TOKEN}
        if defined $ENV{PILLAR_API_TOKEN};
    $CONFIG{timeout} = $ENV{PILLAR_API_TIMEOUT}
        if defined $ENV{PILLAR_API_TIMEOUT}
        && $ENV{PILLAR_API_TIMEOUT} =~ /\A\d+\z/
        && $ENV{PILLAR_API_TIMEOUT} > 0;
    $CONFIG{home_root} = $ENV{PILLAR_HOME_ROOT}
        if defined $ENV{PILLAR_HOME_ROOT} && length $ENV{PILLAR_HOME_ROOT};
    $CONFIG{state_dir} = $ENV{PILLAR_STATE_DIR}
        if defined $ENV{PILLAR_STATE_DIR} && length $ENV{PILLAR_STATE_DIR};
    $CONFIG{log_file} = $ENV{PILLAR_LOG_FILE}
        if defined $ENV{PILLAR_LOG_FILE} && length $ENV{PILLAR_LOG_FILE};

    $CONFIG{api_url} =~ s{/+\z}{} if defined $CONFIG{api_url};
    $CONFIG{api_url} = $DEFAULT_API_URL unless length $CONFIG{api_url};

    return 1;
}

# ---------------------------------------------------------------------------
# redaction
# ---------------------------------------------------------------------------

# Strip anything that looks like a credential out of a string that is about to
# be logged or returned to a caller.
#
# Callable as redact($text) or PillarHooks->redact($text).
sub redact {
    my $text = @_ >= 2 ? $_[1] : $_[0];
    return '' unless defined $text;

    my $out = "$text";

    my $token = $CONFIG{api_token};
    if ( defined $token && length $token && length $token >= 4 ) {
        $out =~ s/\Q$token\E/$REDACTED/g;
    }

    # Authorization: Bearer <anything>
    $out =~ s/(Bearer\s+)[A-Za-z0-9._~+\/=\-]+/${1}$REDACTED/gi;

    # token=..., api_token=..., auth-key=... in URLs and query strings
    $out =~ s/\b(api[_-]?token|token|auth[_-]?key|apikey|api[_-]?key)=([^&\s"';]+)/$1=$REDACTED/gi;

    return $out;
}

# ---------------------------------------------------------------------------
# logging -- syslog when available, otherwise a file, otherwise stderr
# ---------------------------------------------------------------------------

sub logmsg {
    my ( $level, $message ) = @_;
    _ensure_loaded();

    $level   = 'info' unless defined $level && length $level;
    $message = ''     unless defined $message;
    $message = redact($message);
    $message =~ s/\s+\z//;

    my $line = "pillar-hooks[$level]: $message";

    if ( _syslog_open() ) {
        my $ok = eval { Sys::Syslog::syslog( $level, '%s', $line ); 1 };
        return 1 if $ok;
    }

    my $file = $CONFIG{log_file};
    if ( defined $file && length $file ) {
        my $dir = File::Basename::dirname($file);
        if ( !-d $dir ) {
            eval { File::Path::make_path( $dir, { error => \my $err } ); 1 };
        }
        if ( open my $fh, '>>', $file ) {
            my $stamp = _timestamp();
            print {$fh} "$stamp $line\n";
            close $fh;
            return 1;
        }
    }

    # Last resort: stderr.  Never die, never block.
    print STDERR "$line\n";
    return 1;
}

sub _syslog_open {
    return 0 unless $CONFIG{syslog};
    return 1 if defined $CONFIG{syslog_ok} && $CONFIG{syslog_ok};
    return 0 if defined $CONFIG{syslog_ok} && !$CONFIG{syslog_ok};

    my $ok = eval {
        require Sys::Syslog;
        Sys::Syslog::openlog( 'pillar-hooks', 'pid,ndelay', 'daemon' );
        1;
    };
    $CONFIG{syslog_ok} = $ok ? 1 : 0;
    return $CONFIG{syslog_ok};
}

sub _timestamp {
    my @t = gmtime();
    return sprintf(
        '%04d-%02d-%02dT%02d:%02d:%02dZ',
        $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]
    );
}

# ---------------------------------------------------------------------------
# account paths
# ---------------------------------------------------------------------------

# Validate a cPanel account name.  Returns (1, $user) or (0, $error).
#
# The regex alone would accept "." and "..", which is exactly the traversal
# we are trying to stop, so those are rejected explicitly.
sub valid_user {
    my ($user) = @_;
    return ( 0, 'no account name supplied' )
        unless defined $user && length $user;
    return ( 0, 'account name contains invalid characters' )
        unless $user =~ $USERNAME_RE;
    return ( 0, 'account name may not be "." or ".."' )
        if $user eq '.' || $user eq '..';
    return ( 0, 'account name may not start with "-" or "."' )
        if $user =~ /\A[-.]/;
    return ( 0, 'account name is too long' ) if length $user > 32;
    return ( 1, $user );
}

# /home/<user>, validated.  Returns (1, $path) or (0, $error).
sub account_home {
    my ($user) = @_;
    _ensure_loaded();

    my ( $ok, $err ) = valid_user($user);
    return ( 0, $err ) unless $ok;

    my $root = $CONFIG{home_root};
    $root = $DEFAULT_HOME unless defined $root && length $root;
    $root =~ s{[\\/]+\z}{};

    return ( 1, File::Spec->catdir( $root, $user ) );
}

# Document roots worth watching for an account.
#
# Always considered (only returned when they exist):
#   <home>/public_html
#   <home>/public_ftp
#   <home>/.htpasswds
#
# Additionally discovered, best effort:
#   documentroot: entries in /var/cpanel/userdata/<user>/*   (root-readable,
#     authoritative, written by cPanel)
#   documentroot: entries in <home>/.cpanel/userdata/*       (user-owned cache,
#     only present when the cache is enabled)
#
# What this cannot discover: document roots that cPanel has not written to
# either userdata location (for example a domain whose vhost was hand-edited
# in httpd.conf), and anything outside <home>/<user> -- discovered paths are
# rejected unless they are inside the account home, because the userdata cache
# is writable by the hosting user.
#
# Returns (1, \@roots) or (0, $error).
sub web_roots {
    my ($user) = @_;
    _ensure_loaded();

    my ( $ok, $home ) = account_home($user);
    return ( 0, $home ) unless $ok;

    my %seen;
    my @roots;

    my $add = sub {
        my ($path) = @_;
        return unless defined $path && length $path;
        return unless _safe_docroot( $path, $home );
        return unless -e $path;
        return if $seen{$path}++;
        push @roots, $path;
    };

    $add->( File::Spec->catdir( $home, 'public_html' ) );
    $add->( File::Spec->catdir( $home, 'public_ftp' ) );
    $add->( File::Spec->catdir( $home, '.htpasswds' ) );

    for my $dir ( _userdata_dirs( $user, $home ) ) {
        for my $path ( _documentroots_in($dir) ) {
            $add->($path);
        }
    }

    return ( 1, [ sort @roots ] );
}

sub _userdata_dirs {
    my ( $user, $home ) = @_;
    my @dirs;

    # Root-readable, authoritative copy maintained by cPanel.
    push @dirs, File::Spec->catdir( '/var/cpanel/userdata', $user );

    # Per-account cache; may not exist on servers with the cache disabled.
    push @dirs, File::Spec->catdir( $home, '.cpanel', 'userdata' );

    return grep { defined $_ && -d $_ } @dirs;
}

sub _documentroots_in {
    my ($dir) = @_;
    my @found;

    opendir my $dh, $dir or return ();
    my @entries = sort readdir $dh;
    closedir $dh;

    for my $entry (@entries) {
        next if $entry eq '.' || $entry eq '..';
        next if $entry =~ /\A\./;
        my $path = File::Spec->catfile( $dir, $entry );
        next unless -f $path && -r $path;

        open my $fh, '<', $path or next;
        my $content = do { local $/; <$fh> };
        close $fh;
        next unless defined $content && length $content;
        $content = substr( $content, 0, $MAX_USERDATA );

        while ( $content =~ /^[ \t]*documentroot:[ \t]*(.+?)[ \t]*$/mg ) {
            my $value = $1;
            $value =~ s/\A(["'])(.*)\1\z/$2/;
            $value =~ s/\s+#.*\z//;
            next unless length $value;
            push @found, $value;
        }
    }

    return @found;
}

# A discovered document root is only trusted when it is a plain path inside
# the account home.  The userdata cache is user-writable, so this is the
# boundary that stops a hosting user from making Pillar watch /etc.
sub _safe_docroot {
    my ( $path, $home ) = @_;
    return 0 unless defined $path && length $path;
    return 0 if $path =~ /\0/;
    return 0 if $path =~ m{(?:\A|[\\/])\.\.(?:[\\/]|\z)};
    return 0 unless File::Spec->file_name_is_absolute($path);

    my $prefix = $home;
    $prefix =~ s{[\\/]+\z}{};
    return 0 unless $path eq $prefix || index( $path, $prefix . '/' ) == 0
        || index( $path, $prefix . '\\' ) == 0;
    return 1;
}

# ---------------------------------------------------------------------------
# state -- one JSON file per registered account
# ---------------------------------------------------------------------------

sub state_dir {
    _ensure_loaded();
    my $dir = $CONFIG{state_dir};
    $dir = $DEFAULT_STATE unless defined $dir && length $dir;
    return $dir;
}

sub state_file {
    my ($user) = @_;
    my ( $ok, $err ) = valid_user($user);
    return ( 0, $err ) unless $ok;
    return ( 1, File::Spec->catfile( state_dir(), "$user.json" ) );
}

sub is_registered {
    my ($user) = @_;
    my ( $ok, $file ) = state_file($user);
    return 0 unless $ok;
    return -f $file ? 1 : 0;
}

sub read_state {
    my ($user) = @_;
    my ( $ok, $file ) = state_file($user);
    return ( 0, $file ) unless $ok;
    return ( 0, 'account is not registered' ) unless -f $file;

    open my $fh, '<', $file or return ( 0, "cannot read state file: $!" );
    my $content = do { local $/; <$fh> };
    close $fh;

    my $data = eval { $CONFIG{json}->decode( defined $content ? $content : '' ) };
    return ( 0, 'state file is not valid JSON' ) unless ref $data eq 'HASH';
    return ( 1, $data );
}

sub _write_state {
    my ( $user, $roots, %extra ) = @_;
    my ( $ok, $file ) = state_file($user);
    return ( 0, $file ) unless $ok;

    my $dir = state_dir();
    if ( !-d $dir ) {
        my $made = eval {
            File::Path::make_path( $dir, { error => \my $err } );
            1;
        };
        return ( 0, "cannot create state directory $dir" )
            unless $made && -d $dir;
    }

    my $payload = {
        user          => $user,
        roots         => [ @{ $roots || [] } ],
        registered_at => _timestamp(),
        version       => $VERSION,
        %extra,
    };

    my $body = eval { $CONFIG{json}->encode($payload) };
    return ( 0, 'cannot encode state file' ) unless defined $body;

    my $tmp = "$file.tmp.$$";
    open my $fh, '>', $tmp or return ( 0, "cannot write state file: $!" );
    print {$fh} $body;
    close $fh or return ( 0, "cannot write state file: $!" );

    if ( !rename $tmp, $file ) {
        my $err = $!;
        unlink $tmp;
        return ( 0, "cannot replace state file: $err" );
    }

    return ( 1, $file );
}

# Remove the state file for an account.  Returns (1, 1) when the file is gone
# (including when it never existed) or (0, $error).
sub cleanup_state {
    my ($user) = @_;
    my ( $ok, $file ) = state_file($user);
    return ( 0, $file ) unless $ok;
    return ( 1, 1 ) unless -e $file;
    return ( 1, 1 ) if unlink $file;
    return ( 0, "cannot remove state file: $!" );
}

# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

sub _http {
    return $CONFIG{http} if $CONFIG{http};
    $CONFIG{http} = HTTP::Tiny->new(
        timeout => $CONFIG{timeout},
        agent   => $AGENT_NAME,
    );
    return $CONFIG{http};
}

sub _url {
    my ($path) = @_;
    $path = '' unless defined $path;
    $path = "/$path" unless $path =~ m{\A/};
    return $CONFIG{api_url} . $path;
}

# POST JSON to the agent.  Returns (1, $decoded) or (0, $error).
#
# The token travels in the Authorization header only -- never in the URL, so
# it cannot leak through proxy logs or an error message that quotes the URL.
sub api_post {
    my ( $path, $payload ) = @_;
    _ensure_loaded();

    my $url  = _url($path);
    my $body = eval { $CONFIG{json}->encode( $payload || {} ) };
    return ( 0, 'could not encode request body' ) unless defined $body;

    my %opts = (
        headers => {
            'Accept'     => 'application/json',
            'User-Agent' => $AGENT_NAME,
        },
        content => $body,
        timeout => $CONFIG{timeout},
    );
    $opts{headers}{'Content-Type'} = 'application/json';

    if ( length $CONFIG{api_token} ) {
        $opts{headers}{Authorization} = 'Bearer ' . $CONFIG{api_token};
    }
    elsif ( !$CONFIG{warned}{no_token}++ ) {
        logmsg( 'warning', 'no API token configured; the agent will reject hook requests' );
    }

    my $res = eval { _http()->post( $url, \%opts ) };
    if ( my $err = $@ ) {
        $err = "$err";
        $err =~ s/\s+\z//;
        return ( 0, redact("agent request failed: $err") );
    }

    if ( !ref $res || !defined $res->{status} ) {
        return ( 0, 'agent request failed: malformed response' );
    }

    my $status = $res->{status};

    # HTTP::Tiny reports connection-level failures as a synthetic 599.
    if ( $status == 599 ) {
        my $why = defined $res->{content} && length $res->{content}
            ? _snippet( $res->{content} )
            : 'connection failed';
        return ( 0, redact("agent unreachable at $CONFIG{api_url}: $why") );
    }

    if ( $status < 200 || $status >= 300 ) {
        my $reason = defined $res->{reason} && length $res->{reason}
            ? $res->{reason}
            : 'error';
        my $detail = defined $res->{content} && length $res->{content}
            ? ': ' . _snippet( $res->{content} )
            : '';
        return (
            0,
            redact("agent returned HTTP $status ($reason) for POST $path$detail")
        );
    }

    my $content = defined $res->{content} ? $res->{content} : '';
    return ( 1, {} ) unless length $content;

    my $data = eval { $CONFIG{json}->decode($content) };
    return ( 0, "agent returned invalid JSON for POST $path" ) unless defined $data;
    return ( 1, $data );
}

sub _snippet {
    my ($text) = @_;
    return '' unless defined $text;
    my $out = "$text";
    $out =~ s/\s+/ /g;
    $out =~ s/\A\s+//;
    $out =~ s/\s+\z//;
    $out = substr( $out, 0, 200 ) . '...' if length $out > 200;
    return $out;
}

# ---------------------------------------------------------------------------
# account lifecycle -- all return (1, $data) or (0, $error)
# ---------------------------------------------------------------------------

sub register_account {
    my ($user) = @_;

    my ( $ok, $home ) = account_home($user);
    return ( 0, $home ) unless $ok;

    my ( $roots_ok, $roots ) = web_roots($user);
    return ( 0, $roots ) unless $roots_ok;

    logmsg( 'warning', "no document roots found for $user; registering with an empty root list" )
        unless @{$roots};

    my ( $posted, $data ) = api_post(
        '/watch/register',
        { user => $user, roots => $roots },
    );
    return ( 0, $data ) unless $posted;

    my ( $saved, $err ) = _write_state( $user, $roots );
    logmsg( 'warning', "registered $user with the agent but could not record state: $err" )
        unless $saved;

    return ( 1, $data );
}

sub unregister_account {
    my ($user) = @_;

    my ( $ok, $err ) = valid_user($user);
    return ( 0, $err ) unless $ok;

    my ( $posted, $data ) = api_post( '/watch/unregister', { user => $user } );
    return ( 0, $data ) unless $posted;

    my ( $cleaned, $cleanup_err ) = cleanup_state($user);
    logmsg( 'warning', "unregistered $user but could not remove state: $cleanup_err" )
        unless $cleaned;

    return ( 1, $data );
}

sub suspend_account {
    my ($user) = @_;

    my ( $ok, $err ) = valid_user($user);
    return ( 0, $err ) unless $ok;

    my ( $posted, $data ) = api_post( '/watch/suspend', { user => $user } );
    return ( 0, $data ) unless $posted;

    _mark_state( $user, suspended => 1 );
    return ( 1, $data );
}

sub unsuspend_account {
    my ($user) = @_;

    my ( $ok, $err ) = valid_user($user);
    return ( 0, $err ) unless $ok;

    my ( $posted, $data ) = api_post( '/watch/unsuspend', { user => $user } );
    return ( 0, $data ) unless $posted;

    _mark_state( $user, suspended => 0 );
    return ( 1, $data );
}

# Rename: the old account no longer exists, so its state file is removed even
# if the agent call fails -- a stale record for a deleted account is worse
# than a missing one, and postkillacct would never fire for a rename.
sub rename_account {
    my ( $old, $new ) = @_;

    my ( $old_ok, $old_err ) = valid_user($old);
    return ( 0, "old account: $old_err" ) unless $old_ok;
    my ( $new_ok, $new_err ) = valid_user($new);
    return ( 0, "new account: $new_err" ) unless $new_ok;
    return ( 0, 'old and new account names are identical' ) if $old eq $new;

    my ( $unregistered, $unreg_data ) = unregister_account($old);
    my ( $registered,   $reg_data )   = register_account($new);

    if ( $unregistered && $registered ) {
        return ( 1, { old => $old, new => $new, unregister => $unreg_data, register => $reg_data } );
    }

    my @errors;
    push @errors, "unregister $old: $unreg_data" unless $unregistered;
    push @errors, "register $new: $reg_data"     unless $registered;
    return ( 0, join( '; ', @errors ) );
}

sub _mark_state {
    my ( $user, %extra ) = @_;
    my ( $ok, $state ) = read_state($user);
    return 0 unless $ok;
    my $roots = ref $state->{roots} eq 'ARRAY' ? $state->{roots} : [];
    _write_state( $user, $roots, %extra );
    return 1;
}

1;

__END__

=head1 NAME

PillarHooks - shared logic for the Pillar cPanel Standardized Hooks

=head1 SYNOPSIS

    use lib '/usr/local/cpanel/3rdparty/pillar/lib';
    use PillarHooks;

    my ($ok, $data) = PillarHooks::register_account($user);
    PillarHooks::log('warning', $data) unless $ok;

=head1 CONTRACT

Every public function returns C<(1, $data)> on success or C<(0, $error)> on
failure.  Nothing dies.  The API token is never logged, never placed in a URL
and never returned to a caller.

=head1 CONFIGURATION

F<etc/pillar/hooks.conf> (or F<hooks.conf> next to this module), overridden by
C<PILLAR_API_URL>, C<PILLAR_API_TOKEN>, C<PILLAR_API_TIMEOUT>,
C<PILLAR_HOME_ROOT>, C<PILLAR_STATE_DIR> and C<PILLAR_LOG_FILE>.

=cut
