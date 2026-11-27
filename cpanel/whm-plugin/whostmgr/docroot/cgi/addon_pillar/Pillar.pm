package Pillar;

# Pillar WHM plugin -- REST client and view helpers.
#
# This module is the only place that talks to the Pillar agent.  It is written
# for a stock cPanel server: HTTP::Tiny, JSON::PP and POSIX are all core Perl,
# so nothing has to be installed from CPAN.
#
# Design rules that the rest of the plugin relies on:
#
#   * No method ever dies because of a network problem.  Every call returns
#     (1, $decoded_payload) or (0, $human_readable_error) so the WHM page can
#     render an "agent unreachable" banner instead of a 500.
#   * The API token is never returned, logged or rendered.  Every error string
#     passes through redact() before it leaves this module.
#   * Everything that comes back from the agent is attacker-influenced (file
#     paths, YARA reasons, WAF payloads).  Callers must run it through
#     escape_html() before it reaches a template; the helpers here make that
#     the path of least resistance.

use strict;
use warnings;

our $VERSION = '0.1.0';

use File::Basename ();
use File::Spec ();
use HTTP::Tiny;
use JSON::PP ();
use POSIX ();

my $DEFAULT_API_URL = 'http://127.0.0.1:8410/api/v1';
my $DEFAULT_TIMEOUT = 5;
my $SYSTEM_CONFIG   = '/etc/pillar/whm.conf';
my $AGENT_NAME      = "Pillar-WHM/$VERSION";
my $REDACTED        = '[REDACTED]';

# HTML::Entities ships with cPanel but is not core Perl, so it may be missing
# on a development box.  Probe once at compile time and fall back to a manual
# escaper that covers the same five characters.
my $HAS_ENTITIES = 0;
BEGIN {
    $HAS_ENTITIES = eval { require HTML::Entities; 1 } ? 1 : 0;
}

# ---------------------------------------------------------------------------
# construction / configuration
# ---------------------------------------------------------------------------

sub new {
    my ( $class, %opts ) = @_;

    my $self = bless {
        api_url     => $DEFAULT_API_URL,
        api_token   => '',
        timeout     => $DEFAULT_TIMEOUT,
        config_file => undef,
        warnings    => [],
        http        => undef,
        json        => JSON::PP->new->utf8->allow_nonref,
    }, $class;

    my $file = $opts{config_file};
    $file = _first_readable( _config_candidates() ) unless defined $file;
    $self->{config_file} = $file;

    if ( defined $file ) {
        my $cfg = _read_config($file);
        if ($cfg) {
            $self->{api_url} = $cfg->{api_url}
                if defined $cfg->{api_url} && length $cfg->{api_url};
            $self->{api_token} = $cfg->{api_token}
                if defined $cfg->{api_token};
            $self->{timeout} = $cfg->{timeout}
                if defined $cfg->{timeout}
                && $cfg->{timeout} =~ /\A\d+\z/
                && $cfg->{timeout} > 0;
        }
        else {
            push @{ $self->{warnings} }, "config file $file could not be read";
        }
    }
    else {
        push @{ $self->{warnings} }, 'no config file found, using built-in defaults';
    }

    # Environment wins over the file: this is how the plugin is pointed at a
    # staging agent without editing /etc/pillar/whm.conf.
    if ( defined $ENV{PILLAR_API_URL} && length $ENV{PILLAR_API_URL} ) {
        $self->{api_url} = $ENV{PILLAR_API_URL};
    }
    if ( defined $ENV{PILLAR_API_TOKEN} ) {
        $self->{api_token} = $ENV{PILLAR_API_TOKEN};
    }
    if (   defined $ENV{PILLAR_API_TIMEOUT}
        && $ENV{PILLAR_API_TIMEOUT} =~ /\A\d+\z/
        && $ENV{PILLAR_API_TIMEOUT} > 0 )
    {
        $self->{timeout} = $ENV{PILLAR_API_TIMEOUT};
    }

    # Explicit constructor arguments win over everything (used by the tests).
    for my $key (qw(api_url api_token timeout)) {
        $self->{$key} = $opts{$key} if defined $opts{$key};
    }

    $self->{api_url} =~ s{/+\z}{} if defined $self->{api_url};
    $self->{api_url} = $DEFAULT_API_URL
        unless defined $self->{api_url} && length $self->{api_url};

    $self->{http} = $opts{http} if $opts{http};
    $self->{http} ||= HTTP::Tiny->new(
        timeout => $self->{timeout},
        agent   => $AGENT_NAME,
    );

    push @{ $self->{warnings} }, 'no API token configured, the agent will reject requests'
        unless length $self->{api_token};

    return $self;
}

sub api_url       { return $_[0]->{api_url} }
sub timeout       { return $_[0]->{timeout} }
sub config_file   { return $_[0]->{config_file} }
sub warnings      { return [ @{ $_[0]->{warnings} } ] }
sub token_configured { return length( $_[0]->{api_token} ) ? 1 : 0 }

# Never expose the token itself -- only whether one is present.
sub token_state {
    my ($self) = @_;
    return $self->token_configured ? 'configured' : 'not configured';
}

sub _config_candidates {
    my $here = File::Basename::dirname(__FILE__);
    my @candidates;

    push @candidates, $ENV{PILLAR_WHM_CONF} if defined $ENV{PILLAR_WHM_CONF};

    # Next to the module (installed layout: /etc/pillar/whm.conf is preferred,
    # but a co-located file is handy for a self-contained deployment).
    push @candidates, File::Spec->catfile( $here, 'pillar_whm.conf' );

    # Development layout: <repo>/cpanel/whm-plugin/pillar_whm.conf, four levels
    # above whostmgr/docroot/cgi/addon_pillar.
    push @candidates, File::Spec->catfile( $here, ( '..' ) x 4, 'pillar_whm.conf' );

    push @candidates, $SYSTEM_CONFIG;

    return @candidates;
}

sub _first_readable {
    for my $path (@_) {
        next unless defined $path && length $path;
        return $path if -r $path && !-d $path;
    }
    return undef;
}

sub _read_config {
    my ($path) = @_;
    open my $fh, '<', $path or return undef;
    my %cfg;
    while ( my $line = <$fh> ) {
        $line =~ s/\r?\n\z//;
        next if $line =~ /\A\s*(?:#|;|\z)/;
        next if $line =~ /\A\s*\[/;    # AppConfig section header
        next unless $line =~ /\A\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*\z/;
        my ( $key, $value ) = ( $1, $2 );
        $value =~ s/\A(["'])(.*)\1\z/$2/;
        $cfg{$key} = $value;
    }
    close $fh;
    return \%cfg;
}

# ---------------------------------------------------------------------------
# redaction
# ---------------------------------------------------------------------------

# Strip anything that looks like a credential out of a string that is about to
# be shown to an administrator or written to a log.
#
# Callable as $obj->redact($text) or Pillar::redact($text).
sub redact {
    my ( $self, $text ) = @_;
    if ( !ref $self ) {
        $text = $self;
        $self = undef;
    }
    return '' unless defined $text;

    my $out = "$text";

    my $token = ref $self ? $self->{api_token} : undef;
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
# HTTP
# ---------------------------------------------------------------------------

sub api_get {
    my ( $self, $path, %query ) = @_;
    my $url = $self->_url( $path, %query );
    return $self->_request( 'GET', $path, $url, undef );
}

sub api_post {
    my ( $self, $path, $payload ) = @_;
    my $url  = $self->_url($path);
    my $body = eval { $self->{json}->encode( $payload || {} ) };
    if ( !defined $body ) {
        return ( 0, 'could not encode request body' );
    }
    return $self->_request( 'POST', $path, $url, $body );
}

sub _url {
    my ( $self, $path, %query ) = @_;

    my $base = $self->{api_url};
    $path = '' unless defined $path;
    $path = "/$path" unless $path =~ m{\A/};

    my $url = $base . $path;

    my @pairs;
    for my $key ( sort keys %query ) {
        my $value = $query{$key};
        next unless defined $value;
        next if ref $value;
        push @pairs, _urlencode($key) . '=' . _urlencode($value);
    }
    $url .= '?' . join( '&', @pairs ) if @pairs;

    return $url;
}

sub _urlencode {
    my ($value) = @_;
    $value = '' unless defined $value;
    my $copy = "$value";
    utf8::encode($copy) if utf8::is_utf8($copy);
    $copy =~ s/([^A-Za-z0-9\-._~])/sprintf('%%%02X', ord($1))/ge;
    return $copy;
}

sub _request {
    my ( $self, $method, $path, $url, $body ) = @_;

    my %opts = (
        headers => {
            'Accept'     => 'application/json',
            'User-Agent' => $AGENT_NAME,
        },
        timeout => $self->{timeout},
    );

    if ( length $self->{api_token} ) {
        $opts{headers}{Authorization} = 'Bearer ' . $self->{api_token};
    }
    if ( defined $body ) {
        $opts{headers}{'Content-Type'} = 'application/json';
        $opts{content} = $body;
    }

    my $res = eval {
        $method eq 'GET'
            ? $self->{http}->get( $url, \%opts )
            : $self->{http}->post( $url, \%opts );
    };
    if ( my $err = $@ ) {
        $err = "$err";
        $err =~ s/\s+\z//;
        return ( 0, $self->redact("agent request failed: $err") );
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
        return ( 0, $self->redact("agent unreachable at $self->{api_url}: $why") );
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
            $self->redact("agent returned HTTP $status ($reason) for $method $path$detail")
        );
    }

    my $data = eval { $self->{json}->decode( defined $res->{content} ? $res->{content} : '' ) };
    if ( !defined $data ) {
        return ( 0, "agent returned invalid JSON for $method $path" );
    }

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
# API wrappers -- all return (1, $payload) or (0, $error)
# ---------------------------------------------------------------------------

sub health { return $_[0]->api_get('/health') }

sub status { return $_[0]->api_get('/status') }

sub findings {
    my ( $self, %query ) = @_;
    my %allowed;
    for my $key (qw(limit verdict scan_type offset)) {
        $allowed{$key} = $query{$key} if defined $query{$key} && length $query{$key};
    }
    return $self->api_get( '/findings', %allowed );
}

sub quarantine {
    my ( $self, %query ) = @_;
    my %allowed;
    $allowed{include_restored} = $query{include_restored}
        if defined $query{include_restored};
    return $self->api_get( '/quarantine', %allowed );
}

sub restore {
    my ( $self, $id ) = @_;
    return ( 0, 'no quarantine id supplied' )
        unless defined $id && length $id;
    return $self->api_post( '/quarantine/' . _urlencode($id) . '/restore', {} );
}

sub intel { return $_[0]->api_get('/intel') }

sub waf_events {
    my ( $self, %query ) = @_;
    my %allowed;
    for my $key (qw(limit action vhost)) {
        $allowed{$key} = $query{$key} if defined $query{$key} && length $query{$key};
    }
    return $self->api_get( '/waf/events', %allowed );
}

sub ml_status { return $_[0]->api_get('/ml/status') }

sub scan {
    my ( $self, $path, $mode ) = @_;
    return ( 0, 'no scan path supplied' ) unless defined $path && length $path;
    $mode = 'detect-only' unless defined $mode && length $mode;
    $mode = 'detect-only' unless $mode eq 'detect-only' || $mode eq 'active';
    return $self->api_post( '/scan', { path => $path, mode => $mode } );
}

# ---------------------------------------------------------------------------
# formatting helpers
# ---------------------------------------------------------------------------

sub fmt_ts {
    my ($epoch) = @_;
    return '-' unless defined $epoch && $epoch =~ /\A\d+\z/;
    my @t = gmtime($epoch);
    return POSIX::strftime( '%Y-%m-%d %H:%M:%S UTC', @t );
}

sub fmt_bytes {
    my ($bytes) = @_;
    return '-' unless defined $bytes && $bytes =~ /\A-?\d+(?:\.\d+)?\z/;

    my @units = qw(B KiB MiB GiB TiB PiB);
    my $value = $bytes + 0;
    my $index = 0;
    while ( abs($value) >= 1024 && $index < $#units ) {
        $value /= 1024;
        $index++;
    }
    return sprintf( '%d %s', $value, $units[$index] ) if $index == 0;
    return sprintf( '%.1f %s', $value, $units[$index] );
}

sub escape_html {
    my ($value) = @_;
    return '' unless defined $value;

    my $out = "$value";

    # Drop C0 control characters (except tab/newline/CR) so a crafted path
    # cannot smuggle terminal escapes or break the table layout.
    $out =~ s/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]//g;

    if ($HAS_ENTITIES) {
        return HTML::Entities::encode_entities( $out, q{&<>"'} );
    }

    $out =~ s/&/&amp;/g;
    $out =~ s/</&lt;/g;
    $out =~ s/>/&gt;/g;
    $out =~ s/"/&quot;/g;
    $out =~ s/'/&#39;/g;
    return $out;
}

# Shorten a hash for table display without losing the ability to identify it.
sub short_hash {
    my ($hash) = @_;
    return '-' unless defined $hash && length $hash;
    return $hash if length $hash <= 16;
    return substr( $hash, 0, 12 ) . '...';
}

# Join a list of reasons into one escaped, comma-separated cell.
sub join_reasons {
    my ($reasons) = @_;
    return '-' unless ref $reasons eq 'ARRAY' && @$reasons;
    return join( '; ', map { escape_html($_) } @$reasons );
}

# Map a verdict to a CSS class so the table can colour-code it.
sub verdict_class {
    my ($verdict) = @_;
    $verdict = '' unless defined $verdict;
    return 'v-malicious'  if $verdict eq 'malicious';
    return 'v-suspicious' if $verdict eq 'suspicious';
    return 'v-clean'      if $verdict eq 'clean';
    return 'v-unknown';
}

# ===========================================================================
# Pillar::MiniTT -- a deliberately small Template Toolkit subset renderer.
#
# This is the fallback used when Cpanel::Template is unavailable (a developer
# workstation, or a server whose Template Toolkit install is broken).  It lives
# here rather than in pillar.cgi so it can be unit-tested directly.
#
# Supported syntax, and nothing else:
#
#   [% name %]                      variable interpolation
#   [% name.field %]                dotted lookup into hashes / arrays
#   [% name.size %]                 number of keys / elements
#   [% name | html %]               filters: html, uc, lc, length
#   [% IF expr %] ... [% ELSIF expr %] ... [% ELSE %] ... [% END %]
#   [% FOREACH item IN list %] ... [% END %]   (also exposes `loop`)
#   [% INCLUDE file.tmpl %]
#   [%# a comment %]
#
# IF expressions are limited to: a path, `!path`, `defined path`, and
# `path OP value` where OP is == != > < >= <=.  Anything more complicated
# belongs in Perl, not in a template.
#
# The engine performs NO escaping.  Escaping is pillar.cgi's job, applied once
# when the view model is built.  Adding auto-escaping here would double-encode
# every value.
# ===========================================================================

package Pillar::MiniTT;

use strict;
use warnings;

sub new {
    my ( $class, %opts ) = @_;
    return bless {
        include_path => $opts{include_path} || [],
        cache        => {},
        error        => undef,
    }, $class;
}

sub error { return $_[0]->{error} }

sub process_file {
    my ( $self, $name, $vars ) = @_;
    $self->{error} = undef;

    my $src = $self->_slurp($name);
    if ( !defined $src ) {
        $self->{error} = "template not found: $name";
        return undef;
    }

    my $nodes = $self->_parse( $src, $name );
    if ( !defined $nodes ) {
        return undef;    # _parse already set the error
    }

    return $self->_render( $nodes, $vars, {} );
}

sub _slurp {
    my ( $self, $name ) = @_;
    return $self->{cache}{$name} if exists $self->{cache}{$name};

    for my $dir ( @{ $self->{include_path} } ) {
        my $path = "$dir/$name";
        next unless -f $path;
        open my $fh, '<', $path or next;
        local $/;
        my $src = <$fh>;
        close $fh;
        $self->{cache}{$name} = defined $src ? $src : '';
        return $self->{cache}{$name};
    }
    return undef;
}

sub _tokenize {
    my ($src) = @_;
    my @tokens;
    my $pos = 0;
    while ( $src =~ /\G(.*?)\[%(.*?)%\]/gs ) {
        my ( $text, $dir ) = ( $1, $2 );
        push @tokens, { t => 'text', v => $text } if length $text;
        $dir =~ s/\A[-+]\s*//;
        $dir =~ s/\s*[-+]\z//;
        $dir =~ s/\A\s+//;
        $dir =~ s/\s+\z//;
        push @tokens, { t => 'dir', v => $dir };
        $pos = pos($src);
    }
    my $rest = defined $pos ? substr( $src, $pos ) : $src;
    push @tokens, { t => 'text', v => $rest } if length $rest;
    return \@tokens;
}

sub _parse {
    my ( $self, $src, $name ) = @_;
    my $tokens = _tokenize($src);
    my $pos = 0;
    my ( $nodes, $err ) = $self->_parse_block( $tokens, \$pos, $name, [] );
    if ($err) {
        $self->{error} = $err;
        return undef;
    }
    return $nodes;
}

sub _parse_block {
    my ( $self, $tokens, $posref, $name, $stop ) = @_;
    my @nodes;

    while ( $$posref < @$tokens ) {
        my $tok = $tokens->[$$posref];

        if ( $tok->{t} eq 'text' ) {
            push @nodes, { type => 'text', value => $tok->{v} };
            $$posref++;
            next;
        }

        my $dir = $tok->{v};

        # [%# ... %] is a Template Toolkit comment.
        if ( $dir =~ /\A#/ ) {
            $$posref++;
            next;
        }

        my ($kw) = $dir =~ /\A(\w+)/;
        $kw = '' unless defined $kw;

        return ( \@nodes, undef ) if grep { $_ eq $kw } @$stop;

        if ( $kw eq 'IF' ) {
            $$posref++;
            my ( $node, $err ) = $self->_parse_if( $tokens, $posref, $name, $dir );
            return ( undef, $err ) if $err;
            push @nodes, $node;
            next;
        }

        if ( $kw eq 'FOREACH' ) {
            $$posref++;
            my ( $node, $err ) = $self->_parse_foreach( $tokens, $posref, $name, $dir );
            return ( undef, $err ) if $err;
            push @nodes, $node;
            next;
        }

        if ( $kw eq 'INCLUDE' ) {
            $$posref++;
            my ($file) = $dir =~ /\AINCLUDE\s+(\S+)/;
            return ( undef, "INCLUDE without a file name in $name" ) unless defined $file;
            push @nodes, { type => 'include', file => $file };
            next;
        }

        if ( $kw eq 'END' || $kw eq 'ELSE' || $kw eq 'ELSIF' ) {
            return ( undef, "unexpected $kw in $name" );
        }

        $$posref++;
        push @nodes, { type => 'expr', value => $dir };
    }

    return ( \@nodes, undef );
}

sub _parse_if {
    my ( $self, $tokens, $posref, $name, $dir ) = @_;

    my $cond = $dir;
    $cond =~ s/\AIF\s+//;

    my @branches;
    my $else;
    my $current = $cond;

    while (1) {
        my ( $children, $err ) = $self->_parse_block( $tokens, $posref, $name, [ 'ELSIF', 'ELSE', 'END' ] );
        return ( undef, $err ) if $err;
        push @branches, { cond => $current, children => $children };

        return ( undef, "unterminated IF in $name" ) if $$posref >= @$tokens;

        my $tok = $tokens->[$$posref];
        my ($kw) = $tok->{v} =~ /\A(\w+)/;
        $kw = '' unless defined $kw;
        $$posref++;

        last if $kw eq 'END';

        if ( $kw eq 'ELSE' ) {
            my ( $else_children, $err2 ) = $self->_parse_block( $tokens, $posref, $name, ['END'] );
            return ( undef, $err2 ) if $err2;
            return ( undef, "unterminated ELSE in $name" ) if $$posref >= @$tokens;
            $$posref++;    # consume END
            $else = $else_children;
            last;
        }

        if ( $kw eq 'ELSIF' ) {
            $current = $tok->{v};
            $current =~ s/\AELSIF\s+//;
            next;
        }

        return ( undef, "unexpected $kw inside IF in $name" );
    }

    return ( { type => 'if', branches => \@branches, else => $else }, undef );
}

sub _parse_foreach {
    my ( $self, $tokens, $posref, $name, $dir ) = @_;

    my ( $var, $expr ) = $dir =~ /\AFOREACH\s+(\w+)\s+IN\s+(.+)\z/;
    return ( undef, "malformed FOREACH in $name: $dir" )
        unless defined $var && defined $expr;

    my ( $children, $err ) = $self->_parse_block( $tokens, $posref, $name, ['END'] );
    return ( undef, $err ) if $err;
    return ( undef, "unterminated FOREACH in $name" ) if $$posref >= @$tokens;
    $$posref++;    # consume END

    return ( { type => 'foreach', var => $var, expr => $expr, children => $children }, undef );
}

sub _render {
    my ( $self, $nodes, $vars, $scope ) = @_;
    my $out = '';

    for my $node (@$nodes) {
        my $type = $node->{type};

        if ( $type eq 'text' ) {
            $out .= $node->{value};
            next;
        }

        if ( $type eq 'expr' ) {
            $out .= $self->_eval_expr( $node->{value}, $vars, $scope );
            next;
        }

        if ( $type eq 'include' ) {
            my $src = $self->_slurp( $node->{file} );
            if ( !defined $src ) {
                $out .= '<!-- missing include: ' . $node->{file} . ' -->';
                next;
            }
            my $sub = $self->_parse( $src, $node->{file} );
            if ( !defined $sub ) {
                $out .= '<!-- include error: ' . $node->{file} . ' -->';
                next;
            }
            $out .= $self->_render( $sub, $vars, $scope );
            next;
        }

        if ( $type eq 'if' ) {
            my $matched = 0;
            for my $branch ( @{ $node->{branches} } ) {
                next unless $self->_truth( $branch->{cond}, $vars, $scope );
                $out .= $self->_render( $branch->{children}, $vars, $scope );
                $matched = 1;
                last;
            }
            if ( !$matched && $node->{else} ) {
                $out .= $self->_render( $node->{else}, $vars, $scope );
            }
            next;
        }

        if ( $type eq 'foreach' ) {
            my $list = $self->_lookup( $node->{expr}, $vars, $scope );
            next unless ref $list eq 'ARRAY';
            my $index = 0;
            for my $item (@$list) {
                my %inner = %$scope;
                $inner{ $node->{var} } = $item;
                $inner{loop} = {
                    index => $index,
                    count => $index + 1,
                    first => $index == 0 ? 1 : 0,
                    last  => $index == $#$list ? 1 : 0,
                };
                $out .= $self->_render( $node->{children}, $vars, \%inner );
                $index++;
            }
            next;
        }
    }

    return $out;
}

sub _eval_expr {
    my ( $self, $expr, $vars, $scope ) = @_;

    my @parts = split /\|/, $expr;
    my $value = $self->_lookup( shift @parts, $vars, $scope );

    for my $filter (@parts) {
        $filter =~ s/\A\s+//;
        $filter =~ s/\s+\z//;
        next unless length $filter;
        if ( $filter eq 'html' ) {
            $value = Pillar::escape_html($value);
        }
        elsif ( $filter eq 'uc' ) {
            $value = uc( defined $value && !ref $value ? $value : '' );
        }
        elsif ( $filter eq 'lc' ) {
            $value = lc( defined $value && !ref $value ? $value : '' );
        }
        elsif ( $filter eq 'length' ) {
            $value = length( defined $value && !ref $value ? $value : '' );
        }
    }

    return '' if !defined $value || ref $value;
    return "$value";
}

sub _lookup {
    my ( $self, $expr, $vars, $scope ) = @_;

    return undef unless defined $expr;
    $expr =~ s/\A\s+//;
    $expr =~ s/\s+\z//;
    return undef unless length $expr;

    return $1 if $expr =~ /\A'(.*)'\z/s;
    return $1 if $expr =~ /\A"(.*)"\z/s;
    return $expr + 0 if $expr =~ /\A-?\d+(?:\.\d+)?\z/;

    my @path = split /\./, $expr;
    my $first = shift @path;

    my $current;
    if ( ref $scope eq 'HASH' && exists $scope->{$first} ) {
        $current = $scope->{$first};
    }
    elsif ( ref $vars eq 'HASH' && exists $vars->{$first} ) {
        $current = $vars->{$first};
    }
    else {
        return undef;
    }

    for my $key (@path) {
        if ( ref $current eq 'HASH' ) {
            # `.size` is a convenience for "is this collection empty?" checks.
            return scalar keys %$current if $key eq 'size';
            return undef unless exists $current->{$key};
            $current = $current->{$key};
        }
        elsif ( ref $current eq 'ARRAY' ) {
            return scalar @$current if $key eq 'size';
            return undef unless $key =~ /\A\d+\z/;
            return undef if $key > $#$current;
            $current = $current->[$key];
        }
        else {
            return undef;
        }
    }

    return $current;
}

sub _truth {
    my ( $self, $expr, $vars, $scope ) = @_;

    return 0 unless defined $expr;
    $expr =~ s/\A\s+//;
    $expr =~ s/\s+\z//;
    return 0 unless length $expr;

    if ( $expr =~ /\A!\s*(.+)\z/ ) {
        return $self->_truth( $1, $vars, $scope ) ? 0 : 1;
    }

    if ( $expr =~ /\Adefined\s+(.+)\z/ ) {
        return defined $self->_lookup( $1, $vars, $scope ) ? 1 : 0;
    }

    if ( $expr =~ /\A(.+?)\s*(==|!=|>=|<=|>|<)\s*(.+)\z/ ) {
        my ( $left, $op, $right ) = ( $1, $2, $3 );
        my $lv = $self->_lookup( $left,  $vars, $scope );
        my $rv = $self->_lookup( $right, $vars, $scope );

        my $numeric = ( defined $lv && $lv =~ /\A-?\d+(?:\.\d+)?\z/ )
            && ( defined $rv && $rv =~ /\A-?\d+(?:\.\d+)?\z/ );

        if ($numeric) {
            return 1 if $op eq '==' && $lv == $rv;
            return 1 if $op eq '!=' && $lv != $rv;
            return 1 if $op eq '>'  && $lv > $rv;
            return 1 if $op eq '<'  && $lv < $rv;
            return 1 if $op eq '>=' && $lv >= $rv;
            return 1 if $op eq '<=' && $lv <= $rv;
            return 0;
        }

        my $ls = defined $lv && !ref $lv ? "$lv" : '';
        my $rs = defined $rv && !ref $rv ? "$rv" : '';
        return 1 if $op eq '==' && $ls eq $rs;
        return 1 if $op eq '!=' && $ls ne $rs;
        return 1 if $op eq '>'  && $ls gt $rs;
        return 1 if $op eq '<'  && $ls lt $rs;
        return 1 if $op eq '>=' && $ls ge $rs;
        return 1 if $op eq '<=' && $ls le $rs;
        return 0;
    }

    my $value = $self->_lookup( $expr, $vars, $scope );
    return 0 unless defined $value;
    return 1 if ref $value;

    # Perl truthiness, not length(): the string "0" must be false, otherwise
    # every `[% IF some_flag %]` on a zero-valued flag renders the wrong branch.
    return $value ? 1 : 0;
}

1;

__END__

=head1 NAME

Pillar - REST client and view helpers for the Pillar WHM plugin

=head1 SYNOPSIS

    use Pillar;

    my $pillar = Pillar->new;
    my ( $ok, $payload ) = $pillar->status;
    if ($ok) {
        print Pillar::escape_html( $payload->{findings}{total} );
    }
    else {
        print "agent problem: ", Pillar::escape_html($payload);
    }

=head1 DESCRIPTION

Talks to the Pillar agent over its local REST API.  Every method returns a
two-element list: C<(1, $decoded_payload)> on success and C<(0, $error)> on
failure.  Network errors never raise an exception, so the WHM page can always
render a friendly banner.

=head1 SECURITY NOTES

=over 4

=item * The bearer token is only ever placed in an HTTP header.  It is never
part of a URL, so it cannot appear in an access log.

=item * C<redact()> scrubs the token, C<Bearer ...> headers and
C<token=>/C<auth-key=> query parameters out of any string.  All error strings
pass through it before being returned.

=item * C<escape_html()> must be applied to every value that came from the
agent before it is rendered.  Findings contain attacker-controlled file paths
and rule reasons.

=back

=cut
