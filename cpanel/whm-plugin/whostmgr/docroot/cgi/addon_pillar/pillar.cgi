#!/usr/local/cpanel/3rdparty/bin/perl

# Pillar WHM plugin -- main entry point.
#
# cPanel WHM plugins are CGI scripts.  This one is deliberately boring: it
# parses the request, asks Pillar.pm for data, and hands a fully-prepared view
# model to a template.  No business logic lives here.
#
# Rendering has two paths:
#
#   1. Cpanel::Template (Template Toolkit) when the module is installed, which
#      is the case on a real cPanel server.
#   2. A built-in renderer (Pillar::MiniTT, at the bottom of this file) that
#      understands the small Template Toolkit subset the templates use.  This
#      keeps the plugin runnable on a developer workstation with no cPanel
#      packages, and it is also the safety net if the TT setup on the server is
#      broken -- a template problem must never turn into a 500 for the admin.

use strict;
use warnings;

use File::Basename ();
use File::Spec ();

BEGIN {
    # Pillar.pm lives next to this script.
    unshift @INC, File::Basename::dirname(__FILE__);
}

use Pillar;

our $VERSION = '0.1.0';

my $TEMPLATE_DIR = File::Spec->catdir( File::Basename::dirname(__FILE__), 'templates' );

my $HAS_CPANEL_TEMPLATE = eval { require Cpanel::Template; 1 } ? 1 : 0;
my $HAS_AUTHZ           = eval { require Cpanel::Security::Authz; 1 } ? 1 : 0;

my @ACTIONS = qw(main findings quarantine restore intel ml scan);

# ---------------------------------------------------------------------------
# request handling
# ---------------------------------------------------------------------------

sub parse_params {
    my %params;

    my $query = defined $ENV{QUERY_STRING} ? $ENV{QUERY_STRING} : '';
    _absorb( \%params, $query );

    my $method = defined $ENV{REQUEST_METHOD} ? uc $ENV{REQUEST_METHOD} : 'GET';
    if ( $method eq 'POST' ) {
        my $type = defined $ENV{CONTENT_TYPE} ? $ENV{CONTENT_TYPE} : '';
        if ( $type =~ m{\Aapplication/x-www-form-urlencoded}i ) {
            local $/;
            my $body = <STDIN>;
            _absorb( \%params, defined $body ? $body : '' );
        }
    }

    return \%params;
}

sub _absorb {
    my ( $params, $encoded ) = @_;
    return unless defined $encoded && length $encoded;
    for my $pair ( split /[&;]/, $encoded ) {
        next unless length $pair;
        my ( $key, $value ) = split /=/, $pair, 2;
        next unless defined $key && length $key;
        $key   = _urldecode($key);
        $value = defined $value ? _urldecode($value) : '';
        $params->{$key} = $value;
    }
    return;
}

sub _urldecode {
    my ($value) = @_;
    $value =~ tr/+/ /;
    $value =~ s/%([0-9A-Fa-f]{2})/chr( hex($1) )/ge;
    return $value;
}

sub request_method {
    return defined $ENV{REQUEST_METHOD} ? uc $ENV{REQUEST_METHOD} : 'GET';
}

# ---------------------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------------------
#
# cPanel 11.138 ships Cpanel::Security::Authz, but it exposes ONLY verify_*
# authorization helpers -- there is no token issuer and no token verifier
# (verified on a real server: the module's subs are verify_not_root,
# verify_root, verify_fully_reduced, verify_user_meets_requirements,
# verify_user_has_features, verify_user_has_feature, verify_user_not_in_demo_mode,
# verify_user_has_access_to_account). A plugin that requires a token from that
# module therefore rejects every request, including the first page load, and
# renders "Request rejected" forever -- which is exactly what happened.
#
# So the token is minted and checked here:
#
#   * on any GET, a fresh token is generated, stored in the session file and
#     rendered into the page (forms and links);
#   * on a POST that changes state, the submitted token must match the stored
#     one.
#
# The token is a random per-session value in a 0600 file under the state dir,
# which is enough to stop a cross-site form post: an attacker's page cannot read
# the victim's token. WHM's own session authentication already gates the CGI,
# so this is the second factor, not the only one.

# Where the per-session CSRF token lives. One file per WHM session.
sub csrf_state_dir {
    my $dir = defined $ENV{PILLAR_STATE_DIR} && length $ENV{PILLAR_STATE_DIR}
        ? $ENV{PILLAR_STATE_DIR}
        : '/var/lib/pillar';
    $dir = "$dir/csrf";
    return $dir;
}

sub _random_token {
    # 32 bytes from /dev/urandom, hex encoded. No CPAN dependency.
    my $raw = '';
    if ( open my $fh, '<:raw', '/dev/urandom' ) {
        read( $fh, $raw, 32 );
        close $fh;
    }
    if ( length($raw) < 32 ) {
        # Fall back to a hash of pid/time/rand; weaker but still unpredictable
        # enough for a per-session form token.
        $raw .= join( ':', $$, time, rand(), int( rand(2**31) ) );
        $raw = Digest::MD5::md5_hex($raw) if eval { require Digest::MD5; 1 };
    }
    return unpack( 'H*', substr( $raw, 0, 32 ) );
}

# The WHM session id, so one admin's token is not another's.
sub _session_key {
    for my $name (qw(CPANELSESSION whm_session WHMSESSION cpsession)) {
        my $v = defined $ENV{$name} ? $ENV{$name} : '';
        return $v if length $v;
    }
    return 'default';
}

sub _token_path {
    my $dir = csrf_state_dir();
    my $key = _session_key();
    $key =~ s/[^A-Za-z0-9_]//g;
    $key = substr( $key, 0, 64 );
    $key = 'default' unless length $key;
    return "$dir/$key.token";
}

# Return the session's token, creating it (and its directory) if absent.
sub csrf_token_for_session {
    my $path = _token_path();
    if ( open my $fh, '<', $path ) {
        my $existing = <$fh>;
        close $fh;
        if ( defined $existing ) {
            $existing =~ s/\s+\z//;
            return $existing if length $existing;
        }
    }

    my $token = _random_token();
    my $dir = csrf_state_dir();
    eval {
        require File::Path;
        File::Path::make_path($dir);
        # 0700: only the agent user may read tokens.
        chmod 0700, $dir;
        if ( open my $out, '>', $path ) {
            print {$out} $token, "\n";
            close $out;
            chmod 0600, $path;
        }
    };
    return $token;
}

# Verify a submitted token against the stored one, in constant time.
sub csrf_check {
    my ($params) = @_;

    my $submitted = defined $params->{token} ? $params->{token} : '';
    my $expected  = csrf_token_for_session();

    # No token on the request at all: a state-changing POST is refused, a GET
    # is allowed (it only renders, and the CGI is already behind WHM's session
    # auth). This is what makes the first page load work.
    if ( !length $submitted ) {
        my $method = defined $ENV{REQUEST_METHOD} ? uc $ENV{REQUEST_METHOD} : 'GET';
        return ( 1, undef ) if $method ne 'POST';
        return ( 0, 'missing CSRF token in the form submission; reload the page' );
    }

    # Constant-time compare so a timing oracle cannot recover the token.
    my $ok = 0;
    if ( length($submitted) == length($expected) ) {
        my $diff = 0;
        for my $i ( 0 .. length($expected) - 1 ) {
            $diff |= ord( substr( $submitted, $i, 1 ) ) ^ ord( substr( $expected, $i, 1 ) );
        }
        $ok = ( $diff == 0 ) ? 1 : 0;
    }
    return ( 1, undef ) if $ok;
    return ( 0, 'CSRF token rejected; reload the page and try again' );
}

# ---------------------------------------------------------------------------
# view model helpers
# ---------------------------------------------------------------------------

sub nav_items {
    my ( $active, $token ) = @_;

    my @tabs = (
        [ 'main',       'Overview' ],
        [ 'findings',   'Findings' ],
        [ 'quarantine', 'Quarantine' ],
        [ 'intel',      'Threat intel' ],
        [ 'ml',         'WAF / ML' ],
    );

    my @nav;
    for my $tab (@tabs) {
        my ( $action, $label ) = @$tab;
        my $href = "pillar.cgi?action=$action";
        $href .= '&token=' . Pillar::escape_html($token)
            if defined $token && length $token;
        push @nav, {
            href  => $href,
            label => $label,
            cls   => $action eq $active ? 'tab active' : 'tab',
        };
    }
    return \@nav;
}

# Turn a hash of arbitrary shape into a sorted list of {key, value} pairs so a
# template can render it without knowing the schema.
sub kv_pairs {
    my ($hash) = @_;
    return [] unless ref $hash eq 'HASH';
    my @pairs;
    for my $key ( sort keys %$hash ) {
        my $value = $hash->{$key};
        if ( ref $value eq 'HASH' ) {
            $value = join( ', ', map { "$_=" . _scalar_text( $value->{$_} ) } sort keys %$value );
        }
        elsif ( ref $value eq 'ARRAY' ) {
            $value = scalar(@$value) . ' item(s)';
        }
        push @pairs, { key => Pillar::escape_html($key), value => Pillar::escape_html( _scalar_text($value) ) };
    }
    return \@pairs;
}

sub _scalar_text {
    my ($value) = @_;
    return '-' unless defined $value;
    if ( ref $value ) {
        # JSON::PP decodes true/false into blessed scalar refs.
        return $value ? 'true' : 'false' if ref($value) =~ /Boolean/;
        return '-';
    }
    return "$value";
}

sub _num {
    my ($value) = @_;
    return 0 unless defined $value && $value =~ /\A-?\d+\z/;
    return $value + 0;
}

# ---------------------------------------------------------------------------
# page builders
# ---------------------------------------------------------------------------

sub build_base_vars {
    my ( $pillar, $params, $title, $active, $csrf_warning ) = @_;

    # The token rendered into the page is the session's token, NOT whatever the
    # request carried. Echoing the request's token is the chicken-and-egg bug
    # that made the plugin unusable: the first page load has no incoming token,
    # so the page rendered an empty one and every subsequent form post failed.
    my $token = csrf_token_for_session();

    my @warnings = @{ $pillar->warnings };
    push @warnings, $csrf_warning if defined $csrf_warning && length $csrf_warning;

    my ( $health_ok, $health ) = $pillar->health;

    my ( $health_class, $health_text, $health_detail );
    if ($health_ok) {
        $health_class = 'ok';
        $health_text  = 'Agent online';
        my $version = ref $health eq 'HASH' && defined $health->{version} ? $health->{version} : '?';
        my @parts;
        if ( ref $health eq 'HASH' && ref $health->{components} eq 'HASH' ) {
            for my $name ( sort keys %{ $health->{components} } ) {
                push @parts, "$name=" . ( $health->{components}{$name} ? 'up' : 'down' );
            }
        }
        $health_detail = "version $version";
        $health_detail .= ' | ' . join( ' ', @parts ) if @parts;
    }
    else {
        $health_class  = 'bad';
        $health_text   = 'Agent unreachable';
        $health_detail = $health;
    }

    return {
        version        => $VERSION,
        page_title     => $title,
        agent_url      => Pillar::escape_html( $pillar->api_url ),
        token_state    => Pillar::escape_html( $pillar->token_state ),
        health_class   => $health_class,
        health_text    => Pillar::escape_html($health_text),
        health_detail  => Pillar::escape_html($health_detail),
        nav            => nav_items( $active, $token ),
        csrf_token     => Pillar::escape_html($token),
        has_warnings   => @warnings ? 1 : 0,
        warnings       => [ map { Pillar::escape_html($_) } @warnings ],
        agent_ok       => $health_ok ? 1 : 0,
    };
}

sub page_main {
    my ( $pillar, $params, $csrf_warning ) = @_;

    my $vars = build_base_vars( $pillar, $params, 'Overview', 'main', $csrf_warning );

    my ( $ok, $status ) = $pillar->status;
    $vars->{status_ok} = $ok ? 1 : 0;
    $vars->{status_error} = $ok ? '' : Pillar::escape_html($status);

    my $findings = $ok && ref $status eq 'HASH' && ref $status->{findings} eq 'HASH'
        ? $status->{findings}
        : {};
    $vars->{findings_total}      = _num( $findings->{total} );
    $vars->{findings_malicious}  = _num( $findings->{malicious} );
    $vars->{findings_suspicious} = _num( $findings->{suspicious} );

    my $intel = $ok && ref $status eq 'HASH' && ref $status->{intel} eq 'HASH' ? $status->{intel} : {};
    my $counts = ref $intel->{counts} eq 'HASH' ? $intel->{counts} : {};
    my $intel_total = 0;
    $intel_total += _num( $counts->{$_} ) for keys %$counts;
    $vars->{intel_total} = $intel_total;
    $vars->{intel_counts} = kv_pairs($counts);

    my $ml = $ok && ref $status eq 'HASH' && ref $status->{ml} eq 'HASH' ? $status->{ml} : {};
    my $supervised = ref $ml->{supervised} eq 'HASH' ? $ml->{supervised} : {};
    my $sites = ref $ml->{baselines} eq 'HASH' && ref $ml->{baselines}{sites} eq 'ARRAY'
        ? $ml->{baselines}{sites}
        : [];
    $vars->{ml_sites}      = scalar @$sites;
    $vars->{ml_trained_at} = defined $supervised->{trained_at}
        ? Pillar::escape_html( $supervised->{trained_at} )
        : 'not trained';
    $vars->{ml_samples} = _num( $supervised->{samples} );

    my ( $q_ok, $quarantine ) = $pillar->quarantine;
    my $records = $q_ok && ref $quarantine eq 'HASH' && ref $quarantine->{records} eq 'ARRAY'
        ? $quarantine->{records}
        : [];
    $vars->{quarantine_count} = scalar @$records;

    return ( 'main', $vars );
}

sub page_findings {
    my ( $pillar, $params, $csrf_warning ) = @_;

    my $vars = build_base_vars( $pillar, $params, 'Findings', 'findings', $csrf_warning );

    my $verdict = _clean_verdict( $params->{verdict} );
    my $limit   = _clean_limit( $params->{limit} );

    my %query = ( limit => $limit );
    $query{verdict} = $verdict if length $verdict;

    my ( $ok, $payload ) = $pillar->findings(%query);
    $vars->{load_ok}    = $ok ? 1 : 0;
    $vars->{load_error} = $ok ? '' : Pillar::escape_html($payload);

    my $list = $ok && ref $payload eq 'HASH' && ref $payload->{findings} eq 'ARRAY'
        ? $payload->{findings}
        : [];

    my @rows;
    for my $f (@$list) {
        next unless ref $f eq 'HASH';
        my $v = defined $f->{verdict} ? $f->{verdict} : 'unknown';
        push @rows, {
            id            => _num( $f->{id} ),
            ts            => Pillar::escape_html( Pillar::fmt_ts( $f->{ts} ) ),
            path          => Pillar::escape_html( $f->{path} ),
            verdict       => Pillar::escape_html($v),
            verdict_class => Pillar::verdict_class($v),
            reasons       => Pillar::join_reasons( $f->{reasons} ),
            sha256        => Pillar::escape_html( Pillar::short_hash( $f->{sha256} ) ),
            sha256_full   => Pillar::escape_html( $f->{sha256} ),
            scan_type     => Pillar::escape_html( $f->{scan_type} ),
        };
    }

    $vars->{rows}          = \@rows;
    $vars->{row_count}     = scalar @rows;
    $vars->{filter_verdict} = Pillar::escape_html($verdict);
    $vars->{filter_limit}  = $limit;
    $vars->{has_scan_summary} = 0;

    return ( 'findings', $vars );
}

sub page_quarantine {
    my ( $pillar, $params, $csrf_warning ) = @_;

    my $vars = build_base_vars( $pillar, $params, 'Quarantine', 'quarantine', $csrf_warning );

    my $include_restored = $params->{include_restored} ? 'true' : 'false';
    my ( $ok, $payload ) = $pillar->quarantine( include_restored => $include_restored );
    $vars->{load_ok}    = $ok ? 1 : 0;
    $vars->{load_error} = $ok ? '' : Pillar::escape_html($payload);

    my $list = $ok && ref $payload eq 'HASH' && ref $payload->{records} eq 'ARRAY'
        ? $payload->{records}
        : [];

    my @rows;
    for my $r (@$list) {
        next unless ref $r eq 'HASH';
        my $v = defined $r->{verdict} ? $r->{verdict} : 'unknown';
        my $restored = defined $r->{restored_at} ? 1 : 0;
        push @rows, {
            id            => Pillar::escape_html( $r->{id} ),
            original_path => Pillar::escape_html( $r->{original_path} ),
            sha256        => Pillar::escape_html( Pillar::short_hash( $r->{sha256} ) ),
            verdict       => Pillar::escape_html($v),
            verdict_class => Pillar::verdict_class($v),
            reasons       => Pillar::join_reasons( $r->{reasons} ),
            owner         => Pillar::escape_html( $r->{owner} ),
            quarantined   => Pillar::escape_html( Pillar::fmt_ts( $r->{quarantined_at} ) ),
            restored      => $restored,
            restored_at   => $restored ? Pillar::escape_html( Pillar::fmt_ts( $r->{restored_at} ) ) : '',
        };
    }

    $vars->{rows}             = \@rows;
    $vars->{row_count}        = scalar @rows;
    $vars->{include_restored} = $include_restored eq 'true' ? 1 : 0;
    $vars->{has_confirm}      = 0;
    $vars->{notice}           = '';

    return ( 'quarantine', $vars );
}

sub page_restore_confirm {
    my ( $pillar, $params, $csrf_warning ) = @_;

    my $id = defined $params->{id} ? $params->{id} : '';
    my $vars = build_base_vars( $pillar, $params, 'Confirm restore', 'quarantine', $csrf_warning );

    $vars->{rows}             = [];
    $vars->{row_count}        = 0;
    $vars->{include_restored} = 0;
    $vars->{load_ok}          = 1;
    $vars->{load_error}       = '';
    $vars->{notice}           = '';
    $vars->{has_confirm}      = 1;
    $vars->{confirm_id}       = Pillar::escape_html($id);
    $vars->{confirm_valid}    = length $id ? 1 : 0;

    return ( 'quarantine', $vars );
}

sub page_restore_do {
    my ( $pillar, $params, $csrf_warning ) = @_;

    my $id = defined $params->{id} ? $params->{id} : '';

    my ( $ok, $payload ) = $pillar->restore($id);

    my ( $page, $vars ) = page_quarantine( $pillar, $params, $csrf_warning );

    if ($ok) {
        my $to = ref $payload eq 'HASH' && defined $payload->{restored_to}
            ? $payload->{restored_to}
            : '(unknown path)';
        $vars->{notice} = 'Restored to ' . Pillar::escape_html($to);
        $vars->{notice_class} = 'ok';
    }
    else {
        $vars->{notice} = 'Restore failed: ' . Pillar::escape_html($payload);
        $vars->{notice_class} = 'bad';
    }

    return ( $page, $vars );
}

sub page_intel {
    my ( $pillar, $params, $csrf_warning ) = @_;

    my $vars = build_base_vars( $pillar, $params, 'Threat intel', 'intel', $csrf_warning );

    my ( $ok, $payload ) = $pillar->intel;
    $vars->{load_ok}    = $ok ? 1 : 0;
    $vars->{load_error} = $ok ? '' : Pillar::escape_html($payload);

    my $data = $ok && ref $payload eq 'HASH' ? $payload : {};

    my $counts = ref $data->{counts} eq 'HASH' ? $data->{counts} : {};
    $vars->{counts} = kv_pairs($counts);
    my $total = 0;
    $total += _num( $counts->{$_} ) for keys %$counts;
    $vars->{count_total} = $total;

    my $sync = ref $data->{sync_state} eq 'HASH' ? $data->{sync_state} : {};
    my @feeds;
    for my $feed ( sort keys %$sync ) {
        my $entry = $sync->{$feed};
        next unless ref $entry eq 'HASH';
        push @feeds, {
            feed      => Pillar::escape_html($feed),
            items     => _num( $entry->{items} ),
            last_sync => Pillar::escape_html( Pillar::fmt_ts( $entry->{last_sync} ) ),
        };
    }
    $vars->{feeds}      = \@feeds;
    $vars->{feed_count} = scalar @feeds;

    my $files = ref $data->{feed_files} eq 'HASH' ? $data->{feed_files} : {};
    my @artifacts;
    for my $feed ( sort keys %$files ) {
        my $entry = $files->{$feed};
        next unless ref $entry eq 'HASH';
        push @artifacts, {
            feed       => Pillar::escape_html($feed),
            path       => Pillar::escape_html( $entry->{path} ),
            size       => Pillar::escape_html( Pillar::fmt_bytes( $entry->{size} ) ),
            items      => _num( $entry->{items} ),
            fetched_at => Pillar::escape_html( Pillar::fmt_ts( $entry->{fetched_at} ) ),
            sha256     => Pillar::escape_html( Pillar::short_hash( $entry->{sha256} ) ),
        };
    }
    $vars->{artifacts}      = \@artifacts;
    $vars->{artifact_count} = scalar @artifacts;

    return ( 'intel', $vars );
}

sub page_ml {
    my ( $pillar, $params, $csrf_warning ) = @_;

    my $vars = build_base_vars( $pillar, $params, 'WAF / ML', 'ml', $csrf_warning );

    my ( $ok, $payload ) = $pillar->ml_status;
    $vars->{load_ok}    = $ok ? 1 : 0;
    $vars->{load_error} = $ok ? '' : Pillar::escape_html($payload);

    my $data = $ok && ref $payload eq 'HASH' ? $payload : {};

    $vars->{enabled}     = $data->{enabled} ? 1 : 0;
    $vars->{enabled_txt} = $data->{enabled} ? 'enabled' : 'disabled';

    $vars->{thresholds} = kv_pairs( ref $data->{thresholds} eq 'HASH' ? $data->{thresholds} : {} );
    $vars->{supervised} = kv_pairs( ref $data->{supervised} eq 'HASH' ? $data->{supervised} : {} );

    my $sites = ref $data->{baselines} eq 'HASH' && ref $data->{baselines}{sites} eq 'ARRAY'
        ? $data->{baselines}{sites}
        : [];

    my @rows;
    for my $site (@$sites) {
        if ( ref $site eq 'HASH' ) {
            my $name = defined $site->{site} ? $site->{site}
                : defined $site->{site_id} ? $site->{site_id}
                : defined $site->{vhost} ? $site->{vhost}
                : '(unnamed)';
            my $obs = defined $site->{observations} ? $site->{observations}
                : defined $site->{samples} ? $site->{samples}
                : defined $site->{count} ? $site->{count}
                : 0;
            push @rows, {
                site         => Pillar::escape_html($name),
                observations => _num($obs),
                ready        => $site->{ready} ? 1 : 0,
                ready_txt    => $site->{ready} ? 'ready' : 'learning',
            };
        }
        else {
            push @rows, {
                site         => Pillar::escape_html($site),
                observations => 0,
                ready        => 0,
                ready_txt    => 'unknown',
            };
        }
    }

    $vars->{sites}      = \@rows;
    $vars->{site_count} = scalar @rows;

    return ( 'ml', $vars );
}

sub page_scan {
    my ( $pillar, $params, $csrf_warning ) = @_;

    my $path = defined $params->{path} ? $params->{path} : '';
    my $mode = defined $params->{mode} && $params->{mode} eq 'active' ? 'active' : 'detect-only';

    my ( $page, $vars ) = page_findings( $pillar, $params, $csrf_warning );

    $vars->{has_scan_summary} = 1;
    $vars->{scan_path}        = Pillar::escape_html($path);
    $vars->{scan_mode}        = Pillar::escape_html($mode);

    if ( !length $path ) {
        $vars->{scan_ok}    = 0;
        $vars->{scan_error} = 'No path supplied. Enter an absolute path such as /home/user/public_html.';
        return ( $page, $vars );
    }

    if ( $path !~ m{\A/} ) {
        $vars->{scan_ok}    = 0;
        $vars->{scan_error} = 'Path must be absolute (start with /).';
        return ( $page, $vars );
    }

    my ( $ok, $payload ) = $pillar->scan( $path, $mode );
    $vars->{scan_ok}    = $ok ? 1 : 0;
    $vars->{scan_error} = $ok ? '' : Pillar::escape_html($payload);

    if ($ok && ref $payload eq 'HASH') {
        $vars->{scan_scanned}    = _num( $payload->{scanned} );
        $vars->{scan_clean}      = _num( $payload->{clean} );
        $vars->{scan_suspicious} = _num( $payload->{suspicious} );
        $vars->{scan_malicious}  = _num( $payload->{malicious} );
    }
    else {
        $vars->{scan_scanned}    = 0;
        $vars->{scan_clean}      = 0;
        $vars->{scan_suspicious} = 0;
        $vars->{scan_malicious}  = 0;
    }

    return ( $page, $vars );
}

sub _clean_verdict {
    my ($value) = @_;
    return '' unless defined $value;
    return $value if $value =~ /\A(?:malicious|suspicious|clean)\z/;
    return '';
}

sub _clean_limit {
    my ($value) = @_;
    return 100 unless defined $value && $value =~ /\A\d+\z/;
    return 100 if $value < 1;
    return 500 if $value > 500;
    return $value + 0;
}

# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------

sub render {
    my ( $template, $vars ) = @_;

    if ($HAS_CPANEL_TEMPLATE) {
        # Cpanel::Template::process_template() does not die when it cannot find
        # a registered template set: it simply prints nothing. Trusting its
        # return value therefore yields a page with CGI headers and an empty
        # body -- a blank plugin page in WHM. Capture what it emits and only
        # accept the cPanel renderer if it actually produced a page.
        my $captured = '';
        my $ok       = eval {
            local $SIG{__WARN__} = sub { };
            open my $fh, '>', \$captured or die "in-memory handle: $!";
            my $old = select $fh;
            Cpanel::Template::process_template(
                'pillar',
                { %$vars, page_template => $template }
            );
            select $old;
            close $fh;
            1;
        };
        if ( $ok && length($captured) > 256 ) {
            print $captured;
            return;
        }
        # Fall through: no usable cPanel template set (or a broken TT install
        # must not break the admin UI) -- use the engine bundled with Pillar.
    }

    my $engine = Pillar::MiniTT->new( include_path => [$TEMPLATE_DIR] );
    my $html = $engine->process_file( "$template.tmpl", $vars );
    if ( !defined $html ) {
        $html = _error_page( $template, $engine->error );
    }
    print $html;
    return;
}

sub _error_page {
    my ( $template, $error ) = @_;
    my $msg = Pillar::escape_html( defined $error ? $error : 'unknown error' );
    my $tpl = Pillar::escape_html($template);
    return <<"HTML";
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Pillar template error</title></head>
<body style="font-family:system-ui,sans-serif;padding:2rem">
<h1>Template error</h1>
<p>Could not render <code>$tpl</code>.</p>
<pre style="background:#f4f4f4;padding:1rem;overflow:auto">$msg</pre>
<p><a href="pillar.cgi?action=main">Back to overview</a></p>
</body></html>
HTML
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

sub main {
    eval { binmode( STDOUT, ':encoding(UTF-8)' ) };

    my $params = parse_params();
    my $action = defined $params->{action} ? $params->{action} : 'main';
    $action = 'main' unless grep { $_ eq $action } @ACTIONS;

    my ( $csrf_ok, $csrf_warning ) = csrf_check($params);

    print "Content-Type: text/html; charset=utf-8\n";
    print "X-Frame-Options: DENY\n";
    print "X-Content-Type-Options: nosniff\n";
    print "Referrer-Policy: no-referrer\n";
    print "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'\n";
    print "Cache-Control: no-store\n\n";

    if ( !$csrf_ok ) {
        my $pillar = Pillar->new;
        my $vars = build_base_vars( $pillar, $params, 'Request rejected', 'main', $csrf_warning );
        $vars->{status_ok}          = 0;
        $vars->{status_error}       = Pillar::escape_html($csrf_warning);
        $vars->{findings_total}     = 0;
        $vars->{findings_malicious} = 0;
        $vars->{findings_suspicious} = 0;
        $vars->{intel_total}        = 0;
        $vars->{intel_counts}       = [];
        $vars->{ml_sites}           = 0;
        $vars->{ml_trained_at}      = '-';
        $vars->{ml_samples}         = 0;
        $vars->{quarantine_count}   = 0;
        render( 'main', $vars );
        return;
    }

    my $pillar = Pillar->new;

    my ( $template, $vars );

    if ( $action eq 'findings' ) {
        ( $template, $vars ) = page_findings( $pillar, $params, $csrf_warning );
    }
    elsif ( $action eq 'quarantine' ) {
        ( $template, $vars ) = page_quarantine( $pillar, $params, $csrf_warning );
    }
    elsif ( $action eq 'restore' ) {
        if ( request_method() ne 'POST' ) {
            # Step 1: show the confirmation form.  Restoring a file is
            # destructive, so it never happens on a GET.
            ( $template, $vars ) = page_restore_confirm( $pillar, $params, $csrf_warning );
        }
        elsif ( !$params->{confirm} ) {
            ( $template, $vars ) = page_restore_confirm( $pillar, $params, $csrf_warning );
        }
        else {
            ( $template, $vars ) = page_restore_do( $pillar, $params, $csrf_warning );
        }
    }
    elsif ( $action eq 'intel' ) {
        ( $template, $vars ) = page_intel( $pillar, $params, $csrf_warning );
    }
    elsif ( $action eq 'ml' ) {
        ( $template, $vars ) = page_ml( $pillar, $params, $csrf_warning );
    }
    elsif ( $action eq 'scan' ) {
        ( $template, $vars ) = page_scan( $pillar, $params, $csrf_warning );
    }
    else {
        ( $template, $vars ) = page_main( $pillar, $params, $csrf_warning );
    }

    render( $template, $vars );
    return;
}

main() unless caller;

1;
