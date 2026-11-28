#!/usr/bin/perl
#
# Unit tests for the Pillar WHM plugin API client.
#
# Deliberately dependency-free: only Test::More (core Perl) is used, because a
# cPanel box may not have Test::Builder plugins, Test::Deep, Test::Exception or
# any of the usual CPAN helpers.  Run it with:
#
#     cd cpanel/whm-plugin
#     perl tests/test_pillar_pm.pl
#
# Exits non-zero if anything fails.

use strict;
use warnings;

use FindBin ();
use lib $FindBin::Bin . '/..';

use File::Path ();
use File::Spec ();
use Test::More;

use Pillar;

# ---------------------------------------------------------------------------
# A stand-in for HTTP::Tiny.  Pillar->new(http => $mock) injects it, so the
# tests never touch the network.
# ---------------------------------------------------------------------------

package MockHTTP;

sub new {
    my ( $class, %opts ) = @_;
    return bless {
        response => $opts{response},
        requests => [],
    }, $class;
}

sub get {
    my ( $self, $url, $opts ) = @_;
    push @{ $self->{requests} }, { method => 'GET', url => $url, opts => $opts };
    return $self->{response};
}

sub post {
    my ( $self, $url, $opts ) = @_;
    push @{ $self->{requests} }, { method => 'POST', url => $url, opts => $opts };
    return $self->{response};
}

sub last_request { return $_[0]->{requests}[-1] }
sub request_count { return scalar @{ $_[0]->{requests} } }

package main;

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

my $SCRATCH = File::Spec->catdir( $FindBin::Bin, '.tmp-' . $$ );

sub scratch_file {
    my ( $name, $content ) = @_;
    File::Path::make_path($SCRATCH);
    my $path = File::Spec->catfile( $SCRATCH, $name );
    open my $fh, '>', $path or die "cannot write $path: $!";
    print {$fh} $content;
    close $fh;
    return $path;
}

sub clean_env {
    delete $ENV{PILLAR_API_URL};
    delete $ENV{PILLAR_API_TOKEN};
    delete $ENV{PILLAR_API_TIMEOUT};
    delete $ENV{PILLAR_WHM_CONF};
    return;
}

sub ok_response {
    my ($body) = @_;
    return { status => 200, reason => 'OK', content => $body, headers => {} };
}

sub err_response {
    my ( $status, $reason, $body ) = @_;
    return {
        status  => $status,
        reason  => $reason,
        content => defined $body ? $body : '',
        headers => {},
    };
}

# ---------------------------------------------------------------------------
# redact()
# ---------------------------------------------------------------------------

subtest 'redact hides the token' => sub {
    my $secret = 'test-token-not-a-real-credential-0000';
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_token   => $secret,
        api_url     => 'http://127.0.0.1:8410/api/v1',
    );

    my $dirty = "request failed for Bearer $secret while calling /status";
    my $clean = $pillar->redact($dirty);

    unlike( $clean, qr/\Q$secret\E/, 'raw token is gone' );
    like( $clean, qr/\[REDACTED\]/, 'replacement marker present' );
    like( $clean, qr/Bearer \[REDACTED\]/, 'bearer scheme preserved for readability' );

    # Class-method form, used from places that have no instance handy.
    my $class_clean = Pillar::redact("token=$secret&limit=10");
    unlike( $class_clean, qr/\Q$secret\E/, 'class-method form also redacts' );
    like( $class_clean, qr/token=\[REDACTED\]/, 'query parameter value replaced' );

    # A token that is not the configured one must still be scrubbed when it
    # appears in an Authorization header.
    my $other = Pillar::redact('Authorization: Bearer abcdef123456');
    unlike( $other, qr/abcdef123456/, 'unknown bearer value scrubbed' );

    is( Pillar::redact(undef), '', 'undef becomes empty string' );
    is( Pillar::redact('nothing secret here'), 'nothing secret here', 'clean text untouched' );
};

# ---------------------------------------------------------------------------
# fmt_ts() / fmt_bytes()
# ---------------------------------------------------------------------------

subtest 'fmt_ts formats UTC timestamps' => sub {
    is( Pillar::fmt_ts(1700000000), '2023-11-14 22:13:20 UTC', 'known epoch' );
    is( Pillar::fmt_ts(0),          '1970-01-01 00:00:00 UTC', 'epoch zero' );
    is( Pillar::fmt_ts(undef),      '-',                       'undef is a dash' );
    is( Pillar::fmt_ts('not a ts'), '-',                       'garbage is a dash' );
};

subtest 'fmt_bytes formats sizes' => sub {
    is( Pillar::fmt_bytes(0),         '0 B',     'zero' );
    is( Pillar::fmt_bytes(512),       '512 B',   'bytes stay bytes' );
    is( Pillar::fmt_bytes(1023),      '1023 B',  'just under a KiB' );
    is( Pillar::fmt_bytes(1024),      '1.0 KiB', 'exactly one KiB' );
    is( Pillar::fmt_bytes(1536),      '1.5 KiB', 'one and a half KiB' );
    is( Pillar::fmt_bytes(1048576),   '1.0 MiB', 'one MiB' );
    is( Pillar::fmt_bytes(3221225472), '3.0 GiB', 'three GiB' );
    is( Pillar::fmt_bytes(undef),     '-',       'undef is a dash' );
    is( Pillar::fmt_bytes('abc'),     '-',       'garbage is a dash' );
};

# ---------------------------------------------------------------------------
# escape_html()
# ---------------------------------------------------------------------------

subtest 'escape_html neutralises markup' => sub {
    my $out = Pillar::escape_html('<script>alert("xss")</script>');
    unlike( $out, qr/<script>/i, 'no raw script tag survives' );
    like( $out, qr/&lt;script&gt;/, 'angle brackets encoded' );
    like( $out, qr/&quot;/,         'double quotes encoded' );

    is( Pillar::escape_html('a & b'), 'a &amp; b', 'ampersand encoded' );
    is( Pillar::escape_html(q{it's}), 'it&#39;s', 'single quote encoded' );

    # Attacker-controlled file paths are the main injection vector.
    my $path = '/home/u/public_html/<img src=x onerror=alert(1)>.php';
    my $safe = Pillar::escape_html($path);
    unlike( $safe, qr/<img/, 'path cannot inject an element' );
    like( $safe, qr{^/home/u/public_html/}, 'path prefix preserved' );

    # Control characters are stripped so they cannot break the table layout.
    is( Pillar::escape_html("a\x00b\x1bc"), 'abc', 'C0 control characters removed' );

    is( Pillar::escape_html(undef), '', 'undef becomes empty string' );
    is( Pillar::escape_html(0),     '0', 'zero is preserved' );
};

# ---------------------------------------------------------------------------
# api_get / api_post against a mock transport
# ---------------------------------------------------------------------------

subtest 'api_get returns (1, data) on 200' => sub {
    my $mock = MockHTTP->new(
        response => ok_response('{"status":"ok","version":"0.1.0"}')
    );
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_url     => 'http://127.0.0.1:8410/api/v1',
        api_token   => 'test-token-value',
        http        => $mock,
    );

    my ( $ok, $data ) = $pillar->api_get('/health');

    ok( $ok, 'call succeeded' );
    is( ref $data, 'HASH', 'payload decoded to a hash' );
    is( $data->{status},  'ok',    'status field' );
    is( $data->{version}, '0.1.0', 'version field' );

    my $req = $mock->last_request;
    is( $req->{url}, 'http://127.0.0.1:8410/api/v1/health', 'URL joined correctly' );
    is( $req->{opts}{headers}{Authorization}, 'Bearer test-token-value', 'bearer header set' );
    unlike( $req->{url}, qr/test-token-value/, 'token never appears in the URL' );
};

subtest 'api_get builds query strings' => sub {
    my $mock = MockHTTP->new( response => ok_response('{"findings":[]}') );
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_url     => 'http://127.0.0.1:8410/api/v1',
        http        => $mock,
    );

    my ( $ok ) = $pillar->findings( limit => 100, verdict => 'malicious' );
    ok( $ok, 'call succeeded' );

    my $url = $mock->last_request->{url};
    like( $url, qr{/findings\?}, 'path is /findings' );
    like( $url, qr/limit=100/,   'limit passed through' );
    like( $url, qr/verdict=malicious/, 'verdict passed through' );

    # Unknown query keys must not be forwarded blindly.
    $pillar->findings( limit => 5, evil => 'x' );
    unlike( $mock->last_request->{url}, qr/evil=/, 'unknown query keys dropped' );
};

subtest 'api_get returns (0, error) on HTTP 500' => sub {
    my $mock = MockHTTP->new(
        response => err_response( 500, 'Internal Server Error', '{"detail":"boom"}' )
    );
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_url     => 'http://127.0.0.1:8410/api/v1',
        api_token   => 'super-secret-token',
        http        => $mock,
    );

    my ( $ok, $err ) = $pillar->api_get('/status');

    ok( !$ok, 'call reported failure' );
    is( ref $err, '', 'error is a plain string, not a structure' );
    like( $err, qr/HTTP 500/, 'status code mentioned' );
    like( $err, qr/boom/,     'response body snippet included' );
    unlike( $err, qr/super-secret-token/, 'token not leaked into the error' );
};

subtest 'api_get returns (0, error) on connection failure' => sub {
    # HTTP::Tiny reports a connection failure as a synthetic 599.
    my $mock = MockHTTP->new(
        response => err_response( 599, 'Internal Exception', 'Could not connect to 127.0.0.1:8410' )
    );
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_url     => 'http://127.0.0.1:8410/api/v1',
        http        => $mock,
    );

    my ( $ok, $err ) = $pillar->api_get('/health');

    ok( !$ok, 'call reported failure' );
    like( $err, qr/unreachable/i, 'error explains the agent is unreachable' );
    like( $err, qr{127\.0\.0\.1:8410}, 'error names the endpoint' );
};

subtest 'api_get survives a transport that dies' => sub {
    my $mock = MockHTTP->new( response => undef );
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_url     => 'http://127.0.0.1:8410/api/v1',
        http        => $mock,
    );

    my ( $ok, $err );
    my $lived = eval {
        no warnings 'redefine';
        local *MockHTTP::get = sub { die "socket exploded\n" };
        ( $ok, $err ) = $pillar->api_get('/health');
        1;
    };
    ok( $lived, 'api_get did not propagate the exception' );
    ok( !$ok, 'call reported failure' );
    like( $err, qr/socket exploded/, 'underlying reason surfaced' );
};

subtest 'api_get rejects invalid JSON' => sub {
    my $mock = MockHTTP->new( response => ok_response('<html>not json</html>') );
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_url     => 'http://127.0.0.1:8410/api/v1',
        http        => $mock,
    );

    my ( $ok, $err ) = $pillar->api_get('/status');
    ok( !$ok, 'invalid JSON is a failure' );
    like( $err, qr/invalid JSON/, 'error explains why' );
};

subtest 'api_post sends JSON and a bearer token' => sub {
    my $mock = MockHTTP->new( response => ok_response('{"restored_to":"/home/u/x.php"}') );
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_url     => 'http://127.0.0.1:8410/api/v1',
        api_token   => 'post-token',
        http        => $mock,
    );

    my ( $ok, $data ) = $pillar->restore('abc123');

    ok( $ok, 'restore succeeded' );
    is( $data->{restored_to}, '/home/u/x.php', 'payload decoded' );

    my $req = $mock->last_request;
    is( $req->{method}, 'POST', 'used POST' );
    like( $req->{url}, qr{/quarantine/abc123/restore\z}, 'restore path built' );
    is( $req->{opts}{headers}{'Content-Type'}, 'application/json', 'content type set' );
    is( $req->{opts}{headers}{Authorization}, 'Bearer post-token', 'bearer header set' );
};

subtest 'restore and scan validate their arguments' => sub {
    my $mock = MockHTTP->new( response => ok_response('{}') );
    my $pillar = Pillar->new(
        config_file => File::Spec->catfile( $SCRATCH, 'absent.conf' ),
        api_url     => 'http://127.0.0.1:8410/api/v1',
        http        => $mock,
    );

    my ( $ok, $err ) = $pillar->restore('');
    ok( !$ok, 'empty id rejected' );
    like( $err, qr/no quarantine id/, 'clear message' );
    is( $mock->request_count, 0, 'no request was made' );

    ( $ok, $err ) = $pillar->scan('');
    ok( !$ok, 'empty scan path rejected' );
    is( $mock->request_count, 0, 'still no request' );

    # An unknown mode must be coerced to the safe default, never forwarded.
    $pillar->scan( '/home/u/public_html', 'yolo' );
    my $body = $mock->last_request->{opts}{content};
    like( $body, qr/"mode":"detect-only"/, 'unknown mode coerced to detect-only' );
};

# ---------------------------------------------------------------------------
# configuration precedence
# ---------------------------------------------------------------------------

subtest 'environment overrides the config file' => sub {
    my $conf = scratch_file(
        'precedence.conf',
        "api_url = http://from-file:1111/api/v1\n"
            . "api_token = file-token\n"
            . "timeout = 9\n"
    );

    {
        local %ENV = %ENV;
        clean_env();

        my $from_file = Pillar->new( config_file => $conf );
        is( $from_file->api_url, 'http://from-file:1111/api/v1', 'file value used by default' );
        is( $from_file->timeout, 9, 'file timeout used by default' );
        ok( $from_file->token_configured, 'file token loaded' );

        local $ENV{PILLAR_API_URL}     = 'http://from-env:2222/api/v1';
        local $ENV{PILLAR_API_TOKEN}   = 'env-token';
        local $ENV{PILLAR_API_TIMEOUT} = '2';

        my $from_env = Pillar->new( config_file => $conf );
        is( $from_env->api_url, 'http://from-env:2222/api/v1', 'env URL wins' );
        is( $from_env->timeout, 2, 'env timeout wins' );

        # The token itself is never exposed; only its presence is.
        is( $from_env->token_state, 'configured', 'token reported as configured' );
        unlike( "$from_env", qr/env-token/, 'stringifying the object leaks nothing' );
    }
};

subtest 'constructor arguments beat both file and environment' => sub {
    my $conf = scratch_file( 'ctor.conf', "api_url = http://from-file:1111/api/v1\n" );

    local %ENV = %ENV;
    clean_env();
    local $ENV{PILLAR_API_URL} = 'http://from-env:2222/api/v1';

    my $pillar = Pillar->new(
        config_file => $conf,
        api_url     => 'http://from-ctor:3333/api/v1',
    );
    is( $pillar->api_url, 'http://from-ctor:3333/api/v1', 'explicit argument wins' );
};

subtest 'config file parsing tolerates comments and quoting' => sub {
    my $conf = scratch_file(
        'quoting.conf',
        "# a comment\n"
            . "; another comment\n"
            . "[pillar]\n"
            . "api_url = \"http://quoted:4444/api/v1\"\n"
            . "api_token = 'single-quoted'\n"
            . "timeout = 7\n"
    );

    local %ENV = %ENV;
    clean_env();

    my $pillar = Pillar->new( config_file => $conf );
    is( $pillar->api_url, 'http://quoted:4444/api/v1', 'double quotes stripped' );
    is( $pillar->timeout, 7, 'timeout parsed' );
    ok( $pillar->token_configured, 'single-quoted token loaded' );
};

subtest 'a missing config file is not fatal' => sub {
    local %ENV = %ENV;
    clean_env();

    my $missing = File::Spec->catfile( $SCRATCH, 'definitely-not-here.conf' );

    my $pillar;
    my $lived = eval { $pillar = Pillar->new( config_file => $missing ); 1 };
    ok( $lived, 'new() did not die' );
    isa_ok( $pillar, 'Pillar' );
    is( $pillar->api_url, 'http://127.0.0.1:8410/api/v1', 'built-in default URL' );
    is( $pillar->timeout, 5, 'built-in default timeout' );
    ok( !$pillar->token_configured, 'no token configured' );

    my $warnings = $pillar->warnings;
    ok( scalar @$warnings > 0, 'a warning was recorded for the UI' );
    like( join( ' ', @$warnings ), qr/could not be read|no config file/, 'warning explains the problem' );
};

subtest 'new() with no arguments at all does not die' => sub {
    local %ENV = %ENV;
    clean_env();
    local $ENV{PILLAR_WHM_CONF} = File::Spec->catfile( $SCRATCH, 'nope.conf' );

    my $pillar;
    my $lived = eval { $pillar = Pillar->new; 1 };
    ok( $lived, 'new() survived a completely absent configuration' );
    isa_ok( $pillar, 'Pillar' );
    like( $pillar->api_url, qr{\Ahttps?://}, 'still has a usable URL' );
};

# ---------------------------------------------------------------------------
# view helpers
# ---------------------------------------------------------------------------

subtest 'verdict_class maps verdicts to CSS classes' => sub {
    is( Pillar::verdict_class('malicious'),  'v-malicious',  'malicious' );
    is( Pillar::verdict_class('suspicious'), 'v-suspicious', 'suspicious' );
    is( Pillar::verdict_class('clean'),      'v-clean',      'clean' );
    is( Pillar::verdict_class('weird'),      'v-unknown',    'anything else' );
    is( Pillar::verdict_class(undef),        'v-unknown',    'undef' );
};

subtest 'short_hash truncates but stays identifiable' => sub {
    my $hash = 'a' x 64;
    is( Pillar::short_hash($hash), ( 'a' x 12 ) . '...', 'long hash truncated' );
    is( Pillar::short_hash('abc'), 'abc', 'short value untouched' );
    is( Pillar::short_hash(undef), '-',   'undef is a dash' );
};

subtest 'join_reasons escapes every element' => sub {
    my $out = Pillar::join_reasons( [ 'yara: webshell', '<script>x</script>' ] );
    unlike( $out, qr/<script>/, 'reason escaped' );
    like( $out, qr/yara: webshell/, 'plain reason preserved' );
    like( $out, qr/; /, 'reasons joined' );
    is( Pillar::join_reasons([]),    '-', 'empty list is a dash' );
    is( Pillar::join_reasons(undef), '-', 'undef is a dash' );
};

# ---------------------------------------------------------------------------
# The built-in template renderer (the Cpanel::Template fallback)
#
# These tests exist because the fallback is what runs on a developer box and
# what saves the admin UI if the server's Template Toolkit install breaks.  A
# bug here is invisible until someone is already having a bad day.
# ---------------------------------------------------------------------------

subtest 'MiniTT renders the template subset the plugin uses' => sub {
    my $dir = File::Spec->catdir( $SCRATCH, 'tmpl' );
    File::Path::make_path($dir);

    my $write = sub {
        my ( $name, $body ) = @_;
        my $path = File::Spec->catfile( $dir, $name );
        open my $fh, '>', $path or die "cannot write $path: $!";
        print {$fh} $body;
        close $fh;
        return;
    };

    $write->( 'inc.tmpl', 'INC:[% name %]' );
    $write->(
        'page.tmpl',
        'A[% name %]'
            . '[% IF flag %]T[% ELSE %]F[% END %]'
            . '[% IF zero %]T[% ELSE %]F[% END %]'
            . '[% IF count > 2 %]big[% ELSIF count == 2 %]two[% ELSE %]small[% END %]'
            . '[% IF !flag %]notflag[% END %]'
            . '[% IF defined missing %]defined[% ELSE %]undef[% END %]'
            . '[% FOREACH item IN list %]([% loop.count %]:[% item %])[% END %]'
            . '[% INCLUDE inc.tmpl %]'
            . '[%# a comment that must not render %]'
            . '[% nested.deep %]'
    );

    my $engine = Pillar::MiniTT->new( include_path => [$dir] );
    my $html = $engine->process_file(
        'page.tmpl',
        {
            name    => 'X',
            flag    => 1,
            zero    => 0,
            count   => 2,
            list    => [ 'a', 'b' ],
            nested  => { deep => 'D' },
        }
    );

    is( $engine->error, undef, 'no render error' );
    is(
        $html,
        'AX' . 'T' . 'F' . 'two' . '' . 'undef' . '(1:a)(2:b)' . 'INC:X' . 'D',
        'every construct rendered correctly'
    );

    # The "0" regression: a zero-valued flag must take the ELSE branch.
    my $zero_html = $engine->process_file(
        'page.tmpl',
        { name => 'Y', flag => 0, zero => 0, count => 1, list => [], nested => {} }
    );
    is( $zero_html, 'AY' . 'F' . 'F' . 'small' . 'notflag' . 'undef' . 'INC:Y',
        'zero is false, not "length 1"' );
};

subtest 'MiniTT reports a missing template instead of dying' => sub {
    my $engine = Pillar::MiniTT->new( include_path => [$SCRATCH] );
    my $html = $engine->process_file( 'does-not-exist.tmpl', {} );
    is( $html, undef, 'returns undef' );
    like( $engine->error, qr/template not found/, 'error explains the problem' );
};

subtest 'MiniTT escapes nothing on its own' => sub {
    # Escaping is pillar.cgi's job (single layer).  This test pins that
    # contract so nobody "helpfully" adds auto-escaping to the engine and
    # reintroduces double-encoding.
    my $dir = File::Spec->catdir( $SCRATCH, 'tmpl2' );
    File::Path::make_path($dir);
    my $path = File::Spec->catfile( $dir, 'raw.tmpl' );
    open my $fh, '>', $path or die;
    print {$fh} '[% value %]';
    close $fh;

    my $engine = Pillar::MiniTT->new( include_path => [$dir] );
    is( $engine->process_file( 'raw.tmpl', { value => '&lt;b&gt;' } ), '&lt;b&gt;', 'value passed through verbatim' );
};

# ---------------------------------------------------------------------------
# CSRF: the CGI must issue its own token
#
# cPanel 11.138 ships Cpanel::Security::Authz but it exposes only verify_*
# authorization helpers -- no token issuer, no verifier. The CGI originally
# required a token "from cPanel", which rejected every request including the
# first page load, so the plugin rendered "Request rejected" forever.
#
# These check the CGI source directly: it must mint and verify its own token,
# and it must never echo the request's token back into the page (the
# chicken-and-egg bug -- the first load has none, so the page rendered an empty
# hidden field and every later form post failed).
# ---------------------------------------------------------------------------
subtest 'CGI issues and verifies its own CSRF token' => sub {
    my $plugin_dir = File::Spec->catdir( $FindBin::Bin, '..' );
    my $cgi = File::Spec->catfile(
        $plugin_dir, 'whostmgr', 'docroot', 'cgi', 'addon_pillar', 'pillar.cgi'
    );
    ok( -f $cgi, 'pillar.cgi exists' ) or return;

    open my $fh, '<', $cgi or die "open $cgi: $!";
    my $src = do { local $/; <$fh> };
    close $fh;

    like( $src, qr/sub\s+csrf_token_for_session/, 'defines csrf_token_for_session()' );
    like( $src, qr/_random_token/, 'generates tokens from /dev/urandom' );

    # The page must render the SESSION token, not $params->{token}.
    like(
        $src,
        qr/sub\s+build_base_vars.*?csrf_token_for_session\(\)/s,
        'build_base_vars renders the session token'
    );

    # Verify it does not depend on a cPanel token API that does not exist.
    unlike( $src, qr/verify_token/, 'does not call a non-existent Authz token verifier' );

    # A get with no token must be allowed (the first page load), a post must not.
    like( $src, qr/missing CSRF token in the form submission/, 'POST without a token is refused' );
};

# ---------------------------------------------------------------------------
# done
# ---------------------------------------------------------------------------

File::Path::remove_tree($SCRATCH) if -d $SCRATCH;

done_testing();
