#!/usr/bin/perl
#
# Tests for the Pillar cPanel end-user plugin.
#
# Run: perl tests/test_pillar_user_pm.pl
#
# Uses only core Perl (Test::More, HTTP::Tiny, JSON::PP) so it runs on a stock
# cPanel box. No network access: HTTP::Tiny is replaced by a local mock.

use strict;
use warnings;

use FindBin ();
use lib "$FindBin::Bin/../cpanel/addon_pillar";

use Test::More;
use File::Temp ();
use File::Path ();

use PillarUser;

# --- mock HTTP::Tiny -------------------------------------------------------
#
# PillarUser calls HTTP::Tiny->new(...)->request(...). We swap the class for a
# mock that returns canned responses keyed by URL substring.

{
    package MockHTTP;
    our %RESPONSES;
    our @REQUESTS;

    sub new {
        my ($class, %args) = @_;
        return bless { %args }, $class;
    }

    sub _respond {
        my ($self, $method, $url, $opts) = @_;
        push @REQUESTS, { method => $method, url => $url, opts => $opts };

        for my $needle (keys %RESPONSES) {
            next unless index($url, $needle) >= 0;
            my $r = $RESPONSES{$needle};
            my $status = $r->{status} // 200;
            return {
                status  => $status,
                reason  => 'Mock',
                content => $r->{content} // '{}',
                success => $status < 400 ? 1 : 0,
            };
        }
        return { status => 404, reason => 'Not Found', content => '{}', success => 0 };
    }

    sub get  { my ($self, $url, $opts) = @_; return $self->_respond('GET',  $url, $opts) }
    sub post { my ($self, $url, $opts) = @_; return $self->_respond('POST', $url, $opts) }
}

# --- helpers ---------------------------------------------------------------

sub write_conf {
    my ($dir, %kv) = @_;
    my $path = "$dir/pillar.conf";
    open my $fh, '>', $path or die "cannot write $path: $!";
    print $fh "$_=$kv{$_}\n" for sort keys %kv;
    close $fh;
    return $path;
}

sub make_client {
    my (%opts) = @_;
    local $ENV{PILLAR_API_URL}   = $opts{url}   if defined $opts{url};
    local $ENV{PILLAR_API_TOKEN} = $opts{token} if defined $opts{token};
    return PillarUser->new(
        config_file => $opts{config_file},
        http        => MockHTTP->new(),
        %{ $opts{extra} || {} },
    );
}

# --- redact ----------------------------------------------------------------

{
    my $c = make_client(token => 'super-secret-token-value');
    my $red = $c->redact('Authorization: Bearer super-secret-token-value');
    unlike($red, qr/super-secret-token-value/, 'redact() hides the token');
    like($red, qr/redacted/i, 'redact() marks the redaction');
}

{
    my $c = make_client(token => '');
    is($c->redact('nothing to hide'), 'nothing to hide', 'redact() is a no-op without a token');
}

# --- escape_html -----------------------------------------------------------

{
    my $c = make_client(token => 't');
    my $escaped = $c->escape_html('<script>alert("x")</script>');
    unlike($escaped, qr/<script>/, 'escape_html() neutralises <script>');
    like($escaped, qr/&lt;script&gt;/, 'escape_html() encodes angle brackets');
}

{
    my $c = make_client(token => 't');
    my $escaped = $c->escape_html(q{<a href="x">&'});
    unlike($escaped, qr/"/, 'escape_html() encodes double quotes');
    unlike($escaped, qr/'/, 'escape_html() encodes single quotes');
    like($escaped, qr/&amp;/, 'escape_html() encodes ampersands');
}

# --- fmt_ts / fmt_bytes ----------------------------------------------------

{
    my $c = make_client(token => 't');
    my $ts = $c->fmt_ts(1_700_000_000);
    like($ts, qr/^2023-11-1\d \d\d:\d\d:\d\d UTC$/, 'fmt_ts() renders a UTC timestamp');
    is($c->fmt_ts(undef), "\x{2014}", 'fmt_ts(undef) renders an em dash');
    is($c->fmt_ts(0), "\x{2014}", 'fmt_ts(0) renders an em dash (not a real timestamp)');
}

{
    my $c = make_client(token => 't');
    is($c->fmt_bytes(0),       '0 B',    'fmt_bytes(0)');
    is($c->fmt_bytes(512),     '512 B',  'fmt_bytes(512)');
    like($c->fmt_bytes(2048),  qr/K/,    'fmt_bytes(2048) uses KB');
    like($c->fmt_bytes(5 << 20), qr/M/,  'fmt_bytes(5MB) uses MB');
}

# --- assert_own_path: the security boundary --------------------------------

{
    my $c = make_client(token => 't');

    ok($c->assert_own_path('/home/alice/public_html/index.php', 'alice'),
        'accepts a path inside the user home');

    ok(!$c->assert_own_path('/home/bob/public_html/index.php', 'alice'),
        'REJECTS another user home');

    ok(!$c->assert_own_path('/home/alice/../../etc/passwd', 'alice'),
        'REJECTS .. traversal');

    ok(!$c->assert_own_path('/etc/passwd', 'alice'),
        'REJECTS an absolute path outside /home');

    ok(!$c->assert_own_path('relative/path.php', 'alice'),
        'REJECTS a relative path');

    ok(!$c->assert_own_path("/home/alice/x\0.php", 'alice'),
        'REJECTS a NUL byte');

    ok(!$c->assert_own_path("/home/alice/x\n.php", 'alice'),
        'REJECTS a newline');

    # The home directory itself is inside the home, so it is allowed; the
    # caller (scan) is what decides whether a directory is a valid target.
    ok($c->assert_own_path('/home/alice', 'alice'),
        'accepts the home directory itself');

    ok(!$c->assert_own_path('/home/aliceevil/x.php', 'alice'),
        'REJECTS a sibling directory sharing the prefix');
}

SKIP: {
    my $tmp = File::Temp->newdir();
    my $home = "$tmp/home/alice";
    File::Path::make_path("$home/public_html");
    my $outside = "$tmp/outside.txt";
    open my $fh, '>', $outside or die $!;
    print $fh "secret";
    close $fh;

    my $link = "$home/public_html/link.txt";
    my $made = eval { symlink($outside, $link) };
    skip 'symlinks unavailable on this platform', 1 unless $made;

    my $c = make_client(token => 't');
    ok(!$c->assert_own_path($link, 'alice'),
        'REJECTS a symlink that escapes the home directory');
}

# --- filter_own ------------------------------------------------------------

{
    my $c = make_client(token => 't');
    my $records = [
        { id => 'a', owner => 'alice', original_path => '/home/alice/x.php' },
        { id => 'b', owner => 'bob',   original_path => '/home/bob/y.php' },
        { id => 'c', owner => 'alice', original_path => '/home/bob/z.php' },
        { id => 'd', owner => 'alice', original_path => '/home/alice/w.php' },
    ];
    my $own = $c->filter_own($records, 'alice');
    my @ids = map { $_->{id} } @$own;
    is_deeply(\@ids, [ 'a', 'd' ],
        'filter_own() keeps only records owned by and inside the caller home');
}

# --- api_get / api_post ----------------------------------------------------

{
    %MockHTTP::RESPONSES = (
        '/health' => { status => 200, content => '{"status":"ok","version":"0.1.0"}' },
    );
    my $c = make_client(token => 'tok');
    my ($ok, $data) = $c->api_get('/health');
    ok($ok, 'api_get() succeeds on 200');
    is($data->{status}, 'ok', 'api_get() decodes the JSON body');
}

{
    %MockHTTP::RESPONSES = (
        '/status' => { status => 500, content => '{"detail":"boom"}' },
    );
    my $c = make_client(token => 'tok');
    my ($ok, $err) = $c->api_get('/status');
    ok(!$ok, 'api_get() fails on 500');
    like($err, qr/500|boom|error/i, 'api_get() returns a useful error');
}

{
    %MockHTTP::RESPONSES = (
        '/waf/inspect' => { status => 200, content => '{"action":"block"}' },
    );
    my $c = make_client(token => 'tok');
    my ($ok, $data) = $c->api_post('/waf/inspect', { params => { q => 'x' } });
    ok($ok, 'api_post() succeeds on 200');
    is($data->{action}, 'block', 'api_post() decodes the JSON body');
}

{
    # The token must travel in the Authorization header, never the URL.
    %MockHTTP::RESPONSES = ( '/health' => { status => 200, content => '{}' } );
    @MockHTTP::REQUESTS = ();
    my $c = make_client(token => 'header-token');
    $c->api_get('/health');
    my ($req) = @MockHTTP::REQUESTS;
    my $headers = $req->{opts}{headers} || {};
    my ($auth) = grep { lc($_) eq 'authorization' } keys %$headers;
    like($headers->{$auth} // '', qr/Bearer header-token/,
        'token is sent in the Authorization header');
    unlike($req->{url}, qr/header-token/, 'token never appears in the URL');
}

# --- config precedence -----------------------------------------------------

{
    my $tmp = File::Temp->newdir();
    my $conf = write_conf($tmp, api_url => 'http://from-file:1111', api_token => 'file-token');

    {
        local $ENV{PILLAR_API_URL}   = 'http://from-env:2222';
        local $ENV{PILLAR_API_TOKEN} = 'env-token';
        my $c = PillarUser->new(config_file => $conf, http => MockHTTP->new());
        is($c->api_url, 'http://from-env:2222', 'env var overrides the config file URL');
    }

    {
        local $ENV{PILLAR_API_URL};
        local $ENV{PILLAR_API_TOKEN};
        delete $ENV{PILLAR_API_URL};
        delete $ENV{PILLAR_API_TOKEN};
        my $c = PillarUser->new(config_file => $conf, http => MockHTTP->new());
        is($c->api_url, 'http://from-file:1111', 'config file is used when no env var is set');
    }
}

# --- missing config does not die -------------------------------------------

{
    my $c = eval { PillarUser->new(config_file => '/nonexistent/pillar.conf', http => MockHTTP->new()) };
    ok($c, 'new() survives a missing config file');
    ok(!$c->token_configured, 'token_configured() is false without a token');
    # A missing explicit file is not an error: the module falls back to the
    # shipped pillar_user.conf (which has an empty token) or to defaults.
    ok(!defined $c->config_error, 'a missing config file is not an error');
}

# --- health ----------------------------------------------------------------

{
    %MockHTTP::RESPONSES = (
        '/health' => { status => 200, content => '{"status":"ok","version":"9.9.9"}' },
    );
    my $c = make_client(token => 't');
    my ($ok, $data) = $c->health();
    ok($ok, 'health() succeeds');
    is($data->{version}, '9.9.9', 'health() reports the agent version');
}

{
    %MockHTTP::RESPONSES = ( '/health' => { status => 503, content => '{}' } );
    my $c = make_client(token => 't');
    my ($ok) = $c->health();
    ok(!$ok, 'health() reports failure when the agent is down');
}

# --- findings scoping ------------------------------------------------------

{
    %MockHTTP::RESPONSES = (
        '/findings' => {
            status  => 200,
            content => '{"count":2,"findings":['
                . '{"id":1,"owner":"alice","path":"/home/alice/a.php","verdict":"malicious"},'
                . '{"id":2,"owner":"bob","path":"/home/bob/b.php","verdict":"malicious"}]}',
        },
    );
    my $c = make_client(token => 't');
    my ($ok, $data) = $c->findings('alice');
    ok($ok, 'findings() succeeds');
    is(scalar @{ $data->{findings} }, 1, 'findings() drops another user record');
    is($data->{findings}[0]{id}, 1, 'findings() keeps the caller record');
}

{
    my $c = make_client(token => 't');
    my ($ok, $err) = $c->findings(undef);
    ok(!$ok, 'findings() refuses without an account context');
    like($err, qr/account/i, 'findings() explains the missing account');
}

# --- restore refuses cross-account ----------------------------------------

{
    # A record whose path is outside the caller's home is dropped by
    # filter_own() before restore() ever sees it, so restore() reports it as
    # not found. That is the correct outcome: the caller cannot act on it.
    %MockHTTP::RESPONSES = (
        '/quarantine' => {
            status  => 200,
            content => '{"count":1,"records":['
                . '{"id":"abc123","owner":"alice","original_path":"/home/bob/evil.php",'
                . '"verdict":"malicious","sha256":"' . ('a' x 64) . '","quarantined_at":1}]}',
        },
    );
    my $c = make_client(token => 't');
    my ($ok, $err) = $c->restore('alice', 'abc123');
    ok(!$ok, 'restore() refuses a record whose path is outside the caller home');
    like($err, qr/not found for your account/i, 'restore() reports it as not found');
}

{
    my $c = make_client(token => 't');
    my ($ok, $err) = $c->restore('alice', '../../etc/passwd');
    ok(!$ok, 'restore() rejects a malformed record id');
}

# --- scan refuses cross-account -------------------------------------------

{
    my $c = make_client(token => 't');
    my ($ok, $err) = $c->scan('alice', '/home/bob/public_html');
    ok(!$ok, 'scan() refuses a path outside the caller home');
    like($err, qr/outside your home/i, 'scan() explains the refusal');
}

{
    my $c = make_client(token => 't');
    my ($ok) = $c->scan('alice', '');
    ok(!$ok, 'scan() refuses an empty path');
}

# --- waf_events domain scoping --------------------------------------------

{
    my $c = make_client(token => 't');
    my ($ok, $err) = $c->waf_events('not a domain');
    ok(!$ok, 'waf_events() rejects an invalid domain');
}

done_testing();
