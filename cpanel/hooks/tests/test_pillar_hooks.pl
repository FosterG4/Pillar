#!/usr/bin/perl
#
# Unit tests for the Pillar cPanel Standardized Hooks shared module.
#
# Deliberately dependency-free: only Test::More (core Perl) is used, because a
# cPanel box may not have Test::Builder plugins or any of the usual CPAN
# helpers.  Run it with:
#
#     cd cpanel/hooks
#     perl tests/test_pillar_hooks.pl
#
# Exits non-zero if anything fails.

use strict;
use warnings;

use FindBin ();
use lib $FindBin::Bin . '/../lib';

use File::Basename ();
use File::Path ();
use File::Spec ();
use JSON::PP qw(decode_json);
use Test::More;

use PillarHooks;

# ---------------------------------------------------------------------------
# A stand-in for HTTP::Tiny.  PillarHooks::configure(http => $mock) injects it,
# so the tests never touch the network.
# ---------------------------------------------------------------------------

package MockHTTP;

sub new {
    my ( $class, %opts ) = @_;
    return bless {
        response => $opts{response},
        die_with => $opts{die_with},
        requests => [],
    }, $class;
}

sub post {
    my ( $self, $url, $opts ) = @_;
    push @{ $self->{requests} }, { method => 'POST', url => $url, opts => $opts };
    die $self->{die_with} if defined $self->{die_with};
    return $self->{response};
}

sub requests      { return [ @{ $_[0]->{requests} } ] }
sub last_request  { return $_[0]->{requests}[-1] }
sub request_count { return scalar @{ $_[0]->{requests} } }

package main;

# ---------------------------------------------------------------------------
# scratch space
# ---------------------------------------------------------------------------

my $SCRATCH = File::Spec->catdir( $FindBin::Bin, '.tmp-' . $$ );

sub scratch_path {
    my (@parts) = @_;
    File::Path::make_path($SCRATCH);
    return File::Spec->catfile( $SCRATCH, @parts );
}

sub write_file {
    my ( $path, $content ) = @_;
    my $dir = File::Basename::dirname($path);
    File::Path::make_path($dir) unless -d $dir;
    open my $fh, '>', $path or die "cannot write $path: $!";
    print {$fh} $content;
    close $fh;
    return $path;
}

sub read_file {
    my ($path) = @_;
    open my $fh, '<', $path or die "cannot read $path: $!";
    my $content = do { local $/; <$fh> };
    close $fh;
    return $content;
}

# A fake /home tree.  Returns the fake home root.
sub build_fake_home {
    my ($user) = @_;
    my $root = File::Spec->catdir( $SCRATCH, 'home' );
    my $home = File::Spec->catdir( $root, $user );

    File::Path::make_path( File::Spec->catdir( $home, 'public_html' ) );
    File::Path::make_path( File::Spec->catdir( $home, 'public_ftp' ) );
    File::Path::make_path( File::Spec->catdir( $home, '.htpasswds' ) );

    # An addon domain whose document root lives inside the account.
    my $addon = File::Spec->catdir( $home, 'public_html', 'addon.example' );
    File::Path::make_path($addon);

    my $userdata = File::Spec->catdir( $home, '.cpanel', 'userdata' );
    write_file(
        File::Spec->catfile( $userdata, 'addon.example' ),
        "documentroot: $addon\nservername: addon.example\n",
    );

    # A hostile entry: the userdata cache is user-writable, so a hosting user
    # could try to make Pillar watch /etc.  It must be rejected.
    write_file(
        File::Spec->catfile( $userdata, 'evil.example' ),
        "documentroot: /etc\n",
    );

    # A traversal attempt and a path that does not exist.
    write_file(
        File::Spec->catfile( $userdata, 'traversal.example' ),
        "documentroot: $home/public_html/../../../../etc\n",
    );
    write_file(
        File::Spec->catfile( $userdata, 'missing.example' ),
        "documentroot: $home/public_html/does-not-exist\n",
    );

    return $root;
}

# Reset module state and point it at the scratch tree.  Every test starts from
# a known configuration so ordering cannot matter.
sub reset_module {
    my (%opts) = @_;
    PillarHooks::reset_config();

    delete @ENV{qw(
        PILLAR_API_URL PILLAR_API_TOKEN PILLAR_API_TIMEOUT
        PILLAR_HOME_ROOT PILLAR_STATE_DIR PILLAR_LOG_FILE PILLAR_HOOKS_CONF
    )};

    my $state = File::Spec->catdir( $SCRATCH, 'state' );
    File::Path::remove_tree($state) if -d $state;

    PillarHooks::configure(
        api_url    => 'http://127.0.0.1:8410/api/v1',
        api_token  => 'test-token-0123456789',
        timeout    => 3,
        home_root  => File::Spec->catdir( $SCRATCH, 'home' ),
        state_dir  => $state,
        log_file   => File::Spec->catfile( $SCRATCH, 'hooks.log' ),
        syslog     => 0,    # deterministic: always exercise the file fallback
        %opts,
    );
    return $state;
}

sub ok_response {
    my ($body) = @_;
    return {
        status  => 200,
        reason  => 'OK',
        content => defined $body ? $body : '{"ok":true}',
        headers => { 'content-type' => 'application/json' },
    };
}

# ---------------------------------------------------------------------------
# redact()
# ---------------------------------------------------------------------------

reset_module();

is( PillarHooks::redact('Bearer abcdef123456'), 'Bearer [REDACTED]',
    'redact() hides a Bearer header' );

is( PillarHooks::redact('token=supersecret&x=1'), 'token=[REDACTED]&x=1',
    'redact() hides a token query parameter' );

is( PillarHooks::redact('api_token=supersecret'), 'api_token=[REDACTED]',
    'redact() hides api_token' );

my $with_token = PillarHooks::redact('the configured token is test-token-0123456789 here');
unlike( $with_token, qr/test-token-0123456789/, 'redact() hides the configured token' );
like( $with_token, qr/\[REDACTED\]/, 'redact() marks the redaction' );

is( PillarHooks::redact(undef), '', 'redact() tolerates undef' );
is( PillarHooks->redact('Bearer xyz'), 'Bearer [REDACTED]',
    'redact() is callable as a method' );

# ---------------------------------------------------------------------------
# account_home() / valid_user()
# ---------------------------------------------------------------------------

reset_module();

for my $hostile ( '../etc', 'a/b', '', '..', '.', '-rf', 'a b', "a\0b" ) {
    my ( $ok, $err ) = PillarHooks::account_home($hostile);
    ok( !$ok, "account_home() rejects " . _show($hostile) );
    ok( defined $err && length $err, "account_home() explains the rejection for " . _show($hostile) );
}

{
    my ( $ok, $path ) = PillarHooks::account_home('alice');
    ok( $ok, 'account_home() accepts a normal account name' );
    is( $path, File::Spec->catdir( File::Spec->catdir( $SCRATCH, 'home' ), 'alice' ),
        'account_home() builds <home_root>/<user>' );
}

{
    my ( $ok, $path ) = PillarHooks::account_home('bob.smith-1_2');
    ok( $ok, 'account_home() accepts dots, dashes and underscores' );
    like( $path, qr/bob\.smith-1_2\z/, 'account_home() preserves the name' );
}

sub _show {
    my ($value) = @_;
    return 'undef' unless defined $value;
    my $copy = $value;
    $copy =~ s/([^\x20-\x7e])/sprintf('\\x%02x', ord($1))/ge;
    return "'$copy'";
}

# ---------------------------------------------------------------------------
# web_roots()
# ---------------------------------------------------------------------------

reset_module();
my $home_root = build_fake_home('alice');
PillarHooks::configure( home_root => $home_root );

{
    my ( $ok, $roots ) = PillarHooks::web_roots('alice');
    ok( $ok, 'web_roots() succeeds for an existing account' );
    is( ref $roots, 'ARRAY', 'web_roots() returns an array reference' );

    my $home = File::Spec->catdir( $home_root, 'alice' );
    my %got  = map { $_ => 1 } @{$roots};

    ok( $got{ File::Spec->catdir( $home, 'public_html' ) }, 'web_roots() includes public_html' );
    ok( $got{ File::Spec->catdir( $home, 'public_ftp' ) },  'web_roots() includes public_ftp' );
    ok( $got{ File::Spec->catdir( $home, '.htpasswds' ) },  'web_roots() includes .htpasswds' );

    my $addon = File::Spec->catdir( $home, 'public_html', 'addon.example' );
    ok( $got{$addon}, 'web_roots() discovers an addon document root from the userdata cache' );

    ok( !$got{'/etc'}, 'web_roots() rejects a document root outside the account home' );
    ok( !$got{ File::Spec->catdir( $home, 'public_html', 'does-not-exist' ) },
        'web_roots() drops document roots that do not exist' );

    for my $path ( @{$roots} ) {
        ok( -e $path, "web_roots() only returns existing paths ($path)" );
    }

    my %dupes;
    my @dupes = grep { $dupes{$_}++ } @{$roots};
    is_deeply( \@dupes, [], 'web_roots() returns no duplicates' );
}

{
    # An account with no document roots at all: public_html removed.
    my $home = File::Spec->catdir( $home_root, 'empty' );
    File::Path::make_path($home);
    my ( $ok, $roots ) = PillarHooks::web_roots('empty');
    ok( $ok, 'web_roots() succeeds for an account with no roots' );
    is_deeply( $roots, [], 'web_roots() returns an empty list when nothing exists' );
}

{
    my ( $ok, $err ) = PillarHooks::web_roots('../etc');
    ok( !$ok, 'web_roots() rejects a hostile account name' );
    ok( defined $err && length $err, 'web_roots() explains the rejection' );
}

# ---------------------------------------------------------------------------
# register_account() -- request shape
# ---------------------------------------------------------------------------

{
    my $state = reset_module();
    my $mock  = MockHTTP->new( response => ok_response('{"registered":true,"roots":3}') );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $data ) = PillarHooks::register_account('alice');
    ok( $ok, 'register_account() succeeds against a healthy agent' );
    is( $mock->request_count, 1, 'register_account() makes exactly one request' );

    my $req = $mock->last_request;
    is( $req->{url}, 'http://127.0.0.1:8410/api/v1/watch/register',
        'register_account() posts to /watch/register' );

    is( $req->{opts}{headers}{'Content-Type'}, 'application/json',
        'register_account() sends JSON' );
    is( $req->{opts}{headers}{Authorization}, 'Bearer test-token-0123456789',
        'register_account() sends a Bearer token' );

    my $body = decode_json( $req->{opts}{content} );
    is( $body->{user}, 'alice', 'register_account() sends the account name' );
    is( ref $body->{roots}, 'ARRAY', 'register_account() sends a roots array' );
    ok( scalar @{ $body->{roots} } >= 3, 'register_account() sends the discovered roots' );
    ok( !grep( { $_ eq '/etc' } @{ $body->{roots} } ),
        'register_account() never sends a path outside the account home' );
}

# ---------------------------------------------------------------------------
# unregister_account()
# ---------------------------------------------------------------------------

{
    reset_module();
    my $mock = MockHTTP->new( response => ok_response('{"unregistered":true}') );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $data ) = PillarHooks::unregister_account('alice');
    ok( $ok, 'unregister_account() succeeds' );

    my $req = $mock->last_request;
    is( $req->{url}, 'http://127.0.0.1:8410/api/v1/watch/unregister',
        'unregister_account() posts to /watch/unregister' );

    my $body = decode_json( $req->{opts}{content} );
    is( $body->{user}, 'alice', 'unregister_account() sends the account name' );
    ok( !exists $body->{roots}, 'unregister_account() does not send roots' );
}

# ---------------------------------------------------------------------------
# suspend / unsuspend
# ---------------------------------------------------------------------------

{
    reset_module();
    my $mock = MockHTTP->new( response => ok_response('{"suspended":true}') );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok ) = PillarHooks::suspend_account('alice');
    ok( $ok, 'suspend_account() succeeds' );
    is( $mock->last_request->{url}, 'http://127.0.0.1:8410/api/v1/watch/suspend',
        'suspend_account() posts to /watch/suspend' );

    my ( $ok2 ) = PillarHooks::unsuspend_account('alice');
    ok( $ok2, 'unsuspend_account() succeeds' );
    is( $mock->last_request->{url}, 'http://127.0.0.1:8410/api/v1/watch/unsuspend',
        'unsuspend_account() posts to /watch/unsuspend' );
}

# ---------------------------------------------------------------------------
# rename_account() -- unregister then register
# ---------------------------------------------------------------------------

{
    reset_module();
    my $mock = MockHTTP->new( response => ok_response('{"ok":true}') );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $data ) = PillarHooks::rename_account( 'alice', 'alice2' );
    ok( $ok, 'rename_account() succeeds' );
    is( $mock->request_count, 2, 'rename_account() makes two requests' );

    my $reqs = $mock->requests;
    is( $reqs->[0]{url}, 'http://127.0.0.1:8410/api/v1/watch/unregister',
        'rename_account() unregisters the old account first' );
    is( decode_json( $reqs->[0]{opts}{content} )->{user}, 'alice',
        'rename_account() unregisters the old name' );

    is( $reqs->[1]{url}, 'http://127.0.0.1:8410/api/v1/watch/register',
        'rename_account() registers the new account second' );
    is( decode_json( $reqs->[1]{opts}{content} )->{user}, 'alice2',
        'rename_account() registers the new name' );
}

{
    reset_module();
    my $mock = MockHTTP->new( response => ok_response('{"ok":true}') );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $err ) = PillarHooks::rename_account( 'alice', 'alice' );
    ok( !$ok, 'rename_account() rejects an identical old and new name' );
    is( $mock->request_count, 0, 'rename_account() makes no request for a no-op rename' );
}

# ---------------------------------------------------------------------------
# failure handling -- never die
# ---------------------------------------------------------------------------

{
    reset_module();
    my $mock = MockHTTP->new(
        response => {
            status  => 599,
            reason  => 'Internal Exception',
            content => 'Connection refused',
        },
    );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $err );
    my $lived = eval { ( $ok, $err ) = PillarHooks::register_account('alice'); 1 };
    ok( $lived, 'register_account() does not die when the agent is unreachable' );
    ok( !$ok, 'register_account() returns a failure' );
    like( $err, qr/unreachable|refused/i, 'register_account() explains the failure' );
}

{
    reset_module();
    my $mock = MockHTTP->new( die_with => "socket exploded\n" );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $err );
    my $lived = eval { ( $ok, $err ) = PillarHooks::register_account('alice'); 1 };
    ok( $lived, 'register_account() survives an exception from HTTP::Tiny' );
    ok( !$ok, 'register_account() returns a failure after an exception' );
    like( $err, qr/agent request failed/, 'register_account() reports the exception' );
}

{
    reset_module();
    my $mock = MockHTTP->new(
        response => { status => 401, reason => 'Unauthorized', content => '{"detail":"bad token"}' },
    );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $err ) = PillarHooks::register_account('alice');
    ok( !$ok, 'register_account() fails on HTTP 401' );
    like( $err, qr/HTTP 401/, 'register_account() reports the status code' );
}

{
    reset_module();
    my $mock = MockHTTP->new( response => { status => 200, reason => 'OK', content => 'not json' } );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $err ) = PillarHooks::register_account('alice');
    ok( !$ok, 'register_account() fails on invalid JSON' );
    like( $err, qr/invalid JSON/, 'register_account() reports invalid JSON' );
}

# ---------------------------------------------------------------------------
# the token never appears in a URL or an error message
# ---------------------------------------------------------------------------

{
    reset_module();
    my $mock = MockHTTP->new(
        response => { status => 500, reason => 'Server Error', content => 'boom' },
    );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $err ) = PillarHooks::register_account('alice');
    ok( !$ok, 'register_account() fails on HTTP 500' );

    for my $req ( @{ $mock->requests } ) {
        unlike( $req->{url}, qr/test-token-0123456789/, 'the token is not in the URL' );
        unlike( $req->{url}, qr/token=/, 'the URL carries no token parameter' );
    }
    unlike( $err, qr/test-token-0123456789/, 'the token is not in the error message' );
}

{
    # A token that leaks into an agent error body must still be redacted.
    reset_module();
    my $mock = MockHTTP->new(
        response => {
            status  => 400,
            reason  => 'Bad Request',
            content => 'rejected token test-token-0123456789',
        },
    );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok, $err ) = PillarHooks::register_account('alice');
    ok( !$ok, 'register_account() fails on HTTP 400' );
    unlike( $err, qr/test-token-0123456789/, 'a token echoed by the agent is redacted' );
}

# ---------------------------------------------------------------------------
# state file round-trip and idempotency
# ---------------------------------------------------------------------------

{
    my $state = reset_module();
    my $mock  = MockHTTP->new( response => ok_response('{"ok":true}') );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    ok( !PillarHooks::is_registered('alice'), 'alice is not registered before the hook runs' );

    my ( $ok ) = PillarHooks::register_account('alice');
    ok( $ok, 'register_account() succeeds' );
    ok( PillarHooks::is_registered('alice'), 'the state file records the account' );

    my $file = File::Spec->catfile( $state, 'alice.json' );
    ok( -f $file, 'the state file is named <user>.json' );

    my $record = decode_json( read_file($file) );
    is( $record->{user}, 'alice', 'the state file records the user' );
    is( ref $record->{roots}, 'ARRAY', 'the state file records the roots' );
    ok( scalar @{ $record->{roots} } >= 3, 'the state file records every root' );
    ok( defined $record->{registered_at}, 'the state file records a timestamp' );

    # Idempotency: a second register must not duplicate anything.
    my ( $ok2 ) = PillarHooks::register_account('alice');
    ok( $ok2, 'register_account() is idempotent' );

    my $record2 = decode_json( read_file($file) );
    is( scalar @{ $record2->{roots} }, scalar @{ $record->{roots} },
        'registering twice does not duplicate roots' );

    opendir my $dh, $state or die "cannot read $state: $!";
    my @files = grep { /\Aalice/ } readdir $dh;
    closedir $dh;
    is( scalar @files, 1, 'registering twice leaves exactly one state file' );

    # Unregister removes it.
    my ( $ok3 ) = PillarHooks::unregister_account('alice');
    ok( $ok3, 'unregister_account() succeeds' );
    ok( !PillarHooks::is_registered('alice'), 'unregister_account() removes the state file' );
}

{
    # A failed register must not leave a state file behind.
    reset_module();
    my $mock = MockHTTP->new(
        response => { status => 599, reason => 'Internal Exception', content => 'refused' },
    );
    PillarHooks::configure( http => $mock, home_root => $home_root );

    my ( $ok ) = PillarHooks::register_account('alice');
    ok( !$ok, 'register_account() fails when the agent is down' );
    ok( !PillarHooks::is_registered('alice'),
        'a failed register leaves no state file' );
}

{
    # cleanup_state() is safe to call for an account that was never registered.
    reset_module();
    my ( $ok ) = PillarHooks::cleanup_state('never-registered');
    ok( $ok, 'cleanup_state() succeeds when there is nothing to clean' );
}

# ---------------------------------------------------------------------------
# logging -- file fallback, redaction, never dies
# ---------------------------------------------------------------------------

{
    reset_module();
    my $log = File::Spec->catfile( $SCRATCH, 'hooks.log' );
    unlink $log if -e $log;

    my $lived = eval { PillarHooks::logmsg( 'warning', 'agent down for alice' ); 1 };
    ok( $lived, 'logmsg() does not die' );
    ok( -f $log, 'logmsg() writes to the log file when syslog is unavailable' );

    my $content = read_file($log);
    like( $content, qr/agent down for alice/, 'logmsg() records the message' );
    like( $content, qr/pillar-hooks\[warning\]/, 'logmsg() records the level' );

    PillarHooks::logmsg( 'error', 'leaked test-token-0123456789 in a message' );
    my $after = read_file($log);
    unlike( $after, qr/test-token-0123456789/, 'logmsg() redacts the token' );
    like( $after, qr/\[REDACTED\]/, 'logmsg() marks the redaction' );
}

# ---------------------------------------------------------------------------
# configuration precedence
# ---------------------------------------------------------------------------

{
    reset_module();
    $ENV{PILLAR_API_URL}   = 'http://127.0.0.1:9999/api/v1';
    $ENV{PILLAR_API_TOKEN} = 'env-token';
    PillarHooks::reset_config();

    is( PillarHooks::api_url, 'http://127.0.0.1:9999/api/v1',
        'PILLAR_API_URL overrides the built-in default' );
    ok( PillarHooks::token_configured, 'PILLAR_API_TOKEN is picked up' );
    is( PillarHooks::redact('env-token'), '[REDACTED]',
        'the environment token is redacted' );

    delete @ENV{qw(PILLAR_API_URL PILLAR_API_TOKEN)};
    PillarHooks::reset_config();
}

# ---------------------------------------------------------------------------
# done
# ---------------------------------------------------------------------------

File::Path::remove_tree($SCRATCH) if -d $SCRATCH;

done_testing();
