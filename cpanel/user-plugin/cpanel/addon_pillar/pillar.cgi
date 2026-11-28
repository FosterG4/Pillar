#!/usr/local/cpanel/3rdparty/bin/perl
#
# Pillar Security — cPanel end-user plugin entry point.
#
# Renders the customer-facing "Security" page: their own scan findings, their
# own quarantined files, and WAF blocks against their own domains.
#
# Security model: every record is re-checked against the calling cPanel account
# by PillarUser::filter_own() / assert_own_path(). The agent filters server-side
# too, but this plugin never trusts that.
#
# Runs under cPanel's CGI environment. When Cpanel::Template is unavailable
# (development, or a stripped install) it falls back to a minimal built-in
# renderer so the page still works.

use strict;
use warnings;

use FindBin ();
use lib $FindBin::Bin;

use PillarUser;

my $ACTIONS = {
    main       => \&_action_main,
    findings   => \&_action_findings,
    quarantine => \&_action_quarantine,
    restore    => \&_action_restore,
    waf        => \&_action_waf,
    scan       => \&_action_scan,
};

# --- request parsing -------------------------------------------------------

sub _param {
    my ($name) = @_;
    return $ENV{"QUERY_STRING"} && $ENV{"QUERY_STRING"} =~ /(?:^|&)\Q$name\E=([^&]*)/
        ? _urldecode($1)
        : undef;
}

sub _urldecode {
    my ($s) = @_;
    return '' unless defined $s;
    $s =~ tr/+/ /;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
    return $s;
}

sub _read_body {
    my $len = $ENV{CONTENT_LENGTH} || 0;
    return '' unless $len > 0 && $len < 1_048_576;
    my $body = '';
    binmode STDIN;
    read(STDIN, $body, $len);
    return $body;
}

sub _form_params {
    my $body = _read_body();
    my %out;
    for my $pair (split /&/, $body) {
        my ($k, $v) = split /=/, $pair, 2;
        next unless defined $k;
        $out{_urldecode($k)} = _urldecode($v // '');
    }
    return %out;
}

sub _method { return $ENV{REQUEST_METHOD} || 'GET' }

# --- CSRF ------------------------------------------------------------------

# cPanel passes a per-session token. Validate it when the module is present;
# in development (no cPanel) skip with a warning rather than break the page.
sub _csrf_ok {
    my ($token) = @_;
    my $have_authz = eval { require Cpanel::Security::Authz; 1 };
    return 1 unless $have_authz;
    return 0 unless defined $token && length $token;
    my $ok = eval { Cpanel::Security::Authz::verify_token($token) };
    return $ok ? 1 : 0;
}

# --- rendering -------------------------------------------------------------

my $HAVE_CPANEL_TEMPLATE;

sub _have_cpanel_template {
    return $HAVE_CPANEL_TEMPLATE if defined $HAVE_CPANEL_TEMPLATE;
    $HAVE_CPANEL_TEMPLATE = eval { require Cpanel::Template; 1 } ? 1 : 0;
    return $HAVE_CPANEL_TEMPLATE;
}

sub _render {
    my ($template, $vars) = @_;

    if (_have_cpanel_template()) {
        # Cpanel::Template::process_template() does not die when no template
        # set named 'pillar' is registered: it prints nothing and returns. The
        # earlier `return if $ok` therefore returned undef, the page body came
        # out empty with "Use of uninitialized value $body" warnings, and the
        # cPanel icon led nowhere. Capture what it emits and only accept the
        # cPanel renderer when it produced something.
        my $captured = '';
        my $ok = eval {
            open my $fh, '>', \$captured or die "in-memory handle: $!";
            my $old = select $fh;
            Cpanel::Template::process_template('pillar', {
                template => $template,
                %$vars,
            });
            select $old;
            close $fh;
            1;
        };
        if ( $ok && length($captured) > 32 ) {
            return $captured;
        }
        warn "pillar: Cpanel::Template produced no output for '$template'" if $@;
        # Fall through to the bundled renderer.
    }

    # Fallback: a deliberately small renderer. It supports [% name %] scalar
    # substitution and [% FOREACH x IN list %]...[% END %] blocks, which is all
    # the templates use. Values are escaped by the caller.
    return _mini_render($template, $vars);
}

sub _template_dir {
    # Templates live next to this script. Resolve from the script's own path so
    # the renderer works whether it is invoked as a CGI or loaded by a test.
    my $self = $0;
    if ($self =~ m{/addon_pillar/} || $self =~ m{\\addon_pillar\\}) {
        (my $dir = $self) =~ s{[^/\\]+$}{};
        return $dir . 'templates';
    }
    return "$FindBin::Bin/templates";
}

# --- minimal Template Toolkit subset ---------------------------------------
#
# Supports exactly what the templates use:
#   [% name %]                      scalar substitution
#   [% a.b %]                       hash member
#   [% IF expr %]...[% ELSE %]...[% END %]   (nestable)
#   [% FOREACH x IN list %]...[% END %]      (nestable)
#   [% x.field %] inside a FOREACH
#
# A regex cannot do this correctly: nested IF blocks make the non-greedy
# "first END" match wrong. So we tokenize and parse recursively.

sub _tokenize {
    my ($src) = @_;
    my @tokens;
    while ($src =~ /\[%\s*(.*?)\s*%\]/gs) {
        my $tag = $1;
        my $literal = substr($src, 0, $-[0], '');
        push @tokens, { type => 'text', value => $literal } if length $literal;
        push @tokens, { type => 'tag', value => $tag };
        substr($src, 0, $+[0] - $-[0], '');
    }
    push @tokens, { type => 'text', value => $src } if length $src;
    return \@tokens;
}

sub _render_tokens {
    my ($tokens, $pos, $vars, $stop) = @_;
    my $out = '';
    while ($$pos < @$tokens) {
        my $tok = $tokens->[$$pos];
        if ($tok->{type} eq 'text') {
            $out .= $tok->{value};
            $$pos++;
            next;
        }
        my $tag = $tok->{value};

        if ($tag =~ /\A(?:END|ELSE)\z/) {
            last;  # caller consumes the terminator
        }

        if ($tag =~ /\AIF\s+(.+?)\z/s) {
            my $expr = $1;
            $$pos++;
            my $then = _render_tokens($tokens, $pos, $vars, 'ELSE');
            my $else = '';
            if ($$pos < @$tokens && $tokens->[$$pos]{value} eq 'ELSE') {
                $$pos++;
                $else = _render_tokens($tokens, $pos, $vars, 'END');
            }
            $$pos++ if $$pos < @$tokens && $tokens->[$$pos]{value} eq 'END';
            $out .= _truthy($vars, $expr) ? $then : $else;
            next;
        }

        if ($tag =~ /\AFOREACH\s+(\w+)\s+IN\s+([\w.]+)\z/) {
            my ($item, $list_expr) = ($1, $2);
            $$pos++;
            my $body_start = $$pos;
            # Find the matching END by walking the token stream.
            my $depth = 1;
            my $end_at;
            for (my $i = $$pos; $i < @$tokens; $i++) {
                next unless $tokens->[$i]{type} eq 'tag';
                my $t = $tokens->[$i]{value};
                $depth++ if $t =~ /\A(?:IF|FOREACH)\b/;
                if ($t eq 'END') {
                    $depth--;
                    if ($depth == 0) { $end_at = $i; last; }
                }
            }
            $end_at = scalar @$tokens unless defined $end_at;
            my @body = @$tokens[ $body_start .. $end_at - 1 ];
            $$pos = $end_at + 1;

            my $list = _lookup($vars, $list_expr);
            $list = [] unless ref $list eq 'ARRAY';
            for my $row (@$list) {
                my %scope = (%$vars, $item => $row);
                my $p = 0;
                $out .= _render_tokens(\@body, \$p, \%scope, undef);
            }
            next;
        }

        # Plain substitution.
        my $v = _lookup($vars, $tag);
        $out .= defined $v && !ref $v ? $v : '';
        $$pos++;
    }
    return $out;
}

sub _truthy {
    my ($vars, $expr) = @_;
    if ($expr =~ /\A([\w.]+)\s*==\s*(\d+)\z/) {
        my $v = _lookup($vars, $1);
        return defined $v && $v == $2 ? 1 : 0;
    }
    if ($expr =~ /\A([\w.]+)\.size\z/) {
        my $v = _lookup($vars, $1);
        return ref $v eq 'ARRAY' && @$v ? 1 : 0;
    }
    my $v = _lookup($vars, $expr);
    return $v ? 1 : 0;
}

sub _mini_render {
    my ($template, $vars) = @_;
    my $path = _template_dir() . "/$template.tmpl";
    open my $fh, '<', $path or return "<h1>Template missing</h1><p>$path</p>";
    local $/;
    my $src = <$fh>;
    close $fh;

    my $tokens = _tokenize($src);
    my $pos = 0;
    return _render_tokens($tokens, \$pos, $vars, undef);
}

sub _lookup {
    my ($vars, $expr) = @_;
    my @parts = split /\./, $expr;
    my $cur = $vars;
    for my $part (@parts) {
        return undef unless ref $cur eq 'HASH';
        $cur = $cur->{$part};
    }
    return $cur;
}

sub _page {
    my ($action, $title, $body, $extra) = @_;
    # A renderer that returns nothing must not turn the page into a blank
    # 407-byte response with uninitialized-value warnings in the log.
    $body = '' unless defined $body;
    $extra ||= {};
    my $vars = {
        %$extra,
        action => $action,
        title  => $title,
        body   => $body,
        nav    => _nav($action),
        health => $extra->{health} // '',
    };
    my $header = _render('header', $vars);
    my $footer = _render('footer', $vars);
    $header = '' unless defined $header;
    $footer = '' unless defined $footer;
    return $header . $body . $footer;
}

sub _nav {
    my ($current) = @_;
    my @items = (
        [main       => 'Overview'],
        [findings   => 'Findings'],
        [quarantine => 'Quarantine'],
        [waf        => 'WAF blocks'],
    );
    return join '', map {
        my ($key, $label) = @$_;
        my $cls = $key eq $current ? ' class="active"' : '';
        qq{<a href="?action=$key"$cls>$label</a>}
    } @items;
}

sub _health_banner {
    my ($client) = @_;
    my ($ok, $data) = $client->health();
    return $ok
        ? qq{<div class="banner ok">Pillar agent online (v} . _e($data->{version}) . qq{)</div>}
        : qq{<div class="banner bad">Pillar agent unreachable: } . _e($data) . qq{</div>};
}

sub _e { return PillarUser::escape_html($_[0]) }

# --- actions ---------------------------------------------------------------

sub _action_main {
    my ($client, $user) = @_;
    my ($fok, $findings) = $client->findings($user, limit => 5);
    my ($qok, $quarantine) = $client->quarantine($user);

    my $counts = { malicious => 0, suspicious => 0, clean => 0 };
    if ($fok) {
        $counts->{ $_->{verdict} // 'clean' }++ for @{ $findings->{findings} };
    }

    my $body = _render('main', {
        health          => _health_banner($client),
        user            => _e($user),
        findings_ok     => $fok ? 1 : 0,
        findings_error  => $fok ? '' : _e($findings),
        malicious       => $counts->{malicious},
        suspicious      => $counts->{suspicious},
        quarantine_ok   => $qok ? 1 : 0,
        quarantine_err  => $qok ? '' : _e($quarantine),
        quarantine_count => $qok ? scalar @{ $quarantine->{records} } : 0,
    });
    return _page('main', 'Security overview', $body);
}

sub _action_findings {
    my ($client, $user) = @_;
    my ($ok, $data) = $client->findings($user, limit => 100);

    my @rows;
    if ($ok) {
        @rows = map {
            {
                ts      => _e(PillarUser::fmt_ts($_->{ts})),
                path    => _e($_->{path}),
                verdict => _e($_->{verdict}),
                reasons => _e(join '; ', @{ $_->{reasons} || [] }),
                cls     => ($_->{verdict} // '') eq 'malicious' ? 'bad' : 'warn',
            }
        } @{ $data->{findings} };
    }

    my $body = _render('findings', {
        health => _health_banner($client),
        ok     => $ok ? 1 : 0,
        error  => $ok ? '' : _e($data),
        rows   => \@rows,
        count  => scalar @rows,
    });
    return _page('findings', 'Your scan findings', $body);
}

sub _action_quarantine {
    my ($client, $user) = @_;
    my ($ok, $data) = $client->quarantine($user);

    my @rows;
    if ($ok) {
        @rows = map {
            {
                id       => _e($_->{id}),
                path     => _e($_->{original_path}),
                verdict  => _e($_->{verdict}),
                when     => _e(PillarUser::fmt_ts($_->{quarantined_at})),
                sha      => _e(substr($_->{sha256} // '', 0, 16)),
            }
        } @{ $data->{records} };
    }

    my $body = _render('quarantine', {
        health => _health_banner($client),
        ok     => $ok ? 1 : 0,
        error  => $ok ? '' : _e($data),
        rows   => \@rows,
        count  => scalar @rows,
        token  => _e($ENV{CPANEL_CSRF_TOKEN} // ''),
    });
    return _page('quarantine', 'Quarantined files', $body);
}

sub _action_restore {
    my ($client, $user) = @_;

    # Restore mutates the filesystem: POST only, with a CSRF token.
    if (_method() ne 'POST') {
        return _page('quarantine', 'Restore', _render('error', {
            health => _health_banner($client),
            message => 'Restore requires a POST request.',
        }));
    }
    my %form = _form_params();
    unless (_csrf_ok($form{token})) {
        return _page('quarantine', 'Restore', _render('error', {
            health => _health_banner($client),
            message => 'Invalid or missing security token. Reload the page and try again.',
        }));
    }

    my ($ok, $result) = $client->restore($user, $form{id});
    my $message = $ok
        ? 'Restored to ' . _e($result->{restored_to} // '(unknown)')
        : 'Restore failed: ' . _e($result);

    return _page('quarantine', 'Restore', _render('error', {
        health  => _health_banner($client),
        message => $message,
        ok      => $ok ? 1 : 0,
    }));
}

sub _action_waf {
    my ($client, $user) = @_;
    my $domains = $client->own_domains($user);
    my $vhost = _param('vhost') // (@$domains ? $domains->[0] : '');

    my ($ok, $data) = (0, 'No domain selected');
    if (length $vhost) {
        ($ok, $data) = $client->waf_events($vhost, user => $user, limit => 100);
    }

    my @rows;
    if ($ok) {
        @rows = map {
            {
                ts     => _e(PillarUser::fmt_ts($_->{ts})),
                ip     => _e($_->{client_ip} // '-'),
                rule   => _e($_->{rule_id} // ''),
                action => _e($_->{action} // ''),
                cls    => ($_->{action} // '') eq 'block' ? 'bad' : 'warn',
            }
        } @{ $data->{events} };
    }

    my $body = _render('waf', {
        health  => _health_banner($client),
        ok      => $ok ? 1 : 0,
        error   => $ok ? '' : _e($data),
        vhost   => _e($vhost),
        domains => [ map { { name => _e($_), sel => ($_ eq $vhost ? ' selected' : '') } } @$domains ],
        rows    => \@rows,
        count   => scalar @rows,
    });
    return _page('waf', 'WAF blocks', $body);
}

sub _action_scan {
    my ($client, $user) = @_;

    if (_method() ne 'POST') {
        return _page('main', 'Scan', _render('error', {
            health  => _health_banner($client),
            message => 'Scan requires a POST request.',
        }));
    }
    my %form = _form_params();
    unless (_csrf_ok($form{token})) {
        return _page('main', 'Scan', _render('error', {
            health  => _health_banner($client),
            message => 'Invalid or missing security token. Reload the page and try again.',
        }));
    }

    my $path = $form{path} // '';
    my ($ok, $result) = $client->scan($user, $path, $form{mode});

    my $message = $ok
        ? sprintf(
            'Scanned %d files: %d clean, %d suspicious, %d malicious.',
            $result->{scanned}, $result->{clean}, $result->{suspicious}, $result->{malicious},
        )
        : 'Scan failed: ' . _e($result);

    return _page('main', 'Scan', _render('error', {
        health  => _health_banner($client),
        message => $message,
        ok      => $ok ? 1 : 0,
    }));
}

# --- main ------------------------------------------------------------------

sub main {
    my $action = _param('action') // 'main';
    my $handler = $ACTIONS->{$action} || $ACTIONS->{main};

    print "Content-Type: text/html; charset=utf-8\n\n";

    my $client = PillarUser->new();
    my $user = $client->current_user();

    if (!defined $user || !length $user) {
        print _page('main', 'Security', _render('error', {
            health  => '',
            message => 'Cannot determine your cPanel account. Please log in again.',
        }));
        return 0;
    }

    my $html = eval { $handler->($client, $user) };
    if ($@) {
        warn "pillar: action $action failed: $@";
        print _page('main', 'Security', _render('error', {
            health  => '',
            message => 'An internal error occurred. Please try again.',
        }));
        return 1;
    }

    print $html;
    return 0;
}

exit main();
