#!/bin/sh
#
# Pillar cPanel/WHM integration installer.
#
# Installs and wires everything a cPanel server needs so that Pillar is usable
# from WHM and from the cPanel end-user area:
#
#   1. the agent bearer token, shared by every consumer
#   2. the WHM admin plugin (registered so it appears in WHM's plugin list)
#   3. the cPanel end-user plugin (+ DynamicUI entry)
#   4. the Standardized Hooks (account create/suspend/terminate -> watch registry)
#   5. the WAF PHP sensor for every EasyApache 4 PHP version present
#   6. the WAF C Zend extension for every EasyApache 4 PHP version present
#
# Safe to re-run. Nothing here is destructive: existing config files are kept,
# PHP extensions are rebuilt in place, and each step reports its own failure
# without aborting the others (a cPanel upgrade removing a PHP version must not
# fail the whole run).
#
# Usage:
#   sh cpanel/install-integration.sh [--dry-run] [--no-php] [--no-hooks]
#
# Environment:
#   PILLAR_API_TOKEN   reuse an existing token instead of generating one
#
set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
CONF_DIR=/etc/pillar
ENV_FILE=$CONF_DIR/pillar.env
WHM_CONF=$CONF_DIR/whm.conf
USER_CONF=$CONF_DIR/user.conf
CPANEL_PERL=/usr/local/cpanel/3rdparty/bin/perl
PREFIX=${PILLAR_PREFIX:-/opt/pillar}
STATE_DIR=${PILLAR_STATE_DIR:-/var/lib/pillar}

DRY_RUN=0
DO_PHP=1
DO_HOOKS=1
for arg in "$@"; do
    case "$arg" in
        --dry-run)   DRY_RUN=1 ;;
        --no-php)    DO_PHP=0 ;;
        --no-hooks)  DO_HOOKS=0 ;;
        -h|--help)   sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "install-integration.sh: unknown option: $arg" >&2; exit 2 ;;
    esac
done

say()  { printf '%s\n' "$*"; }
ok()   { printf '  ok %s\n' "$*"; }
warn() { printf '  warn %s\n' "$*" >&2; }
step() { printf '\n==> %s\n' "$*"; }
run()  {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] %s\n' "$*"
        return 0
    fi
    "$@"
}

FAILED=""

# ---------------------------------------------------------------------------
step "preflight"
# ---------------------------------------------------------------------------

if [ "$(id -u)" -ne 0 ]; then
    echo "install-integration.sh: must run as root" >&2
    exit 1
fi
if [ ! -d /usr/local/cpanel ]; then
    echo "install-integration.sh: this is not a cPanel server (/usr/local/cpanel missing)" >&2
    exit 1
fi
if [ ! -x "$REPO_DIR/pillar/cli.py" ] && [ ! -d "$REPO_DIR/pillar" ]; then
    echo "install-integration.sh: run from the Pillar source tree" >&2
    exit 1
fi
ok "cPanel detected"
[ -x "$CPANEL_PERL" ] && ok "cPanel perl: $($CPANEL_PERL -v 2>/dev/null | sed -n 's/.*\(v[0-9.]*\).*/\1/p' | head -1)" \
                      || warn "cPanel perl not found; hooks may be unavailable"

# ---------------------------------------------------------------------------
step "agent API token"
# ---------------------------------------------------------------------------
# Every consumer (WHM plugin, user plugin, PHP sensor, ML in the request path)
# authenticates with the same bearer token. The API refuses to serve without
# one, so a fresh install that leaves it empty produces a WHM page that only
# says "agent unreachable" -- which is exactly the state this step fixes.

TOKEN=""
if [ -r "$ENV_FILE" ]; then
    TOKEN=$(sed -n 's/^PILLAR_API_TOKEN=\(.*\)$/\1/p' "$ENV_FILE" | head -1)
fi
if [ -n "${PILLAR_API_TOKEN:-}" ]; then
    TOKEN="$PILLAR_API_TOKEN"
    ok "using PILLAR_API_TOKEN from the environment"
elif [ -n "$TOKEN" ]; then
    ok "existing token in $ENV_FILE"
else
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] generate a token and write it to $ENV_FILE"
        TOKEN="(dry-run)"
    else
        TOKEN=$(head -c 48 /dev/urandom | base64 | tr -d '\n=+/' | cut -c1-43)
        [ -n "$TOKEN" ] || { warn "could not generate a token"; FAILED="$FAILED token"; }
        ok "generated a new bearer token"
    fi
fi

write_token_into() {
    # $1 = file, $2 = key ('PILLAR_API_TOKEN' or 'api_token')
    _file=$1; _key=$2; _val=$3
    [ -f "$_file" ] || return 0
    grep -q "^${_key}=.\+" "$_file" 2>/dev/null && return 0
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] set %s in %s\n' "$_key" "$_file"
        return 0
    fi
    tmp=$(mktemp)
    # Replace an empty assignment, or append when the key is absent.
    if grep -q "^${_key}=" "$_file"; then
        sed "s|^${_key}=.*|${_key}=${_val}|" "$_file" > "$tmp"
    else
        cp "$_file" "$tmp"
        printf '\n%s=%s\n' "$_key" "$_val" >> "$tmp"
    fi
    cat "$tmp" > "$_file"   # preserve mode/owner
    rm -f "$tmp"
}

if [ "$DRY_RUN" -eq 0 ] && [ -n "$TOKEN" ] && [ "$TOKEN" != "(dry-run)" ]; then
    if [ ! -f "$ENV_FILE" ]; then
        mkdir -p "$CONF_DIR"
        if [ -f "$REPO_DIR/deploy/config/pillar.env.example" ]; then
            install -m 0600 -o root -g pillar "$REPO_DIR/deploy/config/pillar.env.example" "$ENV_FILE" \
                2>/dev/null || install -m 0600 "$REPO_DIR/deploy/config/pillar.env.example" "$ENV_FILE"
        else
            install -m 0600 /dev/null "$ENV_FILE"
        fi
    fi
    write_token_into "$ENV_FILE" PILLAR_API_TOKEN "$TOKEN"
    chmod 0600 "$ENV_FILE" 2>/dev/null
    ok "PILLAR_API_TOKEN set in $ENV_FILE"
fi

# ---------------------------------------------------------------------------
step "WHM admin plugin"
# ---------------------------------------------------------------------------

if [ -x "$SCRIPT_DIR/whm-plugin/install.sh" ] || [ -f "$SCRIPT_DIR/whm-plugin/install.sh" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] sh $SCRIPT_DIR/whm-plugin/install.sh --dry-run"
    else
        if sh "$SCRIPT_DIR/whm-plugin/install.sh" >/tmp/pillar-whm-install.log 2>&1; then
            ok "WHM plugin installed"
        else
            warn "WHM plugin install failed (see /tmp/pillar-whm-install.log)"
            tail -5 /tmp/pillar-whm-install.log >&2
            FAILED="$FAILED whm-plugin"
        fi
    fi
else
    warn "cpanel/whm-plugin/install.sh missing"
    FAILED="$FAILED whm-plugin"
fi

# ---------------------------------------------------------------------------
step "cPanel end-user plugin"
# ---------------------------------------------------------------------------

if [ -f "$SCRIPT_DIR/user-plugin/install.sh" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] sh $SCRIPT_DIR/user-plugin/install.sh --dry-run"
    else
        if sh "$SCRIPT_DIR/user-plugin/install.sh" >/tmp/pillar-user-install.log 2>&1; then
            ok "user plugin installed"
        else
            warn "user plugin install failed (see /tmp/pillar-user-install.log)"
            tail -5 /tmp/pillar-user-install.log >&2
            FAILED="$FAILED user-plugin"
        fi
    fi
else
    warn "cpanel/user-plugin/install.sh missing"
    FAILED="$FAILED user-plugin"
fi

# ---------------------------------------------------------------------------
step "sharing the token with the plugins"
# ---------------------------------------------------------------------------
# The plugin installers create their config with an empty token. Fill it in now
# so the WHM page works on the first visit instead of asking the operator to
# paste a secret by hand.

if [ "$DRY_RUN" -eq 0 ] && [ -n "$TOKEN" ] && [ "$TOKEN" != "(dry-run)" ]; then
    for cf in "$WHM_CONF" "$USER_CONF"; do
        [ -f "$cf" ] || continue
        # The plugins accept "api_token = value" or "api_token=value".
        if grep -qE '^[[:space:]]*api_token[[:space:]]*=[[:space:]]*.+' "$cf" 2>/dev/null; then
            ok "$(basename "$cf") already has a token"
        else
            tmp=$(mktemp)
            if grep -qE '^[[:space:]]*api_token[[:space:]]*=' "$cf"; then
                sed -E "s|^[[:space:]]*api_token[[:space:]]*=.*|api_token = ${TOKEN}|" "$cf" > "$tmp"
            else
                cp "$cf" "$tmp"
                printf '\napi_token = %s\n' "$TOKEN" >> "$tmp"
            fi
            cat "$tmp" > "$cf"
            rm -f "$tmp"
            chmod 0600 "$cf"
            ok "token written to $(basename "$cf")"
        fi
    done
fi

# ---------------------------------------------------------------------------
if [ "$DO_HOOKS" -eq 1 ]; then
step "Standardized Hooks (account lifecycle -> watch registry)"
# ---------------------------------------------------------------------------
if [ -f "$SCRIPT_DIR/hooks/install.sh" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] sh $SCRIPT_DIR/hooks/install.sh --dry-run"
    else
        if sh "$SCRIPT_DIR/hooks/install.sh" >/tmp/pillar-hooks-install.log 2>&1; then
            ok "hooks installed"
        else
            warn "hooks install failed (see /tmp/pillar-hooks-install.log)"
            tail -5 /tmp/pillar-hooks-install.log >&2
            FAILED="$FAILED hooks"
        fi
    fi
else
    warn "cpanel/hooks/install.sh missing"
fi
fi

# ---------------------------------------------------------------------------
if [ "$DO_PHP" -eq 1 ]; then
step "WAF for EasyApache 4 PHP versions"
# ---------------------------------------------------------------------------
# The sensor is a prepend file and the extension is a Zend module. Both are
# per-PHP-version, and cPanel routinely has several installed. Build against
# every version that has phpize; skip the rest without failing.

# Generate the C extension's line format from the canonical JSON rule pack.
#
# This is not optional: the extension and the PHP sensor deliberately define the
# SAME function names so the sensor can use the faster C path. If the extension
# is loaded with no rules_path it still defines pillar_waf_inspect(), the
# sensor's `if (!function_exists(...))` guard then skips its own implementation,
# and the WAF matches nothing while looking healthy. That was a real silent
# failure on the test server, so the rules file is produced before the build.
WAF_RULES_TXT="$STATE_DIR/waf-rules/pillar.rules"
WAF_RULES_JSON="$REPO_DIR/waf/rules/builtin.json"
if [ "$DRY_RUN" -eq 1 ]; then
    say "  [dry-run] generate $WAF_RULES_TXT from $WAF_RULES_JSON"
elif [ -f "$WAF_RULES_JSON" ] && [ -x "$PREFIX/venv/bin/python" ]; then
    mkdir -p "$(dirname "$WAF_RULES_TXT")"
    if "$PREFIX/venv/bin/python" - "$WAF_RULES_JSON" "$WAF_RULES_TXT" <<'PY' 2>/tmp/pillar-waf-rules.log
import json
import sys
from pathlib import Path

source, target = Path(sys.argv[1]), Path(sys.argv[2])
# JSON -> one "id|severity|sources|pattern" line per rule. Kept in the installer
# rather than importing the hub's converter, so the client has no dependency on
# the hub repo.

pack = json.loads(source.read_text(encoding="utf-8"))
lines = [
    "# Generated from waf/rules/builtin.json by cpanel/install-integration.sh",
    "# Format: id|severity|sources|pattern",
]
count = 0
for rule in pack.get("rules", []):
    rule_id = str(rule.get("id") or "").strip()
    severity = str(rule.get("severity") or "").strip()
    pattern = rule.get("pattern") or ""
    if not rule_id or not pattern or not severity:
        continue
    targets = rule.get("targets") or ["GET", "POST", "COOKIE"]
    lowered = {str(t).lower() for t in targets}
    sources = []
    if lowered & {"get", "post", "cookie", "param", "params"}:
        sources.append("param")
    if "ua" in lowered or "user-agent" in lowered or "user_agent" in lowered:
        sources.append("ua")
    if not sources:
        sources.append("param")
    # The pattern field may contain '|' freely: the C parser finds only the
    # first three separators with memchr() and takes the rest as the pattern.
    # An earlier version of this converter escaped '|' to \x7c, which silently
    # turned regex alternation into a literal character -- the SQLi time-based
    # rule stopped matching altogether.
    lines.append(f"{rule_id}|{severity}|{','.join(sources)}|{pattern}")
    count += 1
target.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"wrote {count} rule line(s)")
PY
    then
        ok "generated $(grep -c '|' "$WAF_RULES_TXT" 2>/dev/null) WAF rule line(s) for the C extension"
    else
        warn "could not generate the C extension rules ($(tail -1 /tmp/pillar-waf-rules.log 2>/dev/null))"
    fi
fi

install_sensor_for() {
    _ver_dir=$1
    _name=$(basename "$_ver_dir")
    _php="$_ver_dir/root/usr/bin/php"
    _ini_dir="$_ver_dir/root/etc/php.d"
    [ -x "$_php" ] || return 0
    [ -d "$_ini_dir" ] || return 0

    # 1. the pure-PHP sensor, prepended to every request
    run install -m 0644 -o root -g root \
        "$REPO_DIR/waf/php-sensor/pillar-sensor.php" \
        "$_ver_dir/root/usr/local/lib/pillar-sensor.php" 2>/dev/null || {
        run mkdir -p "$_ver_dir/root/usr/local/lib"
        run install -m 0644 -o root -g root \
            "$REPO_DIR/waf/php-sensor/pillar-sensor.php" \
            "$_ver_dir/root/usr/local/lib/pillar-sensor.php"
    }
    if [ "$DRY_RUN" -eq 0 ]; then
        cat > "$_ini_dir/99-pillar-sensor.ini" <<EOF
; Pillar WAF request sensor (installed by cpanel/install-integration.sh)
; Fails open: if the agent is unreachable the request is served normally.
auto_prepend_file = $_ver_dir/root/usr/local/lib/pillar-sensor.php
EOF
        chmod 0644 "$_ini_dir/99-pillar-sensor.ini"
    else
        say "  [dry-run] write $_ini_dir/99-pillar-sensor.ini"
    fi
    ok "sensor wired for $_name"

    # 2. the C extension, when it can be built
    _src="$REPO_DIR/waf/ext"
    if [ -x "$_ver_dir/root/usr/bin/phpize" ] && [ -f "$_src/pillar_waf.c" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            say "  [dry-run] build pillar_waf.so for $_name"
            return 0
        fi
        # The build dir must NOT be /tmp: on a hardened host /tmp is often
        # mounted noexec, and phpize fails with "shtool ... is not executable"
        # before make ever runs. /root is always executable.
        _build=${PILLAR_BUILD_DIR:-/root/pillar-waf-build}/$_name
        rm -rf "$_build"
        mkdir -p "$_build" || { warn "cannot create $_build"; return 0; }
        cp "$_src/pillar_waf.c" "$_src/config.m4" "$_build/" 2>/dev/null
        [ -f "$_src/php_pillar_waf.h" ] && cp "$_src/php_pillar_waf.h" "$_build/"
        [ -f "$_src/rules.sample.txt" ] && cp "$_src/rules.sample.txt" "$_build/"
        if [ -f "$_build/pillar_waf.c" ] && (
                cd "$_build" || exit 1
                "$_ver_dir/root/usr/bin/phpize" >/dev/null 2>&1 &&
                ./configure --with-php-config="$_ver_dir/root/usr/bin/php-config" >/dev/null 2>&1 &&
                make -j4 >/dev/null 2>&1 &&
                make install >/dev/null 2>&1
            ); then
            # EA4 does not use <prefix>/usr/lib/php/extensions: php-config
            # reports extension_dir as .../usr/lib64/php/modules (lib64, not
            # lib). Ask PHP rather than guessing, then look where it points.
            _extdir=$("$_php" -i 2>/dev/null | sed -n 's/^extension_dir => \([^ ]*\).*/\1/p' | head -1)
            [ -n "$_extdir" ] || _extdir="$_ver_dir/root/usr/lib64/php/modules"
            if [ -f "$_extdir/pillar_waf.so" ]; then
                # pillar_waf.mode is NOT set here on purpose. The extension
                # defaults to "monitor", and this file's job is to supply the
                # rules; the block/monitor decision belongs to the operator via
                # PILLAR_WAF_MODE in the environment the PHP process runs with.
                # Pinning it here would silently override that and leave a
                # server that logs attacks but never blocks them -- which is
                # exactly what happened the first time this was installed.
                cat > "$_ini_dir/99-pillar-waf.ini" <<EOF
; Pillar WAF Zend extension (installed by cpanel/install-integration.sh)
extension=pillar_waf.so
; The extension and the PHP sensor deliberately share function names so the
; sensor can prefer the faster C implementation. That only works if the
; extension has rules: with an empty rules_path it defines the functions and
; matches nothing, and the sensor's own PHP implementation is skipped by its
; function_exists() guard -- so the WAF silently protects nothing.
;
; Change the mode with PILLAR_WAF_MODE in the PHP-FPM/CLI environment, then
; reload the service; do not hardcode it here.
pillar_waf.rules_path = $WAF_RULES_TXT
EOF
                chmod 0644 "$_ini_dir/99-pillar-waf.ini"
                ok "extension built and enabled for $_name ($_extdir)"
            else
                warn "extension built but pillar_waf.so is not in $_extdir"
            fi
        else
            warn "could not build the C extension for $_name (sensor still active)"
        fi
        rm -rf "$_build"
    fi
}

for ver_dir in /opt/cpanel/ea-php*; do
    [ -d "$ver_dir" ] || continue
    install_sensor_for "$ver_dir"
done
fi

# ---------------------------------------------------------------------------
step "state directory ownership"
# ---------------------------------------------------------------------------
# pillar-remediate.service runs as root and starts first (it creates the
# socket), so the SQLite database and the backups directory end up owned by
# root. The watcher and the API run as the unprivileged `pillar` user, need to
# write the same database, and fail with "attempt to write a readonly
# database" -- which shows up in WHM as an agent that answers 500.
#
# Everything in the state dir therefore belongs to pillar:pillar except the
# socket, which must stay root:pillar 0660 so the clients can connect to a
# process that is more privileged than they are.
STATE_DIR=${PILLAR_STATE_DIR:-/var/lib/pillar}
if [ -d "$STATE_DIR" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] chown -R pillar:pillar $STATE_DIR then fix the socket"
    else
        chown -R pillar:pillar "$STATE_DIR" 2>/dev/null || warn "could not chown $STATE_DIR"
        # The socket must not be owned by the clients; it is the trust boundary.
        if [ -S "$STATE_DIR/remediate.sock" ]; then
            chown root:pillar "$STATE_DIR/remediate.sock" 2>/dev/null
            chmod 0660 "$STATE_DIR/remediate.sock" 2>/dev/null
            ok "socket kept root:pillar 0660"
        fi
        chmod 0750 "$STATE_DIR" 2>/dev/null
        ok "state directory owned by pillar:pillar"
    fi
fi

# ---------------------------------------------------------------------------
step "restart services so the new configuration takes effect"
# ---------------------------------------------------------------------------

if [ "$DRY_RUN" -eq 1 ]; then
    say "  [dry-run] systemctl restart pillar-api.service pillar-watch.service"
elif command -v systemctl >/dev/null 2>&1; then
    # The API must pick up the token it did not have at first start.
    for u in pillar-api.service pillar-watch.service; do
        state=$(systemctl is-enabled "$u" 2>/dev/null || true)
        if [ "$state" = "enabled" ] || [ "$state" = "disabled" ]; then
            systemctl restart "$u" >/dev/null 2>&1 && ok "restarted $u" \
                || warn "$u did not restart (see: systemctl status $u)"
        fi
    done
fi

# ---------------------------------------------------------------------------
step "summary"
# ---------------------------------------------------------------------------

say ""
if [ -n "$FAILED" ]; then
    warn "some steps failed:$FAILED"
    say ""
    say "The agent itself is installed and running. Re-run this script after"
    say "fixing the cause; every step is idempotent."
    exit 1
fi

say "Pillar is wired into WHM and cPanel."
say ""
say "  WHM      : Plugins -> 'Pillar Antimalware & WAF'"
say "             https://<hostname>:2087/cgi/addon_pillar/pillar.cgi"
say "  cPanel   : the account's 'Pillar Security' icon (Jupiter theme)"
say "  API token: $ENV_FILE (0600), shared with the plugins"
say ""
say "If the WHM page shows 'agent unreachable', check:"
say "  systemctl status pillar-api.service"
say "  curl -s -H \"Authorization: Bearer \$(sed -n 's/^PILLAR_API_TOKEN=//p' $ENV_FILE)\" http://127.0.0.1:8410/api/v1/status"
