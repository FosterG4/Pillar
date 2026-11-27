#!/bin/sh
#
# Pillar WHM plugin installer.
#
# Installs the WHM admin plugin into cPanel's whostmgr docroot and creates the
# agent credentials file.  Safe to re-run: it upgrades the plugin files in place
# and never overwrites an existing /etc/pillar/whm.conf.
#
# Usage:
#   ./install.sh              install or upgrade
#   ./install.sh --dry-run    show what would happen, change nothing

set -eu

PLUGIN_NAME="pillar"
CGI_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/addon_pillar"
CONF_DIR="/etc/pillar"
CONF_FILE="$CONF_DIR/whm.conf"
REGISTER_BIN="/usr/local/cpanel/bin/register_appconfig"
CPANEL_PERL="/usr/local/cpanel/3rdparty/bin/perl"

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC_CGI="$SRC_DIR/whostmgr/docroot/cgi/addon_pillar"
SRC_CONF="$SRC_DIR/pillar_whm.conf"

DRY_RUN=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        -h|--help)
            sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "install.sh: unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

say() { printf '%s\n' "$*"; }
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] $*"
    else
        "$@"
    fi
}

# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------

if [ "$(id -u)" -ne 0 ]; then
    echo "install.sh: must be run as root (try: sudo $0)" >&2
    exit 1
fi

if [ ! -d /usr/local/cpanel ]; then
    echo "install.sh: /usr/local/cpanel not found -- this does not look like a cPanel server" >&2
    exit 1
fi

if [ ! -d "$SRC_CGI" ]; then
    echo "install.sh: source tree incomplete, missing $SRC_CGI" >&2
    exit 1
fi

if [ ! -f "$SRC_CGI/pillar.cgi" ] || [ ! -f "$SRC_CGI/Pillar.pm" ]; then
    echo "install.sh: source tree incomplete, pillar.cgi or Pillar.pm missing" >&2
    exit 1
fi

if [ ! -d "$SRC_CGI/templates" ]; then
    echo "install.sh: source tree incomplete, templates/ missing" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# syntax check before touching the live install
# ---------------------------------------------------------------------------

if [ -x "$CPANEL_PERL" ]; then
    say "Checking Perl syntax with $CPANEL_PERL"
    for f in "$SRC_CGI/Pillar.pm" "$SRC_CGI/pillar.cgi"; do
        if ! "$CPANEL_PERL" -c "$f" >/dev/null 2>&1; then
            echo "install.sh: syntax check failed for $f" >&2
            "$CPANEL_PERL" -c "$f" >&2 || true
            exit 1
        fi
    done
    say "  syntax OK"
else
    say "WARNING: $CPANEL_PERL not found, skipping syntax check"
fi

# ---------------------------------------------------------------------------
# install plugin files
# ---------------------------------------------------------------------------

say "Installing plugin files to $CGI_DIR"
run mkdir -p "$CGI_DIR/templates"

run install -m 0644 -o root -g root "$SRC_CGI/Pillar.pm"  "$CGI_DIR/Pillar.pm"
run install -m 0755 -o root -g root "$SRC_CGI/pillar.cgi" "$CGI_DIR/pillar.cgi"

for tmpl in "$SRC_CGI"/templates/*.tmpl; do
    [ -f "$tmpl" ] || continue
    run install -m 0644 -o root -g root "$tmpl" "$CGI_DIR/templates/$(basename "$tmpl")"
done

# Belt and braces: install(1) already set these, but a pre-existing directory
# with odd permissions would otherwise survive an upgrade.
run chown -R root:root "$CGI_DIR"
run chmod 0755 "$CGI_DIR"
run chmod 0755 "$CGI_DIR/pillar.cgi"
run chmod 0644 "$CGI_DIR/Pillar.pm"
run chmod 0755 "$CGI_DIR/templates"
run chmod 0644 "$CGI_DIR"/templates/*.tmpl

# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

if [ -f "$CONF_FILE" ]; then
    say "Keeping existing $CONF_FILE (not overwritten)"
else
    say "Creating $CONF_FILE"
    run mkdir -p "$CONF_DIR"
    run chmod 0755 "$CONF_DIR"
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] install -m 0600 -o root -g root $SRC_CONF $CONF_FILE"
    else
        install -m 0600 -o root -g root "$SRC_CONF" "$CONF_FILE"
    fi
fi

# The file holds a bearer token; make sure an upgrade cannot have loosened it.
if [ -f "$CONF_FILE" ] && [ "$DRY_RUN" -eq 0 ]; then
    chmod 0600 "$CONF_FILE"
    chown root:root "$CONF_FILE"
fi

# ---------------------------------------------------------------------------
# WHM registration
# ---------------------------------------------------------------------------

if [ -x "$REGISTER_BIN" ]; then
    say "Registering the plugin with WHM"
    # register_appconfig reads AppConfig files from
    # /usr/local/cpanel/whostmgr/docroot/cgi/addon_*.conf.  Write one so the
    # plugin shows up in the WHM plugin list with a proper display name.
    APPCONF="/usr/local/cpanel/whostmgr/docroot/cgi/addon_${PLUGIN_NAME}.conf"
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] write $APPCONF"
        say "  [dry-run] $REGISTER_BIN $APPCONF"
    else
        cat > "$APPCONF" <<'APPCONF_EOF'
name=pillar
version=0.1.0
displayname=Pillar Antimalware & WAF
entryurl=addon_pillar/pillar.cgi
description=Server-wide antimalware findings, quarantine vault, threat intel and WAF machine-learning status.
APPCONF_EOF
        chmod 0644 "$APPCONF"
        chown root:root "$APPCONF"
        if "$REGISTER_BIN" "$APPCONF"; then
            say "  registered"
        else
            say "  WARNING: register_appconfig failed; the plugin is installed but may not appear in the WHM menu"
        fi
    fi
else
    say "WARNING: $REGISTER_BIN not found, skipping WHM registration"
fi

# ---------------------------------------------------------------------------
# next steps
# ---------------------------------------------------------------------------

say ""
say "Pillar WHM plugin installed."
say ""
say "Next steps:"
say "  1. Put the agent's bearer token in $CONF_FILE:"
say "       api_token = <token>"
say "     Generate one on the agent host with:  pillar token create --name whm"
say "     The file is mode 0600 and owned by root; keep it that way."
say ""
say "  2. Confirm the agent is reachable from this server:"
say "       curl -s http://127.0.0.1:8410/api/v1/health"
say ""
say "  3. Open WHM and find 'Pillar Antimalware & WAF' in the plugins list,"
say "     or go straight to:"
say "       https://<hostname>:2087/cgi/addon_pillar/pillar.cgi"
say ""
say "  4. If the page shows 'Agent unreachable', check that the Pillar agent"
say "     service is running and listening on 127.0.0.1:8410."
say ""
say "To remove the plugin:  $SRC_DIR/uninstall.sh"
say "To also delete the credentials file:  $SRC_DIR/uninstall.sh --purge"
