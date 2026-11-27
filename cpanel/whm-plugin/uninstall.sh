#!/bin/sh
#
# Pillar WHM plugin uninstaller.
#
# Removes the plugin from cPanel's whostmgr docroot.  The credentials file
# /etc/pillar/whm.conf is PRESERVED by default, because it holds the agent
# bearer token and re-installing should not require regenerating it.
#
# Usage:
#   ./uninstall.sh            remove the plugin, keep /etc/pillar/whm.conf
#   ./uninstall.sh --purge    also delete /etc/pillar/whm.conf
#   ./uninstall.sh --dry-run  show what would happen, change nothing

set -eu

PLUGIN_NAME="pillar"
CGI_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/addon_pillar"
APPCONF="/usr/local/cpanel/whostmgr/docroot/cgi/addon_${PLUGIN_NAME}.conf"
CONF_DIR="/etc/pillar"
CONF_FILE="$CONF_DIR/whm.conf"
UNREGISTER_BIN="/usr/local/cpanel/bin/unregister_appconfig"

PURGE=0
DRY_RUN=0
for arg in "$@"; do
    case "$arg" in
        --purge)   PURGE=1 ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help)
            sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "uninstall.sh: unknown option: $arg" >&2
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

if [ "$(id -u)" -ne 0 ]; then
    echo "uninstall.sh: must be run as root (try: sudo $0)" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# unregister from WHM
# ---------------------------------------------------------------------------

if [ -f "$APPCONF" ]; then
    if [ -x "$UNREGISTER_BIN" ]; then
        say "Unregistering the plugin from WHM"
        if [ "$DRY_RUN" -eq 1 ]; then
            say "  [dry-run] $UNREGISTER_BIN $APPCONF"
        else
            "$UNREGISTER_BIN" "$APPCONF" || \
                say "  WARNING: unregister_appconfig failed; removing the AppConfig file anyway"
        fi
    fi
    say "Removing $APPCONF"
    run rm -f "$APPCONF"
fi

# ---------------------------------------------------------------------------
# remove plugin files
# ---------------------------------------------------------------------------

if [ -d "$CGI_DIR" ]; then
    say "Removing $CGI_DIR"
    run rm -rf "$CGI_DIR"
else
    say "Nothing to remove at $CGI_DIR"
fi

# ---------------------------------------------------------------------------
# credentials
# ---------------------------------------------------------------------------

if [ "$PURGE" -eq 1 ]; then
    if [ -f "$CONF_FILE" ]; then
        say "Purging $CONF_FILE"
        run rm -f "$CONF_FILE"
    else
        say "No credentials file at $CONF_FILE"
    fi

    # Only remove the directory if we left it empty; another Pillar component
    # may keep its own configuration there.
    if [ -d "$CONF_DIR" ] && [ "$DRY_RUN" -eq 0 ]; then
        if rmdir "$CONF_DIR" 2>/dev/null; then
            say "Removed empty $CONF_DIR"
        else
            say "Kept $CONF_DIR (not empty)"
        fi
    fi
else
    if [ -f "$CONF_FILE" ]; then
        say ""
        say "Preserved $CONF_FILE (holds the agent bearer token)."
        say "Delete it with:  $0 --purge"
    fi
fi

say ""
say "Pillar WHM plugin removed."
