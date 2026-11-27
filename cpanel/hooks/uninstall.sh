#!/bin/sh
#
# Pillar cPanel Standardized Hooks uninstaller.
#
# Removes Pillar's hook scripts and module.  Only files that carry the Pillar
# marker are removed -- if something else now occupies one of those paths it
# is left alone, because it is not ours to delete.
#
# Backups created by install.sh (<name>.pillar-backup) are restored in place
# of Pillar's script, so a cPanel-shipped script that install.sh displaced
# comes back.
#
# Usage:
#   ./uninstall.sh            remove Pillar's hooks, keep /etc/pillar/hooks.conf
#   ./uninstall.sh --purge    also remove the config, state and log directories
#   ./uninstall.sh --dry-run  show what would happen, change nothing

set -eu

# DESTDIR is the standard packaging prefix; see install.sh.
DESTDIR="${DESTDIR:-}"

LIB_DIR="$DESTDIR/usr/local/cpanel/3rdparty/pillar/lib"
SCRIPT_DIR="$DESTDIR/usr/local/cpanel/scripts"
CONF_DIR="$DESTDIR/etc/pillar"
CONF_FILE="$CONF_DIR/hooks.conf"
STATE_DIR="$DESTDIR/var/lib/pillar/hooks"
LOG_DIR="$DESTDIR/var/log/pillar"

HOOKS="postwwwacct prekillacct postkillacct postsuspendacct postunsuspendacct postmodifyacct"

PURGE=0
DRY_RUN=0
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1 ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help)
            sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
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

if [ "$(id -u)" -ne 0 ] && [ -z "$DESTDIR" ]; then
    echo "uninstall.sh: must be run as root (try: sudo $0)" >&2
    exit 1
fi

is_pillar_script() {
    [ -f "$1" ] || return 1
    head -n 5 "$1" 2>/dev/null | grep -q 'Pillar hook:' && return 0
    return 1
}

# ---------------------------------------------------------------------------
# hook scripts
# ---------------------------------------------------------------------------

say "Removing hook scripts"
for hook in $HOOKS; do
    dest="$SCRIPT_DIR/$hook"
    backup="$dest.pillar-backup"

    if [ -e "$dest" ] && ! is_pillar_script "$dest"; then
        say "  skipping $dest (not a Pillar script)"
        continue
    fi

    if [ -e "$dest" ]; then
        run rm -f "$dest"
    fi

    if [ -e "$backup" ]; then
        say "  restoring $backup -> $dest"
        run mv -f "$backup" "$dest"
    fi
done

# ---------------------------------------------------------------------------
# module
# ---------------------------------------------------------------------------

say "Removing PillarHooks.pm"
run rm -f "$LIB_DIR/PillarHooks.pm"

# Only remove the directory when it is empty -- another Pillar component may
# share /usr/local/cpanel/3rdparty/pillar/lib.
if [ -d "$LIB_DIR" ] && [ "$DRY_RUN" -eq 0 ]; then
    rmdir "$LIB_DIR" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# configuration and state
# ---------------------------------------------------------------------------

if [ "$PURGE" -eq 1 ]; then
    say "Purging configuration, state and logs"
    run rm -f "$CONF_FILE"
    run rm -rf "$STATE_DIR"
    run rm -rf "$LOG_DIR"
    if [ -d "$CONF_DIR" ] && [ "$DRY_RUN" -eq 0 ]; then
        rmdir "$CONF_DIR" 2>/dev/null || true
    fi
else
    say "Keeping $CONF_FILE (use --purge to remove it)"
    say "Keeping $STATE_DIR and $LOG_DIR (use --purge to remove them)"
fi

say ""
say "Pillar hooks uninstalled."
