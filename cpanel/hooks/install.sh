#!/bin/sh
#
# Pillar cPanel Standardized Hooks installer.
#
# Installs PillarHooks.pm and the six hook scripts into cPanel's script
# directory.  Safe to re-run: it upgrades Pillar's own files in place.
#
# The dangerous part of this installer is that cPanel ships some of these
# script names itself.  Overwriting /usr/local/cpanel/scripts/postwwwacct with
# a Pillar script would silently disable whatever cPanel (or another vendor)
# put there.  So:
#
#   * an existing script that is not ours is backed up to <name>.pillar-backup
#     and then REFUSED unless --force is given;
#   * an existing script that is ours (it carries the Pillar marker) is
#     replaced in place, and its backup is left alone.
#
# Usage:
#   ./install.sh              install or upgrade
#   ./install.sh --force      replace non-Pillar scripts (after backing up)
#   ./install.sh --dry-run    show what would happen, change nothing

set -eu

# DESTDIR is the standard packaging prefix.  It exists so the installer can be
# exercised against a scratch tree (and so an RPM/DEB can stage the files)
# without touching a live cPanel install.
DESTDIR="${DESTDIR:-}"

LIB_DIR="$DESTDIR/usr/local/cpanel/3rdparty/pillar/lib"
SCRIPT_DIR="$DESTDIR/usr/local/cpanel/scripts"
CONF_DIR="$DESTDIR/etc/pillar"
CONF_FILE="$CONF_DIR/hooks.conf"
STATE_DIR="$DESTDIR/var/lib/pillar/hooks"
LOG_DIR="$DESTDIR/var/log/pillar"
CPANEL_PERL="/usr/local/cpanel/3rdparty/bin/perl"

HOOKS="postwwwacct prekillacct postkillacct postsuspendacct postunsuspendacct postmodifyacct"

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC_LIB="$SRC_DIR/lib/PillarHooks.pm"
SRC_SCRIPTS="$SRC_DIR/scripts"

FORCE=0
DRY_RUN=0
for arg in "$@"; do
    case "$arg" in
        --force) FORCE=1 ;;
        --dry-run) DRY_RUN=1 ;;
        -h|--help)
            sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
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

if [ "$(id -u)" -ne 0 ] && [ -z "$DESTDIR" ]; then
    echo "install.sh: must be run as root (try: sudo $0)" >&2
    exit 1
fi

if [ ! -d "$DESTDIR/usr/local/cpanel" ]; then
    echo "install.sh: /usr/local/cpanel not found -- this does not look like a cPanel server" >&2
    exit 1
fi

if [ ! -f "$SRC_LIB" ]; then
    echo "install.sh: source tree incomplete, missing $SRC_LIB" >&2
    exit 1
fi

for hook in $HOOKS; do
    if [ ! -f "$SRC_SCRIPTS/$hook" ]; then
        echo "install.sh: source tree incomplete, missing $SRC_SCRIPTS/$hook" >&2
        exit 1
    fi
done

# ---------------------------------------------------------------------------
# syntax check before touching the live install
# ---------------------------------------------------------------------------

if [ -x "$CPANEL_PERL" ]; then
    say "Checking Perl syntax with $CPANEL_PERL"
    for f in "$SRC_LIB" $SRC_SCRIPTS/*; do
        if ! "$CPANEL_PERL" -c "$f" >/dev/null 2>&1; then
            echo "install.sh: syntax check failed for $f" >&2
            "$CPANEL_PERL" -c "$f" >&2 || true
            exit 1
        fi
    done
else
    say "Warning: $CPANEL_PERL not found, skipping the syntax check"
fi

# ---------------------------------------------------------------------------
# is this file ours?
# ---------------------------------------------------------------------------

# A Pillar hook script carries this marker on its second line.  Anything else
# at the same path belongs to cPanel or another vendor and must not be
# clobbered silently.
is_pillar_script() {
    [ -f "$1" ] || return 1
    head -n 5 "$1" 2>/dev/null | grep -q 'Pillar hook:' && return 0
    return 1
}

# ---------------------------------------------------------------------------
# conflict detection -- do this before writing anything
# ---------------------------------------------------------------------------

CONFLICTS=""
for hook in $HOOKS; do
    dest="$SCRIPT_DIR/$hook"
    if [ -e "$dest" ] && ! is_pillar_script "$dest"; then
        CONFLICTS="$CONFLICTS $hook"
    fi
done

if [ -n "$CONFLICTS" ] && [ "$FORCE" -ne 1 ]; then
    echo "install.sh: refusing to overwrite scripts that are not Pillar's:" >&2
    for hook in $CONFLICTS; do
        echo "  $SCRIPT_DIR/$hook" >&2
    done
    echo "" >&2
    echo "These are shipped by cPanel or another vendor.  Overwriting them would" >&2
    echo "break the server.  Re-run with --force to back them up to" >&2
    echo "<name>.pillar-backup and install Pillar's hooks anyway." >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# directories
# ---------------------------------------------------------------------------

say "Creating directories"
run mkdir -p "$LIB_DIR"
run mkdir -p "$CONF_DIR"
run mkdir -p "$STATE_DIR"
run mkdir -p "$LOG_DIR"

# The agent runs as root and writes the state files; the hooks run as root
# too.  Keep both root-owned and not world-readable.
run chmod 0755 "$LIB_DIR"
run chmod 0700 "$CONF_DIR"
run chmod 0750 "$STATE_DIR"
run chmod 0750 "$LOG_DIR"

# ---------------------------------------------------------------------------
# module
# ---------------------------------------------------------------------------

say "Installing PillarHooks.pm"
run install -m 0644 "$SRC_LIB" "$LIB_DIR/PillarHooks.pm"

# ---------------------------------------------------------------------------
# hook scripts
# ---------------------------------------------------------------------------

say "Installing hook scripts"
for hook in $HOOKS; do
    src="$SRC_SCRIPTS/$hook"
    dest="$SCRIPT_DIR/$hook"

    if [ -e "$dest" ] && ! is_pillar_script "$dest"; then
        # --force was given; the conflict check above already passed.
        say "  backing up existing $dest -> $dest.pillar-backup"
        if [ "$DRY_RUN" -eq 0 ] && [ ! -e "$dest.pillar-backup" ]; then
            cp -p "$dest" "$dest.pillar-backup"
        fi
    fi

    run install -m 0755 "$src" "$dest"
done

# ---------------------------------------------------------------------------
# configuration -- never overwrite an existing file
# ---------------------------------------------------------------------------

if [ -f "$CONF_FILE" ]; then
    say "Keeping existing $CONF_FILE"
else
    say "Creating $CONF_FILE"
    if [ "$DRY_RUN" -eq 1 ]; then
        say "  [dry-run] create $CONF_FILE (mode 0600)"
    else
        umask 077
        cat > "$CONF_FILE" <<'EOF'
# Pillar cPanel Standardized Hooks configuration.
#
# api_url    base URL of the Pillar agent REST API
# api_token  bearer token; must match the agent's configured token
# timeout    seconds; keep this short, a hook runs inside a cPanel operation
# home_root  where cPanel keeps account home directories
# state_dir  where the hooks record which accounts are registered
# log_file   used only when syslog is unavailable
api_url=http://127.0.0.1:8410/api/v1
api_token=
timeout=3
home_root=/home
state_dir=/var/lib/pillar/hooks
log_file=/var/log/pillar/hooks.log
EOF
        chmod 0600 "$CONF_FILE"
        chown root:root "$CONF_FILE" 2>/dev/null || true
    fi
fi

# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------

say ""
say "Pillar hooks installed."
say ""
if [ -f "$CONF_FILE" ] && grep -q '^api_token=[[:space:]]*$' "$CONF_FILE" 2>/dev/null; then
    say "NEXT: set the API token in $CONF_FILE"
    say "      api_token=<the same value the agent uses>"
    say ""
fi
say "Verify with:"
say "  tail -f /var/log/pillar/hooks.log"
say "  /usr/local/cpanel/scripts/postwwwacct <someuser>   # manual smoke test"
say ""
say "Uninstall with: sh uninstall.sh"
