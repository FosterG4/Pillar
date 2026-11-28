#!/bin/sh
# Pillar uninstaller.
#
#   sh uninstall.sh [--dry-run] [--purge]
#
# Removes the systemd units, logrotate/tmpfiles configs and the venv.
# Runtime data (/var/lib/pillar) and configuration (/etc/pillar) are KEPT
# unless --purge is given, because they hold the quarantine vault and API keys.
#
# Usage: uninstall.sh [--dry-run] [--purge] [--help]

set -eu

PREFIX=/opt/pillar
CONF_DIR=/etc/pillar
STATE_DIR=/var/lib/pillar
LOG_DIR=/var/log/pillar
SVC_USER=pillar
DRY_RUN=0
PURGE=0

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RED=$(printf '\033[31m'); C_GRN=$(printf '\033[32m')
    C_YEL=$(printf '\033[33m'); C_BLU=$(printf '\033[36m')
    C_OFF=$(printf '\033[0m')
else
    C_RED=; C_GRN=; C_YEL=; C_BLU=; C_OFF=
fi

say()  { printf '%s==>%s %s\n' "$C_BLU" "$C_OFF" "$*"; }
ok()   { printf '%s  ok%s %s\n' "$C_GRN" "$C_OFF" "$*"; }
warn() { printf '%swarn%s %s\n' "$C_YEL" "$C_OFF" "$*" >&2; }
die()  { printf '%serr %s %s\n' "$C_RED" "$C_OFF" "$*" >&2; exit 1; }

run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] %s\n' "$*"
        return 0
    fi
    "$@"
}

usage() {
    cat <<'EOF'
Pillar uninstaller

Options:
  --dry-run   Print every action without changing the system.
  --purge     Also delete /etc/pillar and /var/lib/pillar (quarantine vault!).
  -h, --help  Show this help.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --purge)   PURGE=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
    shift
done

say "Pillar uninstaller (dry-run=$DRY_RUN, purge=$PURGE)"

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "must run as root (try: sudo sh uninstall.sh)"
fi

HAVE_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    HAVE_SYSTEMD=1
fi

if [ "$HAVE_SYSTEMD" -eq 1 ]; then
    say "stopping and disabling services"
    run systemctl disable --now pillar.target || warn "pillar.target was not enabled"
    for unit in pillar-api.service pillar-watch.service pillar-remediate.service \
                pillar-intel.timer pillar-intel.service; do
        run systemctl disable --now "$unit" || warn "$unit was not enabled"
    done
    run systemctl stop pillar.target || true
fi

say "removing systemd units"
for unit in pillar-intel.service pillar-intel.timer pillar-api.service \
            pillar-remediate.service pillar-watch.service pillar.target; do
    run rm -f "/etc/systemd/system/$unit"
done
run rm -rf /etc/systemd/system/pillar.target.d

if [ "$HAVE_SYSTEMD" -eq 1 ]; then
    run systemctl daemon-reload
    run systemctl reset-failed || true
fi

say "removing logrotate and tmpfiles configs"
run rm -f /etc/logrotate.d/pillar
run rm -f /usr/lib/tmpfiles.d/pillar.conf

say "removing $PREFIX"
run rm -rf "$PREFIX"

if [ "$PURGE" -eq 1 ]; then
    warn "purging configuration and runtime data (quarantine vault will be lost)"
    run rm -rf "$CONF_DIR" "$STATE_DIR" "$LOG_DIR"
    if id -u "$SVC_USER" >/dev/null 2>&1; then
        say "removing user $SVC_USER"
        run userdel "$SVC_USER" || warn "could not remove user $SVC_USER"
    fi
else
    ok "kept $CONF_DIR (API keys) and $STATE_DIR (quarantine vault)"
    printf '  remove them with: sh uninstall.sh --purge\n'
fi

cat <<EOF

$(printf '%s' "$C_GRN")Pillar uninstalled.$C_OFF
EOF
