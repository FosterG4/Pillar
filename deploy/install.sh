#!/bin/sh
# Pillar one-line installer.
#
#   curl -fsSL https://raw.githubusercontent.com/FosterG4/Pillar/main/deploy/install.sh | sh
#
# Installs the Pillar agent, systemd units, logrotate and tmpfiles configs on
# AlmaLinux/RHEL 8/9/10, Rocky, Fedora, Ubuntu and Debian.
#
# Idempotent: re-running upgrades the code and re-asserts unit/config state
# without touching /etc/pillar/pillar.env or any runtime data.
#
# Usage: install.sh [--dry-run] [--prefix DIR] [--help]

set -eu

PROGRAM=pillar
PREFIX=/opt/pillar
CONF_DIR=/etc/pillar
STATE_DIR=/var/lib/pillar
LOG_DIR=/var/log/pillar
SVC_USER=pillar
SVC_GROUP=pillar
DRY_RUN=0

# ---------------------------------------------------------------------------
# output helpers
# ---------------------------------------------------------------------------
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

# run CMD... — execute, or print when --dry-run is active.
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] %s\n' "$*"
        return 0
    fi
    "$@"
}

usage() {
    cat <<'EOF'
Pillar installer

Options:
  --dry-run        Print every action without changing the system.
  --prefix DIR     Install prefix for the venv (default: /opt/pillar).
  -h, --help       Show this help.

Environment:
  PILLAR_SRC       Path to the Pillar source tree or a built wheel.
                   Defaults to the parent of this script's directory.
  NO_COLOR         Disable coloured output.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --prefix)  [ $# -ge 2 ] || die "--prefix needs a value"; PREFIX=$2; shift ;;
        --prefix=*) PREFIX=${1#*=} ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# locate the source tree
# ---------------------------------------------------------------------------
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC=${PILLAR_SRC:-$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)}

if [ ! -f "$SRC/pyproject.toml" ] && [ -z "$(ls "$SRC"/*.whl 2>/dev/null || true)" ]; then
    die "no pyproject.toml or wheel found in $SRC (set PILLAR_SRC)"
fi

# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------
say "Pillar installer (dry-run=$DRY_RUN)"

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "must run as root (try: sudo sh install.sh)"
fi

[ -r /etc/os-release ] || die "/etc/os-release not found; unsupported system"
# shellcheck disable=SC1091
. /etc/os-release
DISTRO_ID=${ID:-unknown}
DISTRO_LIKE=${ID_LIKE:-}
DISTRO_VER=${VERSION_ID:-unknown}
say "distro: $DISTRO_ID $DISTRO_VER (like: ${DISTRO_LIKE:-none})"

PKG_MGR=
if command -v dnf >/dev/null 2>&1; then
    PKG_MGR=dnf
elif command -v apt-get >/dev/null 2>&1; then
    PKG_MGR=apt-get
elif command -v yum >/dev/null 2>&1; then
    PKG_MGR=yum
fi
if [ -n "$PKG_MGR" ]; then
    ok "package manager: $PKG_MGR"
else
    warn "no dnf/apt-get/yum found; skipping dependency installation"
fi

# Python >= 3.11 is required by pyproject.toml.
PYTHON=
for cand in python3.13 python3.12 python3.11 python3; do
    if command -v "$cand" >/dev/null 2>&1; then
        if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
            PYTHON=$cand
            break
        fi
    fi
done
if [ -n "$PYTHON" ]; then
    ok "python: $PYTHON ($("$PYTHON" -c 'import platform; print(platform.python_version())'))"
else
    warn "no Python >= 3.11 found; will try to install python3"
fi

# cPanel detection — the WAF sensor is a PHP extension built with EA4's phpize.
if [ -x /usr/local/cpanel/cpanel ]; then
    ok "cPanel detected"
    cat <<'EOF'
  note: the Pillar WAF sensor is a PHP extension. Build it against each
        EasyApache 4 PHP version you serve, e.g.:
          /opt/cpanel/ea-php82/root/usr/bin/phpize
          ./configure --with-php-config=/opt/cpanel/ea-php82/root/usr/bin/php-config
          make && make install
        then add `extension=pillar_waf.so` to that version's php.ini.
        See waf/ext/README.md. The agent itself does not need this.
EOF
else
    say "cPanel not detected (agent-only install)"
fi

# ---------------------------------------------------------------------------
# dependencies
# ---------------------------------------------------------------------------
install_pkgs() {
    [ -n "$PKG_MGR" ] || return 0
    case "$PKG_MGR" in
        dnf|yum) run "$PKG_MGR" install -y "$@" ;;
        apt-get) run apt-get update -qq && run apt-get install -y "$@" ;;
    esac
}

if [ -z "$PYTHON" ]; then
    say "installing python3"
    case "$PKG_MGR" in
        dnf|yum) install_pkgs python3 python3-pip ;;
        apt-get) install_pkgs python3 python3-venv python3-pip ;;
        *) die "cannot install Python automatically; install python3 >= 3.11" ;;
    esac
    PYTHON=python3
fi

# venv module is a separate package on Debian/Ubuntu.
if ! "$PYTHON" -c 'import venv' 2>/dev/null; then
    say "installing python3-venv"
    install_pkgs python3-venv || warn "could not install python3-venv"
fi

# ---------------------------------------------------------------------------
# service account
# ---------------------------------------------------------------------------
if id -u "$SVC_USER" >/dev/null 2>&1; then
    ok "user $SVC_USER exists"
else
    say "creating system user $SVC_USER"
    run useradd --system --home-dir "$STATE_DIR" --shell /sbin/nologin \
        --comment "Pillar antimalware" "$SVC_USER"
fi

# ---------------------------------------------------------------------------
# directories
# ---------------------------------------------------------------------------
say "creating directories"
for d in "$PREFIX" "$PREFIX/bin" "$CONF_DIR" "$STATE_DIR" "$STATE_DIR/quarantine" \
         "$STATE_DIR/feeds" "$STATE_DIR/yara-rules" "$STATE_DIR/ml" \
         "$STATE_DIR/ml/baselines" "$LOG_DIR"; do
    run mkdir -p "$d"
done
run chown -R "$SVC_USER:$SVC_GROUP" "$STATE_DIR" "$LOG_DIR"
run chmod 0750 "$STATE_DIR" "$LOG_DIR"
run chmod 0700 "$STATE_DIR/quarantine"
run chown root:"$SVC_GROUP" "$CONF_DIR"
run chmod 0750 "$CONF_DIR"

# ---------------------------------------------------------------------------
# virtualenv + package
# ---------------------------------------------------------------------------
VENV="$PREFIX/venv"
if [ -x "$VENV/bin/python" ]; then
    ok "venv exists: $VENV"
else
    say "creating venv: $VENV"
    run "$PYTHON" -m venv "$VENV"
fi

say "installing Pillar"
WHEEL=$(ls "$SRC"/dist/*.whl 2>/dev/null | head -n 1 || true)
if [ -n "$WHEEL" ]; then
    ok "installing wheel: $WHEEL"
    run "$VENV/bin/pip" install --quiet --upgrade "$WHEEL[api,yara]"
else
    ok "installing from source: $SRC"
    run "$VENV/bin/pip" install --quiet --upgrade "$SRC[api,yara]"
fi

# The watcher runner is a plain script, not part of the wheel.
if [ -f "$SCRIPT_DIR/bin/pillar-watch-runner" ]; then
    run install -m 0755 -o root -g root \
        "$SCRIPT_DIR/bin/pillar-watch-runner" "$PREFIX/bin/pillar-watch-runner"
    ok "installed $PREFIX/bin/pillar-watch-runner"
else
    warn "deploy/bin/pillar-watch-runner missing; pillar-watch.service will not start"
fi

# ---------------------------------------------------------------------------
# configuration (never clobbered)
# ---------------------------------------------------------------------------
ENV_FILE="$CONF_DIR/pillar.env"
if [ -f "$ENV_FILE" ]; then
    ok "keeping existing $ENV_FILE"
else
    say "creating $ENV_FILE from example"
    if [ -f "$SCRIPT_DIR/config/pillar.env.example" ]; then
        run install -m 0600 -o root -g "$SVC_GROUP" \
            "$SCRIPT_DIR/config/pillar.env.example" "$ENV_FILE"
    else
        warn "config/pillar.env.example missing; creating empty env file"
        run install -m 0600 -o root -g "$SVC_GROUP" /dev/null "$ENV_FILE"
    fi
fi
# Re-assert permissions even when the file already existed.
run chown root:"$SVC_GROUP" "$ENV_FILE"
run chmod 0600 "$ENV_FILE"

# ---------------------------------------------------------------------------
# systemd units
# ---------------------------------------------------------------------------
SYSTEMD_DIR=/etc/systemd/system
HAVE_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    HAVE_SYSTEMD=1
else
    warn "systemd not running; units will be installed but not enabled"
fi

say "installing systemd units"
for unit in pillar-intel.service pillar-intel.timer pillar-api.service \
            pillar-watch.service pillar.target; do
    if [ -f "$SCRIPT_DIR/systemd/$unit" ]; then
        run install -m 0644 -o root -g root "$SCRIPT_DIR/systemd/$unit" "$SYSTEMD_DIR/$unit"
    else
        warn "missing unit file: systemd/$unit"
    fi
done

# `pillar.api.app` is not implemented yet (Phase 5). Starting the unit would
# just fail, so drop it from the target's Wants until it exists.
API_OK=0
if [ "$DRY_RUN" -eq 0 ] && [ -x "$VENV/bin/python" ] \
   && "$VENV/bin/python" -c 'import pillar.api.app' >/dev/null 2>&1; then
    API_OK=1
fi
if [ "$API_OK" -eq 1 ]; then
    ok "pillar.api.app importable; API service enabled"
    run rm -f "$SYSTEMD_DIR/pillar.target.d/10-no-api.conf"
else
    warn "pillar.api.app not importable (Phase 5 pending); API service will not be started"
    run mkdir -p "$SYSTEMD_DIR/pillar.target.d"
    if [ "$DRY_RUN" -eq 0 ]; then
        cat > "$SYSTEMD_DIR/pillar.target.d/10-no-api.conf" <<'EOF'
# Written by install.sh: pillar.api.app does not exist yet, so keep the API
# unit out of the target to avoid a permanently failed service.
[Unit]
Wants=
Wants=pillar-intel.timer pillar-watch.service
EOF
        ok "wrote $SYSTEMD_DIR/pillar.target.d/10-no-api.conf"
    else
        printf '  [dry-run] write %s\n' "$SYSTEMD_DIR/pillar.target.d/10-no-api.conf"
    fi
fi

# ---------------------------------------------------------------------------
# logrotate + tmpfiles
# ---------------------------------------------------------------------------
say "installing logrotate and tmpfiles configs"
if [ -f "$SCRIPT_DIR/logrotate/pillar" ]; then
    run install -m 0644 -o root -g root "$SCRIPT_DIR/logrotate/pillar" /etc/logrotate.d/pillar
else
    warn "missing logrotate/pillar"
fi
if [ -f "$SCRIPT_DIR/tmpfiles/pillar.conf" ]; then
    run install -m 0644 -o root -g root "$SCRIPT_DIR/tmpfiles/pillar.conf" /usr/lib/tmpfiles.d/pillar.conf
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
        run systemd-tmpfiles --create /usr/lib/tmpfiles.d/pillar.conf
    fi
else
    warn "missing tmpfiles/pillar.conf"
fi

# ---------------------------------------------------------------------------
# enable
# ---------------------------------------------------------------------------
if [ "$HAVE_SYSTEMD" -eq 1 ]; then
    say "enabling services"
    run systemctl daemon-reload
    run systemctl enable --now pillar-intel.timer
    run systemctl enable --now pillar-watch.service
    if [ "$API_OK" -eq 1 ]; then
        run systemctl enable --now pillar-api.service
    fi
    run systemctl enable pillar.target
    ok "pillar.target enabled"
else
    warn "skipped systemctl enable (systemd unavailable)"
fi

# ---------------------------------------------------------------------------
# next steps
# ---------------------------------------------------------------------------
cat <<EOF

$(printf '%s' "$C_GRN")Pillar installed.$C_OFF

Next steps:
  1. Add your threat-intel keys (both are free):
       ${C_BLU}vi $ENV_FILE${C_OFF}
       PILLAR_MALWAREBAZAAR_AUTH_KEY=...   # https://auth.abuse.ch/
       PILLAR_OTX_API_KEY=...              # https://otx.alienvault.com/
     Generate an API token for the cPanel plugins:
       python3 -c 'import secrets; print(secrets.token_urlsafe(32))'

  2. Run the first intel sync (downloads the YARA rule pack):
       ${C_BLU}systemctl start pillar-intel.service${C_OFF}
       ${C_BLU}$PREFIX/venv/bin/pillar intel status${C_OFF}

  3. Check the services:
       ${C_BLU}systemctl status pillar.target${C_OFF}
       ${C_BLU}systemctl status pillar-watch.service${C_OFF}
       ${C_BLU}journalctl -u pillar-watch -f${C_OFF}

  4. Review findings before enabling remediation:
       ${C_BLU}$PREFIX/venv/bin/pillar quarantine list${C_OFF}
     Then set PILLAR_MODE=active in $ENV_FILE when you are ready.

  Config:  $ENV_FILE  (0600 root:$SVC_GROUP)
  State:   $STATE_DIR
  Logs:    journalctl -u 'pillar-*'
EOF
