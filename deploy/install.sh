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

# A service that refuses to start must not abort the install.
#
# `set -eu` plus a bare `systemctl enable --now` means one unhappy unit turns a
# successful installation into exit 1, after the venv, config and units are
# already in place. The operator is then left with a half-reported failure and
# no summary. Start units individually, report what did not come up, and keep
# going: everything the install promised is already installed, and the failing
# unit's own status output says why.
started_units=
failed_units=
start_unit() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] systemctl enable --now %s\n' "$1"
        return 0
    fi
    if run systemctl enable --now "$1" >/dev/null 2>&1; then
        ok "started $1"
        started_units="$started_units $1"
    else
        warn "$1 did not start (see: systemctl status $1)"
        failed_units="$failed_units $1"
    fi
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
    ok "system python: $PYTHON ($("$PYTHON" -c 'import platform; print(platform.python_version())'))"
else
    warn "no system Python >= 3.11; the bundle below covers this"
fi

# ---------------------------------------------------------------------------
# bundled Python
# ---------------------------------------------------------------------------
# Pillar must install identically on AlmaLinux/Rocky 8-9 (Python 3.9),
# CloudLinux 8-9 (3.9), Ubuntu 22.04 (3.10), Debian 12 (3.11) and their newer
# releases. Several of those cannot satisfy `requires-python = ">=3.11"` from
# the distro, and Debian/Ubuntu mark the system interpreter EXTERNALLY-MANAGED
# so pip refuses to touch it. Depending on the OS Python therefore means "works
# on some hosts".
#
# Instead the installer ships its own CPython (python-build-standalone): a
# relocatable build that runs on glibc >= 2.17, needs no system packages, and
# is identical across every supported distro. The OS Python is not used at all
# when the bundle is present, so a distro upgrade cannot break the agent.
PYBUNDLE_VER=3.12.8
PYBUNDLE_REL=20241206
PYBUNDLE_DIR="$PREFIX/python"

python_bundle_url() {
    # Map uname -m to the python-build-standalone target triple.
    case "$(uname -m)" in
        x86_64|amd64)  _arch=x86_64-unknown-linux-gnu ;;
        aarch64|arm64) _arch=aarch64-unknown-linux-gnu ;;
        *) return 1 ;;
    esac
    printf 'https://github.com/astral-sh/python-build-standalone/releases/download/%s/cpython-%s+%s-%s-install_only.tar.gz' \
        "$PYBUNDLE_REL" "$PYBUNDLE_VER" "$PYBUNDLE_REL" "$_arch"
}

install_python_bundle() {
    [ "$DRY_RUN" -eq 1 ] && { printf '  [dry-run] install bundled python %s into %s\n' "$PYBUNDLE_VER" "$PYBUNDLE_DIR"; return 0; }
    if [ -x "$PYBUNDLE_DIR/python/bin/python3" ]; then
        ok "bundled python already present: $("$PYBUNDLE_DIR/python/bin/python3" -V 2>&1)"
        return 0
    fi
    url=$(python_bundle_url) || { warn "unsupported architecture $(uname -m); cannot bundle Python"; return 1; }
    say "downloading bundled Python $PYBUNDLE_VER ($(uname -m))"
    tmp=$(mktemp -d)
    # curl or wget: at least one exists on every supported distro.
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$tmp/py.tgz" "$url" || { warn "bundle download failed"; rm -rf "$tmp"; return 1; }
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$tmp/py.tgz" "$url" || { warn "bundle download failed"; rm -rf "$tmp"; return 1; }
    else
        warn "neither curl nor wget is available"; rm -rf "$tmp"; return 1
    fi
    mkdir -p "$PYBUNDLE_DIR"
    tar -xzf "$tmp/py.tgz" -C "$PYBUNDLE_DIR" || { warn "bundle extract failed"; rm -rf "$tmp"; return 1; }
    rm -rf "$tmp"
    if [ -x "$PYBUNDLE_DIR/python/bin/python3" ]; then
        "$PYBUNDLE_DIR/python/bin/python3" -c 'import venv, ssl, sqlite3' \
            || warn "bundled python is missing a stdlib module"
        ok "bundled python installed: $("$PYBUNDLE_DIR/python/bin/python3" -V 2>&1)"
        return 0
    fi
    warn "bundle extracted but no interpreter found"
    return 1
}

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

# Prefer the bundled interpreter. Fall back to the system one only if the
# download fails, so an air-gapped host with a modern Python still works.
PYTHON_IS_BUNDLED=0
if install_python_bundle; then
    PYTHON="$PYBUNDLE_DIR/python/bin/python3"
    PYTHON_IS_BUNDLED=1
elif [ -n "$PYTHON" ]; then
    warn "using the system Python ($PYTHON) instead of the bundled one"
    if ! "$PYTHON" -c 'import venv' 2>/dev/null; then
        say "installing python3-venv"
        install_pkgs python3-venv || warn "could not install python3-venv"
    fi
else
    say "installing python3 from the distro"
    case "$PKG_MGR" in
        dnf|yum) install_pkgs python3 python3-pip python3-virtualenv ;;
        apt-get) install_pkgs python3 python3-venv python3-pip ;;
        *) die "cannot install Python automatically; install python3 >= 3.11" ;;
    esac
    PYTHON=python3
    warn "system Python may be older than 3.11; Pillar requires 3.11+"
fi
# A venv built from the bundle needs no network and no system packages; this
# also keeps Debian/Ubuntu's EXTERNALLY-MANAGED marker out of the way.
VENV_PIP_FLAGS=""

# ---------------------------------------------------------------------------
# service account
# ---------------------------------------------------------------------------
# `pillar` stays unprivileged. The one component that must write under /home
# (and under $STATE_DIR) is pillar-remediate.service, which runs as root; root
# ignores file ownership, so nothing below is chowned to root.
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
# $STATE_DIR stays pillar:pillar. pillar-remediate.service runs as root and so
# can create <state_dir>/remediate.sock here without any ownership change.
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
    say "creating venv: $VENV (interpreter: $("$PYTHON" -V 2>&1))"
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

# The watcher is driven by `pillar watch` (part of the installed package), so
# there is no separate runner script to install.
if [ -x "$VENV/bin/pillar" ]; then
    ok "pillar CLI installed at $VENV/bin/pillar (provides 'pillar watch')"
else
    warn "$VENV/bin/pillar missing; pillar-watch.service will not start"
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
        run install -m 0640 -o root -g "$SVC_GROUP" \
            "$SCRIPT_DIR/config/pillar.env.example" "$ENV_FILE"
    else
        warn "config/pillar.env.example missing; creating empty env file"
        run install -m 0640 -o root -g "$SVC_GROUP" /dev/null "$ENV_FILE"
    fi
fi
# Re-assert ownership and permissions even when the file already existed.
#
# 0640 root:pillar, not 0600: the watcher and API units run as the `pillar`
# user and must be able to READ this file (it carries PILLAR_API_TOKEN and
# PILLAR_STATE_DIR). With 0600 the process cannot open its own configuration
# and the unit dies with "PermissionError: /etc/pillar/pillar.env", which took
# the whole API down on the test server. Group read is the minimum that lets
# the services start; the secret is still unreadable to anyone else.
run chown root:"$SVC_GROUP" "$ENV_FILE"
run chmod 0640 "$ENV_FILE"

# ---------------------------------------------------------------------------
# systemd units
# ---------------------------------------------------------------------------
# API bearer token
# ---------------------------------------------------------------------------
# The API fails closed without a token, and so does every consumer: the WHM
# plugin, the cPanel user plugin, the PHP sensor's ML call. A fresh install that
# leaves PILLAR_API_TOKEN empty therefore produces a WHM page that only says
# "agent unreachable". Generate one here, before the API-enable decision, so the
# end state is a working install out of the box. An existing token is kept.
say "configuring the API token"
if [ ! -f "$ENV_FILE" ]; then
    if [ -f "$SCRIPT_DIR/config/pillar.env.example" ]; then
        run install -m 0640 -o root -g "$SVC_GROUP" "$SCRIPT_DIR/config/pillar.env.example" "$ENV_FILE" \
            || run install -m 0640 "$SCRIPT_DIR/config/pillar.env.example" "$ENV_FILE"
    else
        run install -m 0640 /dev/null "$ENV_FILE"
    fi
fi
# Normalise line endings. A CRLF env file gives every value a trailing
# carriage return, so a 43-character token is read back as 44 and the API
# refuses to start because it never matches. This bit us on a real server.
if [ -f "$ENV_FILE" ] && grep -q "$(printf '\r')" "$ENV_FILE" 2>/dev/null; then
    run sed -i 's/\r$//' "$ENV_FILE"
    ok "normalised CRLF line endings in $ENV_FILE"
fi
if [ "$DRY_RUN" -eq 1 ]; then
    printf '  [dry-run] ensure PILLAR_API_TOKEN is set in %s\n' "$ENV_FILE"
    API_TOKEN_SET=1
elif [ -f "$ENV_FILE" ]; then
    current=$(sed -n 's/^PILLAR_API_TOKEN=\(.*\)$/\1/p' "$ENV_FILE" | head -1)
    if [ -n "$current" ]; then
        API_TOKEN_SET=1
        ok "keeping the existing PILLAR_API_TOKEN"
    else
        # 32 bytes of urandom, base64, stripped to a URL-safe-ish alphabet.
        new_token=$(head -c 48 /dev/urandom | base64 | tr -d '\n=+/' | cut -c1-43)
        if [ -n "$new_token" ]; then
            tmp=$(mktemp)
            sed "s|^PILLAR_API_TOKEN=.*|PILLAR_API_TOKEN=$new_token|" "$ENV_FILE" > "$tmp"
            cat "$tmp" > "$ENV_FILE"
            rm -f "$tmp"
            # 0640 root:pillar -- the services run as `pillar` and must be able
            # to read their own configuration. Tightening this to 0600 here
            # (as it once was) kills pillar-api with PermissionError.
            chmod 0640 "$ENV_FILE"
            API_TOKEN_SET=1
            ok "generated a new PILLAR_API_TOKEN"
        else
            API_TOKEN_SET=0
            warn "could not generate a token; the API and plugins will not authenticate"
        fi
    fi
else
    API_TOKEN_SET=0
fi

# ---------------------------------------------------------------------------
# hub configuration (required: there is no standalone feed mode)
# ---------------------------------------------------------------------------
# A Pillar server gets threat intel from exactly one place: a Pillar Hub. There
# is no mode switch and no per-server abuse.ch/OTX key. An install that finishes
# without a hub URL and a pinned public key produces a server whose scanner has
# no intel at all -- heuristics and YARA still work, but the hash and ML data
# never arrive, and the intel unit fails in a way that is easy to miss.
#
# Refusing here is deliberate: the alternative is a "skip" flag, and a skip flag
# is just standalone mode with extra steps.
#
# The deploy test suite sets PILLAR_INSTALL_ALLOW_NO_HUB=1. That override exists
# ONLY for the test harness; it is not documented for operators and prints a
# warning so it can never be mistaken for a supported configuration.
HUB_URL_SET=0
if [ -f "$ENV_FILE" ]; then
    if grep -qE '^PILLAR_HUB_URL=.\+' "$ENV_FILE" 2>/dev/null &&
       grep -qE '^PILLAR_HUB_PUBKEYS=.\+' "$ENV_FILE" 2>/dev/null; then
        HUB_URL_SET=1
        ok "hub already configured in $ENV_FILE"
    fi
fi
if [ "$HUB_URL_SET" -eq 0 ]; then
    if [ "${PILLAR_INSTALL_ALLOW_NO_HUB:-0}" = "1" ]; then
        warn "PILLAR_INSTALL_ALLOW_NO_HUB=1: continuing without hub settings (test harness only)"
        warn "this server will not receive threat intel until PILLAR_HUB_URL/PILLAR_HUB_PUBKEYS are set"
    elif [ "$DRY_RUN" -eq 1 ]; then
        say "[dry-run] would require PILLAR_HUB_URL and PILLAR_HUB_PUBKEYS in $ENV_FILE"
    else
        die "PILLAR_HUB_URL and PILLAR_HUB_PUBKEYS must be set in $ENV_FILE.
     Pillar has no standalone feed mode: threat intel comes from a Pillar Hub.
       PILLAR_HUB_URL=https://hub.example.net/pillar/
       PILLAR_HUB_PUBKEYS=<the hub's base64 ed25519 public key>
     Then re-run: sh $0"
    fi
fi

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
            pillar-remediate.service pillar-watch.service pillar.target; do
    if [ -f "$SCRIPT_DIR/systemd/$unit" ]; then
        # Remove any copy a PACKAGE owns first. /etc/systemd/system shadows
        # /usr/lib/systemd/system, so leaving one here means `dnf upgrade
        # pillar` writes a new unit to /usr/lib that systemd then ignores --
        # the service keeps running the old directives. That is exactly how a
        # Group=root unit kept shadowing a Group=pillar one and the findings
        # database stayed root-owned on a test server.
        if [ -f "/usr/lib/systemd/system/$unit" ]; then
            run rm -f "$SYSTEMD_DIR/$unit"
            ok "$unit is owned by the package; not overriding it"
            continue
        fi
        run install -m 0644 -o root -g root "$SCRIPT_DIR/systemd/$unit" "$SYSTEMD_DIR/$unit"
    else
        warn "missing unit file: systemd/$unit"
    fi
done

# A partial install can leave `pillar.api.app` unimportable. Starting the unit
# would then fail forever, so keep it out of the target's Wants until it lands.
# pillar-remediate.service stays in the list: without it nothing can write under
# /home, so the helper must always start with the target.
#
# The API also fails closed on purpose: `create_app()` raises when
# PILLAR_API_TOKEN is empty, because an unauthenticated endpoint that can
# restore malware is worse than no API. A fresh install seeds the token empty,
# so enabling the unit unconditionally makes `install.sh` exit non-zero on a
# perfectly good install. Only start the API once a token is actually set;
# otherwise leave it disabled and tell the operator how to turn it on.
# (API_TOKEN_SET was decided by the token step above.)
API_OK=0
if [ "$DRY_RUN" -eq 0 ] && [ "$API_TOKEN_SET" -eq 1 ] && [ -x "$VENV/bin/python" ] \
   && "$VENV/bin/python" -c 'import pillar.api.app' >/dev/null 2>&1; then
    API_OK=1
fi
if [ "$API_OK" -eq 1 ]; then
    ok "pillar.api.app importable and PILLAR_API_TOKEN set; API service enabled"
    run rm -f "$SYSTEMD_DIR/pillar.target.d/10-no-api.conf"
else
    if [ "$API_TOKEN_SET" -ne 1 ]; then
        warn "PILLAR_API_TOKEN is empty; API service stays disabled (it fails closed)"
        warn "  set it in $ENV_FILE, then: systemctl enable --now pillar-api.service"
    else
        warn "pillar.api.app not importable (partial install); API service will not be started"
    fi
    run mkdir -p "$SYSTEMD_DIR/pillar.target.d"
    if [ "$DRY_RUN" -eq 0 ]; then
        cat > "$SYSTEMD_DIR/pillar.target.d/10-no-api.conf" <<'EOF'
# Written by install.sh: the API is either not importable or has no token, so
# keep the unit out of the target to avoid a permanently failed service.
[Unit]
Wants=
Wants=pillar-intel.timer pillar-remediate.service pillar-watch.service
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
    start_unit pillar-intel.timer
    # The helper first: it creates <state_dir>/remediate.sock, and the watcher
    # and API delegate every write under /home to it. Starting them first would
    # leave them with no way to remediate until the socket appears.
    start_unit pillar-remediate.service
    start_unit pillar-watch.service
    if [ "$API_OK" -eq 1 ]; then
        start_unit pillar-api.service
    fi
    run systemctl enable pillar.target
    ok "pillar.target enabled"
    if [ -n "$failed_units" ]; then
        warn "these units did not start:$failed_units"
        warn "the install itself succeeded; inspect each with: systemctl status <unit>"
    fi
else
    warn "skipped systemctl enable (systemd unavailable)"
fi

# ---------------------------------------------------------------------------
# cPanel / WHM integration
# ---------------------------------------------------------------------------
# Detection and remediation are useless if nobody can see or act on them. On a
# cPanel host the operator lives in WHM and the site owner lives in cPanel, so
# installing the plugins is part of "installed", not an optional extra: without
# them the agent records findings nobody reads. The integration script is
# idempotent and reports its own failures without aborting this install.
CPANEL_OK=0
if [ -x /usr/local/cpanel/cpanel ]; then
    if [ -f "$SRC/cpanel/install-integration.sh" ]; then
        say "integrating with cPanel/WHM"
        if [ "$DRY_RUN" -eq 1 ]; then
            run sh "$SRC/cpanel/install-integration.sh" --dry-run
        elif sh "$SRC/cpanel/install-integration.sh"; then
            CPANEL_OK=1
            ok "cPanel/WHM integration complete"
        else
            warn "cPanel integration reported failures (re-run: sh $SRC/cpanel/install-integration.sh)"
        fi
    else
        warn "cPanel detected but cpanel/install-integration.sh is missing from the source tree"
    fi
else
    say "cPanel not detected (agent-only install; no WHM plugins installed)"
fi

# ---------------------------------------------------------------------------
# next steps
# ---------------------------------------------------------------------------
cat <<EOF

$(printf '%s' "$C_GRN")Pillar installed.$C_OFF

Next steps:
  1. Point this server at your Pillar Hub (it is the only intel source):
       ${C_BLU}vi $ENV_FILE${C_OFF}
       PILLAR_HUB_URL=https://hub.example.net/pillar/
       PILLAR_HUB_PUBKEYS=<the hub's base64 ed25519 public key>

  2. Run the first intel sync (downloads the signed snapshot):
       ${C_BLU}systemctl start pillar-intel.service${C_OFF}
       ${C_BLU}$PREFIX/venv/bin/pillar intel status${C_OFF}

  3. Check the services:
       ${C_BLU}systemctl status pillar.target${C_OFF}
       ${C_BLU}systemctl status pillar-remediate.service${C_OFF}
       ${C_BLU}systemctl status pillar-watch.service${C_OFF}
       ${C_BLU}journalctl -u pillar-watch -f${C_OFF}
     pillar-remediate.service is the privileged helper (root, socket only). It
     is the only process that writes under /home; watch and api delegate to it
     over $STATE_DIR/remediate.sock.

  4. Review findings before enabling remediation:
       ${C_BLU}$PREFIX/venv/bin/pillar quarantine list${C_OFF}
     Then set PILLAR_MODE=active in $ENV_FILE when you are ready.

  Config:  $ENV_FILE  (0640 root:$SVC_GROUP)
  State:   $STATE_DIR
  Logs:    journalctl -u 'pillar-*'
EOF

if [ "$CPANEL_OK" -eq 1 ]; then
    cat <<EOF

$(printf '%s' "$C_GRN")WHM:${C_OFF} Plugins -> ${C_BLU}Pillar Antimalware & WAF${C_OFF}
      https://<this-hostname>:2087/cgi/addon_pillar/pillar.cgi

  The bearer token is generated for you and shared with the WHM plugin, the
  cPanel user plugin and the PHP WAF sensor. If the page says "agent
  unreachable":  systemctl status pillar-api.service

  WAF note: the PHP sensor is wired into every EasyApache 4 PHP version found.
  The C Zend extension is built where phpize is available; check for build
  warnings above. Re-run ${C_BLU}sh $SRC/cpanel/install-integration.sh${C_OFF} after
  installing a new PHP version.
EOF
fi
