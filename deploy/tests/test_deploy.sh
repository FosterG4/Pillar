#!/bin/sh
# Pillar deploy test suite — POSIX sh, no external dependencies.
#
#   sh tests/test_deploy.sh
#
# Exits non-zero on the first failure. Safe to run on any machine: nothing here
# modifies the system (install.sh is only ever invoked with --dry-run).

set -u

TESTS_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DEPLOY_DIR=$(CDPATH= cd -- "$TESTS_DIR/.." && pwd)

PASS=0
FAIL=0
SKIP=0

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RED=$(printf '\033[31m'); C_GRN=$(printf '\033[32m')
    C_YEL=$(printf '\033[33m'); C_OFF=$(printf '\033[0m')
else
    C_RED=; C_GRN=; C_YEL=; C_OFF=
fi

pass() { PASS=$((PASS + 1)); printf '%s  ok  %s%s\n' "$C_GRN" "$C_OFF" "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '%sFAIL  %s%s\n' "$C_RED" "$C_OFF" "$1"; }
skip() { SKIP=$((SKIP + 1)); printf '%sskip  %s%s\n' "$C_YEL" "$C_OFF" "$1"; }

section() { printf '\n%s-- %s%s\n' "$C_YEL" "$1" "$C_OFF"; }

# ---------------------------------------------------------------------------
section "shell syntax (sh -n)"
# ---------------------------------------------------------------------------
for f in "$DEPLOY_DIR/install.sh" "$DEPLOY_DIR/uninstall.sh" \
         "$DEPLOY_DIR/tests/test_deploy.sh" \
         "$DEPLOY_DIR/deb/debian/postinst" "$DEPLOY_DIR/deb/debian/prerm"; do
    if [ ! -f "$f" ]; then
        fail "missing: ${f#"$DEPLOY_DIR"/}"
        continue
    fi
    if err=$(sh -n "$f" 2>&1); then
        pass "sh -n ${f#"$DEPLOY_DIR"/}"
    else
        fail "sh -n ${f#"$DEPLOY_DIR"/}: $err"
    fi
done

# ---------------------------------------------------------------------------
section "install.sh --dry-run"
# ---------------------------------------------------------------------------
DRY_OUT=$(sh "$DEPLOY_DIR/install.sh" --dry-run 2>&1)
DRY_RC=$?
if [ "$DRY_RC" -eq 0 ]; then
    pass "install.sh --dry-run exits 0"
else
    fail "install.sh --dry-run exited $DRY_RC"
    printf '%s\n' "$DRY_OUT" | sed 's/^/      /'
fi

for needle in "dry-run" "creating system user" "installing systemd units" \
              "logrotate" "tmpfiles" "Next steps"; do
    if printf '%s\n' "$DRY_OUT" | grep -qi -- "$needle"; then
        pass "dry-run mentions: $needle"
    else
        fail "dry-run output missing: $needle"
    fi
done

# Dry-run must not have created anything.
if [ -e /opt/pillar ] || [ -e /etc/pillar/pillar.env ]; then
    fail "dry-run created files on the system"
else
    pass "dry-run made no system changes"
fi

# ---------------------------------------------------------------------------
section "uninstall.sh --dry-run"
# ---------------------------------------------------------------------------
UN_OUT=$(sh "$DEPLOY_DIR/uninstall.sh" --dry-run 2>&1)
UN_RC=$?
if [ "$UN_RC" -eq 0 ]; then
    pass "uninstall.sh --dry-run exits 0"
else
    fail "uninstall.sh --dry-run exited $UN_RC"
    printf '%s\n' "$UN_OUT" | sed 's/^/      /'
fi

# ---------------------------------------------------------------------------
section "systemd units"
# ---------------------------------------------------------------------------
for unit in pillar-intel.service pillar-intel.timer pillar-api.service \
            pillar-watch.service pillar.target; do
    f="$DEPLOY_DIR/systemd/$unit"
    if [ ! -f "$f" ]; then
        fail "missing unit: $unit"
        continue
    fi

    if grep -q '^\[Unit\]' "$f"; then
        pass "$unit has [Unit]"
    else
        fail "$unit missing [Unit]"
    fi

    case "$unit" in
        *.target)
            if grep -q '^\[Install\]' "$f"; then
                pass "$unit has [Install]"
            else
                fail "$unit missing [Install]"
            fi
            ;;
        *.timer)
            if grep -q '^\[Timer\]' "$f"; then
                pass "$unit has [Timer]"
            else
                fail "$unit missing [Timer]"
            fi
            if grep -q '^\[Install\]' "$f"; then
                pass "$unit has [Install]"
            else
                fail "$unit missing [Install]"
            fi
            ;;
        *)
            if grep -q '^\[Service\]' "$f"; then
                pass "$unit has [Service]"
            else
                fail "$unit missing [Service]"
            fi
            if grep -q '^\[Install\]' "$f"; then
                pass "$unit has [Install]"
            else
                fail "$unit missing [Install]"
            fi
            ;;
    esac

    if grep -qP '\t' "$f" 2>/dev/null || grep -q "$(printf '\t')" "$f"; then
        fail "$unit contains a tab character"
    else
        pass "$unit has no tabs"
    fi
done

# Every service unit must carry the required hardening directives.
for unit in pillar-intel.service pillar-api.service pillar-watch.service; do
    f="$DEPLOY_DIR/systemd/$unit"
    [ -f "$f" ] || continue
    missing=
    for directive in NoNewPrivileges=yes PrivateTmp=yes ProtectSystem=strict \
                     ProtectHome=read-only RestrictAddressFamilies= \
                     SystemCallFilter=@system-service MemoryMax=1G CPUQuota=50% \
                     EnvironmentFile=-/etc/pillar/pillar.env User=pillar Group=pillar; do
        grep -q -- "$directive" "$f" || missing="$missing $directive"
    done
    if [ -z "$missing" ]; then
        pass "$unit has all hardening directives"
    else
        fail "$unit missing:$missing"
    fi
done

# The API must bind loopback only.
if grep -q -- '--host 127.0.0.1' "$DEPLOY_DIR/systemd/pillar-api.service"; then
    pass "pillar-api.service binds 127.0.0.1"
else
    fail "pillar-api.service does not bind 127.0.0.1"
fi

# The watcher ExecStart must reference a file that actually exists.
WATCH_EXEC=$(sed -n 's/^ExecStart=//p' "$DEPLOY_DIR/systemd/pillar-watch.service")
case "$WATCH_EXEC" in
    *pillar-watch-runner)
        if [ -f "$DEPLOY_DIR/bin/pillar-watch-runner" ]; then
            pass "watcher ExecStart target exists: deploy/bin/pillar-watch-runner"
        else
            fail "watcher ExecStart references missing deploy/bin/pillar-watch-runner"
        fi
        ;;
    *)
        pass "watcher ExecStart: $WATCH_EXEC"
        ;;
esac

# ---------------------------------------------------------------------------
section "config/pillar.env.example"
# ---------------------------------------------------------------------------
ENV_EX="$DEPLOY_DIR/config/pillar.env.example"
if [ -f "$ENV_EX" ]; then
    pass "pillar.env.example exists"

    # No 32+ hex run anywhere (abuse.ch keys are 48 hex, OTX keys 64 hex).
    if grep -Eq '[0-9a-fA-F]{32,}' "$ENV_EX"; then
        fail "pillar.env.example contains a 32+ hex string (possible real key)"
        grep -En '[0-9a-fA-F]{32,}' "$ENV_EX" | sed 's/^/      /'
    else
        pass "pillar.env.example has no 32+ hex strings"
    fi

    # Every secret-bearing key must be present but empty.
    for key in PILLAR_MALWAREBAZAAR_AUTH_KEY PILLAR_OTX_API_KEY PILLAR_API_TOKEN; do
        if grep -q "^$key=\$" "$ENV_EX"; then
            pass "$key is an empty placeholder"
        elif grep -q "^$key=" "$ENV_EX"; then
            fail "$key has a non-empty value"
        else
            fail "$key is missing"
        fi
    done

    # Keys must match the real Settings fields.
    for key in PILLAR_STATE_DIR PILLAR_QUARANTINE_DIR PILLAR_DB_PATH PILLAR_MODE \
               PILLAR_API_HOST PILLAR_API_PORT PILLAR_ML_ENABLED \
               PILLAR_MAX_FILE_SIZE_MB PILLAR_HEURISTICS_ENABLED; do
        if grep -q "^$key=" "$ENV_EX"; then
            pass "$key present"
        else
            fail "$key missing from pillar.env.example"
        fi
    done

    # Pointers to the key portals.
    if grep -q 'auth.abuse.ch' "$ENV_EX" && grep -q 'otx.alienvault.com' "$ENV_EX"; then
        pass "env example links both key portals"
    else
        fail "env example missing key portal links"
    fi
else
    fail "config/pillar.env.example missing"
fi

# ---------------------------------------------------------------------------
section "rpm/pillar.spec"
# ---------------------------------------------------------------------------
SPEC="$DEPLOY_DIR/rpm/pillar.spec"
if [ -f "$SPEC" ]; then
    pass "pillar.spec exists"
    for tag in '%pre' '%post' '%preun' '%postun' '%files' '%install' '%description'; do
        if grep -q "^$tag" "$SPEC"; then
            pass "spec has $tag"
        else
            fail "spec missing $tag"
        fi
    done
    for field in '^Name:' '^Version:' '^Release:' '^License:' '^Summary:' '^URL:' '^BuildArch:'; do
        if grep -q "$field" "$SPEC"; then
            pass "spec has ${field#^}"
        else
            fail "spec missing ${field#^}"
        fi
    done
    if grep -q '%config(noreplace)' "$SPEC"; then
        pass "spec uses %config(noreplace)"
    else
        fail "spec missing %config(noreplace)"
    fi
    if grep -q '%attr(0600,root,pillar)' "$SPEC"; then
        pass "spec sets 0600 root:pillar on the env file"
    else
        fail "spec missing %attr(0600,root,pillar)"
    fi
    # Version must match pyproject.toml.
    PYPROJ="$DEPLOY_DIR/../pyproject.toml"
    if [ -f "$PYPROJ" ]; then
        PY_VER=$(sed -n 's/^version = "\(.*\)"/\1/p' "$PYPROJ" | head -n 1)
        SPEC_VER=$(sed -n 's/^Version:[[:space:]]*\(.*\)/\1/p' "$SPEC" | head -n 1)
        if [ "$PY_VER" = "$SPEC_VER" ]; then
            pass "spec Version ($SPEC_VER) matches pyproject.toml"
        else
            fail "spec Version ($SPEC_VER) != pyproject.toml ($PY_VER)"
        fi
    else
        skip "pyproject.toml not found; version check skipped"
    fi
else
    fail "rpm/pillar.spec missing"
fi

# ---------------------------------------------------------------------------
section "deb/debian"
# ---------------------------------------------------------------------------
for f in control rules postinst prerm changelog; do    if [ -f "$DEPLOY_DIR/deb/debian/$f" ]; then
        pass "debian/$f exists"
    else
        fail "debian/$f missing"
    fi
done
if [ -f "$DEPLOY_DIR/deb/debian/control" ]; then
    for field in '^Package:' '^Architecture: all' '^Depends:' '^Maintainer:' '^Description:'; do
        if grep -q "$field" "$DEPLOY_DIR/deb/debian/control"; then
            pass "control has ${field#^}"
        else
            fail "control missing ${field#^}"
        fi
    done
fi
# The package version lives in debian/changelog, not control.
if [ -f "$DEPLOY_DIR/deb/debian/changelog" ]; then
    CHG_VER=$(sed -n '1s/^[^(]*(\([^)]*\)).*/\1/p' "$DEPLOY_DIR/deb/debian/changelog")
    if [ -n "$CHG_VER" ]; then
        pass "changelog declares version $CHG_VER"
    else
        fail "changelog has no parseable version on line 1"
    fi
    PYPROJ="$DEPLOY_DIR/../pyproject.toml"
    if [ -f "$PYPROJ" ]; then
        PY_VER=$(sed -n 's/^version = "\(.*\)"/\1/p' "$PYPROJ" | head -n 1)
        case "$CHG_VER" in
            "$PY_VER"-*)
                pass "changelog version ($CHG_VER) matches pyproject.toml ($PY_VER)"
                ;;
            *)
                fail "changelog version ($CHG_VER) != pyproject.toml ($PY_VER)"
                ;;
        esac
    fi
fi
if [ -f "$DEPLOY_DIR/deb/debian/rules" ]; then
    if head -n 1 "$DEPLOY_DIR/deb/debian/rules" | grep -q '^#!/usr/bin/make -f'; then
        pass "rules has the make shebang"
    else
        fail "rules missing '#!/usr/bin/make -f'"
    fi
    if grep -Eq '^[[:space:]]*dh \$@' "$DEPLOY_DIR/deb/debian/rules"; then
        pass "rules invokes dh"
    else
        fail "rules does not invoke dh"
    fi
fi

# ---------------------------------------------------------------------------
section "logrotate"
# ---------------------------------------------------------------------------
LR="$DEPLOY_DIR/logrotate/pillar"
if [ -f "$LR" ]; then
    pass "logrotate/pillar exists"
    for opt in daily 'rotate 14' compress delaycompress missingok notifempty \
               'create 0640 pillar pillar'; do
        if grep -q -- "$opt" "$LR"; then
            pass "logrotate has: $opt"
        else
            fail "logrotate missing: $opt"
        fi
    done
    if command -v logrotate >/dev/null 2>&1; then
        if logrotate -d "$LR" >/dev/null 2>&1; then
            pass "logrotate -d accepts the config"
        else
            fail "logrotate -d rejected the config"
        fi
    else
        skip "logrotate not installed; -d check skipped"
    fi
else
    fail "logrotate/pillar missing"
fi

# ---------------------------------------------------------------------------
section "tmpfiles"
# ---------------------------------------------------------------------------
TF="$DEPLOY_DIR/tmpfiles/pillar.conf"
if [ -f "$TF" ]; then
    pass "tmpfiles/pillar.conf exists"
    for line in 'd /var/lib/pillar 0750 pillar pillar -' \
                'd /var/lib/pillar/quarantine 0700 pillar pillar -' \
                'd /var/log/pillar 0750 pillar pillar -' \
                'd /etc/pillar 0750 root pillar -'; do
        if grep -qF -- "$line" "$TF"; then
            pass "tmpfiles: $line"
        else
            fail "tmpfiles missing: $line"
        fi
    done
else
    fail "tmpfiles/pillar.conf missing"
fi

# ---------------------------------------------------------------------------
section "install.sh idempotency guards"
# ---------------------------------------------------------------------------
INST="$DEPLOY_DIR/install.sh"
if [ -f "$INST" ]; then
    # The env file must only be written when absent.
    if grep -q 'if \[ -f "\$ENV_FILE" \]' "$INST"; then
        pass "install.sh guards the env file with an existence check"
    else
        fail "install.sh does not guard the env file"
    fi
    if grep -q 'keeping existing' "$INST"; then
        pass "install.sh reports when it keeps an existing env file"
    else
        fail "install.sh has no 'keeping existing' branch"
    fi
    # The user must only be created when absent.
    if grep -q 'id -u "\$SVC_USER"' "$INST"; then
        pass "install.sh guards user creation"
    else
        fail "install.sh does not guard user creation"
    fi
    # The venv must only be created when absent.
    if grep -q 'if \[ -x "\$VENV/bin/python" \]' "$INST"; then
        pass "install.sh guards venv creation"
    else
        fail "install.sh does not guard venv creation"
    fi
    if grep -q 'set -eu' "$INST"; then
        pass "install.sh uses set -eu"
    else
        fail "install.sh missing set -eu"
    fi
    if grep -q -- '--dry-run' "$INST"; then
        pass "install.sh supports --dry-run"
    else
        fail "install.sh does not support --dry-run"
    fi
fi

# ---------------------------------------------------------------------------
section "watcher runner"
# ---------------------------------------------------------------------------
RUNNER="$DEPLOY_DIR/bin/pillar-watch-runner"
if [ -f "$RUNNER" ]; then
    pass "bin/pillar-watch-runner exists"
    if head -n 1 "$RUNNER" | grep -q '^#!.*python'; then
        pass "runner has a python shebang"
    else
        fail "runner missing a python shebang"
    fi
    # The runner must not scan on the watcher's callback thread: SQLite
    # connections are thread-bound, so it has to hand paths to the main thread.
    if grep -q 'queue.Queue' "$RUNNER" && grep -q 'pending.put' "$RUNNER"; then
        pass "runner marshals events to the main thread (thread-safe SQLite)"
    else
        fail "runner scans on the callback thread (SQLite will raise ProgrammingError)"
    fi
    PY_BIN=
    for cand in python3 python; do
        # The Windows Store ships a `python3` stub that exists but cannot run;
        # probe for a working interpreter instead of trusting `command -v`.
        if command -v "$cand" >/dev/null 2>&1 \
           && "$cand" -c 'import ast' >/dev/null 2>&1; then
            PY_BIN=$cand
            break
        fi
    done
    if [ -n "$PY_BIN" ]; then
        if "$PY_BIN" -c "import ast,sys; ast.parse(open(sys.argv[1],encoding='utf-8').read())" "$RUNNER" 2>/dev/null; then
            pass "runner parses as valid Python ($PY_BIN)"
        else
            fail "runner has a Python syntax error"
        fi
    else
        skip "no working python3 on PATH; runner syntax check skipped"
    fi
else
    fail "bin/pillar-watch-runner missing"
fi

# ---------------------------------------------------------------------------
section "README"
# ---------------------------------------------------------------------------
if [ -f "$DEPLOY_DIR/README.md" ]; then
    pass "deploy/README.md exists"
    if grep -qi 'watcher' "$DEPLOY_DIR/README.md"; then
        pass "README documents the watcher entry point"
    else
        fail "README does not document the watcher"
    fi
else
    fail "deploy/README.md missing"
fi

# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------
printf '\n%s----------------------------------------%s\n' "$C_YEL" "$C_OFF"
printf 'passed: %d   failed: %d   skipped: %d\n' "$PASS" "$FAIL" "$SKIP"

if [ "$FAIL" -gt 0 ]; then
    printf '%sFAILED%s\n' "$C_RED" "$C_OFF"
    exit 1
fi

printf '%sALL PASSED%s\n' "$C_GRN" "$C_OFF"
exit 0
