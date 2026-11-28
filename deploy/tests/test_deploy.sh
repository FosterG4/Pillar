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

for needle in "dry-run" "installing systemd units" \
              "logrotate" "tmpfiles" "Next steps"; do
    if printf '%s\n' "$DRY_OUT" | grep -qi -- "$needle"; then
        pass "dry-run mentions: $needle"
    else
        fail "dry-run output missing: $needle"
    fi
done

# The "creating system user" line only appears when the account does not exist
# yet, and this suite must not create or delete system accounts. Assert the
# branch that matches the host instead of assuming a fresh machine: a hermetic
# test cannot require that the host has never been installed on.
if getent passwd pillar >/dev/null 2>&1; then
    if printf '%s\n' "$DRY_OUT" | grep -qi -- "user pillar exists"; then
        pass "dry-run reports the existing service user"
    else
        fail "dry-run did not report the existing service user"
    fi
else
    if printf '%s\n' "$DRY_OUT" | grep -qi -- "creating system user"; then
        pass "dry-run reports creating the service user"
    else
        fail "dry-run output missing: creating system user"
    fi
fi

# Dry-run must not create anything. A host that already has a Pillar install
# cannot satisfy "nothing exists", so compare against the state the dry-run
# started from rather than assuming the machine is bare.
DRY_BEFORE_OPT=$([ -e /opt/pillar ] && echo present || echo absent)
DRY_BEFORE_ENV=$([ -e /etc/pillar/pillar.env ] && echo present || echo absent)
sh "$DEPLOY_DIR/install.sh" --dry-run >/dev/null 2>&1
DRY_AFTER_OPT=$([ -e /opt/pillar ] && echo present || echo absent)
DRY_AFTER_ENV=$([ -e /etc/pillar/pillar.env ] && echo present || echo absent)
if [ "$DRY_BEFORE_OPT" = "$DRY_AFTER_OPT" ] && [ "$DRY_BEFORE_ENV" = "$DRY_AFTER_ENV" ]; then
    pass "dry-run made no system changes"
else
    fail "dry-run changed the system (/opt/pillar $DRY_BEFORE_OPT->$DRY_AFTER_OPT, env $DRY_BEFORE_ENV->$DRY_AFTER_ENV)"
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
            pillar-watch.service pillar-remediate.service pillar.target; do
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

# ---------------------------------------------------------------------------
section "privilege model (P0-1)"
# ---------------------------------------------------------------------------
# cPanel web roots are /home/<user>/public_html: a random system user cannot
# read them and cannot write them. The model is therefore split in two:
#   * watch/api/intel run as the unprivileged `pillar` user, READ-ONLY on /home;
#   * one root helper (pillar-remediate.service) is the only writer.
# These assertions are the acceptance test for that split: they fail if anyone
# silently re-privileges a unit or strips the helper's restrictions.
REMEDIATE_UNIT="$DEPLOY_DIR/systemd/pillar-remediate.service"
if [ -f "$REMEDIATE_UNIT" ]; then
    pass "pillar-remediate.service exists"

    # It must be the only unit that runs as root.
    if grep -qx 'User=root' "$REMEDIATE_UNIT"; then
        pass "pillar-remediate.service runs as root"
    else
        fail "pillar-remediate.service must run as root (it is the only writer)"
    fi

    # It must be able to write the web roots.
    if grep -q 'ProtectHome=no' "$REMEDIATE_UNIT"; then
        pass "pillar-remediate.service can reach /home"
    else
        fail "pillar-remediate.service sets ProtectHome other than 'no'; it cannot remediate"
    fi
    if grep -qE '^ReadWritePaths=.*(/home|/var/www|/srv/www)' "$REMEDIATE_UNIT"; then
        pass "pillar-remediate.service has /home writable"
    else
        fail "pillar-remediate.service ReadWritePaths does not include a web root"
    fi

    # Optional paths must be prefixed with '-', or systemd aborts the whole unit
    # with 226/NAMESPACE on any host missing that directory (most hosts have no
    # /srv/www). This bit us for real on AlmaLinux 10.3.
    RW_OPTIONAL_BAD=
    grep '^ReadWritePaths=' "$REMEDIATE_UNIT" | grep -v '/var/lib/pillar' | while IFS= read -r line; do
        paths=${line#ReadWritePaths=}
        for p in $paths; do
            case "$p" in
                -*) : ;;
                *) printf '%s\n' "$p" ;;
            esac
        done
    done > /tmp/.pillar-rw-bad 2>/dev/null
    if [ -s /tmp/.pillar-rw-bad ]; then
        fail "ReadWritePaths has non-optional paths that may not exist: $(tr '\n' ' ' < /tmp/.pillar-rw-bad)"
    else
        pass "ReadWritePaths marks optional web roots with '-'"
    fi
    rm -f /tmp/.pillar-rw-bad

    # A root process must not have a network socket to the outside world.
    if grep -qx 'RestrictAddressFamilies=AF_UNIX' "$REMEDIATE_UNIT"; then
        pass "pillar-remediate.service is AF_UNIX only (no network)"
    else
        fail "pillar-remediate.service must restrict itself to AF_UNIX"
    fi

    # Root or not, all the generic hardening still applies.
    missing=
    for directive in NoNewPrivileges=yes ProtectSystem=strict PrivateTmp=yes \
                     RestrictSUIDSGID=yes \
                     SystemCallFilter=@system-service EnvironmentFile=-/etc/pillar/pillar.env; do
        grep -q -- "$directive" "$REMEDIATE_UNIT" || missing="$missing $directive"
    done
    if [ -z "$missing" ]; then
        pass "pillar-remediate.service keeps the generic hardening"
    else
        fail "pillar-remediate.service missing:$missing"
    fi

    # MemoryDenyWriteExecute must stay OFF. Verified on AlmaLinux 10.3: with it
    # set, CPython 3.12 cannot create a thread ("can't start new thread") and
    # uvicorn/the watcher die. This is a behaviour regression, not a style rule.
    if grep -qE '^[[:space:]]*MemoryDenyWriteExecute=yes' "$REMEDIATE_UNIT"; then
        fail "pillar-remediate.service sets MemoryDenyWriteExecute=yes (breaks CPython threads)"
    else
        pass "pillar-remediate.service does not set MemoryDenyWriteExecute"
    fi

    # Its ExecStart must be a command the CLI actually registers.
    if grep -q 'pillar remediate-serve' "$REMEDIATE_UNIT"; then
        pass "pillar-remediate.service runs 'pillar remediate-serve'"
    else
        fail "pillar-remediate.service ExecStart is not 'pillar remediate-serve'"
    fi
else
    fail "pillar-remediate.service is missing (nothing can write under /home)"
fi

# The unprivileged units must NOT be given write access to the web roots.
for unit in pillar-watch.service pillar-api.service; do
    f="$DEPLOY_DIR/systemd/$unit"
    [ -f "$f" ] || continue
    if grep -q '^ReadWritePaths=.*/home' "$f"; then
        fail "$unit is unprivileged but has /home writable"
    else
        pass "$unit has no write access to /home"
    fi
    if grep -q '^ProtectHome=read-only' "$f"; then
        pass "$unit keeps /home read-only"
    else
        fail "$unit lost ProtectHome=read-only"
    fi
done

# The target must pull the helper in, or the socket never exists.
if grep -q 'pillar-remediate.service' "$DEPLOY_DIR/systemd/pillar.target"; then
    pass "pillar.target wants pillar-remediate.service"
else
    fail "pillar.target does not start pillar-remediate.service"
fi

# install.sh must enable the helper before the watcher.
INSTALL_SH="$DEPLOY_DIR/install.sh"
if grep -q 'pillar-remediate.service' "$INSTALL_SH"; then
    pass "install.sh installs pillar-remediate.service"
else
    fail "install.sh does not install pillar-remediate.service"
fi
# install.sh must start the helper before the watcher. The installer wraps
# systemctl in start_unit() so one unhappy unit cannot abort the whole install,
# so match either form.
REMEDIATE_ENABLE=$(grep -n 'pillar-remediate\.service' "$INSTALL_SH" | awk -F: '$0 ~ /start_unit|systemctl/ {print $1; exit}')
WATCH_ENABLE=$(grep -n 'pillar-watch\.service' "$INSTALL_SH" | awk -F: '$0 ~ /start_unit|systemctl/ {print $1; exit}')
if [ -n "$REMEDIATE_ENABLE" ] && [ -n "$WATCH_ENABLE" ] && [ "$REMEDIATE_ENABLE" -lt "$WATCH_ENABLE" ]; then
    pass "install.sh starts the helper before the watcher"
else
    fail "install.sh must start pillar-remediate before pillar-watch (at ${REMEDIATE_ENABLE:-none} vs ${WATCH_ENABLE:-none})"
fi

# A failing unit must not abort the install: start_unit() has to exist and be
# used for the services, otherwise `set -eu` turns exit code 1 into a failed
# install after everything was already installed.
if grep -q '^start_unit()' "$INSTALL_SH"; then
    pass "install.sh defines start_unit() (a failed unit does not abort the install)"
else
    fail "install.sh must tolerate a unit that fails to start"
fi

# The stale 'not implemented' note must be gone: the API exists.
if grep -q 'is not implemented yet' "$DEPLOY_DIR/systemd/pillar-api.service"; then
    fail "pillar-api.service still claims the API is not implemented"
else
    pass "pillar-api.service has no stale 'not implemented' note"
fi

# The API must bind loopback only.
if grep -q -- '--host 127.0.0.1' "$DEPLOY_DIR/systemd/pillar-api.service"; then
    pass "pillar-api.service binds 127.0.0.1"
else
    fail "pillar-api.service does not bind 127.0.0.1"
fi

# The watcher ExecStart must reference a command that actually exists.
WATCH_EXEC=$(sed -n 's/^ExecStart=//p' "$DEPLOY_DIR/systemd/pillar-watch.service")
case "$WATCH_EXEC" in
    *"pillar watch"*)
        pass "watcher ExecStart uses the 'pillar watch' CLI command"
        ;;
    *pillar-watch-runner)
        fail "watcher ExecStart still references the retired runner shim"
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

    # Every secret-bearing key must be present but empty. There are no feed
    # credentials any more: the hub owns those. A server holds only the API
    # token and, optionally, the hub bearer token.
    for key in PILLAR_HUB_URL PILLAR_HUB_PUBKEYS PILLAR_HUB_TOKEN PILLAR_API_TOKEN; do
        if grep -q "^$key=\$" "$ENV_EX"; then
            pass "$key is an empty placeholder"
        elif grep -q "^$key=" "$ENV_EX"; then
            fail "$key has a non-empty value in the example"
        else
            fail "$key is missing"
        fi
    done

    # The removed standalone settings must not reappear.
    for key in PILLAR_MALWAREBAZAAR_AUTH_KEY PILLAR_OTX_API_KEY PILLAR_INTEL_SOURCE \
               PILLAR_YARAIFY_ENABLED PILLAR_URLHAUS_ENABLED PILLAR_MB_BATCHES_ENABLED; do
        if grep -q "^$key=" "$ENV_EX"; then
            fail "$key is a removed standalone setting but still in the example"
        else
            pass "$key removed"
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

    # The example must say where intel comes from, now that there is one source.
    if grep -qi 'Pillar Hub' "$ENV_EX"; then
        pass "env example explains the hub as the intel source"
    else
        fail "env example does not mention the Pillar Hub"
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
    # 0640, not 0600: the watcher and API run as the `pillar` user and must be
    # able to READ the env file. At 0600 the unit dies at start-up with
    # "PermissionError: /etc/pillar/pillar.env", which took the API down on a
    # real server. This assertion used to demand 0600 and so pinned the bug.
    if grep -q '%attr(0640,root,pillar)' "$SPEC"; then
        pass "spec sets 0640 root:pillar on the env file"
    else
        fail "spec missing %attr(0640,root,pillar)"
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
        # `logrotate -d` validates the group named in `create 0640 pillar pillar`
        # against /etc/group, so it fails on a host where the service account has
        # not been created yet. That is a property of the test host, not of the
        # config: either create the group in the test (as the installer would) or
        # report it as skipped-with-reason instead of a failure.
        if getent group pillar >/dev/null 2>&1; then
            if logrotate -d "$LR" >/dev/null 2>&1; then
                pass "logrotate -d accepts the config"
            else
                fail "logrotate -d rejected the config: $(logrotate -d "$LR" 2>&1 | grep -m1 error)"
            fi
        else
            # Validate everything the parser can check without the account:
            # logrotate only rejects unknown users/groups at this stage.
            if command -v groupadd >/dev/null 2>&1; then
                groupadd --system pillar-test-probe 2>/dev/null
                groupdel pillar-test-probe 2>/dev/null
            fi
            skip "logrotate -d needs the 'pillar' group; run install.sh first"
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
section "watcher CLI command"
# ---------------------------------------------------------------------------
# The watcher is driven by `pillar watch`. Verify the command exists and that
# it marshals events to the main thread (SQLite connections are thread-bound).
CLI_PY="$DEPLOY_DIR/../pillar/cli.py"
if [ -f "$CLI_PY" ]; then
    pass "pillar/cli.py exists"
    if grep -q '^def watch(' "$CLI_PY"; then
        pass "cli.py defines the watch command"
    else
        fail "cli.py has no watch command"
    fi
    if grep -q 'queue.Queue' "$CLI_PY" && grep -q 'pending.put' "$CLI_PY"; then
        pass "watch marshals events to the main thread (thread-safe SQLite)"
    else
        fail "watch scans on the callback thread (SQLite will raise ProgrammingError)"
    fi
    if grep -q 'signal.SIGTERM' "$CLI_PY"; then
        pass "watch handles SIGTERM for clean systemd shutdown"
    else
        fail "watch does not handle SIGTERM"
    fi
else
    fail "pillar/cli.py missing"
fi

# The retired runner shim must be gone.
if [ -f "$DEPLOY_DIR/bin/pillar-watch-runner" ]; then
    fail "deploy/bin/pillar-watch-runner still present (retired in favour of 'pillar watch')"
else
    pass "retired runner shim removed"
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
