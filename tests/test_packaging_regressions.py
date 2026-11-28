"""Regressions for the packaging bugs found by installing the real packages.

Every one of these was found by building and installing the actual .rpm and
.deb on a real host (AlmaLinux 10.3 and Ubuntu 24.04). None was visible to the
unit tests, and each produced an install that *looked* successful while the
agent could not work.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SPEC = REPO / "deploy" / "rpm" / "pillar.spec"
POSTINST = REPO / "deploy" / "deb" / "debian" / "postinst"
INSTALL_LIST = REPO / "deploy" / "deb" / "debian" / "pillar.install"
INSTALL_SH = REPO / "deploy" / "install.sh"
UNIT_DIR = REPO / "deploy" / "systemd"

UNITS = [
    "pillar-intel.service",
    "pillar-intel.timer",
    "pillar-api.service",
    "pillar-remediate.service",
    "pillar-watch.service",
    "pillar.target",
]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Both package formats must ship the same set of units
# ---------------------------------------------------------------------------


def test_every_unit_exists() -> None:
    for unit in UNITS:
        assert (UNIT_DIR / unit).is_file(), f"missing unit: {unit}"


def test_deb_ships_the_watcher_under_its_real_name() -> None:
    """The .deb shipped the watcher as `pillar.service`.

    `debian/pillar.service` was a copy of `pillar-watch.service` so that
    dh_installsystemd would pick it up under the package name. postinst then
    enabled `pillar-watch.service`, which did not exist, so on Ubuntu the
    real-time watcher was never installed -- and nothing noticed, because the
    API and the privileged helper came up fine.
    """
    listing = _read(INSTALL_LIST)
    assert "deploy/systemd/pillar-watch.service" in listing, (
        "pillar.install must ship pillar-watch.service under its real name"
    )
    # The stale copy must be gone, or it ships a duplicate unit.
    assert not (REPO / "deploy" / "deb" / "debian" / "pillar.service").exists(), (
        "debian/pillar.service is a stale duplicate of the watch unit; remove it"
    )


def test_both_packages_list_the_same_units() -> None:
    deb_units = {
        m.group(1)
        for m in re.finditer(r"deploy/systemd/([\w.-]+)\s+lib/systemd/system/", _read(INSTALL_LIST))
    }
    assert deb_units == set(UNITS), f"pillar.install unit set mismatch: {deb_units ^ set(UNITS)}"

    # The RPM's install section must reference each unit file.
    spec = _read(SPEC)
    install_section = spec.split("%install", 1)[1].split("%post", 1)[0]
    rpm_units = {
        m.group(1)
        for m in re.finditer(r"deploy/systemd/([\w.-]+)\s+%\{buildroot\}%\{_unitdir\}/", install_section)
    }
    assert rpm_units == set(UNITS), f"spec unit set mismatch: {rpm_units ^ set(UNITS)}"


def test_install_sh_does_not_shadow_package_units() -> None:
    """/etc/systemd/system shadows /usr/lib/systemd/system.

    If install.sh leaves its own copy in /etc, a later `dnf upgrade` writes the
    new unit to /usr/lib and systemd keeps using the stale one. That is exactly
    how a `Group=root` unit kept shadowing a `Group=pillar` one: the findings
    database stayed root-owned, the watcher crash-looped with "attempt to write
    a readonly database", and /findings answered 503.
    """
    script = _read(INSTALL_SH)
    assert "/usr/lib/systemd/system/$unit" in script, (
        "install.sh must detect a package-owned unit before writing its own copy"
    )
    assert "not overriding it" in script


# ---------------------------------------------------------------------------
# pillar_common must be in both packages
# ---------------------------------------------------------------------------


def test_pillar_common_is_packaged_by_both() -> None:
    """pyproject.toml packages pillar_common, so omitting it breaks pip install.

    It holds the signed-bundle schema shared with the hub. Without it the
    `pip install` in postinst fails and hub mode cannot work -- from a package
    install only, which is the install path that matters.
    """
    assert "pillar_common" in _read(INSTALL_LIST), "pillar.install must ship pillar_common"
    assert "pillar_common" in _read(SPEC), "the spec must ship pillar_common"


# ---------------------------------------------------------------------------
# The env file must be readable by the service user, in both packages
# ---------------------------------------------------------------------------


def test_no_package_pins_0600_on_the_env_file() -> None:
    """0640 root:pillar, not 0600.

    The watcher and API run as the `pillar` user and must read their own
    configuration (it carries PILLAR_API_TOKEN and PILLAR_STATE_DIR). At 0600
    the unit dies with "PermissionError: /etc/pillar/pillar.env".
    """
    for path in (POSTINST, SPEC):
        for lineno, line in enumerate(_read(path).splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if "ENV_FILE" in line or "pillar.env" in line:
                assert "0600" not in line, f"{path.name}:{lineno} pins 0600: {line.strip()}"
    assert "0640" in _read(SPEC)


# ---------------------------------------------------------------------------
# The API refuses to start without a token, so packages must create one
# ---------------------------------------------------------------------------


def test_both_packages_generate_an_api_token() -> None:
    """The API fails closed without a token.

    An install that leaves PILLAR_API_TOKEN empty produces a unit that
    crash-loops on "PILLAR_API_TOKEN is not set" and a WHM page that can only
    say "agent unreachable". install.sh did this; the packages did not.
    """
    for path in (POSTINST, SPEC):
        text = _read(path)
        assert "PILLAR_API_TOKEN=.\\+" in text, f"{path.name} must detect a missing token"
        assert "head -c 48 /dev/urandom" in text, f"{path.name} must generate a token"


def test_both_packages_normalise_crlf_before_writing_values() -> None:
    """A CRLF env file makes every value carry a trailing carriage return.

    A 43-character token is then read back as 44 and the API refuses to start
    because it never matches. This happened for real; the source
    `pillar.env.example` itself had CRLF in the working tree.
    """
    for path in (POSTINST, SPEC):
        text = _read(path)
        assert "s/\\r$//" in text, f"{path.name} must strip CR from the env file"


# ---------------------------------------------------------------------------
# Extras cannot be appended to a bare path
# ---------------------------------------------------------------------------


def test_postinst_uses_cd_and_dot_extras() -> None:
    """`pip install /path[api,yara]` is parsed as a filename, not extras.

    The install silently failed and the warning was swallowed by `2>&1` into
    /dev/null, so the agent installed with no dependencies at all.
    """
    for path in (POSTINST, SPEC):
        text = _read(path)
        # Only real command lines matter; the comments explain the bug and
        # legitimately quote the bad form.
        commands = [
            line
            for line in text.splitlines()
            if not line.lstrip().startswith("#")
        ]
        for line in commands:
            without_good = line.replace("'.[api,yara]'", "")
            assert "[api,yara]" not in without_good, (
                f"{path.name} still appends extras to a bare path: {line.strip()}"
            )
        assert "'.[api,yara]'" in text, f"{path.name} must cd in and use .[extras]"


def test_the_hub_extra_is_gone() -> None:
    """``cryptography`` and ``zstandard`` are hard dependencies now.

    They were an optional ``hub`` extra, and ``deploy/install.sh`` installed
    ``[api,yara]`` without it — so that install path synced nothing and logged
    "hub mode needs the 'hub' extra". Verifying a snapshot is the only way to
    get intel, so they cannot be optional; a stale ``[...,hub]`` in the
    packaging would also hide the mistake, because pip only warns about an
    unknown extra.
    """
    pyproject = _read(REPO / "pyproject.toml")
    assert 'hub = [' not in pyproject, "the hub extra must be deleted"
    for dependency in ("cryptography>=42", "zstandard>=0.22"):
        # Inside the mandatory [project].dependencies block.
        head = pyproject.split("[project.optional-dependencies]", 1)[0]
        assert dependency in head, f"{dependency} must be a hard dependency"
    for path in (POSTINST, SPEC):
        text = _read(path)
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            assert "[api,yara,hub]" not in line, (
                f"{path.name} still requests the removed hub extra: {line.strip()}"
            )


# ---------------------------------------------------------------------------
# The spec must not contain a percent token inside a comment
# ---------------------------------------------------------------------------


def test_spec_comments_have_no_percent_tokens() -> None:
    """rpm treats a leading '%' as a new section even inside a comment.

    A comment saying "see %install" made rpmbuild fail with the very confusing
    "line 91: second %install".
    """
    for lineno, line in enumerate(_read(SPEC).splitlines(), 1):
        if line.lstrip().startswith("#") and re.search(r"%[a-z]", line):
            raise AssertionError(f"pillar.spec:{lineno} has a percent token in a comment: {line}")


# ---------------------------------------------------------------------------
# The shared findings database must be group-writable
# ---------------------------------------------------------------------------


def test_remediate_units_share_a_group_with_the_service_user() -> None:
    """The root helper must not create root-only files in the state dir.

    pillar-remediate.service is the first process to touch /var/lib/pillar, so
    whatever it creates is what the unprivileged watcher and API get. With
    Group=root the database is root-owned, the watcher crash-loops with
    "attempt to write a readonly database", and /findings answers 503 while
    /health stays green.
    """
    unit = _read(UNIT_DIR / "pillar-remediate.service")
    assert re.search(r"^Group=pillar\s*$", unit, re.M), (
        "pillar-remediate.service must run with Group=pillar so shared state stays writable"
    )
    assert re.search(r"^UMask=0002\s*$", unit, re.M), (
        "pillar-remediate.service needs UMask=0002 so created files are group-writable"
    )


def test_packages_fix_state_directory_ownership() -> None:
    """An upgrade must repair a database the old root-owned helper created."""
    for path in (POSTINST, SPEC):
        text = _read(path)
        assert "*.db" in text, f"{path.name} must chown the findings database"


# ---------------------------------------------------------------------------
# SQLite ignores the umask, so the mode has to be set explicitly
# ---------------------------------------------------------------------------


def test_findings_db_forces_a_group_writable_mode(tmp_path: Path) -> None:
    """Whoever opens the database first must not lock the others out.

    SQLite creates the file 0644 regardless of the process umask. With
    pillar-remediate.service running as root and ``Group=pillar``, the helper
    can win the race and create a root:pillar 0644 database that the
    unprivileged watcher cannot write -- it crash-loops with "attempt to write
    a readonly database" while /health stays green. FindingsDB sets the mode
    itself so the creation order does not matter.
    """
    import os
    import stat
    import sys

    from pillar.findings_db import FindingsDB

    if sys.platform == "win32":  # POSIX file modes only
        return

    db_path = tmp_path / "pillar.db"
    FindingsDB(db_path)
    mode = stat.S_IMODE(os.stat(db_path).st_mode)
    assert mode & 0o060 == 0o060, f"group read+write required, got {oct(mode)}"
