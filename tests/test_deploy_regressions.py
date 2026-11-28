"""Regressions for the deploy-time bugs that made Pillar unusable in WHM.

Each of these was found by running the *installed* stack on a real AlmaLinux
10.3 + cPanel 11.138 server, and each on its own was enough to break the
product for the operator while every unit test stayed green.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
INSTALL_SH = REPO / "deploy" / "install.sh"
CONFIG_PY = REPO / "pillar" / "config.py"
API_APP = REPO / "pillar" / "api" / "app.py"
API_DEPS = REPO / "pillar" / "api" / "deps.py"
HELPER = REPO / "pillar" / "remediation" / "privileged.py"


# ---------------------------------------------------------------------------
# The env file must be readable by the service user
# ---------------------------------------------------------------------------


def test_env_file_is_group_readable() -> None:
    """0640 root:pillar, not 0600.

    The watcher and API run as the `pillar` user and must read
    /etc/pillar/pillar.env (it carries PILLAR_API_TOKEN and
    PILLAR_STATE_DIR). With 0600 the process could not open its own config and
    the unit died with "PermissionError: /etc/pillar/pillar.env", taking the
    whole API down -- which is exactly what happened on the test server.
    """
    script = INSTALL_SH.read_text(encoding="utf-8")
    assert "chmod 0640" in script, "the env file must be 0640 so the services can read it"
    # No line may install or chmod the env file as 0600.
    for line in script.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "$ENV_FILE" in stripped:
            assert "0600" not in stripped, f"env file must not be 0600: {stripped}"


# ---------------------------------------------------------------------------
# A manual CLI run must use the same state directory as the services
# ---------------------------------------------------------------------------


def test_load_settings_prefers_the_system_env_file() -> None:
    """Without this, `pillar scan` as root writes to /root/.pillar.

    The services set PILLAR_STATE_DIR=/var/lib/pillar via systemd, but a shell
    has HOME=/root, so the CLI defaulted to /root/.pillar. The operator
    quarantined a file and the WHM page showed an empty vault, because the API
    was reading a different database.
    """
    source = CONFIG_PY.read_text(encoding="utf-8")
    assert "SYSTEM_ENV_FILE" in source
    assert "/etc/pillar/pillar.env" in source
    match = re.search(r"def load_settings\(\).*?\n(?=\S)", source, re.S)
    assert match, "load_settings() not found"
    body = match.group(0)
    assert "SYSTEM_ENV_FILE.is_file()" in body, (
        "load_settings must fall back to the system env file so the CLI and the "
        "services share one state directory"
    )


# ---------------------------------------------------------------------------
# The API must delegate writes it is not privileged to perform
# ---------------------------------------------------------------------------


def test_api_restore_uses_the_privileged_helper() -> None:
    """The API runs with /home read-only and cannot write a restore itself.

    Calling state.vault.restore() in the API raised
    "OSError: [Errno 30] Read-only file system" and the WHM Restore button
    returned 500.
    """
    source = API_APP.read_text(encoding="utf-8")
    match = re.search(r"async def post_restore.*?(?=\n    @app\.|\Z)", source, re.S)
    assert match, "post_restore endpoint not found"
    body = match.group(0)
    assert "privileged_client()" in body, (
        "post_restore must go through the privileged helper, not the local vault"
    )


def test_app_state_exposes_a_privileged_client() -> None:
    source = API_DEPS.read_text(encoding="utf-8")
    assert "def privileged_client(" in source
    body = source.split("def privileged_client(", 1)[1]
    assert "remediate.sock" in body, "the client must connect to the helper socket"
    assert "ping()" in body, "it must verify the helper is alive before use"


def test_helper_preserves_exception_types_over_the_socket() -> None:
    """ValueError must stay a ValueError so the API can map it to 409.

    The helper replies {"ok": false, "error": "ValueError: ..."}; raising a bare
    HelperError lost the type and "already restored" became a 500 instead of the
    documented 409.
    """
    source = HELPER.read_text(encoding="utf-8")
    assert 'message.startswith("ValueError:")' in source
    assert 'message.startswith("FileNotFoundError:")' in source


def test_settings_are_readable_by_the_service_group() -> None:
    """A regression guard on the docs: the file is 0640 root:pillar."""
    docs = (REPO / "docs" / "install.md").read_text(encoding="utf-8")
    assert "0640" in docs or "root:pillar" in docs
