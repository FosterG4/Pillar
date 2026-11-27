"""Shared pytest fixtures."""

from __future__ import annotations

import pytest

from pillar.config import Settings


@pytest.fixture()
def settings(tmp_path, monkeypatch):
    """Isolated settings pointing at a temp state dir; no real keys."""
    monkeypatch.setenv("PILLAR_STATE_DIR", str(tmp_path / "state"))
    s = Settings(
        malwarebazaar_auth_key="",
        otx_api_key="",
        state_dir=tmp_path / "state",
        _env_file=None,  # type: ignore[call-arg]
    )
    s.ensure_dirs()
    return s
