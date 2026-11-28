"""Shared pytest fixtures.

Two rules here exist because of real environment-dependence bugs:

* **PHP.** ``clean_file`` runs ``php -l`` on its result when it can find a PHP
  binary (``PILLAR_PHP_BINARY`` or ``php`` on ``PATH``). That means a cleaner
  test passes or fails depending on whether the machine running it happens to
  have PHP installed — the suite was green here and red on a box with PHP. The
  ``php_available`` / ``php_missing`` fixtures pin the binary explicitly so both
  branches can be asserted, and ``conftest`` never inherits the ambient value.
* **Proxy environment variables.** Anything that builds an ``httpx.Client`` for
  a test must pass ``trust_env=False``; otherwise a developer's proxy settings
  silently reroute the request.
"""

from __future__ import annotations

import pytest

from pillar.config import Settings


@pytest.fixture()
def settings(tmp_path, monkeypatch):
    """Isolated settings pointing at a temp state dir; no real secrets."""
    monkeypatch.setenv("PILLAR_STATE_DIR", str(tmp_path / "state"))
    # Never inherit a developer's hub configuration.
    for name in ("PILLAR_HUB_URL", "PILLAR_HUB_PUBKEYS", "PILLAR_HUB_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    s = Settings(
        state_dir=tmp_path / "state",
        _env_file=None,  # type: ignore[call-arg]
    )
    s.ensure_dirs()
    return s


@pytest.fixture()
def php_available(monkeypatch):
    """Force the cleaner's PHP lint gate to run, using the real ``php``.

    Skips when the machine has no PHP: the point of the fixture is to exercise
    the gate's *active* branch, and pretending with a fake binary would test
    nothing (``php -l`` on a script that is not PHP exits non-zero, which looks
    exactly like "the cleaned file is broken").
    """
    import shutil

    php = shutil.which("php")
    if php is None:
        pytest.skip("no php binary on PATH; the lint-gate branch cannot run")
    monkeypatch.setenv("PILLAR_PHP_BINARY", php)
    return php


@pytest.fixture()
def php_missing(monkeypatch):
    """Force the lint gate to be skipped, whatever this machine has installed."""
    monkeypatch.setenv("PILLAR_PHP_BINARY", "/nonexistent/php-do-not-use")
    return "/nonexistent/php-do-not-use"
