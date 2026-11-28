"""Configuration and secrets handling.

Secrets are loaded from the environment or a .env file and are redacted from any
string rendering of the config object.

Threat intel has exactly **one** source: a Pillar Hub. There is no standalone
mode and no per-server feed credential — a cPanel server holds only the hub's
pinned public key and, optionally, a bearer token. See ``docs/ECOSYSTEM.md``.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

Mode = Literal["detect-only", "active"]


class HubConfigError(RuntimeError):
    """The hub is not configured well enough to sync.

    Raised where intel is actually needed (``pillar intel sync``, building the
    scheduler), never from ``Settings`` itself: scanning, the WAF, the API and
    the cPanel hooks must all keep working on a server whose hub settings are
    missing or wrong. Detection never depends on intel being available -- a
    stale snapshot is still useful, and no snapshot at all still lets Pillar
    flag webshells from heuristics and YARA.
    """


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PILLAR_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Paths ---
    state_dir: Path = Path.home() / ".pillar"
    quarantine_dir: Path | None = None
    db_path: Path | None = None
    #: Where the injection cleaner keeps a pre-clean copy of every file it
    #: edits. Empty means ``<state_dir>/backups``.
    backup_dir: Path | None = None

    # --- Real-time watcher ---
    #: ``os.pathsep``-separated roots for ``pillar watch``. Empty means the
    #: watch registry (registered cPanel accounts) and then ``/home``.
    watch_paths: str = ""
    watch_debounce_seconds: float = Field(default=2.0, ge=0.1, le=60.0)

    # --- YARA ---
    yara_rules_dir: Path | None = None

    # --- Machine learning (Phase 7) ---
    ml_enabled: bool = True
    ml_model_path: Path | None = None
    ml_baseline_dir: Path | None = None
    ml_supervised_block: float = Field(default=0.90, ge=0.0, le=1.0)
    ml_supervised_log: float = Field(default=0.60, ge=0.0, le=1.0)
    ml_baseline_block: float = Field(default=0.95, ge=0.0, le=1.0)
    ml_baseline_log: float = Field(default=0.75, ge=0.0, le=1.0)
    ml_require_agreement: bool = False
    #: Learn per-site baselines from live traffic. Only allowed requests are
    #: sampled, so the baseline never learns from an attack.
    ml_learn_enabled: bool = False
    ml_learn_sample_rate: float = Field(default=0.1, ge=0.0, le=1.0)
    ml_learn_flush_seconds: int = Field(default=60, ge=5, le=3600)
    #: Remember exact parameter values in per-site baselines (so repeats score
    #: 0). Disable to keep raw request values off disk; repeats then fall back
    #: to statistical scoring.
    ml_baseline_exact_cache: bool = True

    # --- Scanner ---
    max_file_size_mb: int = Field(default=20, ge=1)
    heuristics_enabled: bool = True

    # --- Policy ---
    mode: Mode = "detect-only"

    # --- REST API ---
    api_token: SecretStr = SecretStr("")
    api_host: str = "127.0.0.1"
    api_port: int = 8410

    # --- Pillar Hub (the only threat-intel source) ---
    #: Base URL of the hub's published web root. Required to sync.
    hub_url: str = ""
    #: Comma-separated base64 Ed25519 public keys. More than one is the key
    #: rotation path: a snapshot signed by any pinned key is accepted.
    #: Required to sync — without it nothing can be verified, so nothing is
    #: installed.
    hub_pubkeys: SecretStr = SecretStr("")
    hub_channel: str = "stable"
    hub_token: SecretStr = SecretStr("")
    hub_interval_minutes: int = Field(default=15, ge=5)
    #: Past this age the health endpoint and the WHM page warn that intel is
    #: stale. It never blocks scanning: an unreachable hub must not stop a site
    #: from being protected by the last good snapshot.
    hub_max_stale_hours: int = Field(default=72, ge=1)

    def require_hub(self) -> tuple[str, str]:
        """Return ``(url, pubkeys)`` or raise :class:`HubConfigError`.

        Called only where intel is actually needed. Deliberately **not** a
        validator: ``pillar scan``, ``pillar watch``, the API and the hooks all
        build ``Settings`` and must keep running on a server with no hub yet
        configured. Fail-open for detection, fail-closed for syncing unverified
        data — a hub client with no pinned key would have nothing to verify
        against, so it must refuse rather than trust the network.
        """
        url = self.hub_url.strip()
        if not url:
            raise HubConfigError(
                "PILLAR_HUB_URL is required: Pillar has no standalone feed mode, "
                "so threat intel can only come from a Pillar Hub"
            )
        pubkeys = self.hub_pubkeys.get_secret_value().strip()
        if not pubkeys:
            raise HubConfigError(
                "PILLAR_HUB_PUBKEYS is required; refusing to sync unverified data. "
                "Pin the hub's base64 Ed25519 public key (comma-separate several "
                "during a key rotation)"
            )
        return url, pubkeys

    @property
    def hub_configured(self) -> bool:
        """Whether a sync could be attempted at all.

        Used for reporting (``/status``, the WHM page, ``pillar intel status``)
        so an operator sees "not configured" instead of a silent no-op. This
        never gates scanning.
        """
        return bool(self.hub_url.strip()) and bool(self.hub_pubkeys.get_secret_value().strip())

    @property
    def resolved_quarantine_dir(self) -> Path:
        return self.quarantine_dir or (self.state_dir / "quarantine")

    @property
    def resolved_db_path(self) -> Path:
        return self.db_path or (self.state_dir / "pillar.db")

    @property
    def resolved_backup_dir(self) -> Path:
        """Where the cleaner keeps the pre-clean copy of an edited file."""
        return self.backup_dir or (self.state_dir / "backups")

    @property
    def resolved_watch_paths(self) -> list[Path]:
        raw = self.watch_paths.strip()
        if not raw:
            return []
        return [Path(part) for part in raw.split(os.pathsep) if part.strip()]

    @property
    def resolved_yara_rules_dir(self) -> Path:
        return self.yara_rules_dir or (self.state_dir / "yara-rules")

    @property
    def resolved_feeds_dir(self) -> Path:
        return self.state_dir / "feeds"

    @property
    def resolved_ml_model_path(self) -> Path:
        return self.ml_model_path or (self.state_dir / "ml" / "supervised.json")

    @property
    def resolved_ml_baseline_dir(self) -> Path:
        return self.ml_baseline_dir or (self.state_dir / "ml" / "baselines")

    def ensure_dirs(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.resolved_quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.resolved_backup_dir.mkdir(parents=True, exist_ok=True)


#: Where the installer puts the system configuration on a real server.
SYSTEM_ENV_FILE = Path("/etc/pillar/pillar.env")


def load_settings() -> Settings:
    """Load settings, preferring the server's configuration file.

    Resolution order, highest priority first:

    1. ``PILLAR_ENV_FILE`` -- an explicit file (tests, alternate installs).
    2. ``/etc/pillar/pillar.env`` when it exists -- this is what the systemd
       units point at, and what the installer writes.

    3. defaults (``~/.pillar``), which is right for a development checkout.

    Step 2 matters because the CLI is run *by hand* on a server: a root shell
    has ``HOME=/root``, so without it ``pillar scan`` would write findings,
    quarantine records and the vault into ``/root/.pillar`` while the services
    use ``/var/lib/pillar``. The operator quarantines a file, the WHM page
    shows an empty vault, and the file is in neither place they would look.
    That happened on the test server before this was added.
    """
    env_file = os.environ.get("PILLAR_ENV_FILE")
    if env_file and Path(env_file).is_file():
        return Settings(_env_file=env_file)  # type: ignore[call-arg]
    if SYSTEM_ENV_FILE.is_file():
        return Settings(_env_file=str(SYSTEM_ENV_FILE))  # type: ignore[call-arg]
    return Settings()


def redact(value: str, keep: int = 4) -> str:
    """Redact a secret for safe display/logging."""
    if not value:
        return "<unset>"
    if len(value) <= keep:
        return "<redacted>"
    return f"{value[:keep]}…<redacted>"
