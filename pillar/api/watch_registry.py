"""Watch registry: which cPanel accounts the real-time watcher should cover.

cPanel Standardized Hooks call ``/watch/register`` when an account is created and
``/watch/unregister`` when it is terminated. The registry is the durable record
of that, so the watcher can be restarted without losing coverage and a
terminated account's roots are dropped promptly.

Stored as JSON at ``<state_dir>/watch/accounts.json``. Writes are atomic
(temp file + replace) so a crash mid-write cannot corrupt the registry.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from pillar.logging_setup import get_logger

log = get_logger(__name__)

#: cPanel account names: letters, digits, dot, dash, underscore.
_USER_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")

#: Refuse to register an absurd number of roots for one account.
MAX_ROOTS = 64


class WatchRegistryError(Exception):
    """Raised when the registry file is corrupt or a request is invalid."""


@dataclass
class WatchAccount:
    """One registered cPanel account."""

    user: str
    roots: list[str] = field(default_factory=list)
    suspended: bool = False
    registered_at: int = field(default_factory=lambda: int(time.time()))


class WatchRegistry:
    """Durable set of accounts the watcher should cover."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._accounts: dict[str, WatchAccount] = {}
        self._loaded = False

    # --- persistence ---

    def load(self) -> int:
        """Load the registry from disk. Returns the number of accounts."""
        self._loaded = True
        if not self.path.is_file():
            self._accounts = {}
            return 0
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            # A corrupt registry must not stop the agent: start empty and log.
            log.error("watch registry %s is unreadable (%s); starting empty", self.path, exc)
            self._accounts = {}
            return 0

        accounts: dict[str, WatchAccount] = {}
        for entry in raw.get("accounts", []):
            if not isinstance(entry, dict):
                continue
            user = entry.get("user")
            if not isinstance(user, str) or not _USER_RE.match(user):
                continue
            roots = [r for r in entry.get("roots", []) if isinstance(r, str)]
            accounts[user] = WatchAccount(
                user=user,
                roots=roots,
                suspended=bool(entry.get("suspended", False)),
                registered_at=int(entry.get("registered_at", 0)),
            )
        self._accounts = accounts
        return len(accounts)

    def save(self) -> None:
        """Write the registry atomically."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "format_version": 1,
            "accounts": [asdict(a) for a in sorted(self._accounts.values(), key=lambda a: a.user)],
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.load()

    # --- mutations ---

    def register(self, user: str, roots: list[str]) -> WatchAccount:
        """Register or update an account. Idempotent."""
        self._ensure_loaded()
        if not _USER_RE.match(user):
            raise WatchRegistryError(f"invalid account name: {user!r}")

        cleaned: list[str] = []
        for root in roots:
            if not isinstance(root, str) or not root.startswith("/"):
                continue
            if root not in cleaned:
                cleaned.append(root)
        if len(cleaned) > MAX_ROOTS:
            raise WatchRegistryError(f"too many roots for {user} (max {MAX_ROOTS})")

        existing = self._accounts.get(user)
        if existing is not None:
            # Merge rather than replace: a hook may report only the roots it
            # discovered, and dropping a previously known root would silently
            # reduce coverage.
            merged = list(existing.roots)
            for root in cleaned:
                if root not in merged:
                    merged.append(root)
            existing.roots = merged
            existing.suspended = False
            account = existing
        else:
            account = WatchAccount(user=user, roots=cleaned)
            self._accounts[user] = account

        self.save()
        log.info("watch: registered %s (%d roots)", user, len(account.roots))
        return account

    def unregister(self, user: str) -> bool:
        """Remove an account. Returns True when it was present."""
        self._ensure_loaded()
        removed = self._accounts.pop(user, None) is not None
        if removed:
            self.save()
            log.info("watch: unregistered %s", user)
        return removed

    def set_suspended(self, user: str, suspended: bool) -> WatchAccount:
        """Mark an account suspended or active. Creates it if unknown."""
        self._ensure_loaded()
        account = self._accounts.get(user)
        if account is None:
            # A suspend hook can arrive for an account we never saw (e.g. the
            # agent was installed after the account was created). Record it so
            # the state is not lost.
            account = WatchAccount(user=user, roots=[], suspended=suspended)
            self._accounts[user] = account
        else:
            account.suspended = suspended
        self.save()
        log.info("watch: %s %s", "suspended" if suspended else "unsuspended", user)
        return account

    # --- reads ---

    def get(self, user: str) -> WatchAccount | None:
        self._ensure_loaded()
        return self._accounts.get(user)

    def accounts(self) -> list[WatchAccount]:
        self._ensure_loaded()
        return sorted(self._accounts.values(), key=lambda a: a.user)

    def active_roots(self) -> list[str]:
        """Every root of every non-suspended account, deduplicated."""
        self._ensure_loaded()
        seen: list[str] = []
        for account in self._accounts.values():
            if account.suspended:
                continue
            for root in account.roots:
                if root not in seen:
                    seen.append(root)
        return seen

    def __len__(self) -> int:
        self._ensure_loaded()
        return len(self._accounts)
