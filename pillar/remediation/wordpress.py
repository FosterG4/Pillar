"""WordPress remediation via wp-cli.

Every shell-out goes through :meth:`WordPressRemediator._run`, a single
subprocess helper that never raises on wp failures. All public methods return
structured data and log through :func:`pillar.logging_setup.get_logger`.
"""

from __future__ import annotations

import json
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any

from pillar.logging_setup import get_logger

log = get_logger(__name__)

WP_TIMEOUT_SECONDS = 120

# Suspicious-login heuristics (kept deliberately small; see find_suspicious_admins).
_SUSPICIOUS_PREFIXES = ("wp-", "admin", "support", "backup")
_SUSPICIOUS_SUBSTRINGS = ("hack", "temp")
_VOWELS = frozenset("aeiou")


def _redact_cmd(cmd: list[str]) -> str:
    """Render a wp command line for logging with secrets masked."""
    return " ".join(
        "--user_pass=<redacted>" if arg.startswith("--user_pass=") else arg for arg in cmd
    )


def _suspicious_reasons(login: str) -> list[str]:
    """Return the suspicious-login heuristics matched by ``login`` (possibly empty)."""
    lowered = login.lower()
    reasons: list[str] = []
    if 8 <= len(lowered) <= 12 and lowered.isalnum() and not any(c in _VOWELS for c in lowered):
        reasons.append("no-vowel alphanumeric login of 8-12 characters")
    for prefix in _SUSPICIOUS_PREFIXES:
        if lowered.startswith(prefix):
            reasons.append(f"login starts with '{prefix}'")
            break
    for needle in _SUSPICIOUS_SUBSTRINGS:
        if needle in lowered:
            reasons.append(f"login contains '{needle}'")
    return reasons


def _has_pending_update(item: dict[str, Any]) -> bool:
    update = item.get("update")
    return update is not None and str(update) not in ("none", "")


class WordPressRemediator:
    """Remediate a WordPress install through wp-cli.

    Args:
        wp_cli: wp-cli binary to invoke.
        dry_run: when True, mutating operations only log the commands they
            would run and never invoke wp-cli.
    """

    def __init__(self, wp_cli: str = "wp", dry_run: bool = True) -> None:
        self.wp_cli = wp_cli
        self.dry_run = dry_run

    # --- plumbing ---------------------------------------------------------

    def is_available(self) -> bool:
        """Return True when the configured wp-cli binary is found on PATH."""
        return shutil.which(self.wp_cli) is not None

    def _run(self, args: list[str], cwd: Path) -> tuple[int, str, str]:
        """Run ``wp <args>`` inside ``cwd``; return ``(code, stdout, stderr)``.

        Never raises on wp failures: timeouts and launch errors surface as
        nonzero exit codes. Every other method funnels through this helper.
        """
        cmd = [self.wp_cli, *args]
        log.debug("running %s in %s", _redact_cmd(cmd), cwd)
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd),
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=WP_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            log.warning("wp command timed out after %ss in %s", WP_TIMEOUT_SECONDS, cwd)
            return 124, "", f"timed out after {WP_TIMEOUT_SECONDS}s"
        except OSError as exc:
            log.warning("could not launch wp command in %s: %s", cwd, exc)
            return 127, "", str(exc)
        return proc.returncode, proc.stdout, proc.stderr

    # --- checks -----------------------------------------------------------

    def core_verify(self, path: Path) -> dict[str, Any]:
        """Check core file integrity with ``wp core verify-checks --json``.

        Returns ``{"integrity": bool, "modified_files": list[str]}`` for a
        completed check, or ``{"integrity": None, "error": str}`` when wp-cli
        is unavailable. ``modified_files`` lists every path wp reports under
        its checksum-failure ``files`` mapping; when nothing could be parsed,
        an ``error`` message is included instead.
        """
        if not self.is_available():
            log.warning("wp-cli not available; skipping core integrity check for %s", path)
            return {"integrity": None, "error": "wp-cli not available"}
        code, out, err = self._run(["core", "verify-checks", "--json"], path)
        if code == 0:
            return {"integrity": True, "modified_files": []}
        payload: Any = {}
        if out.strip():
            try:
                payload = json.loads(out)
            except json.JSONDecodeError:
                payload = {}
        files = payload.get("files") if isinstance(payload, dict) else None
        modified = sorted(str(name) for name in files) if isinstance(files, dict) else []
        result: dict[str, Any] = {"integrity": False, "modified_files": modified}
        if not modified:
            result["error"] = (
                err or out or f"wp core verify-checks exited with code {code}"
            ).strip()
        return result

    def list_vulnerable_plugins(self, path: Path) -> list[dict[str, Any]]:
        """Return installed plugins with a pending update (potentially vulnerable)."""
        return self._list_outdated(path, "plugin")

    def list_vulnerable_themes(self, path: Path) -> list[dict[str, Any]]:
        """Return installed themes with a pending update (potentially vulnerable)."""
        return self._list_outdated(path, "theme")

    def _list_outdated(self, path: Path, kind: str) -> list[dict[str, Any]]:
        if not self.is_available():
            log.warning("wp-cli not available; cannot list %s updates for %s", kind, path)
            return []
        code, out, err = self._run(
            [kind, "list", "--format=json", "--fields=name,version,update_version,update"], path
        )
        if code != 0:
            log.warning("wp %s list failed for %s (exit %s): %s", kind, path, code, err.strip())
            return []
        try:
            items: Any = json.loads(out)
        except json.JSONDecodeError:
            log.warning("wp %s list returned non-JSON output for %s", kind, path)
            return []
        if not isinstance(items, list):
            log.warning("wp %s list returned unexpected JSON for %s", kind, path)
            return []
        return [item for item in items if isinstance(item, dict) and _has_pending_update(item)]

    def find_suspicious_admins(self, path: Path) -> list[dict[str, Any]]:
        """List administrator accounts whose login looks bot-created.

        Heuristics, applied case-insensitively to ``user_login`` and kept
        deliberately small:

        * login is 8-12 characters, strictly alphanumeric, and contains no
          vowels (e.g. ``xk9m2pqr``);
        * login starts with one of the prefixes ``wp-``, ``admin``,
          ``support`` or ``backup``;
        * login contains ``hack`` or ``temp``.

        Each returned item is the wp user record plus a ``reasons`` list.
        """
        if not self.is_available():
            log.warning("wp-cli not available; cannot list administrators for %s", path)
            return []
        code, out, err = self._run(
            [
                "user",
                "list",
                "--role=administrator",
                "--format=json",
                "--fields=ID,user_login,user_email",
            ],
            path,
        )
        if code != 0:
            log.warning("wp user list failed for %s (exit %s): %s", path, code, err.strip())
            return []
        try:
            users: Any = json.loads(out)
        except json.JSONDecodeError:
            log.warning("wp user list returned non-JSON output for %s", path)
            return []
        if not isinstance(users, list):
            log.warning("wp user list returned unexpected JSON for %s", path)
            return []
        suspicious: list[dict[str, Any]] = []
        for user in users:
            if not isinstance(user, dict):
                continue
            reasons = _suspicious_reasons(str(user.get("user_login", "")))
            if reasons:
                flagged = dict(user)
                flagged["reasons"] = reasons
                suspicious.append(flagged)
        return suspicious

    # --- mutations --------------------------------------------------------

    def update_core_plugins_themes(self, path: Path) -> dict[str, bool]:
        """Update WordPress core, then all plugins and all themes.

        Returns a per-component success map keyed ``core``, ``plugins`` and
        ``themes``. In dry-run mode the planned commands are logged and
        reported as True without executing anything.
        """
        planned: dict[str, list[str]] = {
            "core": ["core", "update"],
            "plugins": ["plugin", "update", "--all"],
            "themes": ["theme", "update", "--all"],
        }
        if self.dry_run:
            for _name, args in planned.items():
                log.info("DRY-RUN: would run 'wp %s' in %s", " ".join(args), path)
            return dict.fromkeys(planned, True)
        if not self.is_available():
            log.warning("wp-cli not available; cannot run updates for %s", path)
            return dict.fromkeys(planned, False)
        results: dict[str, bool] = {}
        for name, args in planned.items():
            code, _out, err = self._run(args, path)
            results[name] = code == 0
            if code == 0:
                log.info("wp %s completed for %s", " ".join(args), path)
            else:
                log.warning(
                    "wp %s failed for %s (exit %s): %s", " ".join(args), path, code, err.strip()
                )
        return results

    def delete_user(self, path: Path, user_id: int) -> bool:
        """Delete a WordPress user by ID via ``wp user delete <id> --yes``.

        Refuses user ID 1 (the original admin) unconditionally. In dry-run
        mode the deletion is only logged. Returns True on success or for a
        planned dry-run deletion, False otherwise.
        """
        if user_id == 1:
            log.warning("refusing to delete user ID 1 (primary admin) in %s", path)
            return False
        if self.dry_run:
            log.info("DRY-RUN: would delete user %s in %s", user_id, path)
            return True
        if not self.is_available():
            log.warning("wp-cli not available; cannot delete user %s in %s", user_id, path)
            return False
        code, _out, err = self._run(["user", "delete", str(user_id), "--yes"], path)
        if code != 0:
            log.warning(
                "wp user delete %s failed in %s (exit %s): %s", user_id, path, code, err.strip()
            )
            return False
        log.info("deleted user %s in %s", user_id, path)
        return True

    def reset_user_password(self, path: Path, user_id: int) -> bool:
        """Reset a user's password to a fresh random value.

        The generated password is handed to wp-cli but never logged. In
        dry-run mode only the intent is logged. Returns True on success or
        for a planned dry-run reset, False otherwise.
        """
        if self.dry_run:
            log.info("DRY-RUN: would reset password for user %s in %s", user_id, path)
            return True
        if not self.is_available():
            log.warning(
                "wp-cli not available; cannot reset password for user %s in %s", user_id, path
            )
            return False
        new_password = secrets.token_urlsafe(18)
        code, _out, err = self._run(
            ["user", "update", str(user_id), f"--user_pass={new_password}"], path
        )
        if code != 0:
            log.warning(
                "wp user update %s failed in %s (exit %s): %s", user_id, path, code, err.strip()
            )
            return False
        log.info("reset password for user %s in %s", user_id, path)
        return True
