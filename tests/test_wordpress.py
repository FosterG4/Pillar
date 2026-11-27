"""Tests for pillar.remediation.wordpress (all wp-cli shell-outs mocked)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pillar.remediation.wordpress import WordPressRemediator

SITE = Path("/srv/example")


def _make(remediator: WordPressRemediator, outputs: dict[tuple[str, ...], tuple[int, str, str]]):
    """Patch _run to return canned outputs keyed by the wp subcommand args.

    Also forces is_available() True so tests are independent of whether a real
    wp binary exists on the host.
    """
    remediator.is_available = lambda: True  # type: ignore[method-assign]

    def fake_run(args: list[str], cwd: Path) -> tuple[int, str, str]:
        # Normalize the random --user_pass value so keys stay deterministic.
        key = tuple("--user_pass=<random>" if a.startswith("--user_pass=") else a for a in args)
        assert key in outputs, f"unexpected wp invocation: {args}"
        return outputs[key]

    remediator._run = fake_run  # type: ignore[method-assign]
    return remediator


def _plugin_list(plugins: list[dict[str, Any]]) -> str:
    return json.dumps(plugins)


class TestListVulnerablePlugins:
    def test_flags_outdated_skips_current(self):
        rem = _make(
            WordPressRemediator(),
            {
                ("plugin", "list", "--format=json", "--fields=name,version,update_version,update"): (
                    0,
                    _plugin_list(
                        [
                            {
                                "name": "contact-form-7",
                                "version": "5.8",
                                "update_version": "5.9.3",
                                "update": "available",
                            },
                            {
                                "name": "akismet",
                                "version": "5.3",
                                "update_version": None,
                                "update": "none",
                            },
                        ]
                    ),
                    "",
                ),
            },
        )
        vulnerable = rem.list_vulnerable_plugins(SITE)
        assert len(vulnerable) == 1
        assert vulnerable[0]["name"] == "contact-form-7"
        assert vulnerable[0]["update_version"] == "5.9.3"

    def test_wp_missing_returns_empty(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(WordPressRemediator, "is_available", lambda self: False)
        rem = WordPressRemediator()
        assert rem.list_vulnerable_plugins(SITE) == []
        assert rem.list_vulnerable_themes(SITE) == []


class TestListVulnerableThemes:
    def test_flags_outdated_theme(self):
        rem = _make(
            WordPressRemediator(),
            {
                ("theme", "list", "--format=json", "--fields=name,version,update_version,update"): (
                    0,
                    _plugin_list(
                        [
                            {
                                "name": "twentytwentyfour",
                                "version": "1.0",
                                "update_version": "1.1",
                                "update": "available",
                            },
                            {
                                "name": "hello-elementor",
                                "version": "2.9",
                                "update_version": "",
                                "update": "",
                            },
                        ]
                    ),
                    "",
                ),
            },
        )
        vulnerable = rem.list_vulnerable_themes(SITE)
        assert [item["name"] for item in vulnerable] == ["twentytwentyfour"]


class TestFindSuspiciousAdmins:
    def _users(self, logins: list[str]) -> str:
        return json.dumps(
            [
                {"ID": str(i + 1), "user_login": login, "user_email": f"{login}@example.com"}
                for i, login in enumerate(logins)
            ]
        )

    def test_flags_bot_like_login(self):
        rem = _make(
            WordPressRemediator(),
            {
                (
                    "user",
                    "list",
                    "--role=administrator",
                    "--format=json",
                    "--fields=ID,user_login,user_email",
                ): (0, self._users(["xk9m2pqr", "john.smith"]), ""),
            },
        )
        flagged = rem.find_suspicious_admins(SITE)
        assert [user["user_login"] for user in flagged] == ["xk9m2pqr"]
        assert flagged[0]["reasons"]

    def test_wp_missing_returns_empty(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(WordPressRemediator, "is_available", lambda self: False)
        assert WordPressRemediator().find_suspicious_admins(SITE) == []


class TestDeleteUser:
    def test_refuses_user_id_1(self):
        rem = WordPressRemediator(dry_run=False)

        def fail_run(args: list[str], cwd: Path) -> tuple[int, str, str]:
            raise AssertionError("wp must not be invoked for user ID 1")

        rem._run = fail_run  # type: ignore[method-assign]
        assert rem.delete_user(SITE, 1) is False

    def test_dry_run_makes_no_subprocess_calls(self):
        rem = WordPressRemediator(dry_run=True)

        def fail_run(args: list[str], cwd: Path) -> tuple[int, str, str]:
            raise AssertionError("dry-run must not invoke wp")

        rem._run = fail_run  # type: ignore[method-assign]
        assert rem.delete_user(SITE, 5) is True

    def test_real_run_success(self):
        rem = _make(
            WordPressRemediator(dry_run=False),
            {("user", "delete", "7", "--yes"): (0, "Success: Deleted user 7.", "")},
        )
        assert rem.delete_user(SITE, 7) is True

    def test_real_run_failure(self):
        rem = _make(
            WordPressRemediator(dry_run=False),
            {("user", "delete", "7", "--yes"): (1, "", "Error: invalid user.")},
        )
        assert rem.delete_user(SITE, 7) is False


class TestResetUserPassword:
    def test_dry_run_makes_no_subprocess_calls(self):
        rem = WordPressRemediator(dry_run=True)

        def fail_run(args: list[str], cwd: Path) -> tuple[int, str, str]:
            raise AssertionError("dry-run must not invoke wp")

        rem._run = fail_run  # type: ignore[method-assign]
        assert rem.reset_user_password(SITE, 3) is True

    def test_real_run_success(self):
        captured: dict[str, list[str]] = {}

        def fake_run(args: list[str], cwd: Path) -> tuple[int, str, str]:
            captured["args"] = args
            return 0, "Success: Updated user 3.", ""

        rem = WordPressRemediator(dry_run=False)
        rem.is_available = lambda: True  # type: ignore[method-assign]
        rem._run = fake_run  # type: ignore[method-assign]
        assert rem.reset_user_password(SITE, 3) is True
        assert captured["args"][:3] == ["user", "update", "3"]
        assert any(arg.startswith("--user_pass=") for arg in captured["args"])

    def test_real_run_failure(self):
        rem = _make(
            WordPressRemediator(dry_run=False),
            {("user", "update", "3", "--user_pass=<random>"): (1, "", "Error: invalid user.")},
        )
        assert rem.reset_user_password(SITE, 3) is False


class TestUpdateCorePluginsThemes:
    def test_dry_run_makes_no_subprocess_calls(self):
        rem = WordPressRemediator(dry_run=True)

        def fail_run(args: list[str], cwd: Path) -> tuple[int, str, str]:
            raise AssertionError("dry-run must not invoke wp")

        rem._run = fail_run  # type: ignore[method-assign]
        results = rem.update_core_plugins_themes(SITE)
        assert results == {"core": True, "plugins": True, "themes": True}

    def test_real_run_per_command_map(self):
        rem = _make(
            WordPressRemediator(dry_run=False),
            {
                ("core", "update"): (0, "Success: WordPress updated.", ""),
                ("plugin", "update", "--all"): (0, "Success: Plugin updated.", ""),
                ("theme", "update", "--all"): (1, "", "Error: no themes updated."),
            },
        )
        results = rem.update_core_plugins_themes(SITE)
        assert results == {"core": True, "plugins": True, "themes": False}

    def test_wp_missing_all_false(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(WordPressRemediator, "is_available", lambda self: False)
        results = WordPressRemediator(dry_run=False).update_core_plugins_themes(SITE)
        assert results == {"core": False, "plugins": False, "themes": False}


class TestCoreVerify:
    def test_integrity_ok(self):
        rem = _make(
            WordPressRemediator(),
            {("core", "verify-checks", "--json"): (0, '{"success": true}', "")},
        )
        assert rem.core_verify(SITE) == {"integrity": True, "modified_files": []}

    def test_integrity_failure_with_files(self):
        rem = _make(
            WordPressRemediator(),
            {
                ("core", "verify-checks", "--json"): (
                    1,
                    json.dumps({"files": {"wp-includes/evil.php": "modified"}}),
                    "",
                )
            },
        )
        result = rem.core_verify(SITE)
        assert result["integrity"] is False
        assert result["modified_files"] == ["wp-includes/evil.php"]

    def test_integrity_failure_unparseable(self):
        rem = _make(
            WordPressRemediator(),
            {("core", "verify-checks", "--json"): (1, "", "Error: not a WordPress install.")},
        )
        result = rem.core_verify(SITE)
        assert result["integrity"] is False
        assert result["modified_files"] == []
        assert "not a WordPress install" in result["error"]

    def test_wp_missing_returns_none_integrity(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(WordPressRemediator, "is_available", lambda self: False)
        result = WordPressRemediator().core_verify(SITE)
        assert result == {"integrity": None, "error": "wp-cli not available"}
