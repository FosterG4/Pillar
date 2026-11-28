"""Tests for the watch registry and its REST endpoints."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pillar.api.app import create_app
from pillar.api.watch_registry import WatchRegistry, WatchRegistryError
from pillar.config import Settings

TOKEN = "watch-test-token"


@pytest.fixture()
def registry(tmp_path: Path) -> WatchRegistry:
    return WatchRegistry(tmp_path / "watch" / "accounts.json")


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    settings = Settings(
        api_token=TOKEN,
        state_dir=tmp_path / "state",
        _env_file=None,  # type: ignore[call-arg]
    )
    app = create_app(settings)
    with TestClient(app) as c:
        yield c


def auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKEN}"}


class TestRegistry:
    def test_register_and_get(self, registry: WatchRegistry) -> None:
        account = registry.register("alice", ["/home/alice/public_html"])
        assert account.user == "alice"
        assert account.roots == ["/home/alice/public_html"]
        assert registry.get("alice") is not None

    def test_register_is_idempotent(self, registry: WatchRegistry) -> None:
        registry.register("alice", ["/home/alice/public_html"])
        registry.register("alice", ["/home/alice/public_html"])
        assert len(registry) == 1
        assert registry.get("alice").roots == ["/home/alice/public_html"]  # type: ignore[union-attr]

    def test_register_merges_new_roots(self, registry: WatchRegistry) -> None:
        """A later hook reporting only some roots must not drop the others."""
        registry.register("alice", ["/home/alice/public_html"])
        registry.register("alice", ["/home/alice/addon.example.com"])
        roots = registry.get("alice").roots  # type: ignore[union-attr]
        assert "/home/alice/public_html" in roots
        assert "/home/alice/addon.example.com" in roots

    def test_register_rejects_hostile_username(self, registry: WatchRegistry) -> None:
        for bad in ("../etc", "a/b", "", "a" * 65, "alice;rm -rf /"):
            with pytest.raises(WatchRegistryError):
                registry.register(bad, [])

    def test_register_drops_relative_roots(self, registry: WatchRegistry) -> None:
        account = registry.register("alice", ["relative/path", "/home/alice/public_html"])
        assert account.roots == ["/home/alice/public_html"]

    def test_register_caps_root_count(self, registry: WatchRegistry) -> None:
        with pytest.raises(WatchRegistryError):
            registry.register("alice", [f"/home/alice/r{i}" for i in range(100)])

    def test_unregister(self, registry: WatchRegistry) -> None:
        registry.register("alice", ["/home/alice/public_html"])
        assert registry.unregister("alice") is True
        assert registry.get("alice") is None
        assert registry.unregister("alice") is False

    def test_suspend_and_unsuspend(self, registry: WatchRegistry) -> None:
        registry.register("alice", ["/home/alice/public_html"])
        registry.set_suspended("alice", True)
        assert registry.get("alice").suspended is True  # type: ignore[union-attr]
        registry.set_suspended("alice", False)
        assert registry.get("alice").suspended is False  # type: ignore[union-attr]

    def test_suspend_unknown_account_creates_it(self, registry: WatchRegistry) -> None:
        """A suspend hook can arrive for an account the agent never saw."""
        account = registry.set_suspended("bob", True)
        assert account.user == "bob"
        assert account.suspended is True

    def test_active_roots_excludes_suspended(self, registry: WatchRegistry) -> None:
        registry.register("alice", ["/home/alice/public_html"])
        registry.register("bob", ["/home/bob/public_html"])
        registry.set_suspended("bob", True)
        assert registry.active_roots() == ["/home/alice/public_html"]

    def test_active_roots_deduplicates(self, registry: WatchRegistry) -> None:
        registry.register("alice", ["/home/shared"])
        registry.register("bob", ["/home/shared"])
        assert registry.active_roots() == ["/home/shared"]

    def test_persistence_round_trip(self, tmp_path: Path) -> None:
        path = tmp_path / "watch" / "accounts.json"
        first = WatchRegistry(path)
        first.register("alice", ["/home/alice/public_html"])
        first.set_suspended("bob", True)

        second = WatchRegistry(path)
        assert second.load() == 2
        assert second.get("alice").roots == ["/home/alice/public_html"]  # type: ignore[union-attr]
        assert second.get("bob").suspended is True  # type: ignore[union-attr]

    def test_corrupt_registry_starts_empty(self, tmp_path: Path) -> None:
        path = tmp_path / "watch" / "accounts.json"
        path.parent.mkdir(parents=True)
        path.write_text("{not json", encoding="utf-8")
        registry = WatchRegistry(path)
        assert registry.load() == 0
        assert len(registry) == 0

    def test_save_is_atomic(self, registry: WatchRegistry) -> None:
        registry.register("alice", ["/home/alice/public_html"])
        assert registry.path.is_file()
        assert not registry.path.with_suffix(".tmp").exists()

    def test_saved_file_is_valid_json(self, registry: WatchRegistry) -> None:
        registry.register("alice", ["/home/alice/public_html"])
        data = json.loads(registry.path.read_text(encoding="utf-8"))
        assert data["format_version"] == 1
        assert data["accounts"][0]["user"] == "alice"


class TestWatchEndpoints:
    def test_requires_auth(self, client: TestClient) -> None:
        assert client.get("/watch").status_code == 401
        assert client.post("/watch/register", json={"user": "a"}).status_code == 401

    def test_register_then_list(self, client: TestClient) -> None:
        resp = client.post(
            "/watch/register",
            json={"user": "alice", "roots": ["/home/alice/public_html"]},
            headers=auth(),
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["user"] == "alice"
        assert body["roots"] == ["/home/alice/public_html"]
        assert body["accounts"] == 1

        listing = client.get("/watch", headers=auth()).json()
        assert listing["count"] == 1
        assert listing["accounts"][0]["user"] == "alice"

    def test_register_rejects_bad_username(self, client: TestClient) -> None:
        resp = client.post(
            "/watch/register", json={"user": "../etc", "roots": []}, headers=auth()
        )
        assert resp.status_code == 400

    def test_unregister(self, client: TestClient) -> None:
        client.post(
            "/watch/register",
            json={"user": "alice", "roots": ["/home/alice/public_html"]},
            headers=auth(),
        )
        resp = client.post("/watch/unregister", json={"user": "alice"}, headers=auth())
        assert resp.status_code == 200
        assert resp.json()["accounts"] == 0

    def test_suspend_and_unsuspend(self, client: TestClient) -> None:
        client.post(
            "/watch/register",
            json={"user": "alice", "roots": ["/home/alice/public_html"]},
            headers=auth(),
        )
        suspended = client.post("/watch/suspend", json={"user": "alice"}, headers=auth())
        assert suspended.json()["suspended"] is True

        resumed = client.post("/watch/unsuspend", json={"user": "alice"}, headers=auth())
        assert resumed.json()["suspended"] is False

    def test_register_rejects_unknown_field(self, client: TestClient) -> None:
        resp = client.post(
            "/watch/register", json={"user": "a", "bogus": 1}, headers=auth()
        )
        assert resp.status_code == 422

    def test_empty_list(self, client: TestClient) -> None:
        body = client.get("/watch", headers=auth()).json()
        assert body["count"] == 0
        assert body["accounts"] == []


class TestCliWatchRoots:
    def test_merges_explicit_roots_and_registry(self, tmp_path: Path, monkeypatch) -> None:
        from pillar.api import watch_registry as registry_module
        from pillar.cli import _watch_roots
        from pillar.config import Settings

        explicit = tmp_path / "explicit"
        explicit.mkdir()
        registered = tmp_path / "registered"
        registered.mkdir()
        missing = tmp_path / "missing"

        class FakeRegistry:
            def __init__(self, path: Path) -> None:
                self.path = path

            def load(self) -> int:
                return 1

            def active_roots(self) -> list[str]:
                return [str(registered), str(missing)]

        monkeypatch.setattr(registry_module, "WatchRegistry", FakeRegistry)
        settings = Settings(state_dir=tmp_path / "state", _env_file=None)  # type: ignore[call-arg]

        assert _watch_roots(settings, [explicit, missing]) == [explicit, registered]

    def test_path_flag_overrides_configured_paths(self, tmp_path: Path, monkeypatch) -> None:
        from pillar.api import watch_registry as registry_module
        from pillar.cli import _watch_roots
        from pillar.config import Settings

        explicit = tmp_path / "explicit"
        explicit.mkdir()
        configured = tmp_path / "configured"
        configured.mkdir()

        class EmptyRegistry:
            def __init__(self, path: Path) -> None:
                self.path = path

            def load(self) -> int:
                return 0

            def active_roots(self) -> list[str]:
                return []

        monkeypatch.setattr(registry_module, "WatchRegistry", EmptyRegistry)
        settings = Settings(
            state_dir=tmp_path / "state",
            watch_paths=str(configured),
            _env_file=None,  # type: ignore[call-arg]
        )

        assert _watch_roots(settings, [explicit]) == [explicit]
        assert _watch_roots(settings, None) == [configured]
