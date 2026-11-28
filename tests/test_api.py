"""Tests for the Pillar REST API (offline, no network)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pillar.api.app import create_app
from pillar.api.deps import PathNotAllowed, resolve_scan_path
from pillar.config import Settings

TOKEN = "test-token-0123456789"


@pytest.fixture()
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Isolated settings with a token and a scan root inside tmp_path."""
    root = tmp_path / "webroot"
    root.mkdir()
    monkeypatch.setenv("PILLAR_API_SCAN_ROOTS", str(root))
    return Settings(
        api_token=TOKEN,
        state_dir=tmp_path / "state",
        _env_file=None,  # type: ignore[call-arg]
    )


@pytest.fixture()
def client(settings: Settings) -> TestClient:
    app = create_app(settings)
    with TestClient(app) as c:
        yield c


def auth(token: str = TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def seed_intel_hash(settings: Settings, value: str, source: str = "malwarebazaar") -> None:
    """Write one sha256 indicator into the agent's intel database.

    A fresh connection is opened in the test thread: the app's own
    ``IntelCache`` connection is bound to the event-loop thread.
    """
    from pillar.intel.cache import Indicator, IntelCache

    cache = IntelCache(settings.resolved_db_path)
    try:
        cache.upsert_many([Indicator(value=value.lower(), itype="sha256", source=source)])
    finally:
        cache.close()


class TestHealth:
    def test_health_needs_no_auth(self, client: TestClient) -> None:
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert "components" in body
        assert body["uptime_seconds"] >= 0

    def test_docs_available(self, client: TestClient) -> None:
        assert client.get("/docs").status_code == 200

    def test_api_v1_prefix_is_stripped(self, client: TestClient) -> None:
        assert client.get("/api/v1/health").status_code == 200

    def test_api_v1_prefix_with_auth(self, client: TestClient) -> None:
        resp = client.get("/api/v1/status", headers=auth())
        assert resp.status_code == 200


class TestAuth:
    @pytest.mark.parametrize(
        "path",
        ["/status", "/findings", "/quarantine", "/intel", "/waf/events", "/ml/status"],
    )
    def test_get_endpoints_require_token(self, client: TestClient, path: str) -> None:
        assert client.get(path).status_code == 401

    def test_wrong_token_rejected(self, client: TestClient) -> None:
        resp = client.get("/status", headers=auth("wrong"))
        assert resp.status_code == 401
        assert resp.headers.get("www-authenticate") == "Bearer"

    def test_correct_token_accepted(self, client: TestClient) -> None:
        assert client.get("/status", headers=auth()).status_code == 200

    def test_post_endpoints_require_token(self, client: TestClient) -> None:
        assert client.post("/scan", json={"path": "/tmp"}).status_code == 401
        assert client.post("/waf/inspect", json={"params": {}}).status_code == 401
        assert client.post("/waf/observe", json={"params": {}, "site": "x"}).status_code == 401

    def test_app_refuses_to_start_without_token(self, tmp_path: Path) -> None:
        app = create_app(
            Settings(api_token="", state_dir=tmp_path / "s", _env_file=None)  # type: ignore[call-arg]
        )
        with pytest.raises(RuntimeError, match="PILLAR_API_TOKEN"):
            with TestClient(app):
                pass


class TestPathSafety:
    def test_resolve_accepts_path_inside_root(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        target = root / "a" / "b.php"
        target.parent.mkdir()
        target.write_text("x")
        assert resolve_scan_path(str(target), (root,)) == target.resolve()

    def test_resolve_rejects_outside_root(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        outside = tmp_path / "secret.txt"
        outside.write_text("x")
        with pytest.raises(PathNotAllowed):
            resolve_scan_path(str(outside), (root,))

    def test_resolve_rejects_traversal(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        with pytest.raises(PathNotAllowed):
            resolve_scan_path(str(root / ".." / "etc" / "passwd"), (root,))

    def test_resolve_rejects_relative(self, tmp_path: Path) -> None:
        with pytest.raises(PathNotAllowed):
            resolve_scan_path("relative/path", (tmp_path,))

    def test_resolve_rejects_nul_byte(self, tmp_path: Path) -> None:
        with pytest.raises(PathNotAllowed):
            resolve_scan_path("/tmp/a\x00b", (tmp_path,))

    def test_resolve_rejects_empty_allowlist(self, tmp_path: Path) -> None:
        with pytest.raises(PathNotAllowed):
            resolve_scan_path(str(tmp_path), ())

    @pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privileges on Windows")
    def test_resolve_rejects_escaping_symlink(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        outside = tmp_path / "outside.txt"
        outside.write_text("secret")
        link = root / "link.txt"
        link.symlink_to(outside)
        with pytest.raises(PathNotAllowed):
            resolve_scan_path(str(link), (root,))

    def test_scan_endpoint_rejects_outside_path(self, client: TestClient, tmp_path: Path) -> None:
        outside = tmp_path / "nope.txt"
        outside.write_text("x")
        resp = client.post("/scan", json={"path": str(outside)}, headers=auth())
        assert resp.status_code == 403


class TestScan:
    def test_scan_clean_file(self, client: TestClient, settings: Settings) -> None:
        root = Path(os.environ["PILLAR_API_SCAN_ROOTS"])
        target = root / "index.php"
        target.write_text("<?php echo 'hello'; ?>")
        resp = client.post("/scan", json={"path": str(target)}, headers=auth())
        assert resp.status_code == 200
        body = resp.json()
        assert body["scanned"] == 1
        assert body["counts"]["clean"] == 1

    def test_scan_missing_path_404(self, client: TestClient) -> None:
        root = Path(os.environ["PILLAR_API_SCAN_ROOTS"])
        resp = client.post("/scan", json={"path": str(root / "ghost")}, headers=auth())
        assert resp.status_code == 404

    def test_scan_rejects_unknown_field(self, client: TestClient) -> None:
        resp = client.post("/scan", json={"path": "/tmp", "bogus": 1}, headers=auth())
        assert resp.status_code == 422


class TestFindingsAndQuarantine:
    def test_findings_empty(self, client: TestClient) -> None:
        resp = client.get("/findings", headers=auth())
        assert resp.status_code == 200
        assert resp.json()["count"] == 0

    def test_findings_respects_limit(self, client: TestClient, settings: Settings) -> None:
        from pillar.findings_db import FindingsDB

        db = FindingsDB(settings.resolved_db_path)
        for i in range(5):
            db.save_finding(f"/home/u/f{i}.php", "malicious", ["test"], "a" * 64)
        db.close()

        resp = client.get("/findings?limit=2", headers=auth())
        assert resp.json()["count"] == 2

    def test_findings_filter_by_verdict(self, client: TestClient, settings: Settings) -> None:
        from pillar.findings_db import FindingsDB

        db = FindingsDB(settings.resolved_db_path)
        db.save_finding("/home/u/a.php", "malicious", ["x"], None)
        db.save_finding("/home/u/b.php", "suspicious", ["y"], None)
        db.close()

        resp = client.get("/findings?verdict=malicious", headers=auth())
        body = resp.json()
        assert body["count"] == 1
        assert body["findings"][0]["verdict"] == "malicious"

    def test_quarantine_empty(self, client: TestClient) -> None:
        resp = client.get("/quarantine", headers=auth())
        assert resp.status_code == 200
        assert resp.json()["count"] == 0

    def test_restore_unknown_id_404(self, client: TestClient) -> None:
        resp = client.post("/quarantine/deadbeef/restore", headers=auth())
        assert resp.status_code == 404


class TestWafInspect:
    def test_sqli_blocks(self, client: TestClient) -> None:
        resp = client.post(
            "/waf/inspect",
            json={"params": {"q": "1' UNION SELECT username, password FROM users-- -"}},
            headers=auth(),
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["action"] == "block"
        assert body["blocked"] is True
        assert body["score"] > 0.5
        assert body["signals"]
        assert body["degraded"] is False

    def test_benign_allows(self, client: TestClient) -> None:
        resp = client.post(
            "/waf/inspect",
            json={"params": {"q": "customer@example.com"}},
            headers=auth(),
        )
        body = resp.json()
        assert body["action"] == "allow"
        assert body["blocked"] is False

    def test_xss_blocks(self, client: TestClient) -> None:
        resp = client.post(
            "/waf/inspect",
            json={"params": {"q": "<script>document.cookie</script>"}},
            headers=auth(),
        )
        assert resp.json()["action"] == "block"

    def test_empty_params_allows(self, client: TestClient) -> None:
        resp = client.post("/waf/inspect", json={"params": {}}, headers=auth())
        assert resp.status_code == 200
        assert resp.json()["action"] == "allow"

    def test_response_shape_is_stable(self, client: TestClient) -> None:
        body = client.post(
            "/waf/inspect", json={"params": {"q": "hello"}}, headers=auth()
        ).json()
        assert set(body) == {"action", "score", "blocked", "signals", "explain", "degraded"}

    def test_degraded_when_detector_missing(self, settings: Settings) -> None:
        app = create_app(settings)
        with TestClient(app) as c:
            c.app.state.pillar.detector = None  # type: ignore[union-attr]
            resp = c.post(
                "/waf/inspect",
                json={"params": {"q": "1' UNION SELECT password FROM users--"}},
                headers=auth(),
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["action"] == "allow"
            assert body["degraded"] is True

    def test_rejects_unknown_field(self, client: TestClient) -> None:
        resp = client.post(
            "/waf/inspect", json={"params": {}, "nope": 1}, headers=auth()
        )
        assert resp.status_code == 422


class TestWafObserve:
    def test_observe_then_status_lists_site(self, client: TestClient) -> None:
        resp = client.post(
            "/waf/observe",
            json={"params": {"q": "blue shoes"}, "site": "shop.example.com"},
            headers=auth(),
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["site"] == "shop.example.com"
        assert body["observed"] == 1

        status = client.get("/ml/status", headers=auth()).json()
        assert "shop.example.com" in status["baselines"]["sites"]

    def test_observe_requires_site(self, client: TestClient) -> None:
        resp = client.post("/waf/observe", json={"params": {}}, headers=auth())
        assert resp.status_code == 422


class TestWafUploadCheck:
    """The PHP sensor posts uploaded tmp-file hashes here with a 500 ms budget."""

    known = "0123456789abcdef" * 4  # 64 hex chars

    def test_requires_token(self, client: TestClient) -> None:
        resp = client.post("/waf/upload-check", json={"hashes": [self.known]})
        assert resp.status_code == 401
        assert resp.headers.get("www-authenticate") == "Bearer"

    def test_known_hash_is_malicious(self, client: TestClient, settings: Settings) -> None:
        seed_intel_hash(settings, self.known, "malwarebazaar")
        resp = client.post(
            "/waf/upload-check", json={"hashes": [self.known.upper()]}, headers=auth()
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["count"] == 1
        assert body["degraded"] is False
        verdict = body["verdicts"][0]
        assert verdict["hash"] == self.known  # lowercased
        assert verdict["verdict"] == "malicious"
        assert verdict["source"] == "malwarebazaar"

    def test_unknown_hash(self, client: TestClient) -> None:
        resp = client.post("/waf/upload-check", json={"hashes": ["f" * 64]}, headers=auth())
        assert resp.status_code == 200
        body = resp.json()
        assert body["count"] == 1
        assert body["degraded"] is False
        assert body["verdicts"][0]["verdict"] == "unknown"
        assert body["verdicts"][0]["source"] is None

    def test_verdicts_keep_input_order(self, client: TestClient, settings: Settings) -> None:
        seed_intel_hash(settings, self.known)
        hashes = ["f" * 64, self.known, "0" * 64]
        body = client.post(
            "/waf/upload-check", json={"hashes": hashes}, headers=auth()
        ).json()
        assert body["count"] == 3
        assert [v["hash"] for v in body["verdicts"]] == hashes
        assert [v["verdict"] for v in body["verdicts"]] == ["unknown", "malicious", "unknown"]

    @pytest.mark.parametrize("bad", ["a" * 63, "a" * 65, "g" * 64, "", "not-a-hash"])
    def test_malformed_hash_is_422(self, client: TestClient, bad: str) -> None:
        resp = client.post("/waf/upload-check", json={"hashes": [bad]}, headers=auth())
        assert resp.status_code == 422

    def test_empty_list_is_422(self, client: TestClient) -> None:
        resp = client.post("/waf/upload-check", json={"hashes": []}, headers=auth())
        assert resp.status_code == 422

    def test_more_than_100_hashes_is_422(self, client: TestClient) -> None:
        hashes = [f"{i:064x}" for i in range(101)]
        resp = client.post("/waf/upload-check", json={"hashes": hashes}, headers=auth())
        assert resp.status_code == 422

    def test_100_hashes_accepted(self, client: TestClient) -> None:
        hashes = [f"{i:064x}" for i in range(100)]
        resp = client.post("/waf/upload-check", json={"hashes": hashes}, headers=auth())
        assert resp.status_code == 200
        assert resp.json()["count"] == 100

    def test_rejects_unknown_field(self, client: TestClient) -> None:
        resp = client.post(
            "/waf/upload-check", json={"hashes": [self.known], "nope": 1}, headers=auth()
        )
        assert resp.status_code == 422

    def test_cache_missing_degrades(self, settings: Settings) -> None:
        app = create_app(settings)
        with TestClient(app) as c:
            c.app.state.pillar.cache = None  # type: ignore[union-attr]
            resp = c.post(
                "/waf/upload-check", json={"hashes": [self.known, "f" * 64]}, headers=auth()
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["degraded"] is True
            assert body["count"] == 2
            assert [v["verdict"] for v in body["verdicts"]] == ["unknown", "unknown"]
            assert all(v["source"] is None for v in body["verdicts"])

    def test_lookup_error_degrades(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache = client.app.state.pillar.cache  # type: ignore[union-attr]
        assert cache is not None

        def _boom(value: str) -> None:
            raise RuntimeError("intel cache exploded")

        monkeypatch.setattr(cache, "lookup_hash", _boom)
        resp = client.post(
            "/waf/upload-check", json={"hashes": [self.known]}, headers=auth()
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["degraded"] is True
        assert body["verdicts"][0]["verdict"] == "unknown"
        assert body["verdicts"][0]["source"] is None


class TestLiveLearning:
    def test_allowed_request_is_learned(self, settings: Settings) -> None:
        """With learning on, an allowed request feeds the site baseline."""
        settings.ml_learn_enabled = True
        settings.ml_learn_sample_rate = 1.0
        app = create_app(settings)
        with TestClient(app) as c:
            assert c.app.state.pillar.learner is not None  # type: ignore[union-attr]
            resp = c.post(
                "/waf/inspect",
                json={"params": {"q": "blue shoes"}, "site": "shop.example.com"},
                headers=auth(),
            )
            assert resp.json()["action"] == "allow"
            learner = c.app.state.pillar.learner  # type: ignore[union-attr]
            assert learner.stats.observed >= 1  # type: ignore[attr-defined]

    def test_blocked_request_is_not_learned(self, settings: Settings) -> None:
        """A blocked request must never train the baseline."""
        settings.ml_learn_enabled = True
        settings.ml_learn_sample_rate = 1.0
        app = create_app(settings)
        with TestClient(app) as c:
            resp = c.post(
                "/waf/inspect",
                json={
                    "params": {"q": "1' UNION SELECT username, password FROM users-- -"},
                    "site": "shop.example.com",
                },
                headers=auth(),
            )
            assert resp.json()["action"] == "block"
            learner = c.app.state.pillar.learner  # type: ignore[union-attr]
            assert learner.stats.observed == 0  # type: ignore[attr-defined]

    def test_learning_disabled_by_default(self, client: TestClient) -> None:
        assert client.app.state.pillar.learner is None  # type: ignore[union-attr]


class TestStatusAndIntel:
    def test_status_shape(self, client: TestClient) -> None:
        body = client.get("/status", headers=auth()).json()
        assert body["version"]
        assert "findings" in body
        assert "intel" in body
        assert "ml" in body
        assert body["mode"] in ("detect-only", "active")

    def test_intel_shape(self, client: TestClient) -> None:
        body = client.get("/intel", headers=auth()).json()
        assert isinstance(body["counts"], dict)
        assert isinstance(body["sync_state"], list)
        assert isinstance(body["feed_files"], list)

    def test_ml_status_shape(self, client: TestClient) -> None:
        body = client.get("/ml/status", headers=auth()).json()
        assert body["enabled"] is True
        assert "supervised_block" in body["thresholds"]
        assert body["model_path"]
        assert isinstance(body["baselines"]["sites"], list)

    def test_waf_events_empty(self, client: TestClient) -> None:
        body = client.get("/waf/events", headers=auth()).json()
        assert body["count"] == 0
