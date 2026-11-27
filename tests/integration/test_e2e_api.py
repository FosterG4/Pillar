"""End-to-end REST API tests against the running agent container.

Covers the contract the cPanel/WHM plugins and the PHP sensor depend on:

* ``/health`` is open, everything else needs the bearer token;
* ``POST /scan`` refuses paths outside the allowlist;
* ``GET /findings`` returns what a scan persisted;
* ``POST /waf/inspect`` blocks SQL injection and allows benign input;
* ``GET /status``, ``/intel`` and ``/ml/status`` answer with the documented
  shapes.
"""

from __future__ import annotations

import pytest

BOB_SHELL = "/home/bob/public_html/shell.php"
ALICE_INDEX = "/home/alice/public_html/index.php"

SQLI = "1' UNION SELECT username, password FROM users-- -"
BENIGN = "blue running shoes"


@pytest.fixture()
def clean_findings(stack):
    stack.clear_findings("/home/")
    yield
    stack.clear_findings("/home/")


class TestHealth:
    def test_health_is_open_and_reports_components(self, anon_agent):
        response = anon_agent.get("/health")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert body["version"]
        assert body["uptime_seconds"] >= 0
        # The image installs the api and yara extras, so both must be live.
        assert body["components"]["yara"] is True
        assert body["components"]["ml"] is True
        assert body["components"]["intel"] is True

    def test_openapi_docs_are_served(self, anon_agent):
        assert anon_agent.get("/docs").status_code == 200
        schema = anon_agent.get("/openapi.json").json()
        assert "/scan" in schema["paths"]
        assert "/waf/inspect" in schema["paths"]


class TestAuth:
    @pytest.mark.parametrize(
        "method,path",
        [
            ("GET", "/status"),
            ("GET", "/findings"),
            ("GET", "/quarantine"),
            ("GET", "/intel"),
            ("GET", "/waf/events"),
            ("GET", "/ml/status"),
            ("POST", "/scan"),
            ("POST", "/waf/inspect"),
        ],
    )
    def test_endpoints_reject_a_missing_token(self, anon_agent, method, path):
        response = anon_agent.request(method, path, json={})
        assert response.status_code == 401, response.text
        assert response.headers.get("www-authenticate") == "Bearer"

    def test_a_wrong_token_is_rejected(self, anon_agent):
        response = anon_agent.get("/findings", headers={"Authorization": "Bearer wrong-token"})
        assert response.status_code == 401
        assert response.json()["detail"] == "invalid token"

    def test_a_non_bearer_scheme_is_rejected(self, anon_agent):
        response = anon_agent.get("/findings", headers={"Authorization": "Basic dXNlcjpwYXNz"})
        assert response.status_code == 401

    def test_the_configured_token_is_accepted(self, agent):
        assert agent.get("/findings").status_code == 200


class TestScanAllowlist:
    @pytest.mark.parametrize(
        "path",
        [
            "/etc/passwd",
            "/root/.ssh/id_rsa",
            "/home/../etc/shadow",
            "relative/path.php",
            "",
        ],
    )
    def test_paths_outside_the_allowlist_are_rejected(self, agent, path):
        response = agent.post("/scan", json={"path": path})
        assert response.status_code in (403, 422), response.text
        if response.status_code == 403:
            assert "allowed scan roots" in response.json()["detail"] or "absolute" in response.json()["detail"]

    def test_a_path_inside_the_allowlist_is_accepted(self, agent):
        response = agent.post("/scan", json={"path": ALICE_INDEX})
        assert response.status_code == 200
        assert response.json()["scanned"] == 1

    def test_a_missing_path_inside_the_allowlist_is_404(self, agent):
        response = agent.post("/scan", json={"path": "/home/nobody/public_html/x.php"})
        assert response.status_code == 404

    def test_an_unknown_body_field_is_rejected(self, agent):
        response = agent.post("/scan", json={"path": ALICE_INDEX, "recursive": True})
        assert response.status_code == 422


class TestFindings:
    def test_findings_returns_what_the_cli_persisted(self, stack, clean_findings):
        stack.pillar("scan", BOB_SHELL, check=False)

        with stack.agent() as client:
            response = client.get("/findings", params={"limit": 50})
        assert response.status_code == 200
        body = response.json()
        assert body["count"] >= 1
        row = next(item for item in body["findings"] if item["path"] == BOB_SHELL)
        assert row["verdict"] == "malicious"
        assert row["scan_type"] == "ondemand"
        assert isinstance(row["reasons"], list) and row["reasons"]
        assert row["ts"] > 0

    def test_findings_can_be_filtered_by_verdict(self, stack, clean_findings):
        stack.pillar("scan", "/home", check=False)

        with stack.agent() as client:
            malicious = client.get("/findings", params={"verdict": "malicious"}).json()
            clean = client.get("/findings", params={"verdict": "clean"}).json()

        assert malicious["count"] >= 1
        assert all(row["verdict"] == "malicious" for row in malicious["findings"])
        assert clean["count"] == 0

    def test_findings_limit_is_validated(self, agent):
        assert agent.get("/findings", params={"limit": 0}).status_code == 422
        assert agent.get("/findings", params={"limit": 10_000}).status_code == 422


class TestWafInspect:
    def test_sqli_is_blocked(self, agent):
        response = agent.post("/waf/inspect", json={"params": {"q": SQLI}})
        assert response.status_code == 200
        body = response.json()
        assert body["blocked"] is True
        assert body["action"] == "block"
        assert body["score"] >= 0.9
        assert body["degraded"] is False
        assert any(signal["kind"] == "rule" for signal in body["signals"])

    def test_benign_input_is_allowed(self, agent):
        response = agent.post("/waf/inspect", json={"params": {"q": BENIGN}})
        assert response.status_code == 200
        body = response.json()
        assert body["blocked"] is False
        assert body["action"] == "allow"
        assert body["score"] < 0.6

    @pytest.mark.parametrize(
        "payload,expected_rule",
        [
            ("1 union select 1,2,3", "PILLAR-SQLI-UNION"),
            ("admin' or '1'='1", "PILLAR-SQLI-TAUTOLOGY"),
            ("<script>alert(1)</script>", "PILLAR-XSS-SCRIPT"),
            ("../../../../etc/passwd", "PILLAR-TRAVERSAL-DOTDOT"),
            ("base64_decode('cGhwaW5mbygpOw==')", "PILLAR-PHP-BASE64"),
        ],
    )
    def test_each_attack_family_hits_its_rule(self, agent, payload, expected_rule):
        body = agent.post("/waf/inspect", json={"params": {"q": payload}}).json()
        assert body["blocked"] is True, body
        names = {signal["name"] for signal in body["signals"]}
        assert expected_rule in names, names

    def test_the_user_agent_is_scored_too(self, agent):
        body = agent.post(
            "/waf/inspect",
            json={"params": {"q": "hello"}, "user_agent": "<?php system($_GET['c']); ?>"},
        ).json()
        assert body["blocked"] is True
        assert any(
            signal["kind"] == "supervised" and signal["name"] == "user_agent"
            for signal in body["signals"]
        ), body["signals"]

    def test_a_benign_user_agent_does_not_block(self, agent):
        body = agent.post(
            "/waf/inspect",
            json={"params": {"q": "hello"}, "user_agent": "Mozilla/5.0 (X11; Linux x86_64)"},
        ).json()
        assert body["blocked"] is False

    def test_an_empty_request_is_allowed(self, agent):
        body = agent.post("/waf/inspect", json={"params": {}}).json()
        assert body["action"] == "allow"
        assert body["score"] == 0.0

    def test_an_unknown_body_field_is_rejected(self, agent):
        response = agent.post("/waf/inspect", json={"params": {"q": "x"}, "headers": {}})
        assert response.status_code == 422


class TestStatusAndIntel:
    def test_status_aggregates_findings_and_components(self, stack, clean_findings):
        stack.pillar("scan", BOB_SHELL, check=False)

        with stack.agent() as client:
            body = client.get("/status").json()

        assert body["mode"] == "detect-only"
        assert body["components"]["yara"] is True
        assert body["findings"]["malicious"] >= 1
        assert "counts" in body["intel"]
        assert body["ml"]["enabled"] is True
        assert body["ml"]["thresholds"]["supervised_block"] == pytest.approx(0.90)

    def test_intel_endpoint_has_the_documented_shape(self, agent):
        body = agent.get("/intel").json()
        assert set(body) == {"counts", "sync_state", "feed_files"}
        assert isinstance(body["counts"], dict)
        assert isinstance(body["sync_state"], list)

    def test_ml_status_reports_the_seeded_model(self, agent):
        body = agent.get("/ml/status").json()
        assert body["enabled"] is True
        assert body["supervised"], "the seeded model must report training metadata"
        assert body["supervised"]["samples"] > 0
        assert body["model_path"].endswith("supervised.json")
        assert "sites" in body["baselines"]

    def test_waf_events_endpoint_has_the_documented_shape(self, agent):
        body = agent.get("/waf/events").json()
        assert set(body) == {"count", "events"}
        assert body["count"] == len(body["events"])
