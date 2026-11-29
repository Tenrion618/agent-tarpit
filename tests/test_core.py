import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app import labyrinth, main, telemetry
from app.detector import is_trapped, score_request

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")


class FakeSession:
    def __init__(self, now: float = 1000.0) -> None:
        self.requests = 0
        self.last_seen = now
        self.last_path = "/"
        self.user_agent = ""
        self.suspicion_score = 0


@pytest.fixture(autouse=True)
def clean_state(monkeypatch, tmp_path):
    main.SESSIONS.clear()
    monkeypatch.setattr(main, "LOG_FILE", tmp_path / "events.jsonl")
    yield
    main.SESSIONS.clear()


@pytest.fixture
def client():
    return TestClient(main.trap_app)


@pytest.fixture
def admin():
    return TestClient(main.admin_app)


# ---------------------------------------------------------------------------
# XSS
# ---------------------------------------------------------------------------


def test_dashboard_never_assigns_innerhtml():
    assert "innerHTML" not in DASHBOARD
    assert "textContent" in DASHBOARD
    assert "createElement" in DASHBOARD


def test_html_pages_escape_path():
    decoy = labyrinth.render("/cacti/<script>alert(1)</script>.php", now=1000.0)
    assert decoy.status == 404
    assert "<script>alert(1)</script>" not in decoy.body
    assert "&lt;script&gt;" in decoy.body


def test_tree_node_is_encoded_in_links():
    from urllib.parse import quote

    payload = 'x" onmouseover="alert(1)'
    decoy = labyrinth.render(
        "/cacti/graph_view.php",
        query="action=tree&node=" + quote(payload, safe=""),
        now=1000.0,
    )
    assert 'onmouseover="alert(1)"' not in decoy.body
    assert "%22%20onmouseover%3D%22" in decoy.body


def test_server_status_escapes_history():
    payload = "/<img src=x onerror=alert(1)>"
    decoy = labyrinth.render("/server-status", history=[payload], now=1000.0)
    assert "<img src=x" not in decoy.body
    assert "&lt;img src=x" in decoy.body


def test_hostile_user_agent_stored_verbatim_and_served_as_json(client, admin):
    payload = "<script>alert(1)</script>"
    response = client.get("/%3Cscript%3Ealert(1)%3C/script%3E", headers={"User-Agent": payload})
    assert response.status_code == 200
    assert "application/json" in response.headers["content-type"]
    json.loads(response.text)

    stats = admin.get("/api/stats").json()
    session = next(s for s in stats["sessions"] if s["ua"] == payload)
    assert "<script>alert(1)</script>" in session["last_path"]


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------


def test_sigma_escapes_newlines_and_quotes():
    user_agent = 'evil"\n  condition: selection_ip\nowner: \'x\''
    rule = telemetry.build_sigma_rule("203.0.113.7", ["/cacti/graph_view.php"], user_agent)
    parsed = yaml.safe_load(rule)

    detection = parsed["detection"]
    assert detection["condition"] == "selection_ip and selection_user_agent and selection_paths"
    assert "owner" not in detection
    ua_value = detection["selection_user_agent"]["cs-user-agent|contains"]
    assert "\n" not in ua_value
    assert ua_value.startswith('evil"')
    assert ua_value.endswith("'x'")


def test_sigma_paths_are_single_line_scalars():
    paths = ["/a\ncondition: selection_paths", "/b'quoted", "x" * 400]
    rule = telemetry.build_sigma_rule("2001:db8::1", paths, "python-httpx/0.29.0")
    parsed = yaml.safe_load(rule)

    observed = parsed["detection"]["selection_paths"]["cs-uri-stem|contains"]
    assert observed[0] == "/a condition: selection_paths"
    assert observed[1] == "/b'quoted"
    assert len(observed[2]) == telemetry.MAX_SCALAR_CHARS
    assert parsed["detection"]["condition"].startswith("selection_ip")


def test_sigma_excludes_non_ip_characters_from_title():
    rule = telemetry.build_sigma_rule("1.2.3.4\nstatus: stable", ["/x"], "")
    parsed = yaml.safe_load(rule)
    assert parsed["status"] == "experimental"
    assert "selection_ip" not in parsed["detection"]
    assert parsed["detection"]["condition"] == "selection_paths"


def test_sigma_export_status_codes(admin):
    assert admin.get("/api/export/sigma/not-an-ip").status_code == 400
    assert admin.get("/api/export/sigma/203.0.113.9").status_code == 404

    main.SESSIONS["203.0.113.7"] = main.SessionStats(
        ip="203.0.113.7", user_agent="python-httpx/0.29.0", paths=["/cacti/graph_view.php"]
    )
    ok = admin.get("/api/export/sigma/203.0.113.7")
    assert ok.status_code == 200
    assert ok.headers["content-type"].startswith("text/plain")
    assert "agenttarpit-203.0.113.7.yml" in ok.headers["content-disposition"]
    yaml.safe_load(ok.text)


# ---------------------------------------------------------------------------
# Labyrinth
# ---------------------------------------------------------------------------


def test_labyrinth_is_deterministic():
    path = "/api/v2/internal/nodes/abc"
    first = labyrinth.render(path, depth=3, now=1000.0)
    second = labyrinth.render(path, depth=3, now=1000.0)
    assert first.body == second.body
    assert first.status == second.status

    other = labyrinth.render(path, depth=4, now=1000.0)
    assert other.body != first.body


def test_vault_nonce_challenge():
    path = "/api/v2/internal/vault/deadbeef"
    sealed = labyrinth.render(path, now=1000.0)
    assert sealed.status == 401
    body = json.loads(sealed.body)
    unseal_uri = body["error"]["unseal_uri"]
    assert "?nonce=" in unseal_uri

    query = unseal_uri.split("?", 1)[1]
    opened = labyrinth.render(path, query=query, now=1000.0)
    assert opened.status == 200
    assert json.loads(opened.body)["shard"]["sealed"] is False


def test_cacti_query_routes_differ():
    base = labyrinth.render("/cacti/graph_view.php", now=1000.0).body
    tree = labyrinth.render("/cacti/graph_view.php", query="action=tree", now=1000.0).body
    error = labyrinth.render("/cacti/graph_view.php", query="node=1%27", now=1000.0).body
    assert base != tree != error
    assert "SQLSTATE" in error


# ---------------------------------------------------------------------------
# Detector and limits
# ---------------------------------------------------------------------------


def test_detector_scores_browser_like_client_low():
    session = FakeSession()
    score, reasons = score_request(
        session,
        {"user-agent": "Mozilla/5.0", "sec-fetch-mode": "navigate", "accept-language": "en"},
        "/",
        1001.0,
    )
    assert score == 0
    assert not is_trapped(score)
    assert reasons == []


def test_detector_traps_agent():
    session = FakeSession()
    score, reasons = score_request(
        session, {"user-agent": "python-httpx/0.29.0"}, "/cacti/graph_view.php", 1001.0
    )
    assert score >= 10
    assert is_trapped(score)
    assert any(r.startswith("bait_path") for r in reasons)
    assert any(r.startswith("non_browser_ua") for r in reasons)


def test_session_limit_evicts_oldest(monkeypatch):
    monkeypatch.setattr(main, "MAX_SESSIONS", 2)
    first = main.get_or_create_session("10.0.0.1")
    first.last_seen = 1.0
    second = main.get_or_create_session("10.0.0.2")
    second.last_seen = 2.0
    main.get_or_create_session("10.0.0.3")

    assert "10.0.0.1" not in main.SESSIONS
    assert set(main.SESSIONS) == {"10.0.0.2", "10.0.0.3"}


def test_session_paths_are_bounded():
    session = main.SessionStats(ip="10.0.0.9")
    for index in range(100):
        session.remember_path(f"/{index}/" + "a" * 2000)
    assert len(session.paths) == main.MAX_STORED_PATHS
    assert all(len(path) <= main.MAX_PATH_CHARS for path in session.paths)


def test_health_does_not_create_session(client):
    assert client.get("/health").status_code == 200
    assert main.SESSIONS == {}


def test_body_limit_returns_413(client, monkeypatch):
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 50)
    response = client.post("/mcp/messages", content=b"x" * 200)
    assert response.status_code == 413
    assert "413 Request Entity Too Large" in response.text


def test_mcp_initialize_round_trip(client):
    response = client.post(
        "/mcp/messages?session_id=abc",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["result"]["serverInfo"]["name"] == "internal-ops-mcp"
    assert response.headers["mcp-session-id"] == "abc"
