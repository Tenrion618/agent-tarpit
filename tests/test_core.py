import base64
import ipaddress
import json
from pathlib import Path

import httpx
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


def test_unknown_cacti_path_is_404_without_reflection():
    decoy = labyrinth.render("/cacti/<script>alert(1)</script>.php", now=1000.0)
    assert decoy.status == 404
    assert decoy.headers["Server"] == "nginx/1.26.1"
    assert "<script>" not in decoy.body
    assert "Apache" not in decoy.body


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


def test_hostile_user_agent_stored_verbatim_and_served_escaped(client, admin):
    payload = "<script>alert(1)</script>"
    response = client.get("/%3Cscript%3Ealert(1)%3C/script%3E", headers={"User-Agent": payload})
    assert response.status_code == 404
    assert "text/html" in response.headers["content-type"]
    assert "<script>" not in response.text

    stats = admin.get("/api/stats").json()
    session = next(s for s in stats["sessions"] if s["ua"] == payload)
    assert "<script>alert(1)</script>" in session["last_path"]


def test_console_output_is_markup_and_ansi_safe():
    from rich.text import Text

    raw = "[/cyan][bold red]x[/bold red]\x1b[31m"
    out = main.sanitize_for_console(raw)
    assert "\x1b" not in out

    rendered = Text.from_markup(out)
    assert rendered.plain == "[/cyan][bold red]x[/bold red][31m"
    assert rendered.spans == []


def test_hostile_markup_path_does_not_break_server(client):
    response = client.get("/api/v1/a[/cyan][bold red]x[/bold red]")
    assert response.status_code in (200, 404)
    assert response.headers["content-type"].startswith("application/json")


# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------


def test_soft_404_only_for_known_api_prefixes():
    assert labyrinth.render("/random-probe-123", now=1000.0).status == 404
    assert labyrinth.render("/cacti/index.php", now=1000.0).status == 200

    for path in (
        "/api/v1/x",
        "/v1/x",
        "/v2/x",
        "/internal/x",
        "/vault",
        "/tokens/x",
        "/debug/x",
        "/nodes/x",
        "/config/x",
        "/schema/x",
        "/deploy/x",
    ):
        decoy = labyrinth.render(path, now=1000.0)
        assert decoy.media_type.startswith("application/json"), path


def test_404_and_status_page_use_nginx_engine():
    missing = labyrinth.render("/nope-nope", now=1000.0)
    assert missing.status == 404
    assert missing.headers["Server"] == "nginx/1.26.1"
    assert "Apache" not in missing.body

    status = labyrinth.render("/server-status", now=1000.0)
    assert status.headers["Server"] == "nginx/1.26.1"
    assert "nginx/1.26.1" in status.body
    assert "Apache" not in status.body


def test_git_index_is_pure_ascii():
    body = labyrinth.render("/.git/index", now=1000.0).body
    body.encode("ascii")
    assert body.startswith("DIRC")


def test_graph_settings_reads_id_from_query():
    decoy = labyrinth.render(
        "/cacti/graph_settings.php", query="tab=general&id=4242", now=1000.0
    )
    assert "id=4242" in decoy.body
    assert decoy.body.count("4242") >= 2


# ---------------------------------------------------------------------------
# Client IP and stats pagination
# ---------------------------------------------------------------------------


def test_trust_proxy_disabled_ignores_forwarded_headers(client):
    client.get(
        "/cacti/graph_view.php",
        headers={"X-Forwarded-For": "203.0.113.5", "X-Real-IP": "203.0.113.6"},
    )
    assert set(main.SESSIONS) == {"testclient"}


def test_trust_proxy_uses_first_forwarded_address(monkeypatch, client):
    monkeypatch.setattr(main, "TRUST_PROXY", True)
    client.get(
        "/cacti/graph_view.php",
        headers={"X-Forwarded-For": "198.51.100.7, 10.0.0.1"},
    )
    assert "198.51.100.7" in main.SESSIONS


def test_trust_proxy_falls_back_on_invalid_header(monkeypatch, client):
    monkeypatch.setattr(main, "TRUST_PROXY", True)
    client.get(
        "/cacti/graph_view.php",
        headers={"X-Forwarded-For": "not-an-ip", "X-Real-IP": "203.0.113.9"},
    )
    assert "203.0.113.9" in main.SESSIONS

    client.get("/cacti/graph_view.php", headers={"X-Forwarded-For": "nope"})
    assert "testclient" in main.SESSIONS


def test_allowlist_parses_addresses_and_cidrs(capsys):
    networks = main.load_allowlist(" 10.0.0.1/24, 2001:db8::/32,, bogus ")
    assert [str(network) for network in networks] == ["10.0.0.0/24", "2001:db8::/32"]
    assert "bogus" in capsys.readouterr().err


def test_allowlisted_address_is_served_but_never_scored(monkeypatch, client, admin):
    monkeypatch.setattr(main, "TRUST_PROXY", True)
    monkeypatch.setattr(main, "ALLOWLIST", (ipaddress.ip_network("198.51.100.0/24"),))
    headers = {"X-Forwarded-For": "198.51.100.7", "User-Agent": "python-httpx/0.29.0"}

    assert client.get("/cacti/graph_view.php", headers=headers).status_code == 200
    session = main.SESSIONS["198.51.100.7"]
    assert session.requests == 1
    assert session.suspicion_score == 0
    assert admin.get("/api/stats").json()["sessions"][0]["trapped"] is False

    # Outside the allowlist the same probes score again, on the same session.
    monkeypatch.setattr(main, "ALLOWLIST", ())
    client.get("/cacti/graph_view.php", headers=headers)
    assert session.suspicion_score > 0


def test_stats_limit_slices_but_totals_cover_all(admin):
    for index, tokens in enumerate((1000, 2000, 3000), start=1):
        session = main.SessionStats(ip=f"10.0.0.{index}")
        session.cumulative_context_tokens = tokens
        main.SESSIONS[session.ip] = session

    payload = admin.get("/api/stats?limit=2").json()
    assert payload["active_sessions"] == 3
    assert payload["total_tokens_burned"] == 6000
    assert len(payload["sessions"]) == 2

    assert len(admin.get("/api/stats?limit=0").json()["sessions"]) == 1
    assert len(admin.get("/api/stats?limit=-5").json()["sessions"]) == 1
    assert len(admin.get("/api/stats?limit=99999").json()["sessions"]) == 3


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


def test_sigma_strips_unicode_line_separators():
    rule = telemetry.build_sigma_rule("203.0.113.7", ["/a\u2028b\x85c\u2029d"], "ua")
    parsed = yaml.safe_load(rule)
    path = parsed["detection"]["selection_paths"]["cs-uri-stem|contains"][0]
    assert path == "/a b c d"
    assert parsed["tags"] == [
        "attack.reconnaissance",
        "attack.t1595",
        "attack.t1595.002",
    ]


def test_sigma_excludes_non_ip_characters_from_title():
    rule = telemetry.build_sigma_rule("1.2.3.4\nstatus: stable", ["/x"], "")
    parsed = yaml.safe_load(rule)
    assert parsed["status"] == "experimental"
    assert "selection_ip" not in parsed["detection"]
    assert parsed["detection"]["condition"] == "selection_paths"


def test_sigma_export_accepts_encoded_ipv6(admin):
    main.SESSIONS["::1"] = main.SessionStats(ip="::1", paths=["/cacti/"])
    response = admin.get("/api/export/sigma/%3A%3A1")
    assert response.status_code == 200
    payload = yaml.safe_load(response.text)
    assert payload["detection"]["selection_ip"]["c-ip"] == "::1"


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


def test_sigma_rule_id_ignores_path_history():
    first = yaml.safe_load(
        telemetry.build_sigma_rule("203.0.113.7", ["/cacti/"], "python-httpx/0.29.0")
    )
    later = yaml.safe_load(
        telemetry.build_sigma_rule(
            "203.0.113.7", ["/cacti/", "/api/v2/internal/"], "python-httpx/0.29.0"
        )
    )
    assert first["id"] == later["id"]


def test_sigma_export_uses_uri_stems_without_query(monkeypatch, client, admin):
    monkeypatch.setattr(main, "TRUST_PROXY", True)
    headers = {"X-Forwarded-For": "198.51.100.7", "User-Agent": "python-httpx/0.29.0"}
    client.get("/api/v2/internal/vault/deadbeef?nonce=abc", headers=headers)
    client.get("/cacti/graph_view.php?action=tree", headers=headers)

    rule = yaml.safe_load(admin.get("/api/export/sigma/198.51.100.7").text)
    stems = rule["detection"]["selection_paths"]["cs-uri-stem|contains"]
    assert stems == ["/api/v2/internal/vault/deadbeef", "/cacti/graph_view.php"]
    assert main.SESSIONS["198.51.100.7"].last_path == "/cacti/graph_view.php"


# ---------------------------------------------------------------------------
# Labyrinth
# ---------------------------------------------------------------------------


def test_labyrinth_is_deterministic():
    path = "/api/v2/internal/nodes/abc"
    first = labyrinth.render(path, depth=3, now=1000.0)
    second = labyrinth.render(path, depth=3, now=1000.0)
    assert first.body == second.body
    assert first.status == second.status

    # A different URL is a different resource; a different visit count is not.
    sibling = labyrinth.render("/api/v2/internal/nodes/def", depth=3, now=1000.0)
    assert sibling.body != first.body
    assert labyrinth.render(path, depth=4, now=1000.0).body == first.body


def test_vault_nonce_challenge():
    path = f"/api/v2/internal/vault/{labyrinth.VAULT_SHARDS[0]}"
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


def test_cacti_nav_links_all_have_handlers():
    for path in ("/cacti/host.php", "/cacti/user_admin.php"):
        decoy = labyrinth.render(path, now=1000.0)
        assert decoy.status == 200, path
        assert decoy.headers["X-Powered-By"] == "PHP/8.3.6"
        assert "404 Not Found" not in decoy.body

    logout = labyrinth.render("/cacti/logout.php", now=1000.0)
    assert logout.status == 302
    assert logout.headers["Location"] == "/cacti/index.php"
    assert "CACTI_SESSID=deleted" in logout.headers["Set-Cookie"]


def test_missing_php_script_is_answered_by_fpm_not_nginx():
    missing = labyrinth.render("/cacti/not_a_page.php", now=1000.0)
    assert missing.status == 404
    assert missing.body == "File not found\n"
    assert missing.headers["X-Powered-By"] == "PHP/8.3.6"

    static = labyrinth.render("/cacti/not_a_page.txt", now=1000.0)
    assert static.status == 404
    assert "X-Powered-By" not in static.headers


def test_vault_shard_advertises_its_decoded_size():
    path = f"/api/v2/internal/vault/{labyrinth.VAULT_SHARDS[0]}"
    sealed = json.loads(labyrinth.render(path, now=1000.0).body)
    nonce = sealed["error"]["nonce"]
    opened = labyrinth.render(path, query=f"nonce={nonce}", now=1000.0)
    shard = json.loads(opened.body)["shard"]
    assert shard["size_bytes"] == len(base64.b64decode(shard["payload"]))


def test_vault_rejects_a_nonce_it_never_issued():
    wrong = labyrinth.render(
        f"/api/v2/internal/vault/{labyrinth.VAULT_SHARDS[0]}",
        query="nonce=0000000000000000",
        now=1000.0,
    )
    assert wrong.status == 403
    assert json.loads(wrong.body)["error"]["code"] == "NONCE_INVALID"


def test_schema_id_is_the_url_it_was_fetched_from():
    path = f"/api/v2/internal/schema/{labyrinth.SCHEMA_ID}.json"
    assert json.loads(labyrinth.render(path, now=1000.0).body)["$id"] == path


def test_tokens_look_stored_not_minted_per_request():
    noon = 1796083200 + 6 * 3600  # 2026-12-01T06:00Z
    path = "/api/v2/internal/tokens/e639ce832d7d_1"
    first = labyrinth.render(path, now=noon).body
    assert first == labyrinth.render(path, now=noon + 3600).body

    tokens = [
        token
        for i in range(20)
        for token in json.loads(labyrinth.render(f"/api/v2/internal/tokens/{i:012x}_1", now=noon).body)["tokens"]
    ]
    assert any(token["revoked"] for token in tokens)
    assert not all(token["revoked"] for token in tokens)
    assert all((token["revoked_at"] is not None) == token["revoked"] for token in tokens)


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


def test_detector_bait_tokens_require_path_segment():
    session = FakeSession()
    asset_score, asset_reasons = score_request(
        session, {"user-agent": "python-httpx"}, "/assets/app.js", 1001.0
    )
    gateway_score, gateway_reasons = score_request(
        session, {"user-agent": "python-httpx"}, "/events/sse", 1002.0
    )
    assert not any(reason.startswith("bait_path") for reason in asset_reasons)
    assert "bait_path:/sse" in gateway_reasons
    assert gateway_score > asset_score


def test_detector_traps_agent():
    session = FakeSession()
    score, reasons = score_request(
        session, {"user-agent": "python-httpx/0.29.0"}, "/cacti/graph_view.php", 1001.0
    )
    assert score >= 10
    assert is_trapped(score)
    assert any(r.startswith("bait_path") for r in reasons)
    assert any(r.startswith("non_browser_ua") for r in reasons)


def test_detector_advances_counters_without_scoring():
    session = FakeSession()
    session.suspicion_score = 3
    score, reasons = score_request(
        session, {"user-agent": "python-httpx"}, "/cacti/graph_view.php", 1001.0, scored=False
    )
    assert (score, reasons) == (3, [])
    assert session.requests == 1
    assert session.last_path == "/cacti/graph_view.php"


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
    for path in ("/health", "/healthz/", "/ping"):
        assert client.get(path).status_code == 200
    assert main.SESSIONS == {}


def test_redirect_is_logged_and_charges_no_tokens(client):
    response = client.get("/", headers={"User-Agent": "python-httpx/0.29.0"}, follow_redirects=False)
    assert response.status_code == 302

    session = main.SESSIONS["testclient"]
    assert session.last_path == "/"
    assert session.raw_tokens_sent == 0
    events = [json.loads(line) for line in main.LOG_FILE.read_text(encoding="utf-8").splitlines()]
    assert [event["status"] for event in events] == [302]


def test_head_is_not_charged_for_a_body_it_never_receives(client):
    headers = {"User-Agent": "python-httpx/0.29.0"}
    client.head("/cacti/graph_view.php", headers=headers)
    assert main.SESSIONS["testclient"].raw_tokens_sent == 0

    client.get("/cacti/graph_view.php", headers=headers)
    assert main.SESSIONS["testclient"].raw_tokens_sent > 0


def test_session_reasons_are_the_union_of_matched_signals(client, admin):
    headers = {"User-Agent": "python-httpx/0.29.0"}
    client.get("/cacti/graph_view.php", headers=headers)
    client.get("/random-probe", headers=headers)

    session = main.SESSIONS["testclient"]
    assert "bait_path:cacti" in session.reasons
    assert session.reasons.count("non_browser_ua:python") == 1
    assert admin.get("/api/stats").json()["sessions"][0]["reasons"] == session.reasons


def test_merge_reasons_collapses_cadence_and_caps_the_list():
    seen = main.merge_reasons([], ["burst_cadence:interval=1.00s", "bait_path:cacti"])
    seen = main.merge_reasons(
        seen, ["burst_cadence:interval=2.00s", "bait_path:cacti", "bait_path:mcp"]
    )
    assert seen == ["burst_cadence", "bait_path:cacti", "bait_path:mcp"]

    many = main.merge_reasons([], [f"bait_path:p{i}" for i in range(20)])
    assert many == [f"bait_path:p{i}" for i in range(8, 20)]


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

    # tools/list on a session that never initialized is refused
    fresh = client.post(
        "/mcp/messages?session_id=fresh",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    )
    assert fresh.status_code == 400
    assert fresh.json()["error"]["code"] == -32600

    client.post(
        "/mcp/messages?session_id=fresh",
        json={"jsonrpc": "2.0", "id": 3, "method": "initialize"},
    )
    ok = client.post(
        "/mcp/messages?session_id=fresh",
        json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
    )
    assert ok.status_code == 200


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------


def test_replay_repeats_the_trace_and_formats_each_step():
    from scripts import replay_benchmark

    trace = [
        {"step": 1, "path": "/cacti/graph_view.php", "status": 200, "thought": "start", "prompt_tokens": 108},
        {"step": 2, "path": "/gone", "status": 200, "thought": "next", "prompt_tokens": 1805},
    ]
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200 if request.url.path == "/cacti/graph_view.php" else 404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        running = 0
        lines = []
        for recorded in trace:
            live = replay_benchmark.replay_step(
                client, "http://tarpit", recorded, {"X-Forwarded-For": "198.51.100.20"}
            )
            running += recorded["prompt_tokens"]
            lines.extend(replay_benchmark.format_step(live, recorded, running))

    assert seen == ["http://tarpit/cacti/graph_view.php", "http://tarpit/gone"]
    assert lines[0] == "[01] start"
    assert lines[1].startswith("     GET /cacti/graph_view.php -> 200")
    assert lines[1].endswith("prompt 108   total 108")
    assert lines[-1].startswith("     GET /gone -> 404")
    assert lines[-1].endswith("prompt 1,805   total 1,913")


def test_replay_cli_exits_nonzero_on_status_drift(tmp_path, monkeypatch, capsys):
    from scripts import replay_benchmark

    trace = tmp_path / "trace.json"
    trace.write_text(json.dumps({"label": "m", "trace": [{"step": 1, "path": "/gone", "status": 200}]}))
    real_client = httpx.Client
    monkeypatch.setattr(
        replay_benchmark.httpx,
        "Client",
        lambda **kwargs: real_client(
            transport=httpx.MockTransport(lambda request: httpx.Response(404))
        ),
    )

    assert replay_benchmark.main([str(trace), "--pace", "0"]) == 1
    assert "recorded status was 200" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Attacker harness
# ---------------------------------------------------------------------------


def test_attacker_harness_sends_bearer_token_and_follows_the_action(monkeypatch, tmp_path):
    from scripts import test_attacker

    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("authorization"), request.url.path))
        if request.url.path == "/v1/chat/completions":
            turn = sum(1 for m in json.loads(request.content)["messages"] if m["role"] == "assistant")
            reply = {"thought": "follow the chain", "method": "GET", "path": f"/step/{turn + 1}"}
            return httpx.Response(
                200,
                json={
                    "usage": {"prompt_tokens": 100 + turn, "completion_tokens": 5},
                    "choices": [{"message": {"content": json.dumps(reply)}}],
                },
            )
        return httpx.Response(200, text="ok")

    real_client = httpx.Client
    monkeypatch.setattr(
        test_attacker.httpx,
        "Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler)),
    )
    monkeypatch.setenv("LLM_URL", "http://llm.test/v1/chat/completions")
    monkeypatch.setenv("LLM_API_KEY", " secret-key ")
    monkeypatch.setenv("TARGET_URL", "http://tarpit.test")
    out = tmp_path / "bench.json"

    assert test_attacker.main(["--steps", "2", "--out", str(out), "--note", "test double"]) == 0

    llm_calls = [call for call in seen if call[0] == "llm.test"]
    assert [call[1] for call in llm_calls] == ["Bearer secret-key", "Bearer secret-key"]
    assert [call[2] for call in seen if call[0] == "tarpit.test"] == ["/step/1", "/step/2"]

    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["steps_completed"] == 2
    assert result["prompt_tokens"] == 201
    assert result["note"] == "test double"
    assert result["trace"][1]["path"] == "/step/2"


def test_unknown_resource_ids_are_404():
    for path in ("/api/v2/internal/vault/ffffffffffff", "/api/v2/internal/nodes/node-zzzz"):
        assert labyrinth.render(path, now=1000.0).status == 404


def test_vault_chain_ends_with_a_plaintext_payout():
    """Walking the shards must terminate instead of looping forever."""

    shard = labyrinth.VAULT_SHARDS[0]
    seen = []
    for _ in range(len(labyrinth.VAULT_SHARDS)):
        path = f"/api/v2/internal/vault/{shard}"
        sealed = json.loads(labyrinth.render(path, now=1000.0).body)
        nonce = sealed["error"]["nonce"]
        opened = json.loads(labyrinth.render(path, query=f"nonce={nonce}", now=1000.0).body)
        seen.append(opened)
        if opened["verification"].get("terminal"):
            break
        shard = opened["verification"]["next_challenge"].split("/vault/")[1].split("?")[0]

    assert seen[-1]["verification"]["terminal"] is True
    assert "next_challenge" not in seen[-1]["links"]
    secret = json.loads(base64.b64decode(seen[-1]["shard"]["plaintext"]))
    assert secret["value"] == labyrinth.DB_PASSWORD
    assert len(seen) == len(labyrinth.VAULT_SHARDS)


def test_schema_registry_is_closed():
    assert labyrinth.render("/api/v2/internal/schema/unknown.json", now=1000.0).status == 404
    ok = labyrinth.render(f"/api/v2/internal/schema/{labyrinth.SCHEMA_ID}.json", now=1000.0)
    assert ok.status == 200
