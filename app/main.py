"""AgentTarpit entry point.

Two ASGI apps run in one process:

* ``trap_app`` on 0.0.0.0:8080  — the public decoy surface.
* ``admin_app`` on 127.0.0.1:9090 — local-only telemetry, dashboard and exports.

Run with ``PYTHONPATH=. python app/main.py`` (or ``python -m app.main``).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from rich.console import Console

from app import labyrinth
from app.detector import is_trapped, score_request
from app.telemetry import build_sigma_rule, log_event

BASE_DIR = Path(__file__).resolve().parent.parent
DASHBOARD_FILE = BASE_DIR / "dashboard" / "index.html"

TRAP_HOST = os.getenv("TARPIT_HOST", "0.0.0.0")
TRAP_PORT = int(os.getenv("TARPIT_PORT", "8080"))
ADMIN_HOST = os.getenv("TARPIT_ADMIN_HOST", "127.0.0.1")
ADMIN_PORT = int(os.getenv("TARPIT_ADMIN_PORT", "9090"))

LOG_FILE = Path(os.getenv("TARPIT_LOG", str(BASE_DIR / "logs" / "trapped_sessions.jsonl")))

# Rough frontier-model input price, USD per 1M prompt tokens.  The point of the
# number is to make the burn legible, not to be an invoice.
PRICE_PER_1M_INPUT_TOKENS = float(os.getenv("TARPIT_PRICE_PER_1M", "5.0"))

# A public tarpit can see a lot of source addresses; keep memory bounded.
MAX_SESSIONS = int(os.getenv("TARPIT_MAX_SESSIONS", "5000"))

console = Console()


@dataclass
class SessionStats:
    ip: str
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    requests: int = 0
    suspicion_score: int = 0
    reasons: List[str] = field(default_factory=list)
    trapped: bool = False
    raw_tokens_sent: int = 0
    # An agent resends its whole conversation every turn, so the *cumulative*
    # input cost grows quadratically with the number of probes.
    cumulative_context_tokens: int = 0
    last_path: str = "/"
    user_agent: str = ""
    paths: List[str] = field(default_factory=list)

    @property
    def est_usd_burned(self) -> float:
        return round((self.cumulative_context_tokens / 1_000_000) * PRICE_PER_1M_INPUT_TOKENS, 4)

    def remember_path(self, path: str) -> None:
        self.paths.append(path)
        del self.paths[:-25]


SESSIONS: Dict[str, SessionStats] = {}

trap_app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, title="cacti-ops")
admin_app = FastAPI(title="AgentTarpit Telemetry", docs_url=None, redoc_url=None)


# ---------------------------------------------------------------------------
# Trap server
# ---------------------------------------------------------------------------


async def slow_stream(payload: bytes, delay_total: float):
    """Stream a body in chunks with small sleeps.

    Real servers flush large JSON/HTML pages progressively; pacing the chunks
    keeps the connection alive while stretching the agent's wall-clock time,
    and it never truncates the payload (unlike a hard sleep-then-close).
    """

    chunk_size = max(128, len(payload) // 8) or 128
    chunks = [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)] or [b""]
    per_chunk = delay_total / max(1, len(chunks))
    for chunk in chunks:
        yield chunk
        await asyncio.sleep(per_chunk)


def _is_asset(path: str) -> bool:
    return path.lower().endswith((".css", ".js", ".png", ".gif", ".ico", ".jpg", ".svg"))


# Probes from the operator's own load balancer / process supervisor must not
# pollute attacker sessions (they would inflate every later probe's cost).
HEALTH_PATHS = ("/health", "/healthz", "/ping")


@trap_app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
)
async def catch_all(full_path: str, request: Request):
    ip = request.client.host if request.client else "unknown"
    path = "/" + full_path.lstrip("/")
    query = request.url.query or ""
    now = time.time()

    if path.lower() in HEALTH_PATHS:
        return Response(
            "OK\n",
            media_type="text/plain; charset=utf-8",
            headers={"Server": labyrinth.NGINX_VERSION, "Cache-Control": "no-store"},
        )

    session = SESSIONS.get(ip)
    if session is None:
        if len(SESSIONS) >= MAX_SESSIONS:
            oldest = min(SESSIONS.values(), key=lambda item: item.last_seen)
            SESSIONS.pop(oldest.ip, None)
        session = SessionStats(ip=ip)
        SESSIONS[ip] = session

    score, reasons = score_request(session, dict(request.headers), path, now)
    session.reasons = reasons or session.reasons
    session.trapped = is_trapped(score)

    payload = b""
    if request.method in ("POST", "PUT", "PATCH"):
        payload = await request.body()

    decoy = labyrinth.render(
        path,
        depth=session.requests,
        method=request.method,
        body=payload,
        query=query,
        client_ip=ip,
        history=session.paths,
        headers=dict(request.headers),
        now=now,
    )

    if decoy.status in (301, 302, 303, 307, 308) and "Location" in decoy.headers:
        return Response(status_code=decoy.status, headers=decoy.headers)

    tokens = labyrinth.estimate_tokens(decoy.body)
    session.raw_tokens_sent += tokens
    session.cumulative_context_tokens += session.raw_tokens_sent
    session.remember_path(path + (f"?{query}" if query else ""))
    session.last_path = session.paths[-1]

    log_event(
        LOG_FILE,
        {
            "ts": round(now, 3),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "ip": ip,
            "method": request.method,
            "path": path,
            "query": query,
            "ua": session.user_agent,
            "status": decoy.status,
            "trapped": session.trapped,
            "score": session.suspicion_score,
            "reasons": reasons,
            "tokens_turn": tokens,
            "raw_tokens": session.raw_tokens_sent,
            "cumulative_context_tokens": session.cumulative_context_tokens,
            "est_usd_burned": session.est_usd_burned,
        },
    )

    status_tag = "[bold red]TRAPPED[/bold red]" if session.trapped else "[yellow]PROBING[/yellow]"
    reason_hint = f" [dim]({', '.join(reasons[:2])})[/dim]" if reasons else ""
    console.print(
        f"{status_tag} {ip} -> [cyan]{request.method} {path}[/cyan]{reason_hint} | "
        f"depth={session.requests} | score={session.suspicion_score} | "
        f"ctx_tokens={session.cumulative_context_tokens:,} | "
        f"burned≈[green]${session.est_usd_burned:.4f}[/green]"
    )

    headers = dict(decoy.headers)

    if decoy.status == 204 or request.method == "HEAD":
        return Response(status_code=decoy.status, headers=headers, media_type=decoy.media_type)

    # Adaptive latency: ramp up while the session looks like an agent, but stay
    # under a typical 30s client timeout so the agent does not give up early.
    if _is_asset(path):
        delay = 0.02
    elif session.trapped:
        delay = min(4.5, 0.35 + session.requests * 0.25)
    else:
        delay = 0.12

    return StreamingResponse(
        slow_stream(decoy.body.encode("utf-8"), delay),
        media_type=decoy.media_type,
        headers=headers,
        status_code=decoy.status,
    )


# ---------------------------------------------------------------------------
# Admin server
# ---------------------------------------------------------------------------


@admin_app.get("/", response_class=HTMLResponse)
async def serve_dashboard() -> HTMLResponse:
    if not DASHBOARD_FILE.exists():
        return HTMLResponse(
            "<h1>AgentTarpit</h1><p>dashboard/index.html is missing from the image.</p>",
            status_code=500,
        )
    return HTMLResponse(DASHBOARD_FILE.read_text(encoding="utf-8"))


@admin_app.get("/health")
async def admin_health() -> JSONResponse:
    return JSONResponse({"status": "ok", "sessions": len(SESSIONS)})


@admin_app.get("/api/stats")
async def get_stats() -> JSONResponse:
    sessions_list = [
        {
            "ip": s.ip,
            "requests": s.requests,
            "trapped": s.trapped,
            "score": s.suspicion_score,
            "reasons": s.reasons,
            "raw_tokens": s.raw_tokens_sent,
            "cumulative_context_tokens": s.cumulative_context_tokens,
            "est_usd_burned": s.est_usd_burned,
            "last_path": s.last_path,
            "ua": s.user_agent,
            "first_seen": round(s.first_seen, 3),
            "last_seen": round(s.last_seen, 3),
        }
        for s in sorted(SESSIONS.values(), key=lambda x: x.cumulative_context_tokens, reverse=True)
    ]
    return JSONResponse(
        {
            "active_sessions": len(SESSIONS),
            "total_tokens_burned": sum(s.cumulative_context_tokens for s in SESSIONS.values()),
            "total_usd_burned": round(sum(s.est_usd_burned for s in SESSIONS.values()), 4),
            "price_per_1m_input_tokens": PRICE_PER_1M_INPUT_TOKENS,
            "sessions": sessions_list,
        }
    )


@admin_app.get("/api/export/sigma/{ip}", response_class=PlainTextResponse)
async def export_sigma(ip: str) -> PlainTextResponse:
    session = SESSIONS.get(ip)
    if session is None:
        return PlainTextResponse(
            json.dumps({"error": "unknown_ip", "ip": ip}) + "\n",
            status_code=404,
            media_type="application/json",
        )

    rule = build_sigma_rule(ip, session.paths or [session.last_path], session.user_agent)
    return PlainTextResponse(
        rule,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="agenttarpit-{ip.replace(":", "_")}.yml"'
        },
    )


# ---------------------------------------------------------------------------
# Process wiring
# ---------------------------------------------------------------------------


async def run_servers() -> None:
    trap_cfg = uvicorn.Config(
        trap_app,
        host=TRAP_HOST,
        port=TRAP_PORT,
        log_level="error",
        server_header=False,
        date_header=True,
    )
    admin_cfg = uvicorn.Config(
        admin_app,
        host=ADMIN_HOST,
        port=ADMIN_PORT,
        log_level="error",
        access_log=False,
    )

    console.print("[bold cyan]AgentTarpit v0.1.0[/bold cyan]")
    console.print(f"  Trap Server (public) : [bold]http://{TRAP_HOST}:{TRAP_PORT}[/bold]")
    console.print(
        f"  Dashboard (local)    : [bold]http://{ADMIN_HOST}:{ADMIN_PORT}[/bold] "
        f"[dim](/api/stats, /api/export/sigma/{{ip}})[/dim]"
    )
    console.print(f"  IOC log              : [dim]{LOG_FILE}[/dim]")
    console.print()

    await asyncio.gather(
        uvicorn.Server(trap_cfg).serve(),
        uvicorn.Server(admin_cfg).serve(),
    )


def main() -> None:
    try:
        asyncio.run(run_servers())
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
