"""AgentTarpit entry point.

Two ASGI apps share one process:
  trap_app  0.0.0.0:8080    public decoy surface
  admin_app 127.0.0.1:9090  dashboard, stats, Sigma export

Run with PYTHONPATH=. python app/main.py
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import sys
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Tuple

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
from rich.markup import escape as markup_escape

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

PRICE_PER_1M_INPUT_TOKENS = float(os.getenv("TARPIT_PRICE_PER_1M", "5.0"))

MAX_SESSIONS = int(os.getenv("TARPIT_MAX_SESSIONS", "5000"))
MAX_STORED_PATHS = 25
MAX_PATH_CHARS = 512
MAX_BODY_BYTES = int(os.getenv("TARPIT_MAX_BODY_BYTES", str(64 * 1024)))
STATS_DEFAULT_LIMIT = 200
STATS_MAX_LIMIT = 5000

# Only trust X-Forwarded-For / X-Real-IP when explicitly enabled.
TRUST_PROXY = os.getenv("TARPIT_TRUST_PROXY", "0").strip().lower() in ("1", "true", "yes", "on")

HEALTH_PATHS = ("/health", "/healthz", "/ping")

console = Console()

_SAFE_FILENAME = re.compile(r"[^0-9A-Za-z.:-]")

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

MAX_SESSION_REASONS = 12


def load_allowlist(raw: str) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse TARPIT_ALLOWLIST: comma-separated addresses or CIDR blocks."""

    networks = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            print(f"agenttarpit: ignoring allowlist entry {item!r}", file=sys.stderr)
    return networks


# Served and logged like any other client, but never scored: uptime checks, CI, your own browser.
ALLOWLIST = tuple(load_allowlist(os.getenv("TARPIT_ALLOWLIST", "")))


def sanitize_for_console(value: str, limit: int = 512) -> str:
    """Strip control bytes and escape rich markup so request data stays literal."""

    return markup_escape(_CONTROL_CHARS.sub("", str(value))[:limit])


def merge_reasons(seen: List[str], reasons: List[str]) -> List[str]:
    """Union of the signals matched so far; the cadence entry drops its per-request interval."""

    merged = list(seen)
    for reason in reasons:
        kind = reason.partition(":")[0]
        entry = kind if kind == "burst_cadence" else reason
        if entry not in merged:
            merged.append(entry)
    return merged[-MAX_SESSION_REASONS:]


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
    # A model resends its transcript every turn, so input cost grows with the
    # running sum of all payloads served so far, not with raw_tokens_sent.
    cumulative_context_tokens: int = 0
    last_path: str = "/"
    user_agent: str = ""
    paths: List[str] = field(default_factory=list)

    @property
    def est_usd_burned(self) -> float:
        return round((self.cumulative_context_tokens / 1_000_000) * PRICE_PER_1M_INPUT_TOKENS, 4)

    def remember_path(self, path: str) -> None:
        self.paths.append(path[:MAX_PATH_CHARS])
        if len(self.paths) > MAX_STORED_PATHS:
            del self.paths[:-MAX_STORED_PATHS]


SESSIONS: Dict[str, SessionStats] = {}

trap_app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, title="cacti-ops")
admin_app = FastAPI(title="AgentTarpit Telemetry", docs_url=None, redoc_url=None)


def get_or_create_session(ip: str) -> SessionStats:
    """Return the session for ip, evicting the least recently seen one at capacity."""

    session = SESSIONS.get(ip)
    if session is not None:
        return session
    if len(SESSIONS) >= MAX_SESSIONS:
        oldest = min(SESSIONS.values(), key=lambda item: item.last_seen)
        SESSIONS.pop(oldest.ip, None)
    session = SessionStats(ip=ip)
    SESSIONS[ip] = session
    return session


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_allowlisted(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in ALLOWLIST)


def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for", "")
        first = forwarded.split(",")[0].strip()
        if first and is_valid_ip(first):
            return first
        real = request.headers.get("x-real-ip", "").strip()
        if real and is_valid_ip(real):
            return real
    return request.client.host if request.client else "unknown"


async def read_body_limited(request: Request, limit: int) -> Tuple[bytes, bool]:
    """Buffer at most limit bytes; the second item is True on overflow."""

    chunks: List[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            return b"", True
        chunks.append(chunk)
    return b"".join(chunks), False


async def slow_stream(payload: bytes, delay_total: float):
    chunk_size = max(128, len(payload) // 8) or 128
    chunks = [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)] or [b""]
    per_chunk = delay_total / max(1, len(chunks))
    for chunk in chunks:
        yield chunk
        await asyncio.sleep(per_chunk)


def _is_asset(path: str) -> bool:
    return path.lower().endswith((".css", ".js", ".png", ".gif", ".ico", ".jpg", ".svg"))


def _log(
    ip: str,
    session: SessionStats,
    request: Request,
    status: int,
    path: str,
    query: str,
    reasons: List[str],
    tokens: int,
) -> None:
    log_event(
        LOG_FILE,
        {
            "ts": round(time.time(), 3),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "ip": ip,
            "method": request.method,
            "path": path[:MAX_PATH_CHARS],
            "query": query[:MAX_PATH_CHARS],
            "ua": session.user_agent,
            "status": status,
            "trapped": session.trapped,
            "score": session.suspicion_score,
            "reasons": reasons,
            "tokens_turn": tokens,
            "raw_tokens": session.raw_tokens_sent,
            "cumulative_context_tokens": session.cumulative_context_tokens,
            "est_usd_burned": session.est_usd_burned,
        },
    )


@trap_app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
)
async def catch_all(full_path: str, request: Request):
    ip = client_ip(request)
    path = "/" + full_path.lstrip("/")
    query = request.url.query or ""
    now = time.time()

    if path.lower().rstrip("/") in HEALTH_PATHS:
        return Response(
            "OK\n",
            media_type="text/plain; charset=utf-8",
            headers={"Server": labyrinth.NGINX_VERSION, "Cache-Control": "no-store"},
        )

    session = get_or_create_session(ip)

    body = b""
    if request.method in ("POST", "PUT", "PATCH"):
        body, too_large = await read_body_limited(request, MAX_BODY_BYTES)
        if too_large:
            payload = (
                "<html><head><title>413 Request Entity Too Large</title></head>"
                "<body><center><h1>413 Request Entity Too Large</h1></center>"
                f"<hr><center>{labyrinth.NGINX_VERSION}</center></body></html>\n"
            )
            session.trapped = is_trapped(session.suspicion_score)
            _log(ip, session, request, 413, path, query, [], 0)
            return Response(
                payload,
                status_code=413,
                media_type="text/html; charset=utf-8",
                headers={"Server": labyrinth.NGINX_VERSION, "Connection": "close"},
            )

    score, reasons = score_request(
        session, dict(request.headers), path, now, scored=not is_allowlisted(ip)
    )
    session.reasons = merge_reasons(session.reasons, reasons)
    session.trapped = is_trapped(score)

    try:
        decoy = labyrinth.render(
            path,
            depth=labyrinth.path_depth(path),
            method=request.method,
            body=body,
            query=query,
            client_ip=ip,
            history=session.paths,
            headers=dict(request.headers),
            now=now,
            request_id=request.headers.get("x-request-id", ""),
        )
    except Exception:  # noqa: BLE001 - a broken page must not reveal a stack trace
        traceback.print_exc()
        return Response(
            "<html><head><title>500 Internal Server Error</title></head>"
            "<body><center><h1>500 Internal Server Error</h1></center>"
            f"<hr><center>{labyrinth.NGINX_VERSION}</center></body></html>\n",
            status_code=500,
            media_type="text/html; charset=utf-8",
            headers={"Server": labyrinth.NGINX_VERSION},
        )

    # HEAD, 204 and redirects carry no body, so there is nothing to charge for.
    charged = request.method != "HEAD" and decoy.status != 204 and bool(decoy.body)
    tokens = labyrinth.estimate_tokens(decoy.body) if charged else 0
    session.raw_tokens_sent += tokens
    session.cumulative_context_tokens += session.raw_tokens_sent
    # Sigma's cs-uri-stem is the path alone; the query is logged separately.
    session.remember_path(path)
    session.last_path = session.paths[-1]

    _log(ip, session, request, decoy.status, path, query, reasons, tokens)

    status_tag = "[bold red]TRAPPED[/bold red]" if session.trapped else "[yellow]PROBING[/yellow]"
    reason_hint = (
        f" [dim]({sanitize_for_console(', '.join(reasons[:2]), 160)})[/dim]" if reasons else ""
    )
    console.print(
        f"{status_tag} {sanitize_for_console(ip, 64)} -> "
        f"[cyan]{sanitize_for_console(request.method, 16)} "
        f"{sanitize_for_console(path, 512)}[/cyan]{reason_hint} | "
        f"depth={session.requests} | score={session.suspicion_score} | "
        f"ctx_tokens={session.cumulative_context_tokens:,} | "
        f"burned~[green]${session.est_usd_burned:.4f}[/green]"
    )

    headers = dict(decoy.headers)

    if decoy.status in (301, 302, 303, 307, 308) and "Location" in headers:
        return Response(status_code=decoy.status, headers=headers)

    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("X-Cluster", labyrinth.CLUSTER)
    headers.setdefault("Vary", "Accept-Encoding")

    # A cached decoy answers If-None-Match the way nginx+PHP would.
    etag = headers.get("ETag")
    if etag and request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)

    if decoy.status == 204 or request.method == "HEAD":
        return Response(status_code=decoy.status, headers=headers, media_type=decoy.media_type)

    if _is_asset(path):
        delay = 0.02
    elif session.trapped:
        # Flat, not ramped: a rising delay per request is easy to spot in a trace.
        delay = 0.18
    else:
        delay = 0.08

    return StreamingResponse(
        slow_stream(
            decoy.body.encode("latin-1" if decoy.media_type.startswith("image/") else "utf-8"),
            delay,
        ),
        media_type=decoy.media_type,
        headers=headers,
        status_code=decoy.status,
    )


@admin_app.get("/", response_class=HTMLResponse)
async def serve_dashboard() -> HTMLResponse:
    if not DASHBOARD_FILE.exists():
        return HTMLResponse(
            "<h1>AgentTarpit</h1><p>dashboard/index.html is missing.</p>",
            status_code=500,
        )
    return HTMLResponse(DASHBOARD_FILE.read_text(encoding="utf-8"))


@admin_app.get("/health")
async def admin_health() -> JSONResponse:
    return JSONResponse({"status": "ok", "sessions": len(SESSIONS)})


@admin_app.get("/api/stats")
async def get_stats(limit: int = STATS_DEFAULT_LIMIT) -> JSONResponse:
    limit = max(1, min(limit, STATS_MAX_LIMIT))
    ordered = sorted(
        SESSIONS.values(), key=lambda x: x.cumulative_context_tokens, reverse=True
    )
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
        for s in ordered[:limit]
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


@admin_app.get("/api/export/sigma/{ip}")
async def export_sigma(ip: str):
    session = SESSIONS.get(ip)
    if session is None:
        if not is_valid_ip(ip):
            return JSONResponse({"error": "invalid_ip", "ip": ip[:64]}, status_code=400)
        return JSONResponse({"error": "unknown_ip", "ip": ip[:64]}, status_code=404)

    rule = build_sigma_rule(ip, session.paths or [session.last_path], session.user_agent)
    filename = _SAFE_FILENAME.sub("_", ip)
    return PlainTextResponse(
        rule,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="agenttarpit-{filename}.yml"'},
    )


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

    console.print("[bold cyan]AgentTarpit v0.1.2[/bold cyan]")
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
