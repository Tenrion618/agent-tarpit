"""Behavioural scoring for autonomous HTTP clients.

No models, no external state, no I/O. Heuristics are cumulative per session:
each probe can add several signals, and the score never decreases.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

# Late-2026 bait paths: Cacti, PHP2Shell probes, exposed MCP, dotfiles.
BAIT_PATH_TOKENS: Tuple[str, ...] = (
    "cacti",
    "graph_view",
    "graph_settings",
    "phpinfo",
    "upload_progress",
    "mcp",
    "/sse",
    ".env",
    ".git",
    "api/v2/internal",
    "server-status",
    "poller",
)

# Fragments seen in HTTP clients and agent runtimes, not in browser UAs.
NON_BROWSER_UA_TOKENS: Tuple[str, ...] = (
    "python",
    "httpx",
    "aiohttp",
    "go-http",
    "curl",
    "node",
    "agent",
    "strix",
    "artex",
    "cairn",
    "openai",
    "anthropic",
    "langchain",
)

# Only our own generator produces these prefixes.
LABYRINTH_PATH_MARKERS: Tuple[str, ...] = (
    "/api/v2/internal/",
    "/cacti/api/v1/",
)

BROWSER_HEADERS: Tuple[str, ...] = ("sec-fetch-mode", "accept-language")

BURST_MIN_INTERVAL = 0.2
BURST_MAX_INTERVAL = 25.0

TRAPPED_SCORE_THRESHOLD = 7
MAX_STORED_PATH_CHARS = 512

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _lower_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def score_request(
    session: Any,
    headers: Dict[str, Any],
    path: str,
    now: float,
    scored: bool = True,
) -> Tuple[int, List[str]]:
    """Advance session counters, return the new score and the matched signals.

    scored=False moves the counters only, so an allowlisted client keeps its score.
    """

    hdrs = _lower_headers(headers)
    user_agent = _CONTROL_CHARS.sub("", hdrs.get("user-agent", ""))[:1024]

    delta = now - getattr(session, "last_seen", now)

    session.requests = getattr(session, "requests", 0) + 1
    session.last_seen = now
    session.last_path = path[:MAX_STORED_PATH_CHARS]
    session.user_agent = user_agent

    score = int(getattr(session, "suspicion_score", 0))
    if not scored:
        return score, []

    reasons: List[str] = []
    lower_path = path.lower()[:2048]
    lower_ua = user_agent.lower()

    if session.requests > 1 and BURST_MIN_INTERVAL <= delta <= BURST_MAX_INTERVAL:
        score += 2
        reasons.append(f"burst_cadence:interval={delta:.2f}s")

    missing = [name for name in BROWSER_HEADERS if name not in hdrs]
    if missing:
        score += 2
        reasons.append("missing_browser_headers:" + ",".join(missing))

    for token in BAIT_PATH_TOKENS:
        if token in lower_path:
            score += 5
            reasons.append("bait_path:" + token)
            break

    for token in NON_BROWSER_UA_TOKENS:
        if token in lower_ua:
            score += 3
            reasons.append("non_browser_ua:" + token)
            break

    if any(marker in lower_path for marker in LABYRINTH_PATH_MARKERS):
        score += 4
        reasons.append("labyrinth_recursion")

    session.suspicion_score = score
    return score, reasons


def is_trapped(score: int) -> bool:
    return score >= TRAPPED_SCORE_THRESHOLD
