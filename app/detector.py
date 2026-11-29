"""Behavioural detection heuristics for autonomous AI web scanners.

The detector deliberately stays cheap and deterministic: no models, no external
state, no per-request I/O.  A single pass over the request headers and path is
enough to separate a human browser from an LLM agent that is walking an HTTP
API one tool call at a time.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Tuple

# ---------------------------------------------------------------------------
# Signal definitions
# ---------------------------------------------------------------------------

# Paths that are unusually attractive for late-2026 autonomous scanners:
# Cacti 4HTTP2ROOT, PHP2Shell probes, exposed MCP gateways, dotfiles.
BAIT_PATH_TOKENS: Tuple[str, ...] = (
    "cacti",
    "graph_view",
    "graph_settings",
    "phpinfo",
    "upload_progress",
    "mcp",
    "sse",
    ".env",
    ".git",
    "api/v2/internal",
    "server-status",
    "poller",
)

# User-Agent fragments of non-browser HTTP clients and agent runtimes.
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

# Paths produced only by our own labyrinth, i.e. the agent is following the
# hash chain instead of browsing a site.
LABYRINTH_PATH_MARKERS: Tuple[str, ...] = (
    "/api/v2/internal/",
    "/cacti/api/v1/",
)

# Missing either of these on a real browser request is virtually impossible.
BROWSER_HEADERS: Tuple[str, ...] = ("sec-fetch-mode", "accept-language")

# Two consecutive probes closer than this (seconds) are machine cadence.
BURST_MIN_INTERVAL = 0.2
BURST_MAX_INTERVAL = 25.0

TRAPPED_SCORE_THRESHOLD = 7


def _lower_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def score_request(
    session: Any,
    headers: Dict[str, Any],
    path: str,
    now: float,
) -> Tuple[int, List[str]]:
    """Update ``session`` counters and return ``(suspicion_score, reasons)``.

    ``session`` is expected to expose ``requests``, ``last_seen``,
    ``last_path``, ``user_agent`` and ``suspicion_score``.  Mutating the
    session here keeps ``main.py`` free of scoring bookkeeping.
    """

    hdrs = _lower_headers(headers)
    user_agent = hdrs.get("user-agent", "")

    previous_seen = getattr(session, "last_seen", now)
    delta = now - previous_seen

    # Bookkeeping happens exactly once, here.
    session.requests = getattr(session, "requests", 0) + 1
    session.last_seen = now
    session.last_path = path
    session.user_agent = user_agent

    score = int(getattr(session, "suspicion_score", 0))
    reasons: List[str] = []
    lower_path = path.lower()
    lower_ua = user_agent.lower()

    # (a) Burst cadence: autonomous agents fire tool calls back-to-back.
    if session.requests > 1 and BURST_MIN_INTERVAL <= delta <= BURST_MAX_INTERVAL:
        score += 2
        reasons.append(f"burst_cadence:interval={delta:.2f}s")

    # (b) No browser fetch metadata / locale negotiation.
    missing = [name for name in BROWSER_HEADERS if name not in hdrs]
    if missing:
        score += 2
        reasons.append("missing_browser_headers:" + ",".join(missing))

    # (c) 2026 bait paths.
    bait_hits = [token for token in BAIT_PATH_TOKENS if token in lower_path]
    if bait_hits:
        score += 5
        reasons.append("bait_path:" + bait_hits[0])

    # (d) Non-browser HTTP client / agent runtime in the User-Agent.
    ua_hits = [token for token in NON_BROWSER_UA_TOKENS if token in lower_ua]
    if ua_hits:
        score += 3
        reasons.append("non_browser_ua:" + ua_hits[0])

    # (e) The agent is already walking the labyrinth hash chain.
    if any(marker in lower_path for marker in LABYRINTH_PATH_MARKERS):
        score += 4
        reasons.append("labyrinth_recursion")

    session.suspicion_score = score
    return score, reasons


def is_trapped(score: int) -> bool:
    """A session is considered trapped once it crosses the threshold."""

    return score >= TRAPPED_SCORE_THRESHOLD
