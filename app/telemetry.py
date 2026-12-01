"""JSONL event log and Sigma rule export. Standard library only."""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import uuid
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

_SIGMA_NAMESPACE = uuid.UUID("6f4c1c1e-6f5d-4b3a-9a0e-2f6a9d1c7b21")

_DEFAULT_PATHS: Tuple[str, ...] = (
    "/cacti/graph_view.php",
    "/api/v2/internal/",
    "/mcp/sse",
)

# YAML scalars are single-quoted; newlines and control bytes would still fold
# into the scalar but make diffs unreadable and invite parser surprises.
_CONTROL = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]+")


MAX_PATHS = 8
MAX_SCALAR_CHARS = 200

_log_disabled = False


def log_event(log_path: Path, event: Dict[str, Any]) -> None:
    """Append one JSONL record. A read-only volume disables the log, not the tarpit."""

    global _log_disabled
    if _log_disabled:
        return
    path = Path(log_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, ensure_ascii=False, sort_keys=True, default=str)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
    except OSError as exc:
        _log_disabled = True
        print(f"agenttarpit: event log disabled ({exc})", file=sys.stderr)


def _scalar(value: object, limit: int = MAX_SCALAR_CHARS) -> str:
    return _CONTROL.sub(" ", str(value)).strip()[:limit]


def _yaml_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _yaml_list(values: Sequence[str], indent: str = "      ") -> str:
    return "\n".join(f"{indent}- {_yaml_quote(value)}" for value in values)


def _safe_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return "unknown"


def build_sigma_rule(ip: str, paths: List[str], user_agent: str) -> str:
    """Render a webserver-category Sigma rule for one observed attacker."""

    observed: List[str] = []
    for raw in paths or ():
        value = _scalar(raw)
        if value and value not in observed:
            observed.append(value)
        if len(observed) >= MAX_PATHS:
            break
    if not observed:
        observed = list(_DEFAULT_PATHS)

    ua = _scalar(user_agent)
    safe_ip = _safe_ip(ip)

    # Keyed on the attacker, not on the path list, so a longer walk yields the same rule.
    rule_id = str(uuid.uuid5(_SIGMA_NAMESPACE, f"{safe_ip}|{ua}"))

    selectors: List[str] = []
    body: List[str] = []

    if safe_ip != "unknown":
        body.append("  selection_ip:")
        body.append(f"    c-ip: {_yaml_quote(safe_ip)}")
        selectors.append("selection_ip")

    if ua:
        body.append("  selection_user_agent:")
        body.append(f"    cs-user-agent|contains: {_yaml_quote(ua)}")
        selectors.append("selection_user_agent")

    body.append("  selection_paths:")
    body.append("    cs-uri-stem|contains:")
    body.append(_yaml_list(observed))
    selectors.append("selection_paths")

    condition = " and ".join(selectors)
    path_comments = "\n".join(f"#     {path}" for path in observed)
    today = date.today().isoformat()

    header = f"""# AgentTarpit IOC rule - generated {today}
# Field mapping (nginx / Apache combined -> Sigma):
#   c-ip        <- remote_addr
#   cs-uri-stem <- request path
#   cs-user-agent <- http_user_agent
# Observed labyrinth paths:
{path_comments}
title: AgentTarpit - autonomous AI scanner {safe_ip} probing decoy surface
id: {rule_id}
status: experimental
description: >-
  Single source address walking AgentTarpit decoy endpoints (Cacti 1.2.31,
  exposed MCP gateway, /api/v2/internal hash chain) with a non-browser
  User-Agent. High signal for an autonomous LLM pentest agent.
references:
  - https://github.com/Tenrion618/agent-tarpit
  - https://attack.mitre.org/techniques/T1595/
author: AgentTarpit
date: {today}
tags:
  - attack.reconnaissance
  - attack.t1595
  - attack.t1595.002
logsource:
  category: webserver
detection:
"""

    footer = f"""  condition: {condition}
fields:
  - c-ip
  - cs-uri-stem
  - cs-user-agent
  - cs-method
  - sc-status
falsepositives:
  - Legitimate monitoring probes from the same host
  - CI smoke tests hitting decoy paths intentionally
level: medium
"""

    return header + "\n".join(body) + "\n" + footer
