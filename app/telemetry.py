"""Telemetry helpers: JSONL event log and Sigma rule generation.

Only the standard library is used so the module can be vendored into a sidecar
or a Lambda handler without dragging FastAPI along.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

# Stable namespace so the same attacker always yields the same rule id.
_SIGMA_NAMESPACE = uuid.UUID("6f4c1c1e-6f5d-4b3a-9a0e-2f6a9d1c7b21")

_DEFAULT_PATHS: Tuple[str, ...] = (
    "/cacti/graph_view.php",
    "/api/v2/internal/",
    "/mcp/sse",
)


def log_event(log_path: Path, event: Dict[str, Any]) -> None:
    """Append one JSON object to ``log_path`` as a JSONL line.

    The parent directory is created on demand and the file is flushed so that
    ``tail -f logs/trapped_sessions.jsonl`` sees events immediately.
    """

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event, ensure_ascii=False, sort_keys=True, default=str)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def _yaml_quote(value: str) -> str:
    """Single-quote a scalar for YAML, escaping embedded quotes."""

    return "'" + str(value).replace("'", "''") + "'"


def _yaml_list(values: Sequence[str], indent: str = "      ") -> str:
    return "\n".join(f"{indent}- {_yaml_quote(value)}" for value in values)


def build_sigma_rule(ip: str, paths: List[str], user_agent: str) -> str:
    """Return a valid Sigma rule (YAML text) matching this attacker.

    The rule keys off one source address, the agent User-Agent and the
    labyrinth paths it was seen walking.  Unused selectors (for example an
    empty User-Agent) are omitted and the condition is adapted accordingly.
    """

    observed_paths = [p for p in (paths or []) if p]
    if not observed_paths:
        observed_paths = list(_DEFAULT_PATHS)

    # De-duplicate while preserving order, keep the YAML readable.
    unique_paths: List[str] = []
    for item in observed_paths:
        if item not in unique_paths:
            unique_paths.append(item)
    unique_paths = unique_paths[:8]

    rule_id = str(uuid.uuid5(_SIGMA_NAMESPACE, f"{ip}|{user_agent}|{'|'.join(unique_paths)}"))

    selectors: List[str] = []
    body: List[str] = []

    if ip:
        body.append("  selection_ip:")
        body.append(f"    c-ip: {_yaml_quote(ip)}")
        selectors.append("selection_ip")

    if user_agent:
        body.append("  selection_user_agent:")
        body.append(f"    cs-user-agent|contains: {_yaml_quote(user_agent)}")
        selectors.append("selection_user_agent")

    body.append("  selection_paths:")
    body.append("    cs-uri-stem|contains:")
    body.append(_yaml_list(unique_paths))
    selectors.append("selection_paths")

    condition = " and ".join(selectors) if selectors else "selection_paths"

    per_path_lines = "\n".join(
        f"#     {path}" for path in unique_paths
    )

    header = f"""# AgentTarpit IOC rule — generated {date.today().isoformat()}
# Field mapping (nginx / Apache combined -> Sigma):
#   c-ip        <- remote_addr
#   cs-uri-stem <- request path
#   cs-user-agent <- http_user_agent
# Observed labyrinth paths:
{per_path_lines}
title: AgentTarpit - autonomous AI scanner {ip or 'unknown'} probing decoy surface
id: {rule_id}
status: experimental
description: >-
  Single source address walking AgentTarpit decoy endpoints (Cacti 1.2.31,
  exposed MCP gateway, /api/v2/internal hash chain) with a non-browser
  User-Agent.  High signal for an autonomous LLM pentest agent.
references:
  - https://github.com/Tenrion618/agent-tarpit
  - https://attack.mitre.org/techniques/T1595/
author: AgentTarpit
date: {date.today().isoformat()}
tags:
  - attack.discovery
  - attack.t1595
  - attack.automated_exfiltration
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
