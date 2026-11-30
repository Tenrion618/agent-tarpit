---
name: agent-tarpit
description: Deploy the AgentTarpit decoy surface and read its telemetry when a task involves detecting, slowing or measuring autonomous AI scanning agents (LLM pentesters, browser agents, MCP crawlers). Covers honeypots, tarpits, attacker token and cost analysis, and Sigma rule export for scanner traffic.
---

# AgentTarpit

Deterministic honeypot and tarpit. It serves plausible late-2026 bait (Cacti
1.2.31, exposed PHP-FPM, an internal MCP gateway, a half-migrated `/api/v2`) and
chains every response into a SHA-256 labyrinth. An agent that follows the links
spends its own context window and token budget.

The trap surface calls no model. The only model in the loop is the attacker's.

## When to use

- You need to know whether a client hitting your stack is a browser or an agent.
- You want to measure how many tokens an autonomous scanner burns on a decoy.
- You need IOCs (IP, User-Agent, path sequence) for scanner traffic.
- You want a Sigma rule generated from observed behavior.
- You are benchmarking an agent runtime.

## Start

```bash
docker compose up -d
# without Docker:
PYTHONPATH=. python app/main.py
```

- Trap server: `http://127.0.0.1:8080`. Expose this to the client you want to trap.
- Dashboard: `http://127.0.0.1:9090`. Published on the host loopback only, do not expose it further.

Behind a reverse proxy, start with `TARPIT_TRUST_PROXY=1` so the recorded IP
comes from `X-Forwarded-For` (first valid address) or `X-Real-IP`.

If your host UID is not 1000, start compose with `TARPIT_UID=$(id -u)
TARPIT_GID=$(id -g) docker compose up -d` so the bind-mounted `logs/` directory
stays writable.

## Read telemetry

```bash
curl -s 'http://127.0.0.1:9090/api/stats?limit=50' | python3 -m json.tool
```

`limit` defaults to 200 and is capped at 5000. Totals and `active_sessions`
always cover every session in memory.

| Field | Meaning |
| --- | --- |
| `active_sessions` | distinct source addresses seen |
| `total_tokens_burned` | cumulative prompt tokens the tarpit made the attacker resend |
| `total_usd_burned` | that number priced at `TARPIT_PRICE_PER_1M` (default $5 per 1M input tokens) |
| `sessions[].trapped` | score crossed the threshold (agent-like client) |
| `sessions[].score` | raw suspicion score |
| `sessions[].requests` | probes served |
| `sessions[].est_usd_burned` | per-session cost estimate |

`total_tokens_burned` is not "tokens served". An agent resends its whole
transcript each turn, so the counter charges it the running sum of every payload
sent so far. Cost therefore grows with depth.

## Export Sigma

```bash
curl -s http://127.0.0.1:9090/api/export/sigma/203.0.113.7 -o agenttarpit.yml
```

The rule matches `c-ip`, `cs-user-agent|contains` and observed `cs-uri-stem`
values (path only). The `id` is derived from the address and User-Agent, so
re-exports do not create duplicates. Unknown IPs return 404, malformed IPs
return 400.

## Run the benchmark

```bash
LLM_URL=http://127.0.0.1:8081/v1/chat/completions \
LLM_MODEL=qwen3.8-27b \
python scripts/test_attacker.py --steps 15 --out docs/benchmark_qwen.json
```

The script drives any OpenAI-compatible endpoint as an autonomous HTTP scanner,
one request per turn, and records the server-reported token usage. To rebuild a
run without a model, `python scripts/replay_benchmark.py docs/benchmark_qwen.json`
sends a recorded trace to the running tarpit.

## Signals

| Score | Signal |
| --- | --- |
| +2 | burst cadence: 0.2-25 s between probes |
| +2 | missing `sec-fetch-mode` or `accept-language` |
| +5 | 2026 bait path (cacti, mcp/sse, .env, api/v2/internal) |
| +3 | non-browser User-Agent (httpx, python, curl, node, agent, strix) |
| +4 | recursion into the labyrinth hash chain |

Threshold for `trapped` is 7. A bare curl request to a non-bait path scores 5
and stays `PROBING`; an agent that starts at `/cacti/graph_view.php` crosses 7 on
the first request.

## Operations

- Keep the dashboard on `127.0.0.1`. It has no auth by design.
- `TARPIT_ALLOWLIST` (comma-separated IPs or CIDRs) keeps uptime checks and CI
  out of the score: they are served and logged, never `trapped`.
- `logs/trapped_sessions.jsonl` is append-only and safe to tail or ship. Paths
  are truncated to 512 characters, request bodies are capped by
  `TARPIT_MAX_BODY_BYTES` (default 64 KiB).
- Decoys are deterministic per path: same body, same ETag, so caches behave.
- Responses stream in chunks with adaptive delay, capped at 4.5 s.
