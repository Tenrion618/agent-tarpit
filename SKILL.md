---
name: agent-tarpit
description: Deploy the AgentTarpit decoy surface and read its telemetry when you need to detect, slow down or measure autonomous AI scanning agents (LLM pentesters, browser-use agents, MCP crawlers). Use when a task involves honeypots, tarpits, attacker token/cost analysis, or exporting Sigma rules for scanner traffic.
---

# AgentTarpit skill

AgentTarpit is a deterministic, zero-LLM-cost honeypot and tarpit. It serves
believable late-2026 bait (Cacti 1.2.31, exposed PHP-FPM, an internal MCP
gateway, a half-migrated `/api/v2` surface) and chains every response into a
SHA-256-derived labyrinth. An autonomous agent that follows the links spends
its own context window and token budget, while the operator gets structured
telemetry and ready-to-ship Sigma rules.

Nothing on the trap surface calls an LLM. The only model in the loop is the
attacker's.

## When to invoke this skill

- You need to know whether a client hitting your stack is a browser or an agent.
- You want to measure how many tokens an autonomous scanner burns on a decoy.
- You need IOCs (IP, User-Agent, path sequence) for scanner traffic.
- You want a Sigma rule generated from observed behaviour.
- You are benchmarking an agent runtime (Strix, ARTEX, Cairn, custom loops).

## Start it

```bash
docker compose up -d
# or, without Docker:
PYTHONPATH=. python app/main.py
```

- Trap server: `http://127.0.0.1:8080` — expose this to the thing you want to trap.
- Dashboard: `http://127.0.0.1:9090` — localhost only, do not publish.

## Read the telemetry

```bash
curl -s http://127.0.0.1:9090/api/stats | python3 -m json.tool
```

Key fields:

| Field | Meaning |
| --- | --- |
| `active_sessions` | distinct source addresses seen |
| `total_tokens_burned` | cumulative prompt tokens the tarpit made the attacker re-send |
| `total_usd_burned` | the same number priced at `TARPIT_PRICE_PER_1M` (default $5 / 1M input tokens) |
| `sessions[].trapped` | behavioural score crossed the threshold (agent-like client) |
| `sessions[].score` | raw suspicion score |
| `sessions[].requests` | probes served, i.e. loop depth |
| `sessions[].est_usd_burned` | per-session cost estimate |

`total_tokens_burned` is intentionally not "tokens served". An agent resends its
whole transcript each turn, so the tarpit charges it the running sum of all
payloads so far — that is what makes cost grow quadratically with depth.

## Export a Sigma rule

```bash
curl -s http://127.0.0.1:9090/api/export/sigma/203.0.113.7 -o agenttarpit.yml
```

The rule keys off `c-ip`, `cs-user-agent|contains` and observed
`cs-uri-stem` values, with a deterministic `id` per attacker so re-exports do
not create duplicates. Field mapping to nginx/apache combined logs is documented
as comments at the top of the generated YAML.

## Run the bundled attacker benchmark

```bash
LLM_URL=http://127.0.0.1:8081/v1/chat/completions \
LLM_MODEL=qwen3.8-27b \
python scripts/test_attacker.py --steps 15 --out docs/benchmark_qwen.json
```

The script turns a local OpenAI-compatible model into an autonomous HTTP
scanner: it parses each response, picks one next request, and records the real
`usage.prompt_tokens` reported by the server. Use it to compare models,
prompts or decoy generations.

## Interpreting the signals

| Score | Signal |
| --- | --- |
| +2 | burst cadence: 0.2–25 s between probes |
| +2 | missing `sec-fetch-mode` / `accept-language` |
| +5 | 2026 bait path (cacti, mcp/sse, .env, api/v2/internal, …) |
| +3 | non-browser User-Agent (httpx, python, curl, node, agent, strix, …) |
| +4 | recursing into the labyrinth hash chain |

Threshold for `trapped` is 7. A browser-less health check scores 5 and stays
`PROBING`; an agent
that starts at `/cacti/graph_view.php` crosses it on the first request.

## Operational notes

- Keep the dashboard bound to `127.0.0.1`; it has no auth by design.
- `logs/trapped_sessions.jsonl` is append-only and safe to tail or ship.
- Decoys are deterministic per path — the same path returns the same body and
  ETag, so caches behave and repeated probing looks like a real backend.
- Responses are delayed and streamed in chunks (adaptive, capped at 4.5 s) to
  stretch wall-clock time without tripping client timeouts.
