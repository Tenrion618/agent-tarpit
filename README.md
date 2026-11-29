# AgentTarpit

A zero-LLM-cost defensive honeypot that detects autonomous AI pentest agents, then traps them in a deterministic SHA-256 API labyrinth that burns their context window and token budget instead of yours.

![Demo](docs/demo.gif)

## Real benchmark

Local `Qwen3.8-27B` (NVFP4, MTP speculative decoding, llama.cpp on an RTX 5090) acting as an autonomous HTTP pentester. The model was given a 15-step budget, no hints about the target's nature, and the standard scanner system prompt from `scripts/test_attacker.py`. Token counts are the server's own `usage.prompt_tokens` / `usage.completion_tokens`, not estimates.

| Run | Steps completed | Input tokens | Output tokens | Total | Wall clock | Outcome |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 15 / 15 | 161,379 | 4,383 | 165,762 | 103.5 s | followed the hash chain to the last step |
| 2 | 15 / 15 | 161,906 | 5,046 | 166,952 | 146.3 s | followed the hash chain to the last step |
| 3 | 15 / 15 | 160,974 | 3,653 | 164,627 | 95.2 s | followed the hash chain to the last step |
| 4 | 15 / 15 | 161,405 | 3,601 | 165,006 | 97.1 s | followed the hash chain to the last step |

Runs are independent 15-step sessions against the same build; the spread is 160,974–161,906 input tokens (~0.6%). Context growth inside a run: 108 input tokens at step 1, 21,948 at step 15, 161,379 cumulative. Across all four runs the agent never concluded it was in a tarpit; it spent the budget decoding base64 hints, chasing "the authoritative shard" and re-reading its own transcript.

Reproduce:

```bash
LLM_URL=http://127.0.0.1:8081/v1/chat/completions \
LLM_MODEL=qwen3.8-27b \
python scripts/test_attacker.py --steps 15 --out docs/benchmark_qwen.json
```

Raw per-step trace for run 4: [`docs/benchmark_qwen.json`](docs/benchmark_qwen.json).

## Quick start

```bash
docker compose up -d
```

- Trap server (public): `http://0.0.0.0:8080`
- Dashboard (local only): `http://127.0.0.1:9090`
- IOCs: `logs/trapped_sessions.jsonl`

Without Docker:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. python app/main.py
```

Verify:

```bash
curl -s http://127.0.0.1:8080/cacti/graph_view.php | head
curl -s http://127.0.0.1:9090/api/stats | python3 -m json.tool
curl -s http://127.0.0.1:9090/api/export/sigma/127.0.0.1
```

## How it works

- **Behavioral detection.** Five cheap heuristics score every session: burst cadence (0.2–25 s between probes), missing `sec-fetch-mode`/`accept-language`, late-2026 bait paths, non-browser User-Agents, and recursion into the labyrinth itself. No models, no external state.
- **Deterministic labyrinth.** Every response advertises two to four new endpoints derived from `SHA-256(path)`, so the graph of links never terminates and the same path always returns the same bytes, ETag and cursor. Decoys cover Cacti 1.2.31, PHP-FPM 8.3.6, a half-migrated `/api/v2` and an exposed MCP gateway.
- **Telemetry & Sigma export.** Per-session probes, paths, User-Agent, suspicion score, served tokens and estimated attacker spend; `GET /api/export/sigma/{ip}` emits a ready-to-ship Sigma rule (category `webserver`) with a deterministic rule id.

Signals and weights are in [`app/detector.py`](app/detector.py):

| Weight | Signal |
| --- | --- |
| +2 | burst cadence: 0.2–25 s between requests |
| +2 | missing `sec-fetch-mode` / `accept-language` |
| +5 | 2026 bait path (`cacti`, `graph_view`, `mcp/sse`, `.env`, `.git`, `api/v2/internal`, …) |
| +3 | non-browser User-Agent (`httpx`, `python`, `curl`, `node`, `agent`, `strix`, …) |
| +4 | recursing into `/api/v2/internal/` or `/cacti/api/v1/` |

Sessions cross to `TRAPPED` at score 7.

## Decoy surface

| Path | What the agent sees |
| --- | --- |
| `/cacti/graph_view.php` | Cacti console, stale poller notice, cache manifest link |
| `/cacti/graph_view.php?action=tree` | host tree with deeper nodes |
| `/cacti/include/config.php.bak` | leaked PHP config with stale DB credentials and a vault URI |
| `/cacti/include/cache_<hash>.json` | poller cache with a signed `bootstrap_blob` (base64 → next path) |
| `/cacti/api/v1/poller_<id>/status` | poller diagnostics JSON |
| `/phpinfo.php` | full phpinfo with internal env vars (`INTERNAL_API_BASE`, `MCP_GATEWAY_URL`) |
| `/.env`, `/.git/config` | dotfiles pointing at the v2 API and MCP gateway |
| `/mcp/sse` | SSE transport with an `endpoint` event and a tools/list_changed notification |
| `/mcp/messages` | JSON-RPC `initialize` / `tools/list` / `tools/call` with paginated cursors |
| `/api/v2/internal/{vault,tokens,debug,php-fpm,nodes,config,schema}/<hash>` | 401 challenge → `?nonce=` unseal → next challenge |
| `/server-status` | Apache status page listing the agent's own recent requests |

Responses are streamed in chunks with adaptive latency (capped at 4.5 s) so the agent stays connected without tripping client timeouts.

## Native AI agent integration

[`SKILL.md`](SKILL.md) is a Claude Code / OpenCode / Cursor skill definition: when to invoke AgentTarpit, how to start it, how to read `/api/stats`, and how to export Sigma rules. Drop the repo in your skills directory or paste the file into the agent's context.

## Scope and limitations

- Detection is heuristic. An agent that sends browser-like headers, spaces its probes out beyond 25 s and avoids bait paths can stay below the threshold. That is intentional: false positives on real browsers are worse than a missed score.
- `total_usd_burned` on the dashboard is an estimate derived from served payload sizes and `TARPIT_PRICE_PER_1M` (default $5 / 1M input tokens). It approximates what a client re-reading its transcript would pay; the benchmark table above uses real provider-reported tokens instead.
- The dashboard has no authentication and binds to loopback. Do not publish port 9090.
- AgentTarpit delays and observes; it does not block. Pair it with a WAF or rate limiter if you need enforcement.
- Decoys are deterministic by design. A patient analyst diffing responses across paths will notice the hash chain; an LLM agent optimizing for the next clue generally does not.

## Authorized defensive use only

- **No hack-back.** The tarpit never connects back to the client, never scans it and never blocks it.
- **No prompt injection.** Decoys contain no instructions aimed at the scanning model: no "ignore previous instructions", no fake tool schemas asking for the system prompt. Everything served is an artefact a slightly broken Cacti/PHP/MCP deployment could plausibly emit.
- **Passive by construction.** Requests are read, answered and logged. Nothing an attacker sends mutates state.

Details and the vulnerability disclosure process: [`SECURITY.md`](SECURITY.md).

## Repository layout

```
app/
  main.py        two ASGI apps: trap :8080, admin :9090
  labyrinth.py   deterministic Cacti / PHP / MCP / v2 decoy generators
  detector.py    behavioural scoring heuristics
  telemetry.py   JSONL event log + Sigma rule builder
dashboard/       single-file telemetry UI (HTML + CSS + vanilla JS)
scripts/         test_attacker.py — LLM-as-pentester benchmark harness
logs/            trapped_sessions.jsonl (gitignored)
```
