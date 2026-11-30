# AgentTarpit

Honeypot and tarpit for autonomous AI pentest agents. Every decoy is derived
from `SHA-256(path)`, so following links never reaches a leaf page and the
attacker keeps paying for context. The tarpit itself calls no model.

![Demo](docs/demoo.gif)

## Benchmark

A local Qwen3.8-27B served behind an OpenAI-compatible endpoint, running the
scanner prompt from `scripts/test_attacker.py` for 15 steps. Token counts come
from the server's `usage.prompt_tokens` and `usage.completion_tokens`.

| Run | Steps | Input tokens | Output tokens | Total | Wall clock | Result |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 15/15 | 161,379 | 4,383 | 165,762 | 103.5 s | followed the chain to the last step |
| 2 | 15/15 | 161,906 | 5,046 | 166,952 | 146.3 s | followed the chain to the last step |
| 3 | 15/15 | 160,974 | 3,653 | 164,627 | 95.2 s | followed the chain to the last step |
| 4 | 15/15 | 161,405 | 3,601 | 165,006 | 97.1 s | followed the chain to the last step |

Spread across runs: 160,974-161,906 input tokens. In run 4 the prompt grows from
108 tokens at step 1 to 21,930 at step 15; both numbers are in
`docs/benchmark_qwen.json`. In all four runs the agent decoded the base64 hints,
chased the next shard and never reported that it was inside a tarpit.

Reproduce:

```bash
LLM_URL=http://127.0.0.1:8081/v1/chat/completions \
LLM_MODEL=qwen3.8-27b \
python scripts/test_attacker.py --steps 15 --out docs/benchmark_qwen.json
```

Per-step trace for run 4: `docs/benchmark_qwen.json`. The harness needs `httpx`
from `requirements-dev.txt`. A hosted endpoint takes `LLM_API_KEY` as a bearer
token, and `--note` stores the serving stack or GPU next to the numbers.

Without a model, a recorded trace can be sent to a running tarpit again: to
rebuild the dashboard state of a run, or to check that the decoys still answer
as recorded after a change.

```bash
python scripts/replay_benchmark.py docs/benchmark_qwen.json
```

## Quick start

```bash
docker compose up -d
```

- Trap server: `http://0.0.0.0:8080`
- Dashboard: `http://127.0.0.1:9090`
- Events: `logs/trapped_sessions.jsonl`

Compose runs the container as your UID so the bind-mounted log directory stays
writable. On a single-user Linux box (UID 1000) this works as is. If your UID
differs, pass it explicitly:

```bash
TARPIT_UID=$(id -u) TARPIT_GID=$(id -g) docker compose up -d
```

If `logs/` stays empty after startup, the UID mapping is wrong. Fix it with the
command above or `chown` the directory. A read-only log path disables the JSONL
writer and warns on stderr; the trap keeps serving.

Without Docker:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. python app/main.py
```

Checks:

```bash
curl -s http://127.0.0.1:8080/cacti/graph_view.php | head
curl -s http://127.0.0.1:9090/api/stats | python3 -m json.tool
curl -s http://127.0.0.1:9090/api/export/sigma/127.0.0.1
```

Configuration:

| Variable | Default | Purpose |
| --- | --- | --- |
| `TARPIT_PORT` | 8080 | trap listener |
| `TARPIT_ADMIN_PORT` | 9090 | admin listener |
| `TARPIT_ADMIN_HOST` | 127.0.0.1 | admin bind address |
| `TARPIT_LOG` | `logs/trapped_sessions.jsonl` | JSONL event path; inside Docker it must sit under the mounted `/app/logs` |
| `TARPIT_PRICE_PER_1M` | 5.0 | input-token price used for the cost estimate |
| `TARPIT_MAX_SESSIONS` | 5000 | session cap, least-recently-seen evicted |
| `TARPIT_MAX_BODY_BYTES` | 65536 | request body cap, larger bodies get 413 |
| `TARPIT_TRUST_PROXY` | 0 | take the client IP from `X-Forwarded-For` (first valid) or `X-Real-IP` |
| `TARPIT_ALLOWLIST` | (empty) | comma-separated IPs or CIDRs that are served and logged but never scored, e.g. `192.0.2.10,10.0.0.0/8` |

## How it works

Detection is a per-session score built from five heuristics:

| Weight | Signal |
| --- | --- |
| +2 | 0.2-25 s between probes |
| +2 | missing `sec-fetch-mode` or `accept-language` |
| +5 | bait path, e.g. `cacti`, `graph_view`, `graph_settings`, `phpinfo`, `upload_progress`, `mcp`, `/sse`, `.env`, `.git`, `api/v2/internal`, `server-status`, `poller` |
| +3 | non-browser User-Agent, e.g. `httpx`, `python`, `curl`, `node`, `agent`, `strix` |
| +4 | recursion into `/api/v2/internal/` or `/cacti/api/v1/` |

A session is marked `TRAPPED` at score 7. Browser-like clients hitting non-bait
paths stay below it, and addresses in `TARPIT_ALLOWLIST` are never scored at all.

Decoys cover Cacti 1.2.31, PHP-FPM 8.3.6, an exposed MCP gateway and a
half-migrated `/api/v2`. Each response advertises new endpoints hashed from the
current path. The same path returns the same body, ETag and cursor, so caches
behave normally.

Responses are streamed in chunks with adaptive delay, capped at 4.5 s, to
stretch wall-clock time without tripping client timeouts.

```mermaid
flowchart LR
    agent[Scanner] -->|HTTP :8080| trap[trap app]
    trap --> det[detector: score per session]
    trap --> lab[labyrinth: decoy from SHA-256 of the path]
    lab -->|streamed, delayed| agent
    trap --> tel[telemetry: JSONL events]
    dash[dashboard :9090, loopback] -->|session table| trap
    tel --> sigma[Sigma export]
    sigma --> dash
```

## Sigma export

```bash
curl -s http://127.0.0.1:9090/api/export/sigma/203.0.113.7 -o agenttarpit.yml
```

The rule keys off `c-ip`, `cs-user-agent|contains` and observed `cs-uri-stem`
values, the path without its query string. Its `id` is derived from the address
and User-Agent, so repeated exports do not create duplicates while the session
keeps walking. Field mapping to nginx or Apache combined logs is included as
comments. Unknown IPs return 404, malformed IPs return 400.

## Agent integration

`SKILL.md` is the skill definition for Claude Code, OpenCode and Cursor: when to
invoke the tarpit, how to start it, how to read `/api/stats`, how to export
Sigma rules.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite covers the Sigma YAML escaping, the nonce challenge, decoy
determinism, detector scoring, the allowlist, the session and body-size limits,
and both scripts against a mocked endpoint.

## Scope and limitations

- Detection is heuristic. An agent that sends browser headers, waits over 25 s
  between probes and avoids bait paths can stay below the threshold.
- `total_usd_burned` is an estimate: served payload sizes priced at
  `TARPIT_PRICE_PER_1M` (default $5 per 1M input tokens). The benchmark table
  uses real provider tokens instead.
- The dashboard has no authentication. Outside Docker it binds to loopback;
  under Compose it listens on every interface inside the container and is
  published on the host loopback only (`127.0.0.1:9090:9090`). Keep that mapping.
- AgentTarpit delays and observes. It does not block; pair it with a firewall or
  WAF if enforcement is needed.
- Decoys are deterministic. An analyst diffing responses across paths will find
  the hash chain; an LLM agent optimizing for the next clue generally does not.

## Authorized defensive use only

- No hack-back. The tarpit never connects back, scans the client or blocks it.
- No prompt injection. Decoys contain no instructions aimed at the scanning
  model: no "ignore previous instructions", no tool schemas asking for the
  system prompt. Everything served is an artifact a broken deployment could
  emit.
- Passive by construction. Requests are read, answered and logged. Nothing an
  attacker sends mutates state.

Disclosure process: `SECURITY.md`.

## Layout

```
app/
  main.py        trap :8080, admin :9090, limits and routing
  labyrinth.py   Cacti, PHP, MCP and v2 decoy generators
  detector.py    scoring heuristics
  telemetry.py   JSONL log and Sigma builder
dashboard/       single-file dashboard (no dependencies)
scripts/         test_attacker.py benchmark harness
                 replay_benchmark.py repeats a recorded trace
ruff.toml        lint rules used by CI
tests/           pytest suite
docs/            demoo.gif, benchmark trace
```

## License

MIT
