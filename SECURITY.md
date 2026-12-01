# Security policy

AgentTarpit is a passive decoy surface. This document lists what it does, what
it does not do, and how to report a problem.

## What is recorded

Per source address: request count, request timing, path history (last 25 paths,
512 characters each), User-Agent, and a cumulative suspicion score. Nothing
else. No cookies from real users, no third-party request bodies beyond the size
needed to answer JSON-RPC calls, no TLS fingerprinting, no client JavaScript.

Responses are generated locally from a hash of the request path. There are no
outbound requests and no filesystem paths derived from untrusted input.

## Passive behavior

- No hack-back. The tarpit never connects back to the client, never scans the
  source address, never blocks traffic. Enforcement is left to a firewall or WAF
  consuming the exported IOCs.
- No active countermeasures. Decoys delay responses; they do not consume
  bandwidth, open infinite bodies or starve unrelated clients.
- Read-only. Requests are answered, not applied. An attacker cannot mutate
  server state through the tarpit.

## No prompt injection

Decoys carry no instructions aimed at the scanning model: no "ignore previous
instructions", no fake tool schemas that ask for the system prompt, no injected
role-play. The payloads are artifacts a Cacti, PHP or MCP deployment could emit.
A tarpit that reasons about its own realism can be falsified by the same
reasoning; one that keeps answering like a slightly broken production system is
harder to disprove and produces cleaner benchmarks.

## Authorized use

Deploy AgentTarpit on infrastructure you own or operate, and point it at
endpoints you are willing to have probed. The bundled benchmark
(`scripts/test_attacker.py`) sends requests only to `TARGET_URL`, which defaults
to `127.0.0.1:8080`.

## Data handling

`logs/trapped_sessions.jsonl` holds source IPs, User-Agents, paths and timings.
Apply the same retention policy as your web server access log. The application
only appends.

With `TARPIT_TRUST_PROXY=1` the first valid `X-Forwarded-For` address (or
`X-Real-IP`) is recorded instead of the socket address. Enable it only behind a
proxy that overwrites those headers.

Addresses in `TARPIT_ALLOWLIST` are served and logged like any other client but
never scored, so uptime checks and CI do not show up as `trapped`.

Per-session memory is bounded:

- `TARPIT_MAX_SESSIONS` (default 5000), least-recently-seen session evicted
- 25 stored paths per session, each truncated to 512 characters
- `TARPIT_MAX_BODY_BYTES` (default 64 KiB) for POST/PUT/PATCH bodies; larger
  bodies get 413 and are not buffered

The dashboard's `total_usd_burned` is an estimate based on
`TARPIT_PRICE_PER_1M`, not an invoice.

## Known limitations

The dashboard on `127.0.0.1:9090` has no authentication and no TLS. Outside
Docker it binds to loopback for that reason; the Compose file publishes it on the
host loopback only. Use SSH tunneling or an authenticated reverse proxy if
remote access is required.

The tarpit observes and delays; it does not prevent a determined attacker from
receiving a response.

## Reporting a vulnerability

Use GitHub Security Advisories (Security, then Advisories, then New draft
advisory) or open an issue marked `security` if advisories are unavailable.

Include:

1. affected version or commit,
2. the request or configuration that triggers the issue,
3. expected and observed behavior,
4. whether an unauthenticated remote client can trigger it.

Expect an initial acknowledgement within 7 days. Remote-triggerable issues are
prioritized; decoy inaccuracies are handled as regular issues.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |
| < 0.1 | no |
