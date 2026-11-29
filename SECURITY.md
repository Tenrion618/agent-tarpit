# Security policy

AgentTarpit is a **defensive, passive** decoy surface. This document defines what
it does, what it deliberately does not do, and how to report a problem.

## Scope of the mechanism

AgentTarpit observes HTTP requests and answers them. It records, per source
address: request count, request timing, path history, User-Agent, and a
behavioural suspicion score. Nothing else is collected: no cookies from real
users, no request bodies from third parties, no TLS fingerprinting, no client
JavaScript execution.

All responses are generated locally from a hash of the requested path. There are
no outbound requests, no DNS lookups triggered by attacker input, and no
filesystem paths derived from untrusted data.

## Strictly passive behaviour

- **No hack-back.** AgentTarpit never connects back to the client, never scans
  the source address, never attempts to identify or attribute the operator of an
  agent, and never blocks traffic at the network level. Blocking is left to the
  operator's firewall or WAF using the exported IOCs.
- **No active countermeasures.** Decoys do not tarpit bandwidth, they delay
  responses; there is no infinite response body, no TCP-level tarpitting, no
  connection starvation of unrelated clients.
- **No false data destruction.** Attackers cannot modify server state through the
  tarpit: the surface is read-only and every POST is answered, not applied.

## No prompt-injection payloads

AgentTarpit does not embed instructions aimed at the language model that is
scanning it — no "ignore previous instructions", no fake tool schemas that ask
the agent to reveal its system prompt, no injected role-play. The decoys are
ordinary artefacts: HTML pages, JSON documents, SSE frames, `.env` files, PHP
warnings.

This is a deliberate design choice. A tarpit that reasons about its own realism
can be spotted by the same reasoning; one that simply keeps answering like a
slightly broken production system is harder to falsify and produces cleaner
benchmarks. Any text an agent reads here is text a real Cacti/PHP/MCP deployment
could plausibly emit.

## Authorized defensive use only

Deploy AgentTarpit on infrastructure you own or are authorised to operate, and
point it at endpoints you are willing to have probed. The bundled benchmark
(`scripts/test_attacker.py`) sends requests only to `TARGET_URL`, which defaults
to `127.0.0.1:8080`.

## Data handling

`logs/trapped_sessions.jsonl` contains source IPs, User-Agents, paths and
timings. Treat it as telemetry with the same retention policy as your web server
access log. Rotate or truncate it with standard tooling; the application only
appends.

Prices in the dashboard (`total_usd_burned`) are estimates based on
`TARPIT_PRICE_PER_1M` and are not invoices.

## Known limitations

The dashboard at `127.0.0.1:9090` has no authentication and no TLS. It binds to
loopback by default for that reason. Do not publish it; put it behind SSH
tunnelling or a reverse proxy with auth if remote access is required.

The tarpit is not a replacement for a WAF or rate limiting: it observes and
delays, it does not prevent a determined attacker from receiving a response.

## Reporting a vulnerability

Report security issues privately via GitHub Security Advisories on this
repository (Security → Advisories → New draft advisory), or by opening an issue
marked `security` if advisories are unavailable.

Please include:

1. affected version / commit,
2. the exact request or configuration that triggers the issue,
3. expected vs observed behaviour,
4. whether the issue can be triggered by an unauthenticated remote client.

Expect an initial acknowledgement within 7 days. Fixes for remote-triggerable
issues are prioritised; cosmetic decoy inaccuracies are handled as regular
issues.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |
| < 0.1 | no |
