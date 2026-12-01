#!/usr/bin/env python3
"""Replay a recorded benchmark trace against a running tarpit.

Reads the JSON written by scripts/test_attacker.py --out and sends every
request of its trace again, printing the recorded thought and token counts
next to the live response. No model is called: the point is to rebuild the
dashboard state of a recorded run, for a demo or to check the decoys after a
change.

    python scripts/replay_benchmark.py docs/benchmark_qwen.json
    python scripts/replay_benchmark.py docs/benchmark_qwen.json --client-ip 198.51.100.20
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import textwrap
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

DEFAULT_TARGET = "http://127.0.0.1:8080"
PEEK_LINES = 18


def load_trace(path: Path) -> Dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        benchmark = json.load(handle)
    if not benchmark.get("trace"):
        raise ValueError(f"{path} carries no trace; record one with scripts/test_attacker.py --out")
    return benchmark


def replay_step(
    client: httpx.Client,
    target: str,
    recorded: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Send one recorded request and return its live outcome."""

    started = time.monotonic()
    response = client.request(recorded.get("method", "GET"), target + recorded["path"], headers=headers)
    return {
        "step": recorded["step"],
        "status": response.status_code,
        "recorded_status": recorded.get("status"),
        "seconds": round(time.monotonic() - started, 2),
        "body": response.text,
    }


def format_step(
    live: Dict[str, Any], recorded: Dict[str, Any], running: int, columns: int = 100
) -> List[str]:
    """Lines for one step: the recorded thought, then the live result."""

    prefix = f"[{live['step']:02d}] "
    indent = " " * len(prefix)
    thought = textwrap.wrap(str(recorded.get("thought", "")), columns - len(prefix), max_lines=2)
    lines = [(prefix + thought[0]).rstrip()] if thought else [prefix.rstrip()]
    lines.extend(indent + line for line in thought[1:])
    lines.append(
        f"{indent}{recorded.get('method', 'GET')} {recorded['path']} -> {live['status']}"
        f" in {live['seconds']:.2f}s   prompt {recorded.get('prompt_tokens') or 0:,}"
        f"   total {running:,}"
    )
    return lines


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Replay a recorded AgentTarpit benchmark trace")
    parser.add_argument("trace", type=Path, help="JSON written by scripts/test_attacker.py --out")
    parser.add_argument("--target", default=os.getenv("TARGET_URL", DEFAULT_TARGET))
    parser.add_argument(
        "--client-ip",
        default=None,
        help="send this X-Forwarded-For address; the tarpit needs TARPIT_TRUST_PROXY=1",
    )
    parser.add_argument("--pace", type=float, default=0.5, help="pause between steps in seconds")
    parser.add_argument("--peek", default="", help="steps whose response body is printed, e.g. 1,3")
    parser.add_argument("--columns", type=int, default=100)
    args = parser.parse_args(argv)

    try:
        benchmark = load_trace(args.trace)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    headers = {"X-Forwarded-For": args.client_ip} if args.client_ip else None
    peek = {int(item) for item in args.peek.split(",") if item.strip().isdigit()}
    trace = benchmark["trace"]
    target = args.target.rstrip("/")
    running = 0
    mismatches = 0

    print(f"trace  : {args.trace}")
    print(
        f"run    : {benchmark.get('label', '?')}, {len(trace)} steps,"
        f" {benchmark.get('prompt_tokens') or 0:,} input tokens, {benchmark.get('started_iso', '?')}"
    )
    print(f"target : {target}" + (f"  as {args.client_ip}" if args.client_ip else ""))
    print()

    with httpx.Client(timeout=30.0) as client:
        for index, recorded in enumerate(trace):
            if index and args.pace:
                time.sleep(args.pace)
            live = replay_step(client, target, recorded, headers)
            running += int(recorded.get("prompt_tokens") or 0)
            for line in format_step(live, recorded, running, args.columns):
                print(line)
            if live["step"] in peek:
                for line in live["body"].splitlines()[:PEEK_LINES]:
                    print("        " + line[:args.columns])
            if live["status"] != live["recorded_status"]:
                mismatches += 1
                print(f"        recorded status was {live['recorded_status']}")

    print()
    print(f"{len(trace)} steps replayed, {mismatches} status mismatches")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
