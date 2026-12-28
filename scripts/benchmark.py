#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import statistics
import time
import urllib.request


def request(url: str) -> float:
    started = time.monotonic()
    with urllib.request.urlopen(url.rstrip("/") + "/v1/models", timeout=10) as response:
        response.read()
    return time.monotonic() - started


def main() -> int:
    parser = argparse.ArgumentParser(description="Non-mutating model endpoint latency baseline")
    parser.add_argument("--url", required=True, help="the address of the model server to time, for example http://127.0.0.1:8000")
    parser.add_argument("--trials", type=int, default=5)
    args = parser.parse_args()
    values = [request(args.url) for _ in range(args.trials)]
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]
    print(json.dumps({"trials": len(values), "p50_seconds": statistics.median(values), "p95_seconds": p95}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

