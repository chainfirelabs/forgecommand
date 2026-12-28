#!/usr/bin/env python3
"""Latency of the work project message reads on a large thread (FC-30, acceptance 4).

Seeds a temporary controller database with ``--messages`` messages in one work project (default 100,000), then times cursor pages (the newest page, ``after`` and ``before`` a position
chosen at random) and a search, and prints the 95th percentile of each in milliseconds.  The target is under 200 ms for a cursor page.  Nothing outside the temporary directory is touched; it
never opens the real controller database.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from forgecommand.database import Database  # noqa: E402
from forgecommand.project_messages import ProjectMessages  # noqa: E402

PROJECT = "pj-0123456789abcdef"


def seed(db: Database, count: int) -> None:
    with db.transaction() as connection:
        connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,'ACTIVE','2026-10-26T00:00:00+00:00','2026-10-26T00:00:00+00:00')", (PROJECT, "Benchmark", "example-owner"))
        connection.executemany(
            "INSERT INTO project_messages(work_project_id,seq,message_id,kind,author,model_text,body,refs_json,source_event,created_at) VALUES(?,?,?,'event','controller',0,?,'{}',?,'2026-10-26T00:00:00+00:00')",
            ((PROJECT, number, f"m-{number:016x}", f"A step finished and was accepted: example step {number}. " + "detail " * 20, f"bench:{number}") for number in range(1, count + 1)))


def p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]


def main() -> int:
    parser = argparse.ArgumentParser(description="Time the work project message reads on a large thread (temporary database)")
    parser.add_argument("--messages", type=int, default=100_000)
    parser.add_argument("--trials", type=int, default=200)
    args = parser.parse_args()
    random.seed(7)
    with tempfile.TemporaryDirectory() as directory:
        db = Database(Path(directory) / "bench.sqlite3")
        db.migrate()
        started = time.monotonic()
        seed(db, args.messages)
        seeded = time.monotonic() - started
        reader = ProjectMessages(db)
        timings: dict[str, list[float]] = {"newest": [], "after": [], "before": [], "search_newest": []}
        for _ in range(args.trials):
            for name, call in (("newest", lambda: reader.page(PROJECT, limit=50)),
                               ("after", lambda: reader.page(PROJECT, after=random.randint(0, args.messages), limit=50)),
                               ("before", lambda: reader.page(PROJECT, before=random.randint(1, args.messages + 1), limit=50)),
                               ("search_newest", lambda: reader.search(PROJECT, f"example step {args.messages - 5}"))):
                begun = time.monotonic()
                call()
                timings[name].append((time.monotonic() - begun) * 1000)
    print(json.dumps({"messages": args.messages, "trials": args.trials, "seeded_seconds": round(seeded, 2),
                      **{f"{name}_p50_ms": round(statistics.median(values), 2) for name, values in timings.items()},
                      **{f"{name}_p95_ms": round(p95(values), 2) for name, values in timings.items()}}, indent=2))
    worst = max(p95(timings[name]) for name in ("newest", "after", "before"))
    return 0 if worst < 200 else 1


if __name__ == "__main__":
    raise SystemExit(main())
