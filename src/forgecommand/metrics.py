"""Stage 11 metrics derived from durable rows (Stage 11B).

Pure derivation over a read-only SQLite connection.  Nothing here writes, and
the ``metrics`` table is never populated or consulted: every number is
recomputed from the authoritative rows each time.

Rules every metric follows
* An unknown value is ``None`` and never zero; ``samples`` says how many rows
  the value rests on, so "no data" and "zero" cannot be confused.
* Labels are low-cardinality: failure classes, review modes, machine IDs,
  provider and model names from claim vectors, and fixed buckets.  Task,
  attempt, and other per-work identifiers are never labels.
* Rates are fractions (0..1) unless the unit says otherwise.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from statistics import median
from typing import Any, Iterable

METRICS_SCHEMA_VERSION = "1.0"
LOCAL_MACHINE = "local"
_BACKLOG_BUCKETS = (("under_1h", 3600), ("1h_to_1d", 86400), ("1d_to_7d", 604800), ("over_7d", None))
_TERMINAL = ("ACCEPTED", "FAILED", "CANCELED", "READY_FOR_MANUAL_PUBLICATION")
_UNKNOWN = "unknown"


def _value(value: float | None, samples: int, unit: str, **extra: Any) -> dict[str, Any]:
    return {"value": None if value is None else round(float(value), 6), "samples": int(samples), "unit": unit, **extra}


def _ratio(numerator: int, denominator: int, unit: str = "fraction") -> dict[str, Any]:
    return _value(None if denominator == 0 else numerator / denominator, denominator, unit, numerator=int(numerator))


def _time(text: Any) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _durations(pairs: Iterable[tuple[Any, Any]]) -> list[float]:
    out = []
    for start, end in pairs:
        a, b = _time(start), _time(end)
        if a is not None and b is not None and b >= a:
            out.append((b - a).total_seconds())
    return out


def _duration_summary(values: list[float]) -> dict[str, Any]:
    return {"mean_seconds": _value(None if not values else sum(values) / len(values), len(values), "seconds"),
            "median_seconds": _value(None if not values else median(values), len(values), "seconds")}


def derive(connection: sqlite3.Connection, *, now: datetime | None = None) -> dict[str, Any]:
    """Every Stage 11 metric from the rows visible to ``connection`` (which must be read-only)."""
    now = now or datetime.now(UTC)
    connection.row_factory = sqlite3.Row

    def rows(sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        return list(connection.execute(sql, params))

    def scalar(sql: str, params: tuple = ()) -> int:
        return int(connection.execute(sql, params).fetchone()[0])

    # -- throughput and first pass
    accepted = rows("SELECT created_at,updated_at,current_attempt FROM tasks WHERE state='ACCEPTED'")
    first_created = [t for t in (_time(row["created_at"]) for row in rows("SELECT created_at FROM tasks")) if t is not None]
    span_hours = None if not first_created else (now - min(first_created)).total_seconds() / 3600
    per_hour = None if not accepted or span_hours is None or span_hours <= 0 else len(accepted) / span_hours
    population = scalar("SELECT COUNT(*) FROM tasks WHERE state IN ('ACCEPTED','FAILED')")
    first_pass = sum(1 for row in accepted if int(row["current_attempt"]) == 1)

    # -- failure rate by class (per attempt)
    attempts_total = scalar("SELECT COUNT(*) FROM attempts")
    by_class = {row["failure_class"]: int(row["count"]) for row in rows("SELECT failure_class,COUNT(*) count FROM retry_decisions GROUP BY failure_class ORDER BY failure_class")}

    # -- recovery times
    suspended: dict[str, str] = {}
    reconcile_pairs: list[tuple[Any, Any]] = []
    for row in rows("SELECT attempt_id,event_type,occurred_at FROM audit_events WHERE event_type IN ('REMOTE_LEASE_SUSPENDED','REMOTE_RECONCILED') AND attempt_id IS NOT NULL ORDER BY audit_id"):
        if row["event_type"] == "REMOTE_LEASE_SUSPENDED":
            suspended.setdefault(row["attempt_id"], row["occurred_at"])
        elif row["attempt_id"] in suspended:
            reconcile_pairs.append((suspended.pop(row["attempt_id"]), row["occurred_at"]))
    retry_pairs = [(row["created_at"], row["applied_at"]) for row in rows("SELECT created_at,applied_at FROM retry_decisions WHERE applied_at IS NOT NULL AND status='APPLIED'")]

    # -- backlog
    open_ages: dict[str, int] = {name: 0 for name, _ in _BACKLOG_BUCKETS}
    placeholders = ",".join("?" for _ in _TERMINAL)
    unknown_age = 0
    for row in rows(f"SELECT created_at FROM tasks WHERE state NOT IN ({placeholders})", _TERMINAL):
        created = _time(row["created_at"])
        if created is None:
            unknown_age += 1
            continue
        age = (now - created).total_seconds()
        open_ages[next(name for name, limit in _BACKLOG_BUCKETS if limit is None or age < limit)] += 1
    burn: dict[str, int] = {f"day_minus_{n}": 0 for n in range(7)}
    for row in accepted:
        done = _time(row["updated_at"])
        if done is not None and 0 <= (now - done).days < 7:
            burn[f"day_minus_{(now - done).days}"] += 1

    # -- human rework (recorded annotations) and documentation
    annotations = rows("SELECT rework_required,rework_minutes FROM benchmark_annotations WHERE kind='HUMAN_REWORK'") if _has(connection, "benchmark_annotations") else []
    needed = sum(1 for row in annotations if row["rework_required"])
    minutes = [row["rework_minutes"] for row in annotations if row["rework_minutes"] is not None]
    documentation = rows("SELECT status,COUNT(*) count FROM documentation_jobs GROUP BY status")
    doc_total = sum(int(row["count"]) for row in documentation)
    doc_done = sum(int(row["count"]) for row in documentation if row["status"] == "VERIFIED")

    # -- machine / capacity utilization
    # Time-weighted over the recorded claim window (first acquisition to now): slot-seconds claimed over slot-seconds of current
    # capacity.  A point-in-time ratio reads 0.0 whenever work happens to have finished at sampling time, hiding real use.
    capacity: dict[str, dict[str, Any]] = {}
    for row in rows("SELECT machine_id,SUM(slot_count) slots FROM worker_capabilities WHERE availability='AVAILABLE' AND dispatchable=1 GROUP BY machine_id"):
        capacity.setdefault(row["machine_id"], {"slots": 0, "used": 0, "claims": 0, "slot_seconds": 0.0, "first": None})["slots"] = int(row["slots"] or 0)
    for row in rows("SELECT machine_id,SUM(slots) used FROM capability_claims WHERE state='ACTIVE' GROUP BY machine_id"):
        capacity.setdefault(row["machine_id"], {"slots": 0, "used": 0, "claims": 0, "slot_seconds": 0.0, "first": None})["used"] = int(row["used"] or 0)
    for row in rows("SELECT machine_id,slots,state,acquired_at,released_at FROM capability_claims"):
        item = capacity.setdefault(row["machine_id"], {"slots": 0, "used": 0, "claims": 0, "slot_seconds": 0.0, "first": None})
        began = _time(row["acquired_at"])
        ended = now if row["state"] == "ACTIVE" else _time(row["released_at"])
        if began is None or ended is None:
            continue  # unknown timing is excluded, never guessed
        item["claims"] += 1
        item["slot_seconds"] += int(row["slots"]) * max(0.0, (min(ended, now) - began).total_seconds())
        item["first"] = began if item["first"] is None else min(item["first"], began)
    machine_util: dict[str, dict[str, Any]] = {}
    for machine, item in sorted(capacity.items()):
        window = 0.0 if item["first"] is None else (now - item["first"]).total_seconds()
        if item["claims"] and window > 0 and item["slots"] > 0:
            fraction = min(1.0, item["slot_seconds"] / (item["slots"] * window))
            machine_util[machine] = _value(fraction, item["claims"], "fraction", numerator=int(item["slot_seconds"]), window_seconds=int(window))
        else:
            machine_util[machine] = _ratio(item["used"], item["slots"])

    # -- model / provider utilization from claim vectors (all recorded claims)
    shares: dict[str, dict[str, int]] = {"provider": {}, "model": {}}
    claims = rows("SELECT dimension_vector_json FROM capability_claims")
    for row in claims:
        try:
            dimensions = json.loads(row["dimension_vector_json"] or "null")["dimensions"]
        except (TypeError, ValueError, KeyError):
            dimensions = {}
        for name in shares:
            label = dimensions.get(name) if isinstance(dimensions, dict) else None
            key = _UNKNOWN if label is None else str(label)
            shares[name][key] = shares[name].get(key, 0) + 1
    utilization = {name: {key: _ratio(count, len(claims)) for key, count in sorted(counts.items())} for name, counts in shares.items()}

    # -- review yield by mode
    review: dict[str, dict[str, Any]] = {}
    for row in rows("SELECT mode,decision,COUNT(*) count FROM review_decisions GROUP BY mode,decision"):
        bucket = review.setdefault(row["mode"], {"PASS": 0, "REWORK": 0, "ESCALATE": 0})
        bucket[row["decision"]] = int(row["count"])
    review_yield = {mode: {"pass_rate": _ratio(counts["PASS"], sum(counts.values())), "escalation_rate": _ratio(counts["ESCALATE"], sum(counts.values())),
                           "rework_rate": _ratio(counts["REWORK"], sum(counts.values()))} for mode, counts in sorted(review.items())}

    # -- remote dispatch and transfer
    remote = {row["state"]: int(row["count"]) for row in rows("SELECT state,COUNT(*) count FROM runtime_runs WHERE machine_id<>? GROUP BY state", (LOCAL_MACHINE,))}
    started = sum(remote.get(state, 0) for state in ("READY", "RUNNING", "EXITED", "CANCEL_REQUESTED"))
    failed = sum(remote.get(state, 0) for state in ("FAILED", "LOST"))
    transfers = {row["state"]: int(row["count"]) for row in rows("SELECT state,COUNT(*) count FROM result_transfers GROUP BY state")}
    verified = transfers.get("VERIFIED", 0) + transfers.get("QUARANTINED", 0)
    rejected = transfers.get("REJECTED", 0)

    return {
        "schema_version": METRICS_SCHEMA_VERSION,
        "generated_at": now.isoformat(timespec="seconds"),
        "source": "derived from durable controller rows; the metrics table is not used",
        "accepted_changes_per_hour": _value(per_hour, len(accepted), "changes_per_hour", window_hours=None if span_hours is None else round(span_hours, 3)),
        "first_pass_acceptance": _ratio(first_pass, population),
        "failure_rate_by_class": {"attempts": attempts_total, "classes": {name: _ratio(count, attempts_total) for name, count in by_class.items()}},
        "recovery_time": {"remote_suspend_to_reconcile": _duration_summary(_durations(reconcile_pairs)),
                          "retry_created_to_applied": _duration_summary(_durations(retry_pairs))},
        "backlog": {"open_by_age": open_ages, "open_age_unknown": unknown_age, "accepted_by_day": burn},
        "human_rework": {"rework_required": _ratio(needed, len(annotations)), "total_minutes": _value(None if not minutes else sum(minutes), len(minutes), "minutes")},
        "documentation_completion": _ratio(doc_done, doc_total),
        "machine_utilization": machine_util,
        "model_provider_utilization": utilization,
        "review_yield_by_mode": review_yield,
        "remote_dispatch_success": _ratio(started, started + failed),
        "result_transfer_success": _ratio(verified, verified + rejected),
    }


def _has(connection: sqlite3.Connection, table: str) -> bool:
    return connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def flatten(report: dict[str, Any], prefix: str = "") -> Iterable[tuple[str, Any]]:
    """Yield every ``value`` leaf as (dotted name, value); used by tests to check null-not-zero."""
    for key, item in report.items():
        if isinstance(item, dict) and "samples" in item and "value" in item:
            yield (prefix + key, item["value"])
        elif isinstance(item, dict):
            yield from flatten(item, prefix + key + ".")
