#!/usr/bin/env python3
"""Validate and summarize JSONL qualification benchmark observations."""
from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable


CORE_FIELDS = {"worker_count", "inference_slots", "duration_seconds", "accepted"}
LATENCY_FIELDS = (
    "duration_seconds",
    "queue_wait_seconds",
    "inference_queue_latency_seconds",
    "time_to_first_token_seconds",
    "integration_queue_wait_seconds",
    "blocked_detection_seconds",
)
BOOLEAN_FIELDS = (
    "first_pass_accepted",
    "merge_conflict",
    "semantic_regression",
    "worker_stalled",
    "restart_recovery_attempted",
    "restart_recovered",
    "had_blocker",
    "blocker_resolved_without_codex",
)


def percentile(values: list[float], fraction: float) -> float | None:
    ordered = sorted(values)
    if not ordered:
        return None
    return ordered[min(len(ordered) - 1, round((len(ordered) - 1) * fraction))]


def _number(row: dict[str, Any], field: str, *, default: float = 0.0) -> float:
    value = row.get(field, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be numeric")
    value = float(value)
    if value < 0:
        raise ValueError(f"{field} must be non-negative")
    return value


def validate_observations(rows: list[dict[str, Any]]) -> list[str]:
    warnings: list[str] = []
    for index, row in enumerate(rows, start=1):
        missing = sorted(CORE_FIELDS - row.keys())
        if missing:
            raise ValueError(f"observation {index} missing fields: {', '.join(missing)}")
        for field in ("worker_count", "inference_slots"):
            value = row[field]
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"observation {index} {field} must be a positive integer")
        if not isinstance(row["accepted"], bool):
            raise ValueError(f"observation {index} accepted must be boolean")
        for field in BOOLEAN_FIELDS:
            if field in row and not isinstance(row[field], bool):
                raise ValueError(f"observation {index} {field} must be boolean")
        _number(row, "duration_seconds")
        for field in LATENCY_FIELDS[1:]:
            if field in row:
                _number(row, field)
        for field in (
            "task_weight", "rework_count", "rollback_count", "codex_usage_units",
            "codex_interventions", "local_inference_tokens", "energy_wh",
            "gpu_utilization_percent", "inference_queue_depth", "orphan_worktrees",
            "duplicate_dispatches", "remote_operation_retries",
        ):
            if field in row:
                _number(row, field)
        if "run_id" not in row:
            warnings.append(
                f"observation {index} has no run_id; treating it as an independent serial run"
            )
        if "run_wall_seconds" not in row:
            warnings.append(f"observation {index} has no run_wall_seconds; using task duration")
        else:
            _number(row, "run_wall_seconds")
    return warnings


def _reported_rate(rows: Iterable[dict[str, Any]], field: str) -> float | None:
    reported = [row for row in rows if field in row]
    if not reported:
        return None
    return sum(bool(row[field]) for row in reported) / len(reported)


def _distribution(rows: list[dict[str, Any]], field: str) -> dict[str, float | int | None]:
    values = [_number(row, field) for row in rows if field in row]
    return {
        "reported": len(values),
        "p50": statistics.median(values) if values else None,
        "p95": percentile(values, 0.95),
    }


def _run_groups(rows: list[dict[str, Any]]) -> dict[tuple[str, int, int], list[dict[str, Any]]]:
    groups: dict[tuple[str, int, int], list[dict[str, Any]]] = defaultdict(list)
    for index, row in enumerate(rows, start=1):
        run_id = str(row.get("run_id", f"legacy-{index}"))
        groups[(run_id, row["worker_count"], row["inference_slots"])].append(row)
    return groups


def _wall_seconds(groups: dict[tuple[str, int, int], list[dict[str, Any]]]) -> float:
    total = 0.0
    for (run_id, _, _), rows in groups.items():
        explicit = {_number(row, "run_wall_seconds") for row in rows if "run_wall_seconds" in row}
        if len(explicit) > 1:
            raise ValueError(f"run {run_id} has inconsistent run_wall_seconds values")
        total += explicit.pop() if explicit else max(_number(row, "duration_seconds") for row in rows)
    return total


def _metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    groups = _run_groups(rows)
    wall_seconds = _wall_seconds(groups) if groups else 0.0
    accepted = [row for row in rows if row["accepted"]]
    accepted_weight = sum(_number(row, "task_weight", default=1.0) for row in accepted)

    def accepted_mean(field: str) -> float | None:
        values = [_number(row, field) for row in accepted if field in row]
        return statistics.mean(values) if values else None

    def counted_rate(field: str) -> float | None:
        reported = [row for row in rows if field in row]
        if not reported:
            return None
        return sum(_number(row, field) > 0 for row in reported) / len(reported)

    def counted_sum(field: str) -> float | None:
        reported = [row for row in rows if field in row]
        return sum(_number(row, field) for row in reported) if reported else None

    blocker_rows = [row for row in rows if row.get("had_blocker") is True]
    restart_rows = [row for row in rows if row.get("restart_recovery_attempted") is True]
    return {
        "run_count": len(groups),
        "task_count": len(rows),
        "accepted_count": len(accepted),
        "wall_seconds": wall_seconds,
        "accepted_changes_per_wall_hour": len(accepted) * 3600 / wall_seconds if wall_seconds else None,
        "quality_adjusted_accepted_work_per_wall_hour": accepted_weight * 3600 / wall_seconds if wall_seconds else None,
        "first_pass_acceptance_rate": _reported_rate(rows, "first_pass_accepted"),
        "rework_rate": counted_rate("rework_count"),
        "rollback_rate": counted_rate("rollback_count"),
        "merge_conflict_frequency": _reported_rate(rows, "merge_conflict"),
        "semantic_regression_frequency": _reported_rate(rows, "semantic_regression"),
        "worker_stall_rate": _reported_rate(rows, "worker_stalled"),
        "restart_recovery_success_rate": (
            sum(row.get("restart_recovered") is True for row in restart_rows) / len(restart_rows)
            if restart_rows else None
        ),
        "blockers_resolved_without_codex_rate": (
            sum(row.get("blocker_resolved_without_codex") is True for row in blocker_rows) / len(blocker_rows)
            if blocker_rows else None
        ),
        "codex_usage_per_accepted_task": accepted_mean("codex_usage_units"),
        "codex_interventions_per_accepted_task": accepted_mean("codex_interventions"),
        "local_inference_tokens_per_accepted_task": accepted_mean("local_inference_tokens"),
        "energy_wh_per_accepted_task": accepted_mean("energy_wh"),
        "orphan_worktree_count": counted_sum("orphan_worktrees"),
        "duplicate_dispatch_count": counted_sum("duplicate_dispatches"),
        "remote_operation_retry_count": counted_sum("remote_operation_retries"),
        "latencies_seconds": {field: _distribution(rows, field) for field in LATENCY_FIELDS},
        "gpu_utilization_percent": _distribution(rows, "gpu_utilization_percent"),
        "inference_queue_depth": _distribution(rows, "inference_queue_depth"),
    }


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    warnings = validate_observations(rows)
    cohorts: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        cohorts[(row["worker_count"], row["inference_slots"])].append(row)
    return {
        "schema_version": "1.0",
        "worker_counts": sorted({row["worker_count"] for row in rows}),
        "inference_slots": sorted({row["inference_slots"] for row in rows}),
        "overall": _metrics(rows),
        "by_concurrency": [
            {
                "worker_count": worker_count,
                "inference_slots": inference_slots,
                **_metrics(cohort_rows),
            }
            for (worker_count, inference_slots), cohort_rows in sorted(cohorts.items())
        ],
        "warnings": warnings,
    }


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError(f"line {line_number} must contain a JSON object")
        rows.append(value)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path, help="JSONL task observations")
    parser.add_argument("--output", type=Path, help="optional summary JSON output path")
    args = parser.parse_args()
    body = json.dumps(summarize(load_jsonl(args.observations)), indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(body, encoding="utf-8")
    else:
        print(body, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
