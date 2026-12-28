# Qualification benchmark observations

`corpus.json` defines the fixed ten-task corpus and required 1/2/4-worker cohorts. Live runs remain operator-controlled; the benchmark tool never starts workers or changes controller state.

Record one JSON object per task in a JSONL file. Every row requires:

- `worker_count`, `inference_slots`, `duration_seconds`, and boolean `accepted`;
- a shared `run_id` for tasks belonging to the same concurrent run;
- the same `run_wall_seconds` on every row in that run.

`run_wall_seconds` is elapsed wall time for the whole concurrent run, not the sum of task durations. Omitting `run_id` or `run_wall_seconds` is supported for old serial observations but produces an explicit warning.

Optional fields map to the master specification metrics:

```text
task_weight
first_pass_accepted
rework_count
rollback_count
merge_conflict
semantic_regression
codex_usage_units
codex_interventions
local_inference_tokens
energy_wh
gpu_utilization_percent
queue_wait_seconds
inference_queue_depth
inference_queue_latency_seconds
time_to_first_token_seconds
integration_queue_wait_seconds
worker_stalled
blocked_detection_seconds
restart_recovery_attempted
restart_recovered
orphan_worktrees
duplicate_dispatches
remote_operation_retries
had_blocker
blocker_resolved_without_codex
```

Summarize observations without mutating the controller:

```bash
python3 benchmarks/run.py observations.jsonl
python3 benchmarks/run.py observations.jsonl --output summary.json
```

The summary reports overall and per-concurrency throughput, quality-adjusted throughput, rates, counts, accepted-task resource averages, and p50/p95 distributions. Missing optional metrics are emitted as `null`, not inferred as zero.
