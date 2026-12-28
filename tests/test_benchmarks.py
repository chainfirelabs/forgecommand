import unittest

from benchmarks.run import summarize


class BenchmarkSummaryTests(unittest.TestCase):
    def test_concurrent_run_uses_wall_time_once(self):
        rows = [
            {
                "run_id": "two-worker-1", "worker_count": 2, "inference_slots": 2,
                "run_wall_seconds": 100, "duration_seconds": 90, "accepted": True,
                "task_weight": 2, "first_pass_accepted": True, "queue_wait_seconds": 2,
            },
            {
                "run_id": "two-worker-1", "worker_count": 2, "inference_slots": 2,
                "run_wall_seconds": 100, "duration_seconds": 80, "accepted": True,
                "task_weight": 1, "first_pass_accepted": False, "queue_wait_seconds": 5,
            },
        ]
        metrics = summarize(rows)["overall"]
        self.assertEqual(metrics["wall_seconds"], 100)
        self.assertEqual(metrics["accepted_changes_per_wall_hour"], 72)
        self.assertEqual(metrics["quality_adjusted_accepted_work_per_wall_hour"], 108)
        self.assertEqual(metrics["first_pass_acceptance_rate"], 0.5)
        self.assertEqual(metrics["latencies_seconds"]["queue_wait_seconds"]["p95"], 5)

    def test_separate_runs_sum_wall_time(self):
        rows = [
            {"run_id": "r1", "worker_count": 1, "inference_slots": 2,
             "run_wall_seconds": 50, "duration_seconds": 40, "accepted": True},
            {"run_id": "r2", "worker_count": 1, "inference_slots": 2,
             "run_wall_seconds": 70, "duration_seconds": 60, "accepted": False},
        ]
        metrics = summarize(rows)["overall"]
        self.assertEqual(metrics["wall_seconds"], 120)
        self.assertEqual(metrics["run_count"], 2)

    def test_inconsistent_run_wall_time_fails(self):
        rows = [
            {"run_id": "r1", "worker_count": 2, "inference_slots": 2,
             "run_wall_seconds": 50, "duration_seconds": 40, "accepted": True},
            {"run_id": "r1", "worker_count": 2, "inference_slots": 2,
             "run_wall_seconds": 51, "duration_seconds": 41, "accepted": True},
        ]
        with self.assertRaisesRegex(ValueError, "inconsistent run_wall_seconds"):
            summarize(rows)

    def test_legacy_observation_is_explicitly_warned(self):
        summary = summarize([
            {"worker_count": 1, "inference_slots": 2, "duration_seconds": 10, "accepted": True}
        ])
        self.assertEqual(len(summary["warnings"]), 2)
        self.assertEqual(summary["overall"]["wall_seconds"], 10)

    def test_invalid_core_fields_fail(self):
        with self.assertRaisesRegex(ValueError, "accepted must be boolean"):
            summarize([
                {"worker_count": 1, "inference_slots": 2, "duration_seconds": 10, "accepted": 1}
            ])
        with self.assertRaisesRegex(ValueError, "worker_stalled must be boolean"):
            summarize([
                {"worker_count": 1, "inference_slots": 2, "duration_seconds": 10,
                 "accepted": True, "worker_stalled": "false"}
            ])

    def test_unreported_optional_counts_are_unknown(self):
        metrics = summarize([
            {"run_id": "r1", "worker_count": 1, "inference_slots": 2,
             "run_wall_seconds": 10, "duration_seconds": 10, "accepted": True}
        ])["overall"]
        self.assertIsNone(metrics["orphan_worktree_count"])
        self.assertIsNone(metrics["duplicate_dispatch_count"])


if __name__ == "__main__":
    unittest.main()
