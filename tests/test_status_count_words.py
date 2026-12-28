"""RC-RUN-COMMAND item 3: the task counts on `status` and `task list` use the same words for the same tasks; REWORK with nothing queued reads "waiting for you"."""
from __future__ import annotations

import unittest

from forgecommand import render


def _row(task_id: str, state: str, **extra: object) -> dict:
    return {"task_id": task_id, "repository_id": "example/repo", "state": state, "objective": f"Do {task_id}", "priority": 100, "risk_class": "LOW",
            "current_attempt": 1, "attempt_limit": 3, "created_at": "2026-10-07T00:00:00+00:00", "updated_at": "2026-10-07T00:05:00+00:00", **extra}


def _status(**extra: object) -> dict:
    return {"operator": {"state": "HEALTHY", "counts": {}, "lead": None, "items": []}, "controller_version": "0.1.0", "rollout_mode": "SHADOW",
            "database_integrity": "ok", "database_schema_version": 43, "active_worker_count": 0, "configured_worker_limit": 2,
            "paused": False, "workers_drain": False, "emergency_stop": False, **extra}


class StatusCountWordsTests(unittest.TestCase):
    def test_status_reads_stranded_rework_as_waiting_for_you(self) -> None:
        text = render.render(("status",), _status(tasks={"REWORK": 3, "QUEUED": 1}, tasks_effective={"REWORK": 3, "QUEUED": 1}, tasks_stranded_rework=2))
        line = next(line for line in text.splitlines() if line.startswith("Tasks:"))
        self.assertIn("2 waiting for you", line)
        self.assertIn("1 rework", line)
        self.assertIn("1 queued", line)

    def test_status_without_stranded_rework_keeps_the_state_words(self) -> None:
        text = render.render(("status",), _status(tasks_effective={"REWORK": 2}))
        self.assertIn("Tasks: 2 rework", text)
        self.assertNotIn("waiting for you", text)

    def test_status_all_rework_stranded_has_no_empty_rework_piece(self) -> None:
        text = render.render(("status",), _status(tasks_effective={"REWORK": 2}, tasks_stranded_rework=2))
        self.assertIn("Tasks: 2 waiting for you", text)
        self.assertNotIn("rework", text.split("Tasks:")[1].splitlines()[0])

    def test_task_list_count_line_and_row_agree(self) -> None:
        rows = [_row("T1", "REWORK", stranded_rework="BUDGET"), _row("T2", "REWORK", stranded_rework="REJECTED"), _row("T3", "REWORK"), _row("T4", "QUEUED")]
        text = render.render(("task", "list"), rows)
        self.assertIn("Tasks: 4 (1 queued, 2 waiting for you, 1 rework)", text)
        self.assertIn("- T1: waiting for you", text)
        self.assertIn("- T3: rework", text)


if __name__ == "__main__":
    unittest.main()
