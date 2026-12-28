"""FC-31.6p: the dashboard's limited Why list keeps health items (emergency stop, pause) ahead of a long list of tasks."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import operator_state, queries
from forgecommand.database import Database
from forgecommand.operator_state import classify
from forgecommand.queries import QueryService
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


HEALTH = {"database": "ok", "emergency_stop": True, "paused": True, "workers_drain": False, "capacity_policy": "ok",
          "capabilities": "ok", "machines": "ok", "failed_runtimes": 0}


class DashboardHealthFirstTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()

    def facts(self, tasks: int) -> dict:
        return {"tasks": [{"task_id": f"T-{n:03d}", "state": "BLOCKED", "updated_at": None} for n in range(tasks)],
                "interrupted_intents": [{"intent_id": "I-1", "intent_type": "controller.pause", "target": "controller"}],
                "health": HEALTH}

    def dashboard(self, facts: dict, limit: int = 50) -> dict:
        items = classify(facts)
        with patch.object(queries, "operator_view", return_value=(items, False)):
            return QueryService(self.path).project("dashboard", limit=limit)["data"]["operator"]

    def test_the_facts_really_classify_as_not_healthy(self) -> None:
        items = {item["subject"]: item["state"] for item in classify(self.facts(1))}
        for subject in ("health:emergency_stop", "health:paused", "task:T-000", "intent:I-1"):
            self.assertNotEqual(operator_state.HEALTHY, items[subject], subject)

    def test_more_than_fifty_tasks_never_push_the_stop_or_the_pause_off_the_list(self) -> None:
        shown = [item["subject"] for item in self.dashboard(self.facts(60))["items"]]
        self.assertEqual(50, len(shown))
        self.assertIn("health:emergency_stop", shown)
        self.assertIn("health:paused", shown)

    def test_order_is_health_then_requests_then_tasks_each_in_its_own_order(self) -> None:
        shown = [item["subject"] for item in self.dashboard(self.facts(5))["items"]]
        groups = [subject.split(":", 1)[0] for subject in shown]
        self.assertEqual(sorted(groups, key=["health", "intent", "task"].index), groups)
        self.assertEqual([f"task:T-{n:03d}" for n in range(5)], [s for s in shown if s.startswith("task:")])
        health_order = [s for s in shown if s.startswith("health:")]
        self.assertLess(health_order.index("health:emergency_stop"), health_order.index("health:paused"))

    def test_counts_and_state_still_cover_every_item(self) -> None:
        facts = self.facts(60)
        not_healthy = sum(1 for item in classify(facts) if item["state"] != operator_state.HEALTHY)
        operator = self.dashboard(facts)
        self.assertGreater(not_healthy, 50)
        self.assertEqual(not_healthy, sum(operator["counts"].values()) - operator["counts"][operator_state.HEALTHY])


if __name__ == "__main__":
    unittest.main()
