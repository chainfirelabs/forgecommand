"""HO-RUN-13: a ready task that no capability can take must not hold the queue.

The selection is real (``create_attempt`` and its capability selection run against the controller's own capabilities); only the part of a dispatch that would start a worker is stood in for.
* (a) one plan, three ready tasks, the oldest needs a role no capability offers, one worker slot: a task that can run starts in the same pass (``dispatch_ready`` and ``dispatch_plan_ready``);
* (b) the same across two projects: the stuck task in one repository does not hold back a ready task in another;
* (c) the refusal is recorded once, not once per pass;
* (d) the status of the stuck task says in plain words which role it needs, what the models here offer and the commands that fix or cancel it;
* the number of refused tasks skipped in one pass is bounded.
"""
from __future__ import annotations

import json
import shlex
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand import dispatch as dispatch_module
from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand.operator_state import operator_view
from forgecommand.orchestration import PlanSpec
from forgecommand.runtime.herdr import HerdrSnapshot
from tests import fast_fixtures
from tests.policy_fixture import relax_shipped_policy_gates

REPO_X = "example/forgecommand"
REPO_Y = "example/other-project"
MISSING_ROLE = "documentation"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HeadOfLineWorld(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "controller"
        source = Path(__file__).resolve().parents[1]
        fast_fixtures.copy_config(source / "config", self.root / "config")
        relax_shipped_policy_gates(self.root / "config")
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        for index, repository in enumerate((REPO_X, REPO_Y)):
            checkout = fast_fixtures.make_repository(Path(temp.name) / f"repo-{index}")
            registry["repositories"][repository] = {**registry["repositories"][REPO_X], "local_checkout": str(checkout)}
        registry_path.write_text(json.dumps(registry))
        healthy = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        healthy.start()
        self.addCleanup(healthy.stop)
        self.controller = Controller.from_root(self.root)
        # the one model server here is declared for `implementation` only (what `setup endpoint add` with the default role gives)
        endpoints = tuple(replace(endpoint, model_roles=("implementation",)) for endpoint in self.controller.settings.inference_endpoints)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui", worker_limit=1, inference_endpoints=endpoints)
        self.controller.herdr.health = lambda: {"healthy": True, "session": "test"}
        self.controller.herdr.snapshot = lambda: HerdrSnapshot(version="0.9.0", protocol=22, workspaces=(), panes=(), agents=())
        self.started: list[str] = []
        self.selections: list[str] = []

    # ---- building the work
    def plan(self, repository: str, names: tuple[str, ...], *, objective: str) -> dict:
        brief = TaskBrief.legacy(task_id=f"objective-{objective}", repository_id=repository, objective=objective, write_scope=["**"],
                                 checks=["python -m unittest"], created_at=datetime(2026, 9, 18, tzinfo=UTC).isoformat())
        nodes = [{"node_id": name, "task_type": "implementation", "title": name, "objective": f"Implement {name}", "dependencies": [],
                  "read_scope": ["**"], "write_scope": [f"{name}/**"], "required_tools": ["read", "edit", "write", "bash"],
                  "model_role": "implementation", "minimum_context": 32768, "slots": 1, "checks": ["python -m unittest"],
                  "required_inputs": ["brief", "repository_context"],
                  "outputs": [{"artifact_id": f"{name}-candidate", "media_type": "application/vnd.git.commit", "description": f"{name} candidate commit"}]}
                 for name in names]
        spec = PlanSpec.from_object({"schema_version": "1.0", "planner_identity": "test-planner", "brief_digest": brief.digest, "repository_id": repository, "nodes": nodes})
        return self.controller.submit_objective(brief, risk_class="LOW", plan_spec=spec)

    def task_of(self, summary: dict, node: str) -> str:
        return next(task["task_id"] for task in summary["tasks"] if task["node_id"] == node)

    def make_stuck(self, task_id: str, *, created_at: str = "2026-01-01T00:00:00+00:00") -> None:
        """The planner named a role no capability here offers (what a model declared for `implementation` only meets), and the task is the oldest ready one."""
        with self.controller.db.transaction() as connection:
            row = connection.execute("SELECT capability_requirement_json FROM plan_nodes WHERE task_id=?", (task_id,)).fetchone()
            body = json.loads(row["capability_requirement_json"])
            body["model_role"] = MISSING_ROLE
            connection.execute("UPDATE plan_nodes SET capability_requirement_json=? WHERE task_id=?", (json.dumps(body), task_id))
            connection.execute("UPDATE tasks SET created_at=? WHERE task_id=?", (created_at, task_id))

    # ---- one scheduling pass with the worker start stood in for
    def fake_start(self, *, occupy: bool):
        def start(task_id: str, **_: object) -> dict:
            self.selections.append(task_id)
            self.controller.create_attempt(task_id)      # the real attempt preparation and capability selection: raises for a task no capability can take
            self.started.append(task_id)
            if occupy:
                with self.controller.db.transaction() as connection:
                    connection.execute("UPDATE tasks SET state='LEASED' WHERE task_id=?", (task_id,))
            return {"task_id": task_id, "state": "LEASED"}
        return start

    def tick(self, call, *, occupy: bool = True) -> list[dict]:
        with patch.object(self.controller, "_dispatch_task", side_effect=self.fake_start(occupy=occupy)), \
                patch.object(self.controller, "pane_runtime_healthy", return_value=True), \
                patch.object(self.controller, "_refresh_dispatch_configuration", return_value=True):
            return call()

    def rows(self, task_id: str, event_type: str) -> list:
        return self.controller.db.query("SELECT details_json FROM audit_events WHERE task_id=? AND event_type=?", (task_id, event_type))

    def state(self, task_id: str) -> str:
        return self.controller.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"]

    def operator_item(self, task_id: str) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = operator_view(connection)
        return next(item for item in items if item["subject"] == f"task:{task_id}")


class OneStuckTaskDoesNotHoldTheQueue(HeadOfLineWorld):
    def setUp(self) -> None:
        super().setUp()
        self.summary = self.plan(REPO_X, ("docs", "code", "tests"), objective="three tasks")
        self.stuck, self.code, self.tests = (self.task_of(self.summary, name) for name in ("docs", "code", "tests"))
        self.make_stuck(self.stuck)
        self.controller.refresh_ready()
        self.assertEqual({"READY"}, {self.state(task) for task in (self.stuck, self.code, self.tests)})

    def test_a_dispatch_ready_starts_a_runnable_task_in_the_same_pass(self) -> None:
        receipts = self.tick(self.controller.dispatch_ready)
        self.assertEqual(self.stuck, self.selections[0])                       # (the oldest ready task is still tried first)
        self.assertEqual(1, len(self.started), receipts)
        self.assertIn(self.started[0], {self.code, self.tests})
        self.assertEqual("READY", self.state(self.stuck))
        self.assertEqual(1, len(self.rows(self.stuck, "DISPATCH_DEFERRED")))

    def test_a_dispatch_plan_ready_starts_a_runnable_task_in_the_same_pass(self) -> None:
        self.tick(lambda: self.controller.dispatch_plan_ready(self.summary["plan_id"]))
        self.assertEqual(1, len(self.started), self.selections)
        self.assertIn(self.started[0], {self.code, self.tests})

    def test_c_the_refusal_is_recorded_once_not_once_per_pass(self) -> None:
        for _ in range(3):
            self.tick(self.controller.dispatch_ready, occupy=False)
        self.assertEqual(3, len(self.started), self.selections)                # (a runnable task started in every pass)
        self.assertEqual(1, len(self.rows(self.stuck, "DISPATCH_DEFERRED")))
        self.assertEqual(1, len(self.rows(self.stuck, "DISPATCH_CAPABILITY_EXCLUDED")))
        self.assertEqual("READY", self.state(self.stuck))

    def test_d_the_status_says_which_role_is_needed_what_exists_and_what_to_do(self) -> None:
        self.tick(self.controller.dispatch_ready)
        item = self.operator_item(self.stuck)
        words = item["reason"]
        self.assertNotIn("model_role_mismatch", words)
        self.assertIn(f"'{MISSING_ROLE}'", words)
        capability_id = self.controller.db.query("SELECT capability_id FROM worker_capabilities ORDER BY capability_id LIMIT 1")[0]["capability_id"]
        self.assertIn(capability_id.partition(":")[2], words)                  # the model server that exists, by its endpoint name
        self.assertIn("implementation", words)                                  # and the roles it offers
        at = f"forgecommand --root {shlex.quote(str(self.controller.settings.root))} "
        self.assertIn(f"{at}setup endpoint add-roles", words)                   # R22-ADD-ROLES: one command adds the role and qualifies it
        self.assertIn(f"--role {MISSING_ROLE} --plan", words)
        self.assertNotIn("requalify-fleet", words)                              # which requalifies the active Fleet, without the new role
        self.assertIn(f"{at}task cancel {self.stuck}", words)
        self.assertIn("will not start by waiting", words)
        self.assertEqual(f"forgecommand task cancel {self.stuck} --reason \"no model can take it\"", item["next_action"])

    def test_the_skipped_tasks_in_one_pass_are_bounded(self) -> None:
        with patch.object(dispatch_module, "DISPATCH_SKIP_LIMIT", 1, create=True):
            more = self.plan(REPO_X, ("docs2",), objective="one more stuck task")
            second = self.task_of(more, "docs2")
            self.make_stuck(second, created_at="2026-01-01T00:00:01+00:00")
            self.controller.refresh_ready()
            self.tick(self.controller.dispatch_ready)
        self.assertEqual([self.stuck, second], self.selections)               # one refusal skipped, the second one spends the slot as before
        self.assertEqual([], self.started)


class CrossProjectStuckTask(HeadOfLineWorld):
    def test_b_a_stuck_task_in_one_project_does_not_hold_back_another_project(self) -> None:
        stuck_plan = self.plan(REPO_X, ("docs",), objective="stuck project")
        runnable_plan = self.plan(REPO_Y, ("code",), objective="runnable project")
        stuck, runnable = self.task_of(stuck_plan, "docs"), self.task_of(runnable_plan, "code")
        self.make_stuck(stuck)
        self.controller.refresh_ready()
        self.tick(self.controller.dispatch_ready)
        self.assertEqual([stuck, runnable], self.selections)
        self.assertEqual([runnable], self.started)
        self.assertEqual("READY", self.state(stuck))


if __name__ == "__main__":
    unittest.main()
