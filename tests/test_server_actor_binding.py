"""R26-SERVER-ACTORS item 2A: the TASK_CREATED row names the principal that started the work.

A socket submit or run, a confirmed plan (single, group or a member's corrected plan) and a plan a template confirmed for a job each record
the authenticated principal in ledger form (``ledger_actor``), the same spelling the command line writes.  Before this, all of them recorded
the default ``human``.

Item 2B: pausing or resuming a repository records the socket peer.  A task canceled because its machine was revoked records whoever revoked
it, a replaced plan's task records the person who confirmed the replacement, and a job's task records the job's automation principal.  A
qualification case's throwaway controller records ``controller``."""
from __future__ import annotations

import json
import os
import unittest
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand.contracts import TaskBrief
from forgecommand.enrollment import Enrollment
from forgecommand.intents import ledger_actor, peer_principal
from forgecommand.run import RunResult
from tests import fast_fixtures, test_external_jobs, test_qualification_run, test_repair_sets, test_stopped_work
from tests.intent_world import REPOSITORY, IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Created:
    """Reads the TASK_CREATED rows written after ``mark``."""

    def mark(self) -> int:
        return int(self.db.query("SELECT COALESCE(MAX(audit_id),0) FROM audit_events")[0][0])  # type: ignore[attr-defined]

    def created_actors(self, since: int) -> list[str]:
        rows = self.db.query("SELECT actor FROM audit_events WHERE event_type='TASK_CREATED' AND audit_id>? ORDER BY audit_id", (since,))  # type: ignore[attr-defined]
        return [str(row["actor"]) for row in rows]


def brief(task_id: str) -> TaskBrief:
    return TaskBrief.legacy(task_id=task_id, repository_id=REPOSITORY, objective="tidy the example docs", write_scope=["docs/**"], checks=[],
                            created_at="2026-09-19T00:00:00+00:00")


class SocketObjectiveTests(Created, IntentWorld):
    """``objective.submit`` and ``objective.run`` arrive on the control socket as ``local:uid:<n>``."""

    def setUp(self) -> None:
        super().setUp()
        self.peer = peer_principal(os.geteuid(), self.state_dir)
        self.assertEqual(f"local:uid:{os.geteuid()}", self.peer.principal_id)

    def test_objective_submit_records_the_socket_peer(self) -> None:
        since = self.mark()
        self.service.submit(self.peer, self.bound("objective.submit", "objective", {"brief": brief("socket-submit").to_object(), "risk": "LOW"}))
        actors = self.created_actors(since)
        self.assertTrue(actors, "the submit created no task")
        self.assertEqual([ledger_actor(self.peer.principal_id)] * len(actors), actors)

    def test_objective_run_records_the_socket_peer(self) -> None:
        prepared = SimpleNamespace(brief=brief("socket-run"), plan_spec=None, risk="LOW", pending=None, submission=None, run_evidence=None, notes=[])

        def fake_prepare(_service: Any, _prompt: str, **_kwargs: Any) -> RunResult:
            return RunResult("PLANNED", {}, prepared)  # type: ignore[arg-type]
        since = self.mark()
        with patch("forgecommand.run.RunService.prepare", fake_prepare):
            self.service.submit(self.peer, self.bound("objective.run", "objective", {"prompt": "tidy the docs", "cwd": str(self.repo), "risk": "LOW"}))
        actors = self.created_actors(since)
        self.assertTrue(actors, "the run created no task")
        self.assertEqual([ledger_actor(self.peer.principal_id)] * len(actors), actors)


class ConfirmTests(Created, test_repair_sets.RepairWorld):
    """``work.confirm`` from a device-token human, for a single plan, a group plan and a member's corrected plan."""

    def test_a_confirmed_single_plan_records_the_person_who_confirmed_it(self) -> None:
        asked = self.ask("dana-phone", "Tidy the docs")
        since = self.mark()
        self.confirm("dana-phone", asked)
        actors = self.created_actors(since)
        self.assertTrue(actors, "the confirm created no task")
        self.assertEqual([ledger_actor("dana-phone")] * len(actors), actors)

    def test_a_confirmed_group_plan_records_the_person_who_confirmed_it_for_every_member(self) -> None:
        since = self.mark()
        made = self.confirmed_set(planner="dana-phone", asker="bob-phone")
        actors = self.created_actors(since)
        self.assertEqual(len(made["tasks"]), len(actors), actors)
        self.assertEqual([ledger_actor("dana-phone")] * len(actors), actors)
        (created_by,) = [row["created_by"] for row in self.db.query("SELECT created_by FROM work_sets WHERE set_id=?", (made["set_id"],))]
        self.assertEqual("dana-phone", created_by, "the set row keeps the raw principal id")

    def test_a_confirmed_member_replan_records_the_person_who_confirmed_it(self) -> None:
        made = self.confirmed_set()
        member = next(task for task in made["tasks"] if task["repository_id"] == REPOSITORY)
        self.stop(member["task_id"])
        since = self.mark()
        self.replan(member["task_id"])
        actors = self.created_actors(since)
        self.assertTrue(actors, "the corrected plan created no task")
        self.assertEqual([ledger_actor("dana-phone")] * len(actors), actors)


class JobConfirmTests(Created, test_external_jobs.JobWorld):
    """A plan a template confirmed for a job records the job's automation principal, never a person."""

    def test_a_plan_confirmed_for_a_job_records_the_automation_principal(self) -> None:
        since = self.mark()
        outcome = self.submit_job()
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        actors = self.created_actors(since)
        self.assertTrue(actors, "the job created no task")
        self.assertEqual([ledger_actor(self.robot.principal_id)] * len(actors), actors)
        self.assertNotIn("human", actors)


# ---------------------------------------------------------------------------------------------- item 2B: pause, resume and the cancel paths
def cancel_requested_actors(db: Any, task_id: str) -> list[str]:
    """The actors on the task's moves to CANCEL_REQUESTED."""
    rows = db.query("SELECT actor,details_json FROM audit_events WHERE event_type='TASK_STATE_CHANGED' AND task_id=? ORDER BY audit_id", (task_id,))
    return [str(row["actor"]) for row in rows if json.loads(row["details_json"] or "{}").get("to") == "CANCEL_REQUESTED"]


class RepositoryPauseTests(IntentWorld):
    """``repository.pause`` and ``repository.resume`` from the control socket record the peer, as the command line would."""

    def test_pause_and_resume_record_the_socket_peer(self) -> None:
        peer = peer_principal(os.geteuid(), self.state_dir)
        for name in ("repository.pause", "repository.resume"):
            outcome = self.service.submit(peer, self.bound(name, REPOSITORY))
            self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        actors = [str(row["actor"]) for row in self.audit("REPOSITORY_PAUSE_CHANGED")]
        self.assertEqual([ledger_actor(peer.principal_id)] * 2, actors)


class RevokeMachineTests(IntentWorld):
    """Revoking a machine cancels the tasks it was running in the name of whoever revoked it."""

    def test_a_task_cancelled_by_a_revoke_records_the_revoking_actor(self) -> None:
        self.controller.add_task(task_id="revoked-step", repository_id=REPOSITORY, objective="tidy the example docs", risk_class="LOW", actor="example-admin")
        outcome = {"machine_id": "example-machine", "running": [{"task_id": "revoked-step"}], "withdrawn": []}
        with patch.object(Enrollment, "revoke", lambda _self, _machine_id, **_kw: dict(outcome)):
            revoked = self.controller.revoke_machine("example-machine", actor="example-admin", reason="retired")
        self.assertEqual(["revoked-step"], revoked["stopping"])
        self.assertEqual(["example-admin"], cancel_requested_actors(self.db, "revoked-step"))


class ReplacedPlanTests(test_stopped_work.StoppedWorld):
    """Confirming a corrected plan cancels the earlier plan's unfinished task in the name of the person who confirmed."""

    def test_the_replaced_task_is_cancelled_by_the_confirming_principal(self) -> None:
        request_id, task_id, _view = self.confirmed()
        self.stop(task_id, "plan")
        self.script = [["python3 -m py_compile x.py"]]
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "check with python3 -m py_compile"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.view(request_id)
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, confirmed = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, confirmed["outcome"]), confirmed)
        confirmer = str(self.db.query("SELECT principal_id FROM controller_intents WHERE intent_type='work.confirm' AND outcome='SUCCEEDED' ORDER BY created_at DESC,rowid DESC")[0]["principal_id"])
        self.assertNotEqual("human", ledger_actor(confirmer))
        self.assertEqual([ledger_actor(confirmer)], cancel_requested_actors(self.db, task_id))


class JobCancelTests(test_external_jobs.JobWorld):
    """``job.cancel`` after the plan was confirmed cancels the job's tasks in the name of its automation principal."""

    def test_a_cancelled_job_task_records_the_automation_principal(self) -> None:
        job_id = self.job()
        (task_id,) = self.tasks(job_id)[:1]
        self.set_state(task_id, "RUNNING")
        outcome = self.service.submit(self.robot, self.service.new_envelope("job.cancel", job_id, {"reason": "not needed"}))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual("after_confirm", outcome["result"]["stage"])
        self.assertEqual([ledger_actor(self.robot.principal_id)], cancel_requested_actors(self.db, task_id))
        (said,) = self.db.query("SELECT details_json FROM audit_events WHERE event_type='TASK_CANCEL_REQUESTED' AND task_id=?", (task_id,))
        self.assertEqual("automation", json.loads(said["details_json"])["by"])


class QualificationCaseTests(test_qualification_run.RunWorld):
    """A qualification case runs in a throwaway controller with nobody behind it, so its task rows record ``controller``."""

    def test_the_case_task_is_created_by_the_controller(self) -> None:
        self.import_fleet()
        created: list[str] = []

        def factory(settings: Any) -> Any:
            controller = test_qualification_run.console_double_controller(settings)
            real = controller.submit_objective

            def submit(*args: Any, **kwargs: Any) -> Any:
                summary = real(*args, **kwargs)
                created.extend(str(row["actor"]) for row in controller.db.query("SELECT actor FROM audit_events WHERE event_type='TASK_CREATED'"))
                return summary
            controller.submit_objective = submit
            return controller
        self.run_quick(request={"roles": ["implementation"]}, controller_factory=factory)
        self.assertTrue(created, "no case task was created")
        self.assertEqual(["controller"] * len(created), created)

    def test_a_case_left_running_is_cancelled_by_the_controller(self) -> None:
        """A worker that never answers: the case times out and its own controller cancels the task.  The move to CANCEL_REQUESTED records
        ``controller``, and no Status log row says a person canceled it."""
        self.import_fleet()
        moved: list[str] = []
        said: list[dict[str, Any]] = []

        def factory(settings: Any) -> Any:
            controller = test_qualification_run.console_double_controller(settings)
            real = controller.cancel_task

            def cancel(task_id: str, **kwargs: Any) -> Any:
                result = real(task_id, **kwargs)
                rows = controller.db.query("SELECT actor,event_type,details_json FROM audit_events WHERE task_id=? AND event_type IN ('TASK_STATE_CHANGED','TASK_CANCEL_REQUESTED')", (task_id,))
                for row in rows:
                    details = json.loads(row["details_json"] or "{}")
                    if row["event_type"] == "TASK_CANCEL_REQUESTED":
                        said.append(details)
                    elif details.get("to") == "CANCEL_REQUESTED":
                        moved.append(str(row["actor"]))
                return result
            controller.cancel_task = cancel
            return controller
        status, summary = self.run_quick(request={"roles": ["implementation"]}, controller_factory=factory, worker_seam=lambda controller, context: None, worker_timeout=0.4)
        self.assertEqual(1, status)
        self.assertIn("timed out", summary["roles"]["failed"]["implementation"])
        self.assertEqual(["controller"], moved)
        self.assertEqual([], said, "the case controller canceled its own task, and the Status log has no wording for that, so it writes no row")


if __name__ == "__main__":
    unittest.main()
