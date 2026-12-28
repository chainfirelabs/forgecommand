"""Stage 17b.1 (D-038): the Status page has one item per job.

It says which entry of the job's list is in use and when each qualification ends; it needs the operator when a job has work waiting and nothing usable; it warns seven days before a
qualification ends and when a changed identity made an entry stale; and an empty approval-advice list is a plain note, never a warning.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from forgecommand.job_routes import waiting_subjects, work_waiting
from forgecommand.operator_state import status_summary
from tests import fast_fixtures, job_world
from tests.intent_world import IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class JobStatusWorld(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        fast_fixtures.real_job_status(self)
        self.tool_path = job_world.fake_tool(self.temp.name)
        self.routes = job_world.tool_routes(self.controller, self.tool_path)
        from forgecommand import operator_state
        operator_state._STATUS_VERSIONS = self.routes.versions                      # the Status page reads the tool's version through the fake runner
        self.addCleanup(lambda: setattr(operator_state, "_STATUS_VERSIONS", None))
        self.tool = job_world.tool_connection("tool-one", self.tool_path)

    def rows(self) -> dict:
        with self.db.transaction(immediate=False) as connection:
            summary = status_summary(connection, self.controller.settings, host={}, servers=[], listener=None,
                                     controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"})
        return {row["area"]: row for row in summary["rows"]}

    def qualify(self, job: str, *, days_ago: int = 0) -> None:
        self.routes._clock = lambda: datetime.now(UTC) - timedelta(days=days_ago)
        job_world.qualify(self.routes, self.tool, job)
        self.routes._clock = lambda: datetime.now(UTC)

    def waiting_for_review(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='AUTOMATED_REVIEW' WHERE task_id='T1'")


class EveryJobHasAnItem(JobStatusWorld):
    def test_a_fresh_install_has_four_plain_notes_and_no_warning(self) -> None:
        rows = self.rows()
        for name in ("planner", "reviewer", "approval_recommender", "answerer"):
            row = rows[f"job_{name}"]
            self.assertEqual(("HEALTHY", "ok"), (row["state"], row["level"]), row["sentence"])
            self.assertIn("nobody is assigned", row["sentence"])
        self.assertIn("approvals show no advice", rows["job_approval_recommender"]["sentence"])

    def test_the_entry_in_use_is_named(self) -> None:
        job_world.assign(self.db, [self.tool], {"reviewer": ["tool-one"]})
        self.qualify("reviewer")
        row = self.rows()["job_reviewer"]
        self.assertEqual("HEALTHY", row["state"])
        self.assertIn("tool-one is in use (entry 1 of 1)", row["sentence"])
        self.assertEqual(0, row["facts"]["entries"][0]["position"])
        self.assertTrue(row["facts"]["entries"][0]["in_use"])
        self.assertNotIn(self.tool_path, json.dumps(row))


class NeedsTheOperator(JobStatusWorld):
    def test_work_waiting_with_nobody_assigned_needs_the_operator(self) -> None:
        self.waiting_for_review()
        row = self.rows()["job_reviewer"]
        self.assertEqual(("NEEDS_OPERATOR_ACTION", "red"), (row["state"], row["level"]))
        self.assertIn("work is waiting but nobody is assigned", row["sentence"])
        self.assertIn('(under "Jobs and their model lists" on this page, or the command)', row["action"])      # the card's own heading

    def test_an_empty_approval_advice_list_stays_a_note_even_with_approvals_waiting(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id='T1'")
        row = self.rows()["job_approval_recommender"]
        self.assertEqual("HEALTHY", row["state"])
        self.assertIn("nobody is assigned", row["sentence"])
        self.assertIn("Work is waiting for approval", row["sentence"])      # FC-31.6h2a: never "Nothing is waiting" while an approval waits
        self.assertNotIn("Nothing is waiting", row["sentence"])

    def test_with_no_approval_waiting_the_note_says_nothing_is_waiting(self) -> None:
        row = self.rows()["job_approval_recommender"]
        self.assertIn("Nothing is waiting for it", row["sentence"])
        self.assertNotIn("Work is waiting", row["sentence"])

    def test_no_usable_entry_is_amber_until_work_waits_and_then_it_needs_the_operator(self) -> None:
        job_world.assign(self.db, [self.tool], {"reviewer": ["tool-one"]})        # assigned, never qualified (stored directly, as an older list would be)
        row = self.rows()["job_reviewer"]
        self.assertEqual(("DEGRADED", "amber"), (row["state"], row["level"]))
        self.assertIn("forgecommand jobs qualify tool-one reviewer", row["command"])
        self.waiting_for_review()
        self.assertEqual("NEEDS_OPERATOR_ACTION", self.rows()["job_reviewer"]["state"])

    def test_a_local_model_without_the_role_says_how_to_add_it(self) -> None:
        job_world.assign(self.db, [job_world.local_connection("local-one", "local-large")], {"answerer": ["local-one"]})
        row = self.rows()["job_answerer"]
        self.assertEqual("DEGRADED", row["state"])
        self.assertIn("qualification requalify-fleet", row["action"])


class WarnsBeforeItStops(JobStatusWorld):
    def test_seven_days_before_the_end_of_a_qualification_the_item_turns_amber_with_the_command(self) -> None:
        job_world.assign(self.db, [self.tool], {"planner": ["tool-one"]})
        self.qualify("planner", days_ago=20)                         # 10 days left: no warning yet
        self.assertEqual("HEALTHY", self.rows()["job_planner"]["state"])
        self.qualify("planner", days_ago=24)                         # 6 days left
        row = self.rows()["job_planner"]
        self.assertEqual("DEGRADED", row["state"])
        self.assertIn("will need to be qualified again soon", row["sentence"])
        self.assertEqual("forgecommand jobs qualify tool-one planner", row["command"])

    def test_an_expired_qualification_is_skipped_and_says_so(self) -> None:
        job_world.assign(self.db, [self.tool], {"planner": ["tool-one"]})
        self.qualify("planner", days_ago=31)
        row = self.rows()["job_planner"]
        self.assertIn(row["state"], {"DEGRADED", "NEEDS_OPERATOR_ACTION"})
        self.assertIn("forgecommand jobs qualify tool-one planner", row["command"])
        self.assertFalse(row["facts"]["entries"][0]["usable"])

    def test_a_changed_identity_makes_the_entry_stale_and_the_item_shows_requalify(self) -> None:
        job_world.assign(self.db, [self.tool], {"planner": ["tool-one"]})
        self.qualify("planner")
        job_world.assign(self.db, [{**self.tool, "model": "a-newer-model"}], {"planner": ["tool-one"]})
        row = self.rows()["job_planner"]
        self.assertEqual("STALE_IDENTITY", row["facts"]["entries"][0]["state"])
        self.assertIn("forgecommand jobs qualify tool-one planner", row["command"])


class OnlyWaitingWorkCounts(JobStatusWorld):
    """D-167: a refusal ("nobody to ask") counts only while the work it was for is still waiting."""

    def attempt(self, task_id: str, number: int) -> str:
        attempt_id = f"{task_id}-A{number}"
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (attempt_id, task_id, number, f"d-{attempt_id}", "0" * 40, "r", "{}", "x", "x", "x", "SUCCESS"))
        return attempt_id

    def no_route(self, job: str, kind: str, subject: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO job_route_evidence(job,subject_kind,subject_id,outcome,list_digest,skipped_json,unavailable_json,recorded_at) VALUES(?,?,?,?,?,?,?,?)",
                               (job, kind, subject, "NO_ROUTE", "0" * 64, "[]", "[]", "2026-01-01T00:00:00+00:00"))

    def state(self, task_id: str, state: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))

    def test_a_canceled_task_whose_review_found_no_route_is_not_waiting(self) -> None:
        self.no_route("reviewer", "REVIEW", self.attempt("T1", 1))
        self.state("T1", "CANCELED")
        self.assertFalse(work_waiting(self.db)["reviewer"])
        self.assertEqual([], waiting_subjects(self.db)["reviewer"])

    def test_a_task_still_waiting_for_review_stays_waiting_after_the_job_was_reassigned(self) -> None:
        self.no_route("reviewer", "REVIEW", self.attempt("T1", 1))
        self.state("T1", "AUTOMATED_REVIEW")
        job_world.assign(self.db, [self.tool], {"reviewer": ["tool-one"]})
        self.assertTrue(work_waiting(self.db)["reviewer"])
        self.assertEqual(["T1"], waiting_subjects(self.db)["reviewer"])

    def test_an_environment_review_refusal_counts_only_while_the_task_awaits_integration(self) -> None:
        self.no_route("reviewer", "ENVIRONMENT_REVIEW", self.attempt("T1", 1))
        self.state("T1", "READY_FOR_INTEGRATION")
        self.assertEqual(["T1"], waiting_subjects(self.db)["reviewer"])
        self.state("T1", "ACCEPTED")
        self.assertEqual([], waiting_subjects(self.db)["reviewer"])

    def test_a_refusal_for_an_older_attempt_is_not_waiting_once_a_newer_attempt_exists(self) -> None:
        old = self.attempt("T1", 1)
        self.attempt("T1", 2)
        self.state("T1", "AUTOMATED_REVIEW")
        self.no_route("reviewer", "REVIEW", old)
        self.assertEqual(["T1"], waiting_subjects(self.db)["reviewer"])        # in review itself, so waiting; the refusal adds nothing
        self.state("T1", "READY_FOR_INTEGRATION")
        self.no_route("reviewer", "ENVIRONMENT_REVIEW", old)
        self.assertEqual([], waiting_subjects(self.db)["reviewer"])

    def test_a_planner_or_answerer_refusal_is_not_waiting_work(self) -> None:
        self.no_route("planner", "PLAN", "inv-1")
        self.no_route("planner", "STEERING", "direction")
        self.no_route("answerer", "ANSWER", "ask-1")
        waiting = work_waiting(self.db)
        self.assertEqual((False, False), (waiting["planner"], waiting["answerer"]))


if __name__ == "__main__":
    import unittest
    unittest.main()
