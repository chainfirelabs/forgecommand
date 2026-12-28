"""Stage 17a.3 (D-027): the controller decides, from durable state read at the moment of each call, whether the cloud route may be used.

When it may not (cloud connections off, the air-gapped lock on, the repository not granted, or the state unreadable) the planner and the reviewer behave exactly
as ``local_only`` always did: the local route, a person for HIGH and CRITICAL work, never a self-review.  The decision is recorded in plain words.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests.job_world import PairPlannerRouter as PlannerRouter, PairReviewRouter as ReviewRouter
from forgecommand.cloud_access import WORDS_ALLOWED, WORDS_LOCKED, WORDS_OFF, WORDS_UNGRANTED, WORDS_UNREADABLE, CloudAccess
from forgecommand.controller import Controller
from forgecommand.run import RunService
from forgecommand.settings_store import CONNECTIONS, LOCK, SettingsStore
from forgecommand.states import TaskState
from forgecommand.structured_agents import StructuredAgentUnavailable, StructuredReview
from tests import fast_fixtures
from tests.cloud_fixtures import allow_cloud
from tests.review_world import ReviewWorld
from tests import job_world, test_run
from tests.job_world import LegacyReviewRouter

REPOSITORY = "example/forgecommand"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def tamper(path: Path) -> None:
    """Add a settings version whose digest does not match: the stored settings can no longer be trusted."""
    with closing(sqlite3.connect(path)) as connection:
        version = (connection.execute("SELECT MAX(version) FROM controller_settings_versions").fetchone()[0] or 0) + 1
        connection.execute("INSERT INTO controller_settings_versions VALUES(?,?,?,?,'t','tamper','x')",
                           (version, json.dumps({CONNECTIONS: "on", LOCK: False}, sort_keys=True, separators=(",", ":")), "0" * 64, version - 1))
        connection.commit()


class CloudStates:
    """Put the stored state into each combination the contract names.  ``world`` has ``.db`` and ``.db.path``."""

    @staticmethod
    def put(db, state: str) -> None:
        store, access = SettingsStore(db), CloudAccess(db)
        record = store.current()

        def change(updates: dict) -> None:
            store.change(updates, based_on=store.current().version, actor="Alex", reason="test", may_remove_lock=True)

        if record.locked:
            change({LOCK: False})
        if state == "granted":
            if store.current().values[CONNECTIONS] != "on":
                change({CONNECTIONS: "on"})
            access.grant([REPOSITORY], actor="Alex")
        elif state == "off":
            change({CONNECTIONS: "off"})
            access.grant([REPOSITORY], actor="Alex")        # granted, but inactive while connections are off
        elif state == "ungranted":
            change({CONNECTIONS: "on"})
            access.revoke([REPOSITORY], actor="Alex")
        elif state == "locked":
            change({CONNECTIONS: "on"})
            access.grant([REPOSITORY], actor="Alex")
            change({LOCK: True})
        elif state == "unreadable":
            change({CONNECTIONS: "on"})
            access.grant([REPOSITORY], actor="Alex")
            tamper(Path(db.path))
        else:  # pragma: no cover
            raise AssertionError(state)


EXPECTED_WORDS = {"granted": WORDS_ALLOWED, "off": WORDS_OFF, "ungranted": WORDS_UNGRANTED, "locked": WORDS_LOCKED, "unreadable": WORDS_UNREADABLE}


class PlannerEnforcementTests(unittest.TestCase):
    plan_for = test_run.RunServiceTests.plan_for

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.email", "test@example.invalid"], check=True)
        (self.repo / "src").mkdir()
        (self.repo / "src" / "app.py").write_text("x = 1\n")
        subprocess.run(["git", "-C", self.repo, "add", "."], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "base"], check=True)
        registry = json.loads((self.root / "config" / "repositories.json").read_text())
        registry["repositories"][REPOSITORY]["local_checkout"] = str(self.repo)
        (self.root / "config" / "repositories.json").write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        self.db = self.controller.db
        self.cloud, self.local = Mock(), Mock()
        self.cloud.complete.side_effect = self.plan_for
        self.local.complete.side_effect = self.plan_for
        self.service = RunService(self.controller, router=PlannerRouter(self.cloud, self.local))

    def run_plan(self, risk: str = "MEDIUM", **kwargs):
        return self.service.run("fix tests", cwd=self.repo, repository=REPOSITORY, scopes=["src/**"], checks=["python3 -m unittest discover -s tests"], risk=risk, actor="example-operator", **kwargs)

    def decision_rows(self) -> list[str]:
        return [json.loads(row["details_json"])["decision"] for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='PLAN_CLOUD_DECISION' ORDER BY audit_id")]

    def test_a_fresh_install_plans_locally_and_says_why(self) -> None:
        outcome = self.run_plan()
        self.assertEqual("PLANNED", outcome.status)
        self.cloud.complete.assert_not_called()
        self.local.complete.assert_called_once()
        self.assertEqual([WORDS_OFF], self.decision_rows())
        self.assertEqual(("LOCAL_ONLY",), tuple(row["mode"] for row in self.db.query("SELECT mode FROM structured_invocations")))

    def test_each_combination_picks_the_route_and_records_the_decision_in_plain_words(self) -> None:
        for state, uses_cloud in (("granted", True), ("off", False), ("ungranted", False), ("locked", False), ("unreadable", False)):
            with self.subTest(state):
                self.tearDown_world()
                self.setUp()
                CloudStates.put(self.db, state)
                outcome = self.run_plan(risk="LOW")
                self.assertEqual("PLANNED", outcome.status, outcome.body)
                self.assertEqual((1, 0) if uses_cloud else (0, 1), (self.cloud.complete.call_count, self.local.complete.call_count))
                self.assertEqual([EXPECTED_WORDS[state]], self.decision_rows())
                self.assertEqual("CODEX" if uses_cloud else "LOCAL_ONLY", self.db.query("SELECT mode FROM structured_invocations")[0]["mode"])

    def tearDown_world(self) -> None:  # noqa: N802 - its name mirrors unittest's tearDown; callers use it by name
        self.temp.cleanup()

    def test_high_and_critical_work_uses_only_the_first_entry_that_is_not_skipped_and_always_waits_for_a_person(self) -> None:
        # Stage 17b.1 (D-038): an entry the cloud decision skips is not "used", so the next entry is the first usable one; once an entry is used there is no fall-through.
        for risk in ("HIGH", "CRITICAL"):
            for state in ("off", "ungranted", "locked", "unreadable"):
                with self.subTest(risk=risk, state=state):
                    self.tearDown_world()
                    self.setUp()
                    CloudStates.put(self.db, state)
                    outcome = self.run_plan(risk=risk)
                    self.assertEqual("PLAN_CONFIRMED_NOT_DISPATCHED", outcome.status)     # the plan is made by the first usable entry and nothing is dispatched when it is confirmed
                    self.cloud.complete.assert_not_called()
                    self.local.complete.assert_called_once()
        self.tearDown_world()
        self.setUp()
        CloudStates.put(self.db, "granted")
        self.assertEqual("PLAN_CONFIRMED_NOT_DISPATCHED", self.run_plan(risk="HIGH").status)     # allowed: HIGH is planned by the cloud route and nothing is dispatched when it is confirmed
        self.cloud.complete.assert_called_once()
        self.local.complete.assert_not_called()

    def test_high_work_never_falls_through_when_the_first_usable_entry_is_unavailable(self) -> None:
        CloudStates.put(self.db, "granted")
        self.cloud.complete.side_effect = StructuredAgentUnavailable("the cloud route is down")
        outcome = self.run_plan(risk="HIGH")
        self.assertEqual("BLOCKED", outcome.status)
        self.assertIn("first usable planner only", outcome.body["reason"])
        self.local.complete.assert_not_called()                                              # a LOW request would have fallen through to the local model
        self.cloud.complete.side_effect = StructuredAgentUnavailable("the cloud route is down")
        self.assertEqual("PLANNED", self.run_plan(risk="LOW").status)
        self.local.complete.assert_called_once()

    def test_a_cloud_entry_is_not_asked_when_cloud_was_turned_on_after_the_text_was_prepared_for_local_models(self) -> None:
        """F-073 B1: the request text is redacted (or not) from the first decision.  With cloud not allowed it was prepared for local models only, so a decision that turns to
        "allowed" while the first (local) entry is being asked must not let the next, cloud, entry see it."""
        CloudStates.put(self.db, "off")
        local, cloud = Mock(), Mock()

        def local_down(request):
            CloudStates.put(self.db, "granted")                   # an administrator turns connections on and grants the project while the local model is being asked
            raise StructuredAgentUnavailable("the local model timed out")
        local.complete.side_effect = local_down
        self.service = RunService(self.controller, router=job_world.planner_router(local, cloud, clouds=[False, True]))
        outcome = self.run_plan(risk="LOW")
        self.assertEqual("BLOCKED", outcome.status)
        cloud.complete.assert_not_called()
        self.assertIn("local models only", outcome.body["reason"])
        local_again = Mock()
        local_again.complete.side_effect = StructuredAgentUnavailable("down")
        cloud.complete.side_effect = self.plan_for
        again = RunService(self.controller, router=job_world.planner_router(local_again, cloud, clouds=[False, True]))   # a fresh request sees cloud allowed from the start: cloud may be asked
        self.assertEqual("PLANNED", self.run_plan_with(again).status)
        cloud.complete.assert_called_once()

    def run_plan_with(self, service):
        return service.run("fix tests", cwd=self.repo, repository=REPOSITORY, scopes=["src/**"], checks=["python3 -m unittest discover -s tests"], risk="LOW", actor="example-operator")

    def test_a_steering_question_goes_to_a_cloud_entry_only_if_cloud_was_allowed_at_the_start(self) -> None:
        CloudStates.put(self.db, "off")
        local, cloud = Mock(), Mock()

        def local_down(payload, **kwargs):
            CloudStates.put(self.db, "granted")
            raise StructuredAgentUnavailable("the local model timed out")
        local.steer.side_effect = local_down
        service = RunService(self.controller, router=job_world.planner_router(local, cloud, clouds=[False, True]))
        with self.assertRaises(StructuredAgentUnavailable):
            service.steer({"direction": "go on", "request": "x"}, repository_id=REPOSITORY)
        cloud.steer.assert_not_called()
        cloud.steer.return_value = '{"apply":"next_step","reason":"carry on"}'                   # allowed from the start: the cloud entry is used, with the text redacted
        local.steer.side_effect = StructuredAgentUnavailable("down")
        raw, route = service.steer({"direction": "go on", "request": "x"}, repository_id=REPOSITORY)
        self.assertIn("cloud planner", route)
        cloud.steer.assert_called_once()

    def test_the_local_only_flag_still_forces_the_local_route_when_cloud_is_allowed(self) -> None:
        CloudStates.put(self.db, "granted")
        self.assertEqual("PLANNED", self.run_plan(risk="LOW", local_only=True).status)
        self.cloud.complete.assert_not_called()
        self.local.complete.assert_called_once()

    def test_cloud_turned_off_after_the_first_check_starts_no_new_cloud_call(self) -> None:
        CloudStates.put(self.db, "granted")
        store = SettingsStore(self.db)

        class TurnsOffAfterTheFirstLook(CloudAccess):
            looks = 0

            def decision(self, repository_id, **kwargs):
                result = super().decision(repository_id, **kwargs)
                self.looks += 1
                if self.looks == 1:      # the request was in flight: an administrator turns cloud connections off right after the first look
                    store.change({CONNECTIONS: "off"}, based_on=store.current().version, actor="Alex", reason="turned off", may_remove_lock=True)
                return result

        self.service.cloud = TurnsOffAfterTheFirstLook(self.db, settings=store)
        outcome = self.run_plan(risk="LOW")
        self.assertEqual("PLANNED", outcome.status)
        self.cloud.complete.assert_not_called()                  # no new cloud call after the turn-off
        self.local.complete.assert_called_once()
        self.assertEqual([WORDS_OFF], self.decision_rows())      # the plan records what was decided when the call would have started

    def test_every_planning_round_reads_the_state_again(self) -> None:
        CloudStates.put(self.db, "granted")
        self.assertEqual("PLANNED", self.run_plan(risk="LOW").status)
        self.assertEqual((1, 0), (self.cloud.complete.call_count, self.local.complete.call_count))
        CloudStates.put(self.db, "off")
        self.service.cloud = CloudAccess(self.db)
        outcome = self.service.prepare("fix tests again", cwd=self.repo, repository=REPOSITORY, scopes=["src/**"], risk="LOW")
        self.assertEqual("PREPARED", outcome.status)
        self.assertEqual((1, 1), (self.cloud.complete.call_count, self.local.complete.call_count))
        self.assertEqual({"kind": "CLOUD_DECISION", "detail": WORDS_OFF, "allowed": "no"}, outcome.prepared.notes[0])


class ReviewEnforcementTests(ReviewWorld):
    """``ReviewWorld`` starts with cloud on and every repository granted; each test puts the state it needs."""

    def router(self, mode: str = "CODEX", identity: str = "other-model") -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "reviewed bounded patch", (), ()), mode, identity)
        self.controller.review_router = router
        return router

    def review(self, state: str):
        CloudStates.put(self.db, state)
        router = self.router("CODEX" if state == "granted" else "LOCAL_ONLY")
        receipt = self.candidate_attempt(f"review-{state}")
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        return receipt, outcome, router

    def findings(self, attempt_id: str) -> list[str]:
        return json.loads(self.decision_row(attempt_id)["findings_json"])

    def test_each_combination_picks_the_reviewer_route_and_records_why_the_cloud_was_not_used(self) -> None:
        for state in ("granted", "off", "ungranted", "locked", "unreadable"):
            with self.subTest(state):
                receipt, outcome, router = self.review(state)
                self.assertEqual("PASS", outcome["outcome"], state)
                kwargs = router.legacy.call_args.kwargs
                self.assertEqual(state != "granted", kwargs["local_only"], state)         # the router is told to stay local unless the cloud route is allowed
                findings = self.findings(receipt["attempt_id"])
                if state == "granted":
                    self.assertFalse([item for item in findings if item.startswith("cloud ")], findings)
                else:
                    self.assertIn(EXPECTED_WORDS[state], findings)

    def test_a_cloud_route_that_is_not_allowed_never_answers_even_when_the_router_would_have_used_it(self) -> None:
        CloudStates.put(self.db, "off")
        cloud, local = Mock(), Mock()
        cloud.model_identity, local.model_identity = "cloud-model", "local-model"
        cloud.review.return_value = StructuredReview("PASS", "cloud said yes", (), ())
        local.review.return_value = StructuredReview("PASS", "local said yes", (), ())
        self.controller.review_router = ReviewRouter(cloud, local)
        receipt = self.candidate_attempt()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("PASS", outcome["outcome"])
        cloud.review.assert_not_called()
        local.review.assert_called_once()
        self.assertEqual("LOCAL_ONLY", self.db.query("SELECT mode FROM automated_reviews WHERE attempt_id=?", (receipt["attempt_id"],))[0]["mode"])

    def test_a_cloud_reviewer_is_not_asked_when_cloud_was_turned_on_after_the_context_was_prepared_for_local_models(self) -> None:
        """F-073 B1, reviewer side: the context was prepared unredacted because cloud was not allowed at the start."""
        CloudStates.put(self.db, "off")
        local, cloud = Mock(), Mock()
        local.model_identity, cloud.model_identity = "local-model", "cloud-model"

        def local_down(request):
            CloudStates.put(self.db, "granted")
            raise StructuredAgentUnavailable("the local model timed out")
        local.review.side_effect = local_down
        cloud.review.return_value = StructuredReview("PASS", "reviewed", (), ())
        self.controller.review_router = job_world.review_router(local, cloud, clouds=[False, True], identities=["local-model", "cloud-model"])
        receipt = self.candidate_attempt()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        cloud.review.assert_not_called()

    def test_a_reviewer_never_reviews_its_own_work_when_the_cloud_route_is_not_allowed(self) -> None:
        CloudStates.put(self.db, "ungranted")
        receipt = self.candidate_attempt()
        executor = json.loads(self.db.query("SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["result_packet_json"])["model_identity"]
        cloud, local = Mock(), Mock()
        cloud.model_identity, local.model_identity = "cloud-model", executor
        self.controller.review_router = ReviewRouter(cloud, local)
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        cloud.review.assert_not_called()
        local.review.assert_not_called()
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        findings = self.findings(receipt["attempt_id"])
        self.assertIn(WORDS_UNGRANTED, findings)
        self.assertTrue(any("may not review or advise on it" in item for item in findings), findings)

    def test_high_risk_work_is_still_never_reviewed_automatically_whatever_the_cloud_state(self) -> None:
        CloudStates.put(self.db, "off")
        receipt = self.controller_tests.dispatch_run_owned(task_id="high-off")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET risk_class='HIGH' WHERE task_id=?", (receipt["task_id"],))
        router = self.router()
        self.assertEqual("NOT_ELIGIBLE", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        router.legacy.assert_not_called()

    def test_an_enabled_reviewer_that_reaches_the_cloud_is_skipped_while_the_cloud_route_is_not_allowed(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")
        CloudStates.put(self.db, "ungranted")
        router = self.router("LOCAL_ONLY")
        receipt = self.candidate_attempt()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("PASS", outcome["outcome"])
        router.legacy.assert_called_once()                                  # the legacy local route answered instead of the enabled cloud reviewer
        self.assertTrue(router.legacy.call_args.kwargs["local_only"])
        self.assertNotEqual("peer-reviewer-v1", self.decision_row(receipt["attempt_id"])["reviewer_adapter_id"])

    def test_an_enabled_reviewer_on_a_local_adapter_profile_is_unaffected(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")
        CloudStates.put(self.db, "off")
        router = self.router()
        receipt = self.candidate_attempt()
        with patch("forgecommand.review_pipeline.adapter_is_cloud", return_value=False):     # a profile bound to a local endpoint is not a cloud route
            outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("PASS", outcome["outcome"])
        router.legacy.assert_not_called()
        self.assertEqual("peer-reviewer-v1", self.decision_row(receipt["attempt_id"])["reviewer_adapter_id"])

    def test_an_explicit_local_only_run_does_not_use_an_enabled_cloud_reviewer_even_when_cloud_is_allowed(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")
        CloudStates.put(self.db, "granted")
        router = self.router("LOCAL_ONLY")
        receipt = self.candidate_attempt()
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"], local_only=True)["outcome"])
        router.legacy.assert_called_once()
        self.assertTrue(router.legacy.call_args.kwargs["local_only"])
        self.assertNotEqual("peer-reviewer-v1", self.decision_row(receipt["attempt_id"])["reviewer_adapter_id"])

    def test_cloud_turned_off_after_the_first_decision_starts_no_enabled_cloud_reviewer(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")
        CloudStates.put(self.db, "granted")
        store = SettingsStore(self.db)

        class TurnsOffAfterTheFirstLook(CloudAccess):
            looks = 0

            def decision(self, repository_id, **kwargs):
                result = super().decision(repository_id, **kwargs)
                type(self).looks += 1
                if type(self).looks == 1:
                    store.change({CONNECTIONS: "off"}, based_on=store.current().version, actor="Alex", reason="turned off", may_remove_lock=True)
                return result

        router = self.router()
        receipt = self.candidate_attempt()
        with patch("forgecommand.review_pipeline.CloudAccess", TurnsOffAfterTheFirstLook):
            outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        self.assertEqual([], self.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id LIKE 'review-%'"))      # the reviewer was never started
        router.legacy.assert_not_called()
        self.assertIn(WORDS_OFF, self.findings(receipt["attempt_id"]))

    def test_the_enabled_cloud_reviewer_is_used_when_the_cloud_route_is_allowed(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")
        CloudStates.put(self.db, "granted")
        router = self.router()
        receipt = self.candidate_attempt()
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        router.legacy.assert_not_called()
        self.assertEqual("peer-reviewer-v1", self.decision_row(receipt["attempt_id"])["reviewer_adapter_id"])


if __name__ == "__main__":
    unittest.main()
