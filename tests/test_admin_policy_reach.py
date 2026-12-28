"""R22-ADMIN-TRUTH-2: what a capacity change and a change of review rules do to work that already started, pinned against the code that decides it."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from forgecommand import policy_admin as pa, timeline
from forgecommand.errors import ConductorError
from forgecommand.policy_store import CAPACITY, POLICIES, PolicyStore
from forgecommand.profiles import FLAG_ENFORCEMENT
from forgecommand.review_rules import RISK_TOO_HIGH, ReviewInputs, review_decision
from tests import fast_fixtures
from tests.review_world import ReviewWorld
from tests.test_capacity import CapacityFixture
from tests.test_effective_policy_controller import OperatingProfileHelpers

ADMIN_JS = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "admin.js"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def apply(db, op: str, target: str, document: str, **params):
    params = {"based_on": PolicyStore(db).heads()[document], **params}
    admin = pa.PolicyAdmin(db)
    notes = " ".join(admin.plan(op, target, dict(params), via=pa.VIA_WORKSTATION).notes)
    admin.apply(op, target, params, via=pa.VIA_WORKSTATION, actor="local:1000", reason="a test")
    return notes


class CapacityReachTests(CapacityFixture):
    def setUp(self) -> None:
        super().setUp()
        self.onboard()

    def test_new_pools_hold_queued_work_and_leave_running_work_running_and_counted(self) -> None:
        self.dispatch_next("running")
        queued = self.task("queued-before")
        notes = apply(self.controller.db, "set_pool", "example-pool", CAPACITY, scope="all", limit=1)
        with self.assertRaisesRegex(ConductorError, "capacity_pool_exhausted:example-pool"):
            self.controller.dispatch_task(queued)
        self.assertEqual(["ACTIVE"], [row["state"] for row in self.claims()], "the running claim is kept and fills the new pool")
        self.assertIn("also for work that was queued or started before the change", notes)
        self.assertIn("Running work is not stopped", notes)
        self.assertNotIn("new work only", notes)

    def test_every_capacity_change_says_the_same(self) -> None:
        db = self.controller.db
        apply(db, "set_pool", "example-pool", CAPACITY, scope="all", limit=3)
        self.assertIn(pa.CAPACITY_NOW, apply(db, "set_pool", "example-pool", CAPACITY, limit=2))
        self.assertIn(pa.CAPACITY_NOW, apply(db, "remove_pool", "example-pool", CAPACITY))
        document = json.loads(json.dumps(PolicyStore(db).current(CAPACITY).document))
        document["pools"] = [{"pool_id": "imported", "selector": {"global": ["all"]}, "group_by": [], "limit": 4, "unit": "slots", "on_unknown": "refuse"}]
        imported = pa.PolicyAdmin(db).plan_import(document, via=pa.VIA_WORKSTATION).notes
        self.assertIn(pa.CAPACITY_NOW, imported)
        self.assertNotIn(pa.NEW_WORK, imported)
        for event in ("CAPACITY_POLICY_CHANGED", "REPOSITORY_PROFILE_ASSIGNED"):
            row = {"audit_id": 1, "event_type": event, "repository_id": None, "task_id": None, "occurred_at": "t", "details_json": "{}"}
            sentence = timeline.describe(row)["sentence"]
            self.assertIn("work that already started", sentence, event)
            self.assertNotIn("new work", sentence, event)


class ReviewReachTests(OperatingProfileHelpers, ReviewWorld):
    def decision(self, receipt: dict):
        return self.db.query("SELECT policy_id,payload_json FROM review_decisions WHERE attempt_id=?", (receipt["attempt_id"],))[0]

    def test_changed_rules_send_started_work_of_a_named_review_policy_to_a_person(self) -> None:
        self.set_policy([self.rule("all", "DETERMINISTIC_ONLY")])
        receipt = self.candidate_attempt("named-before")
        self.set_policy([self.rule("all", "CROSS_MODEL")])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertIn("the review policy changed after this attempt was prepared", self.decision(receipt)["payload_json"])

    def test_started_work_of_the_built_in_default_is_reviewed_by_the_rules_in_force_at_review_time(self) -> None:
        receipt = self.candidate_attempt("default-before")
        self.set_policy([self.rule("all", "DETERMINISTIC_ONLY")])
        self.controller.run_automated_review(receipt["attempt_id"])
        record = self.decision(receipt)
        self.assertEqual("test-policy", record["policy_id"])
        self.assertNotIn("changed after this attempt was prepared", record["payload_json"])

    def test_the_previews_that_change_review_rules_say_they_reach_started_work(self) -> None:
        db = self.db
        profile = self.profile_name()
        self.assertIn(pa.NEW_WORK, apply(db, "create_review_policy", "example-review", POLICIES), "no profile names it yet")
        named = apply(db, "set_profile_option", profile, POLICIES, review_policy="example-review")
        edited = apply(db, "set_review_rule", "example-review", POLICIES, rule_id="example-small", mode="SAME_MODEL_INDEPENDENT", risk=["LOW"], reviewer_role="review", position=1)
        detached = apply(db, "set_profile_option", profile, POLICIES, review_policy=None)
        for notes in (named, edited, detached):
            self.assertIn(pa.REVIEW_NOW, notes)
            self.assertNotIn("new work only", notes)
        apply(db, "set_flag", profile, POLICIES, flag="allow_no_model_review", value=True)
        withdrawn = apply(db, "set_flag", profile, POLICIES, flag="allow_no_model_review", value=False)
        self.assertIn(pa.SKIP_NOW, withdrawn)
        self.assertNotIn("new work only", withdrawn)

    def test_the_review_cards_and_sheets_say_it_too(self) -> None:
        script = ADMIN_JS.read_text(encoding="utf-8")
        self.assertEqual(1, script.count("const REVIEW_REACH='"))
        self.assertGreaterEqual(script.count("REVIEW_REACH"), 5, "the card, the add or change sheet, the remove sheet and the profile options sheet")


class AssignSheetTests(unittest.TestCase):
    def test_the_assign_a_profile_sheet_says_review_rules_reach_started_work(self) -> None:
        script = ADMIN_JS.read_text(encoding="utf-8")
        sheet = script[script.index("function assignProfile("):script.index("function changeRetry(")]
        intro = next(line for line in sheet.splitlines() if line.strip().startswith("intro:"))
        self.assertIn("Work that already started keeps the policy it was judged under, except for review.", intro)
        self.assertTrue(intro.rstrip().endswith("+' '+REVIEW_REACH,"), "both the group sheet and the one repository sheet end with it")


class HighRiskFlagTests(unittest.TestCase):
    def test_the_high_risk_model_review_flag_forces_no_model_review(self) -> None:
        for risk in ("HIGH", "CRITICAL"):
            decision = review_decision(ReviewInputs(
                trust_refusal=None, declared_risk=risk, derived_risk=risk, policy=None, policy_error="", effective_trusted=True, effective_error="",
                review_policy_unchanged=True, minimum_review_mode="CROSS_MODEL", model_review_required=True, allow_no_model_review=False,
                profile_permits_no_model_review=False, task_kind="implementation", repository_id="example/forgecommand", file_count=1, byte_count=1, checks="passing"))
            self.assertEqual(("ESCALATE", RISK_TOO_HIGH), (decision.kind, decision.reason_code), risk)
        self.assertNotIn("model_review_high", FLAG_ENFORCEMENT, "the retired flag claims no enforcement")


if __name__ == "__main__":
    unittest.main()
