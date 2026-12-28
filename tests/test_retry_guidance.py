"""Issue 198: after a failed required check the page and the command offer only what the retry rule accepts, and say what failed."""
from __future__ import annotations

from forgecommand import stopped_work
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.test_rework_stranded import CHECK, TAIL, StrandedWorld

OLD_WORDS = ("local executor", "bounded-repair", "advanced-tier", "deterministic", "recorded no checks")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RetryGuidanceTests(StrandedWorld):
    def failed_at_attempt_one(self, _label: str = "") -> str:
        """The confirmed request's own task (so the controller can re-plan it) at attempt 1 after a required check failed for good."""
        _request_id, task_id, _view = self.confirmed()
        return self.rework(task_id, actor="controller", decision="FINAL", check_output=TAIL, attempts=1)

    def test_the_shared_rule_matches_the_refusal_and_the_description(self) -> None:
        task_id = self.failed_at_attempt_one("RULE-1")
        with self.db.transaction(immediate=False) as connection:
            rule = stopped_work.same_plan_refusal(connection, task_id)
        self.assertIsNotNone(rule)
        described = self.describe(task_id)
        self.assertTrue(described["retry"]["refused"])
        self.assertFalse(described["retry"]["plain"])
        self.assertEqual("REPLAN", described["retry"]["mode"])

    def test_the_card_names_the_failed_check_its_output_and_a_direction(self) -> None:
        described = self.describe(self.failed_at_attempt_one("CARD-1"))
        self.assertIn(CHECK, described["what"])
        self.assertIn(TAIL, described["what"])
        self.assertEqual(CHECK, described["details"]["failing"])
        self.assertIn(TAIL, described["details"]["check_output"])
        self.assertIn(CHECK, described["retry"]["suggested_direction"])
        self.assertTrue(any("A direction you could give" in line for line in described["help"]))
        for words in (described["what"], described["why"], " ".join(described["help"]), described["retry"]["words"] or ""):
            for old in OLD_WORDS:
                self.assertNotIn(old, words.lower())

    def test_only_actions_the_rule_accepts_are_offered(self) -> None:
        described = self.describe(self.failed_at_attempt_one("OFFER-1"))
        specs = stopped_work.choice_specs(described)
        self.assertEqual(["task.retry_with_directions", "task.cancel"], [spec["intent"] for spec in specs])
        self.assertEqual("Plan again with directions", specs[0]["label"])

    def test_every_offered_action_succeeds_through_the_real_path(self) -> None:
        task_id = self.failed_at_attempt_one("DRIVE-1")
        self.script = [["python3 -m py_compile x.py"]]
        intents = [spec["intent"] for spec in stopped_work.choice_specs(self.describe(task_id))]
        self.assertEqual(["task.retry_with_directions", "task.cancel"], intents)
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "Make the check pass by fixing the failing test."})
        self.assertEqual(200, status, body)
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual("REPLAN", body["result"]["action"])
        status, body = self.post_intent("task.cancel", task_id, {"reason": "The work is no longer needed."})
        self.assertEqual(200, status, body)
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)

    def test_the_rule_still_refuses_a_plain_retry_in_plain_words_and_keeps_its_audit_row(self) -> None:
        task_id = self.failed_at_attempt_one("REFUSE-1")
        with self.assertRaises(ConductorError) as raised:
            self.controller.review_task(task_id, "retry", "try again")
        message = str(raised.exception)
        self.assertIn("Plan again with directions", message)
        for old in OLD_WORDS:
            self.assertNotIn(old, message.lower())
        rows = self.db.query("SELECT details_json FROM audit_events WHERE event_type='BETA_ESCALATION_REQUIRED' AND task_id=?", (task_id,))
        self.assertEqual(1, len(rows))
        self.assertEqual("REWORK", self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def test_a_task_with_no_final_check_failure_still_offers_the_plain_retry(self) -> None:
        self.confirmed()
        task_id = self.rework(self.fresh("PLAIN-1"), actor="controller", decision="PENDING", check_output=TAIL, attempts=1)
        described = self.describe(task_id)
        self.assertFalse(described["retry"]["refused"])
        self.assertNotIn(CHECK, described["retry"]["suggested_direction"] or "")      # (a known cause gets a fixed suggestion; only a refused check names the check)

    def test_the_review_page_checks_block_shows_the_failing_check_not_no_checks(self) -> None:
        source = (self.repository_root() / "src/forgecommand/templates/review.js").read_text(encoding="utf-8")
        self.assertNotIn("recorded no checks", source)
        self.assertIn("FAILED: '+failed", source)

    def repository_root(self):
        from pathlib import Path
        return Path(__file__).resolve().parents[1]
