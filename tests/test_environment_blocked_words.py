"""The words a queued part shows when the controller blocks it at start time.

Each case drives the real path: confirm and queue an environment, change what the block rests on, then read the part notes the environment page shows.
* CHECK_CATALOG_MISMATCH also covers a check that was removed, so the words lead with the add-back fix; drafting again is advised only because a draft made
  after the catalog changed is a new environment (the plan's identity holds the catalog's digest).
* POLICY_MISMATCH compares two stored records, never the live policy, so only a record that disagrees with itself can show it; the words say so.
* CHECK_OWNER_MISMATCH fires only after the catalog is found unchanged, so it cannot mean the catalog lost a check.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from unittest import mock

from forgecommand import environment_app, environment_eligibility
from forgecommand.contract_ledger import ADD_CHECK_WORDS
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.test_px9_environment_confirm import ConfirmWorld

CHECK = "example/forgecommand/controller"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class BlockedWordsTests(ConfirmWorld):
    def _body(self) -> dict:
        return json.loads(json.dumps(self.controller.policy_body))

    def _with_body(self, body: dict):
        return mock.patch.object(type(self.controller), "policy_body", new_callable=mock.PropertyMock, return_value=body)

    def _queued_notes(self, body: dict | None = None) -> tuple[str, dict]:
        execution_id = self.queued()
        if body is None:
            return execution_id, environment_app.waiting_notes(self.controller, execution_id)
        with self._with_body(body):
            return execution_id, environment_app.waiting_notes(self.controller, execution_id)

    def _one_note(self, notes: dict) -> dict:
        self.assertTrue(notes)
        note = next(iter(notes.values()))
        self.assertTrue(all(each["codes"] == note["codes"] for each in notes.values()), notes)
        return note

    def _rewrite(self, statements: list[tuple[str, tuple]], triggers: list[str]) -> None:
        """Rewrite stored rows with their append-only triggers lifted, then put the same triggers back so the database still opens."""
        with sqlite3.connect(self.controller.db.path) as writer:
            saved = [writer.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (trigger,)).fetchone()[0] for trigger in triggers]
            for trigger in triggers:
                writer.execute(f"DROP TRIGGER {trigger}")
            for statement, values in statements:
                writer.execute(statement, values)
            for sql in saved:
                writer.execute(sql)

    def test_a_removed_check_says_to_add_it_back_before_drafting_again(self) -> None:
        body = self._body()
        del body["check_catalog"]["checks"][CHECK]
        _execution, notes = self._queued_notes(body)
        note = self._one_note(notes)
        self.assertEqual(["CHECK_CATALOG_MISMATCH"], note["codes"])
        self.assertIn(ADD_CHECK_WORDS, note["why"])
        self.assertLess(note["why"].index(ADD_CHECK_WORDS), note["why"].index("draft and confirm"))

    def test_the_words_match_what_a_new_draft_does(self) -> None:
        """A draft made after the catalog changed is a new environment that confirms; a draft that still names a removed check is refused until it is added back."""
        first = self.drafted()
        first_id = first["payload"]["environment_spec"]["object_id"]
        changed = self._body()
        changed["check_catalog"]["checks"][CHECK]["argv"] = ["/bin/true", "changed"]
        with self._with_body(changed):
            again = self.draft()
            self.assertEqual("SUCCEEDED", again["outcome"], again)
            again_envelope = again["once"]["preview"]
            self.assertNotEqual(first_id, again_envelope["payload"]["environment_spec"]["object_id"])
            self.assertEqual("SUCCEEDED", self.confirm(again_envelope)["outcome"])
        removed = self._body()
        del removed["check_catalog"]["checks"][CHECK]
        with self._with_body(removed):
            self.assertEqual("FAILED", self.draft()["outcome"])

    def test_a_damaged_policy_record_is_not_a_changed_policy(self) -> None:
        execution_id = self.queued()
        self._rewrite([("UPDATE saga_members SET policy_digest=?", ("f" * 64,))], ["saga_members_immutable_update"])
        notes = environment_app.waiting_notes(self.controller, execution_id)
        note = self._one_note(notes)
        self.assertEqual(["POLICY_MISMATCH"], note["codes"])
        self.assertNotIn("policy changed", note["why"])
        self.assertIn("do not agree", note["why"])
        self.assertIn("administrator", note["why"])
        self.assertIn("will not help", note["why"])
        self.assertNotIn("Draft and confirm", note["why"])

    def test_changing_the_live_policy_alone_never_shows_a_policy_mismatch(self) -> None:
        body = self._body()
        body["policy_digest"] = "e" * 64
        body["acceptance_criteria"] = ["something else"]
        _execution, notes = self._queued_notes(body)
        for note in notes.values():
            self.assertNotIn("POLICY_MISMATCH", note["codes"])
            self.assertNotIn("CHECK_CATALOG_MISMATCH", note["codes"])

    def test_an_owner_mismatch_does_not_say_a_check_was_removed(self) -> None:
        """The stored node is checked against its spec before this code is reached, and the catalog is found unchanged first, so the only way here is a rule
        that now refuses a check the catalog still holds (a release that tightened the owner rule).  That is simulated by making the rule refuse."""
        refusal = ConfigurationError("check `example/forgecommand/controller` is not for the repository example/other")
        with mock.patch.object(environment_eligibility, "resolve_node_checks", side_effect=refusal):
            _execution, notes = self._queued_notes()
        note = self._one_note(notes)
        self.assertEqual(["CHECK_OWNER_MISMATCH"], note["codes"])
        self.assertNotIn("no longer a check the controller holds", note["why"])
        self.assertIn("have not changed since this environment was confirmed", note["why"])
        self.assertIn(ADD_CHECK_WORDS, note["why"])
        self.assertTrue(note["why"].endswith("draft and confirm the environment again."))

    def _notes_for_codes(self, codes: list[str]) -> dict:
        """The part notes when the controller's live eligibility answers BLOCKED with exactly these codes."""
        execution_id = self.queued()
        decision = {"availability": "BLOCKED", "reason_codes": codes}
        with mock.patch.object(type(self.controller), "environment_eligibility", return_value=decision):
            return environment_app.waiting_notes(self.controller, execution_id)

    def _why(self, code: str) -> str:
        note = self._one_note(self._notes_for_codes([code]))
        self.assertEqual([code], note["codes"])
        return note["why"]

    def test_every_qualification_and_fleet_code_has_its_own_words(self) -> None:
        for code in ("FLEET_MANIFEST_MISMATCH", "NO_FRESH_EXACT_QUALIFICATION", "QUALIFICATION_CONTROLLER_BUILD_MISMATCH",
                     "QUALIFICATION_KIND_BELOW_MINIMUM", "AGENT_TOOL_UNRECORDED", "AGENT_TOOL_ADAPTER_MISMATCH"):
            with self.subTest(code=code):
                why = self._why(code)
                self.assertNotEqual(environment_app.GENERIC_BLOCK_WORDS, why)
                self.assertNotIn("next check", why)
        self.assertIn("Requalify", self._why("NO_FRESH_EXACT_QUALIFICATION"))
        self.assertIn("Requalify", self._why("QUALIFICATION_CONTROLLER_BUILD_MISMATCH"))
        self.assertIn("administrator", self._why("QUALIFICATION_KIND_BELOW_MINIMUM"))
        self.assertNotIn("Requalify", self._why("QUALIFICATION_KIND_BELOW_MINIMUM"))

    def test_every_machine_code_has_its_own_words(self) -> None:
        codes = ["MACHINE_UNKNOWN", "MACHINE_DISABLED", "MACHINE_TRUST_BELOW_REQUIRED", "MACHINE_NETWORK_ZONE_DENIED", "MACHINE_EGRESS_DENIED",
                 "MACHINE_RUNTIME_ADAPTER_MISSING", "MACHINE_REPOSITORY_UNAVAILABLE", "MACHINE_TOOLCHAIN_MISSING_COMPILER", "MACHINE_CREDENTIAL_NOT_READY",
                 "MACHINE_UNREACHABLE", "MACHINE_READINESS_STALE", "MACHINE_CAPACITY_EXHAUSTED"]
        seen = set()
        for code in codes:
            with self.subTest(code=code):
                why = self._why(code)
                self.assertNotEqual(environment_app.GENERIC_BLOCK_WORDS, why)
                self.assertNotIn("next check", why)
                seen.add(why)
        self.assertEqual(len(codes), len(seen), "each machine reason has its own words")
        for waits in ("MACHINE_READINESS_STALE", "MACHINE_CAPACITY_EXHAUSTED"):
            self.assertNotIn("administrator", self._why(waits).split(" If ")[0])
        self.assertIn("administrator", self._why("MACHINE_DISABLED"))

    def test_the_machine_words_for_a_toolchain_do_not_depend_on_its_name(self) -> None:
        self.assertEqual(self._why("MACHINE_TOOLCHAIN_MISSING_A"), self._why("MACHINE_TOOLCHAIN_MISSING_SOMETHING_ELSE"))

    def test_an_unmapped_code_is_not_promised_an_explanation(self) -> None:
        """Each read asks the controller again, but a code with no words here stays without words, so the generic text cannot say the controller will explain it."""
        why = self._why("SOME_FUTURE_CODE")
        self.assertEqual(environment_app.GENERIC_BLOCK_WORDS, why)
        self.assertNotIn("will say why", why)
        self.assertIn("administrator", why)

    def test_an_unreadable_part_and_an_empty_code_list_each_get_true_words(self) -> None:
        execution_id = self.queued()
        with mock.patch.object(type(self.controller), "environment_eligibility", side_effect=OSError("gone")):
            unreadable = self._one_note(environment_app.waiting_notes(self.controller, execution_id))
        self.assertEqual(["UNREADABLE"], unreadable["codes"])
        self.assertEqual(environment_app.UNREADABLE_WORDS, unreadable["why"])
        self.assertIn("Start ready parts", unreadable["why"])
        self.assertNotIn("will say why", unreadable["why"])
        empty = self._one_note(self._notes_for_codes([]))
        self.assertEqual([], empty["codes"])
        self.assertEqual(environment_app.GENERIC_BLOCK_WORDS, empty["why"])


if __name__ == "__main__":
    unittest.main()
