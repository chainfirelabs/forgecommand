"""RC-F2f: the Directories list carries `present` and `reported_state` for each copy and the copy line says what a machine's report adds.

The grants read uses the fixtures of ``tests/test_rc_f2d_owner_write_off.py``.  The page words are read from the template text.  Neutral names only; nothing here reaches a network or the live controller.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from forgecommand import directory_grants, folder_snapshot
from tests.test_rc_f2d_owner_write_off import MACHINE, WriteOffWorld, setUpModule  # noqa: F401 - setUpModule is the scratch-database hook

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SHIPPED = ROOT / "src" / "forgecommand" / "docs_shipped" / "docs"
PRESENT_WORDS = "That machine has reported holding it, so it may still be there. Ask an administrator to remove it, or write it off."
REMOVING_WORDS = "The machine says it is removing it."


class GrantsReadTests(WriteOffWorld):
    def copies(self) -> list[dict]:
        status, body = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/grants")
        self.assertEqual(200, status, body)
        return body["live"][0]["copies"]

    def report(self, reported_state: str | None) -> None:
        """The audit row a machine's report writes for a copy it lists."""
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=folder_snapshot.COPY_REPORTED, reason="the machine's report lists this copy", controller_version="test",
                          policy_version=directory_grants.POLICY, details={**self.key(), "reported_state": reported_state, "placed_at": "2026-11-01T10:00:00+00:00"},
                          correlation={"machine_id": MACHINE, "dispatch_id": self.key()["job_id"], "outcome_class": "PENDING"})

    def test_a_copy_no_report_listed_is_not_present_and_has_no_reported_state(self) -> None:
        self.send_copy()
        (copy,) = self.copies()
        self.assertIs(False, copy["present"])
        self.assertIsNone(copy["reported_state"])

    def test_a_copy_a_report_listed_is_present_with_the_workers_word(self) -> None:
        self.send_copy()
        self.report("removing")
        (copy,) = self.copies()
        self.assertIs(True, copy["present"])
        self.assertEqual("removing", copy["reported_state"])

    def test_the_fields_ride_on_an_unconfirmed_copy_too(self) -> None:
        self.send_copy()
        self.report("held")
        self.move(folder_snapshot.COPY_UNCONFIRMED)
        (copy,) = self.copies()
        self.assertEqual(("UNCONFIRMED", True, "held"), (copy["state"], copy["present"], copy["reported_state"]))


class PageWordsTests(unittest.TestCase):
    js = (ROOT / "src" / "forgecommand" / "templates" / "dashboard.js").read_text()

    def line(self) -> str:
        start = self.js.find("function copyLine(")
        self.assertGreaterEqual(start, 0, "copyLine is missing")
        return self.js[start:self.js.find("\nfunction ", start + 10)]

    def test_the_present_sentence_is_on_the_unconfirmed_present_path_only(self) -> None:
        line = self.line()
        self.assertEqual(1, line.count(PRESENT_WORDS.replace("'", "\\'")), "the present sentence is missing or repeated")
        self.assertRegex(line, r"if\(copy\.state==='UNCONFIRMED'&&copy\.present===true\)words\+=' That machine has reported holding it")

    def test_the_removing_sentence_is_on_the_sent_removing_path_only(self) -> None:
        line = self.line()
        self.assertEqual(1, line.count(REMOVING_WORDS))
        self.assertRegex(line, r"if\(copy\.state==='SENT'&&copy\.reported_state==='removing'\)words\+=' The machine says it is removing it")

    def test_no_raw_machine_value_goes_into_the_line_and_an_unknown_value_adds_nothing(self) -> None:
        line = self.line()
        uses = re.findall(r"copy\.reported_state[^;]*", line)
        self.assertEqual(1, len(uses), uses)
        self.assertTrue(uses[0].startswith("copy.reported_state==='removing'"), uses)
        self.assertNotIn("+copy.reported_state", line)

    def test_the_sticky_present_is_not_called_the_latest_report(self) -> None:
        self.assertNotRegex(self.line().lower(), r"latest report|last report|currently")

    def test_the_old_unconfirmed_sentence_is_kept(self) -> None:
        self.assertIn("ForgeCommand can\\'t remove it or confirm it is gone while that machine can\\'t be reached.", self.line())


class DocsTests(unittest.TestCase):
    def test_the_guide_has_the_new_case_next_to_the_copy_line(self) -> None:
        text = (DOCS / "guides" / "answer-a-decision.md").read_text()
        self.assertIn("has reported holding", text)
        self.assertIn("is removing", text)
        self.assertEqual(text, (SHIPPED / "guides" / "answer-a-decision.md").read_text())

    def test_the_contract_names_both_fields_and_says_present_stays_true(self) -> None:
        text = (DOCS / "contracts" / "work-projects-v1.md").read_text()
        self.assertRegex(text, r"`present`[^.]*stays true")
        self.assertRegex(text, r"`reported_state`[^.]*`live`, `held` or `removing`")

if __name__ == "__main__":
    unittest.main()
