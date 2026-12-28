"""RC-E3c: a part that stopped with no review run says so, on the page and in the command line status.

The older build could stop a part for approval with no passed review. The status marks such a part, and both the Environments page and
the command line status then say in one sentence that no review ran and the person should check the change before approving.
The command line half is checked in test_rc_e3b_old_ledger_read, which builds that ledger. This module checks the sentence and the page.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from forgecommand import environment_saga

ROOT = Path(__file__).resolve().parents[1]
SENTENCE = "No review ran for this part, so check the change yourself before you approve it."


class PageWordsTests(unittest.TestCase):
    def test_the_words_are_one_plain_sentence(self) -> None:
        self.assertEqual(SENTENCE, environment_saga.REVIEW_MISSING_WORDS)
        self.assertEqual(1, SENTENCE.count(". ") + 1)
        self.assertNotIn("—", SENTENCE)

    def test_the_page_shows_the_same_sentence_for_a_part_marked_review_missing(self) -> None:
        page = (ROOT / "src/forgecommand/templates/environments.js").read_text(encoding="utf-8")
        self.assertIn(SENTENCE, page)
        self.assertIn("node.review_missing", page)

    def test_the_page_read_passes_the_mark_through(self) -> None:
        queries = (ROOT / "src/forgecommand/queries.py").read_text(encoding="utf-8")
        self.assertIn('node["review_missing"]=True', queries)


if __name__ == "__main__":
    unittest.main()
