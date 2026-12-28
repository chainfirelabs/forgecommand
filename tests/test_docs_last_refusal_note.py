"""FC-40.1h2: on page load a person who may sync is told, once, when the last sync run refused files."""
from __future__ import annotations

import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


class LastRefusalNoteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.js = (TEMPLATES / "docs.js").read_text()
        self.body = self.js.split("async function noteLastRefusal(){")[1].split("\nasync function runSync")[0]

    def test_it_reads_once_only_for_a_session_that_may_sync_and_only_with_a_get(self) -> None:
        for part in ("door.allowed('docs.sync')", "if(lastRunRead||", "lastRunRead=true;", "get('/api/v1/docs-sync/last')"):
            self.assertIn(part, self.body)
        self.assertLess(self.body.index("lastRunRead=true;"), self.body.index("get('/api/v1/docs-sync/last')"))

    def test_it_stays_silent_on_error_no_run_nothing_refused_or_a_note_already_shown(self) -> None:
        self.assertIn("catch(error){return;}", self.body)
        self.assertIn("if(!(refused>0)||note.textContent)return;", self.body)

    def test_the_sentence_is_text_with_the_one_shared_link(self) -> None:
        self.assertIn("did not load '+refused", self.body)
        self.assertIn("appendLogLink(note);", self.body)
        for bad in ("innerHTML", "insertAdjacentHTML"):
            self.assertNotIn(bad, self.body)
        self.assertEqual(self.js.count("'See the sync log.'"), 1)

    def test_it_runs_at_load_and_when_the_session_arrives(self) -> None:
        wire = self.js.split("function wire(){")[1]
        self.assertEqual(wire.count("noteLastRefusal()"), 2)
