"""FC-40.1d3a: the Docs page offers Remove through the shared intent path (no new route)."""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from forgecommand import intents
from tests.test_docs_sync_intent import DocsWorld

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


class OfferTests(DocsWorld):
    def test_the_session_offers_docs_remove_to_the_local_administrator_and_not_to_a_read_only_session(self) -> None:
        self.assertIn("docs.remove", intents.DASHBOARD_ACTIONS)
        self.assertIn("docs.remove", self.service.session(self.local)["actions"])
        with mock.patch.object(self.service.credentials, "authenticate", return_value={"principal_id": "alice", "session_id": "s" * 8, "restricted": True}):
            reader = self.service.authenticate_session("Bearer fcs1.example")
        self.assertNotIn("docs.remove", self.service.session(reader)["actions"])
        token = self.token_principal("bob", "human", "read")[1]
        self.assertNotIn("docs.remove", self.service.session(token)["actions"])


class PageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.js = (TEMPLATES / "docs.js").read_text()

    def test_the_script_reads_the_precondition_then_sends_the_envelope_for_the_open_document(self) -> None:
        self.assertIn("door.allowed('docs.remove')", self.js)
        self.assertIn("readPrecondition('docs.remove',entry.id)", self.js)
        self.assertIn("buildEnvelope('docs.remove',entry.id,{},reading.precondition_digest,door.act.randomKey())", self.js)
        self.assertIn("entry.origin==='shipped'", self.js)
        self.assertIn("if(entry.origin==='mounted')return false;", self.js)
        self.assertIn("entry.author===session.principal_id", self.js)
        self.assertIn("session.admin===true", self.js)

    def test_the_confirm_step_and_the_refusal_message_use_plain_words(self) -> None:
        for words in ("? It stops being shown; its history is kept. An administrator can bring it back by uploading it again.", "The document was removed. Its history is kept.", "result.message"):
            self.assertIn(words, self.js)

    def test_the_html_gains_no_control_and_the_route_table_lists_the_reads(self) -> None:
        self.assertNotIn("docs-remove", (TEMPLATES / "docs.html").read_text())
        from forgecommand import routes
        line = Path(routes.__file__).read_text().split('"docs.js":')[1].split("\n")[0]
        self.assertIn("/api/v1/docs", line)
        # Since FC-40.1h the intent and its precondition go through shell.js, whose own reads list /api/v1/intents.
        self.assertIn("door.act.sendIntent(door.act.buildEnvelope('docs.remove'", self.js)
        self.assertIn("door.act.readPrecondition('docs.remove'", self.js)


if __name__ == "__main__":
    unittest.main()


class FC401hTests(unittest.TestCase):
    def setUp(self) -> None:
        self.js = (TEMPLATES / "docs.js").read_text()

    def test_sync_reads_its_precondition_and_sends_the_digest(self) -> None:
        self.assertIn("readPrecondition('docs.sync','documents')", self.js)
        self.assertIn("buildEnvelope('docs.sync','documents',{},reading.precondition_digest,", self.js)
        self.assertNotIn("buildEnvelope('docs.sync','documents',{},null", self.js)
        self.assertNotIn("nothing was loaded. Try again in a moment", self.js)

    def test_upload_shows_the_controllers_sentence_under_the_path_and_keeps_the_sheet(self) -> None:
        self.assertIn("response.status===400&&result&&typeof result.message==='string'&&result.message){uploadProblem(error,result.message)", self.js)

    def test_the_origin_is_labelled_in_the_list_and_the_article(self) -> None:
        self.assertIn("'From the mounted folder'", self.js)
        self.assertIn("originWords(entry.origin)", self.js)
        self.assertIn("setAttribute('id','docs-origin')", self.js)

    def test_the_remove_result_shows_the_title_and_the_missing_admin_session_is_said(self) -> None:
        self.assertIn("result.message.split(entry.id).join(entry.title)", self.js)
        self.assertIn("needs an administrator in the admin session", self.js)

    def test_the_member_sentence_names_the_admin_session(self) -> None:
        from forgecommand import docs_sync
        words = docs_sync._mounted_refusal("local-x", "x.md", False, None)
        self.assertIn("needs an administrator in the admin session", words)
        self.assertIn("gone from the mounted folder", words)
