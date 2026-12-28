"""FC-40.1d3b: the Docs page offers an upload sheet that sends one Markdown file through POST /api/v1/docs."""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from forgecommand import intents
from tests.test_docs_sync_intent import DocsWorld

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


class OfferTests(DocsWorld):
    def test_the_session_offers_docs_add_to_a_signed_in_person_and_not_to_a_read_only_session_or_a_reader_token(self) -> None:
        self.assertIn("docs.add", intents.DASHBOARD_ACTIONS)
        self.assertIn("docs.add", self.service.session(self.local)["actions"])
        with mock.patch.object(self.service.credentials, "authenticate", return_value={"principal_id": "alice", "session_id": "s" * 8, "restricted": True}):
            reader = self.service.authenticate_session("Bearer fcs1.example")
        self.assertNotIn("docs.add", self.service.session(reader)["actions"])
        self.assertNotIn("docs.add", self.service.session(self.token_principal("bob", "human", "read")[1])["actions"])


class PageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.js = (TEMPLATES / "docs.js").read_text()

    def test_the_upload_is_offered_only_when_docs_add_is_allowed_and_is_built_in_script(self) -> None:
        self.assertIn("door.allowed('docs.add')", self.js)
        self.assertIn("if(!may){if(button)button.remove();", self.js)
        self.assertNotIn("docs-upload", (TEMPLATES / "docs.html").read_text())

    def test_the_request_has_a_raw_body_an_encoded_path_header_and_the_write_kind(self) -> None:
        for part in ("door.net.request('intent','/api/v1/docs'", "method:'POST'", "body:body", "'X-ForgeCommand-Document-Path':path.split('/').map(encodeURIComponent).join('/')",
                     "const body=await file.text()", "field.value=file.name"):
            self.assertIn(part, self.js)

    def test_the_answers_are_said_in_plain_words(self) -> None:
        for words in ("The document was not added: ", "(loaded===1?' document':' documents')+' loaded.'", "The document was already up to date, so nothing changed.",
                      "documents were not loaded because of problems.", "larger than 512 KB", "response.status===200||response.status===422"):
            self.assertIn(words, self.js)

    def test_a_finding_leaves_one_line_that_links_to_the_sync_log(self) -> None:
        self.assertIn("'See the sync log.'", self.js)
        self.assertIn("open.href='#docs-sync-log'", self.js)
        self.assertEqual(self.js.count("if(link)appendLogLink(note);"), 2)
        self.assertIn("note.appendChild(open)", self.js.split("function appendLogLink(note){")[1].split("\n")[0])

    def test_a_refused_upload_keeps_the_sheet_open_and_lists_the_findings_as_text(self) -> None:
        body = self.js.split("function uploadFindings(result){")[1].split("function uploadProblem")[0]
        for part in ("result.log.filter(", "BOOKKEEPING.indexOf(item.rule)<0", "found.slice(0,5)", "'Line '+Math.floor(item.line)", "'and '+(found.length-5)+MORE", "result.message"):
            self.assertIn(part, body)
        for bad in ("innerHTML", "insertAdjacentHTML"):
            self.assertNotIn(bad, body)
        run = self.js.split("async function runUpload(")[1].split("closeUpload();\n  note.textContent=line;")[0]
        self.assertIn("if(findings){uploadProblem(error,findings);note.textContent='';go.disabled=false;cancel.disabled=false;return;}", run)
        self.assertLess(run.index("uploadFindings(result)"), run.index("line=uploadWords(result)"))
        self.assertEqual(self.js.count("net.request('intent','/api/v1/docs'"), 1)
        self.assertIn("white-space:pre-line", (TEMPLATES / "dashboard.css").read_text())

    def test_the_route_table_lists_the_post_for_the_script(self) -> None:
        from forgecommand import routes
        self.assertIn('_p("/api/v1/docs")', Path(routes.__file__).read_text().split('"docs.js":')[1].split("\n")[0])


class FindingsTests(DocsWorld):
    def test_the_findings_the_script_shows_are_the_ones_the_controller_sends_for_a_refused_upload(self) -> None:
        from forgecommand import docs_sync
        done = docs_sync.upload(self.db, "bad.md", b"# Only a title\n", actor="alice", is_admin=False)
        js = (TEMPLATES / "docs.js").read_text()
        listed = js.split("const BOOKKEEPING=[")[1].split("]")[0]
        self.assertEqual(done["status"], "refused")
        finding = [i for i in done["log"] if i["rule"] not in {"run", "refused", "loaded", "unchanged", "shipped"}]
        self.assertTrue(finding)
        for item in finding:
            self.assertNotIn("'" + item["rule"] + "'", listed)


if __name__ == "__main__":
    unittest.main()
