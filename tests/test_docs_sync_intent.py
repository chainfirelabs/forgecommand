"""FC-40.1c3: the ``docs.sync`` intent, the ``docs:write`` scope and ``forgecommand docs sync``.

What is frozen here: who may run a sync (a signed-in person's session or a token that holds ``docs:write``; never a reader, a read-only device, an automation principal or a token issued before the
scope existed, and for those nothing is read), that the administrator rule comes from the principal and not from a parameter, that a storage error ends the intent FAILED in plain words with no run
row, and what the command prints.  Every test builds a scratch controller; no port, no live controller and no network is used.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from unittest import mock

from forgecommand import docs_sync
from forgecommand.intents import SCOPES, SESSION_EXTRA_SCOPES, TOKEN_PRESETS, IntentError, Principal
from tests import fast_fixtures
from tests.test_account_cli import CliWorld
from tests.test_docs_sync import markdown, shipped_set


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


OLD_ACTIONS = ("read", "task:review", "task:cancel", "control:switch", "work:submit", "fleet:requalify", "jobs:assign", "machine:approve", "machine:restart-service")   # the preset before this scope existed


class DocsWorld(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.folder = self.state_dir / "docs"
        self.folder.mkdir()
        self.shipped = mock.patch.object(docs_sync, "load_shipped", return_value=shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in", "shipped words"))))
        self.shipped.start()
        self.addCleanup(self.shipped.stop)

    def write(self, rel: str, text: str) -> None:
        path = self.folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def send(self, principal: Principal) -> dict:
        return self.service.submit(principal, self.bound("docs.sync", "documents", {}))

    def member(self, name: str = "alice", *scopes: str) -> Principal:
        return self.token_principal(name, "human", *(scopes or ("read", "docs:write")))[1]

    def runs(self) -> list:
        return self.db.query("SELECT * FROM docs_sync_runs ORDER BY started_at")


class ScopeTests(DocsWorld):
    def test_docs_write_is_a_scope_and_only_the_dashboard_actions_preset_holds_it(self) -> None:
        self.assertIn("docs:write", SCOPES)
        self.assertIn("docs:write", TOKEN_PRESETS["dashboard-actions"])
        self.assertNotIn("docs:write", TOKEN_PRESETS["dashboard-read"])
        self.assertNotIn("docs:write", TOKEN_PRESETS["hub-read"])

    def test_a_signed_in_session_holds_docs_write_and_a_read_only_one_holds_read_only(self) -> None:
        for restricted, expected in ((False, frozenset(TOKEN_PRESETS["dashboard-actions"]) | SESSION_EXTRA_SCOPES), (True, frozenset({"read"}))):
            with mock.patch.object(self.service.credentials, "authenticate", return_value={"principal_id": "alice", "session_id": "s" * 8, "restricted": restricted}):
                principal = self.service.authenticate_session("Bearer fcs1.example")
            self.assertEqual(expected, principal.scopes)

    def test_the_local_operator_holds_the_scope(self) -> None:
        self.assertIn("docs:write", self.local.scopes)


class MemberTests(DocsWorld):
    def test_a_sessions_clean_sync_is_an_intent_with_an_audit_row_and_a_run_that_names_it(self) -> None:
        self.write("mine.md", markdown("Mine"))
        with mock.patch.object(self.service.credentials, "authenticate", return_value={"principal_id": "alice", "session_id": "s" * 8, "restricted": False}):
            principal = self.service.authenticate_session("Bearer fcs1.example")
        done = self.send(principal)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        result = done["result"]
        self.assertEqual(("done", 1, 0), (result["status"], result["loaded"], result["refused"]))
        intent = self.db.query("SELECT intent_type,target,outcome,principal_id FROM controller_intents WHERE intent_id=?", (done["intent_id"],))[0]
        self.assertEqual(("docs.sync", "documents", "SUCCEEDED", "alice"), tuple(intent))
        run = self.runs()[0]
        self.assertEqual((done["intent_id"], "alice", "sync", result["run_id"]), (run["intent_id"], run["actor"], run["via"], run["run_id"]))
        accepted, completed = self.audit("INTENT_ACCEPTED"), self.audit("INTENT_COMPLETED")
        self.assertIn("docs.sync", accepted[-1]["details_json"])
        self.assertIn("succeeded", completed[-1]["reason"])
        self.assertEqual(done["intent_id"], completed[-1]["intent_id"])
        self.assertEqual(done["intent_id"], accepted[-1]["intent_id"])

    def test_the_administrator_rule_comes_from_the_principal_not_from_the_request(self) -> None:
        self.write("guides/sign-in.md", markdown("Sign in", "member words"))
        refused = self.send(self.member())["result"]
        self.assertEqual((0, 1), (refused["loaded"], refused["refused"]))
        self.assertEqual("sign-in was created by shipped; only its author or an administrator can update it", [i["message"] for i in refused["log"] if i["rule"] == "refused"][0])
        self.assertEqual("shipped words", self.body("sign-in").split("\n\n")[-1].strip())
        self.write("guides/sign-in.md", markdown("Sign in", "admin words"))
        kept = self.send(self.local)["result"]
        self.assertEqual((1, 0), (kept["loaded"], kept["refused"]))
        self.assertEqual("admin words", self.body("sign-in").split("\n\n")[-1].strip())
        self.assertEqual(sorted([self.local.principal_id, "alice"]), sorted(row["actor"] for row in self.runs()))

    def test_a_params_actor_label_cannot_make_a_member_an_administrator(self) -> None:
        self.write("guides/sign-in.md", markdown("Sign in", "member words"))
        done = self.service.submit(self.member(), self.bound("docs.sync", "documents", {"actor": "alice"}))
        self.assertEqual(1, done["result"]["refused"])

    def body(self, document_id: str) -> str:
        return self.db.query("SELECT body FROM user_document_versions WHERE document_id=? AND accepted=1 ORDER BY version DESC LIMIT 1", (document_id,))[0]["body"]


class RefusedBeforeAnythingIsReadTests(DocsWorld):
    def check_refused(self, principal: Principal) -> None:
        self.write("mine.md", markdown("Mine"))
        with mock.patch.object(docs_sync, "sync") as engine, mock.patch.object(docs_sync, "_checkpoint") as checkpoint:
            with self.assertRaises(IntentError) as caught:
                self.send(principal)
        engine.assert_not_called()
        checkpoint.assert_not_called()
        self.assertEqual([], self.runs())
        self.assertEqual([], self.db.query("SELECT 1 FROM user_documents"))
        self.assertTrue(str(caught.exception))

    def test_a_reader_is_refused(self) -> None:
        self.check_refused(self.member("reader", "read"))

    def test_a_read_only_session_is_refused(self) -> None:
        with mock.patch.object(self.service.credentials, "authenticate", return_value={"principal_id": "alice", "session_id": "s" * 8, "restricted": True}):
            self.check_refused(self.service.authenticate_session("Bearer fcs1.example"))

    def test_an_automation_principal_is_refused_even_when_it_holds_the_scope(self) -> None:
        self.check_refused(Principal("robot-two", "automation", frozenset({"read", "docs:write"}), "token", "t-robot"))

    def test_a_token_issued_before_the_scope_existed_is_refused(self) -> None:
        self.check_refused(self.member("old-phone", *OLD_ACTIONS))


class LastLogTests(DocsWorld):
    """FC-40.1c4b: ``GET /api/v1/docs-sync/last`` (``docs_sync_last``): the newest run's log, for people who may sync only."""

    def test_no_run_yet_answers_null(self) -> None:
        self.assertEqual({"schema_version": "1.0", "run": None}, self.service.docs_sync_last(self.member()))

    def test_the_newest_run_is_answered_with_its_items_verbatim(self) -> None:
        self.write("bad.md", "no title here\n")
        self.send(self.member())
        self.write("<b>x</b>.md", "no title either\n")
        sent = self.send(self.member())["result"]
        run = self.service.docs_sync_last(self.member())["run"]
        self.assertEqual(sent["run_id"], run["run_id"])
        self.assertEqual(("sync", "alice", 0, sent["refused"]), (run["via"], run["actor"], run["loaded"], run["refused"]))
        self.assertEqual(sent["log"], run["items"])
        self.assertTrue(all(set(item) == {"file", "line", "rule", "message"} for item in run["items"]))

    def test_markup_in_a_stored_item_is_returned_as_plain_text_unchanged(self) -> None:
        stored = json.dumps([{"file": "<img src=x onerror=1>.md", "line": 3, "rule": "title", "message": "a <b>& \"quoted\" problem"}])
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO docs_sync_runs VALUES('r-markup',NULL,'alice','sync','2999-01-01T00:00:00+00:00','2999-01-01T00:00:01+00:00',0,1,0,0,?)", (stored,))
        item = self.service.docs_sync_last(self.member())["run"]["items"][0]
        self.assertEqual(("<img src=x onerror=1>.md", 3, "title", 'a <b>& "quoted" problem'), (item["file"], item["line"], item["rule"], item["message"]))

    def test_a_reader_a_read_only_session_and_an_automation_principal_are_refused(self) -> None:
        refused = [self.member("reader", "read"), self.member("old-phone", *OLD_ACTIONS), Principal("robot-two", "automation", frozenset({"read", "docs:write"}), "token", "t-robot")]
        with mock.patch.object(self.service.credentials, "authenticate", return_value={"principal_id": "alice", "session_id": "s" * 8, "restricted": True}):
            refused.append(self.service.authenticate_session("Bearer fcs1.example"))
        for principal in refused:
            with self.assertRaises(IntentError) as caught:
                self.service.docs_sync_last(principal)
            self.assertIn("may not", str(caught.exception))


class FailureTests(DocsWorld):
    def test_a_storage_error_ends_the_intent_failed_in_plain_words_and_writes_no_run(self) -> None:
        self.write("mine.md", markdown("Mine"))
        with mock.patch.object(docs_sync, "_write_run", side_effect=sqlite3.OperationalError("disk I/O error")), self.assertLogs("forgecommand", level="ERROR"):
            done = self.send(self.member())
        self.assertEqual("FAILED", done["outcome"])
        message = done["error"]["message"]
        self.assertIn("could not be loaded", message)
        self.assertIn("run the sync again", message)
        self.assertNotIn("disk I/O", message)
        self.assertEqual("FAILED", self.db.query("SELECT outcome FROM controller_intents WHERE intent_id=?", (done["intent_id"],))[0]["outcome"])
        self.assertEqual([], self.runs())
        self.assertEqual([], self.db.query("SELECT 1 FROM user_documents"))

    def test_a_refused_sync_is_a_completed_intent_that_carries_the_counts_and_the_log(self) -> None:
        self.write("bad.md", "no title here\n")
        done = self.send(self.member())
        self.assertEqual("SUCCEEDED", done["outcome"])
        result = done["result"]
        self.assertEqual((0, 1), (result["loaded"], result["refused"]))
        self.assertTrue(any(item["file"].endswith("bad.md") for item in result["log"]))
        self.assertEqual(len(result["log"]), result["log_total"])
        with mock.patch.object(docs_sync, "_free_space_refusal", return_value="The disk is nearly full, so nothing was loaded and no document was changed."):
            whole = self.send(self.member("bob", "read", "docs:write"))["result"]
        self.assertEqual("refused", whole["status"])
        self.assertIn("nearly full", whole["message"])


class CommandTests(DocsWorld):
    def test_a_clean_run_says_how_many_documents_loaded_and_exits_zero(self) -> None:
        self.write("one.md", markdown("One"))
        self.write("two.md", markdown("Two"))
        code, out, err = self.cli("docs", "sync", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("2 documents loaded.", out)
        self.assertNotIn("not loaded", out)
        again = self.cli("docs", "sync", json_output=False)
        self.assertEqual(0, again[0])
        self.assertIn("0 documents loaded (2 unchanged).", again[1])
        self.assertEqual(self.local.principal_id, self.runs()[0]["actor"])

    def test_a_file_with_problems_prints_each_finding_and_the_summary_and_exits_non_zero(self) -> None:
        self.write("good.md", markdown("Good"))
        self.write("bad.md", "no title here\n\n<div>raw</div>\n")
        self.write("worse.md", "# Worse\n\n![x](y.png)\n")
        code, out, err = self.cli("docs", "sync", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("1 document loaded.", out)
        self.assertIn("2 documents were not loaded because of problems.", out)
        self.assertRegex(out, r"(?m)^  docs/bad\.md:1  \[title\]  The document must start with a single # title line\.")
        self.assertRegex(out, r"(?m)^  docs/worse\.md:3  \[image\]  An image must be a file in the documents' images folder")
        self.assertIn("run `forgecommand docs sync` again", out)

    def test_a_whole_sync_refusal_says_nothing_was_loaded_and_exits_non_zero(self) -> None:
        with mock.patch.object(docs_sync, "_free_space_refusal", return_value="The disk is nearly full, so nothing was loaded and no document was changed."):
            code, out, err = self.cli("docs", "sync", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("Nothing was loaded: The disk is nearly full", out)

    def test_json_output_carries_the_result_and_the_same_exit_code(self) -> None:
        self.write("bad.md", "no title here\n")
        code, out, err = self.cli("docs", "sync")
        self.assertEqual(1, code, out + err)
        shown = json.loads(out[:out.rindex("}") + 1])
        self.assertEqual((0, 1, "done"), (shown["loaded"], shown["refused"], shown["status"]))


if __name__ == "__main__":
    unittest.main()
