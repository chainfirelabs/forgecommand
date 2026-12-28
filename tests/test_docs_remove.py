"""FC-40.1d2: the ``docs.remove`` intent and the commands ``forgecommand docs add`` and ``forgecommand docs remove``.

What is frozen here: a removal records one ``withdrawn`` version (``via='remove'``), one run row and the intent's audit rows and keeps every earlier text; only the author or an administrator may remove;
shipped, unknown and already removed documents are refused with nothing written; a later sync does not bring a removed document back while its folder file is unchanged, and a changed file or an
upload does; who may remove (never a reader, an automation principal or a token without ``docs:write``); and what the two commands print and exit with.  Every test builds a scratch controller; no port,
no live controller and no network is used.
"""
from __future__ import annotations

import json
import unittest

from forgecommand.intents import IntentError, Principal
from tests import fast_fixtures
from tests.test_docs_sync import markdown
from tests.test_docs_sync_intent import OLD_ACTIONS, DocsWorld

DOCUMENT = "local-mine"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RemoveWorld(DocsWorld):
    def remove(self, principal: Principal, document_id: str = DOCUMENT) -> dict:
        done = self.service.submit(principal, self.bound("docs.remove", document_id, {}))
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        return {**done["result"], "intent_id": done["intent_id"]}

    def versions(self, document_id: str = DOCUMENT) -> list[tuple]:
        return [tuple(row) for row in self.db.query("SELECT version,kind,via,actor,accepted FROM user_document_versions WHERE document_id=? ORDER BY version", (document_id,))]

    def written(self) -> tuple[int, int]:
        return tuple(self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("user_document_versions", "docs_sync_runs"))     # type: ignore[return-value]

    def live(self, document_id: str = DOCUMENT) -> bool:
        rows = self.db.query("SELECT kind FROM user_document_versions WHERE document_id=? AND accepted=1 ORDER BY version DESC LIMIT 1", (document_id,))
        return bool(rows) and rows[0]["kind"] == "content"

    def synced(self, principal: Principal | None = None) -> dict:
        return self.send(principal or self.local)["result"]


class RemovalRecordTests(RemoveWorld):
    def test_a_removal_writes_one_withdrawn_version_one_run_row_and_the_audit_rows_and_keeps_the_texts(self) -> None:
        self.write("mine.md", markdown("Mine", "first words"))
        self.synced()
        before = self.written()
        done = self.remove(self.local)
        self.assertEqual(("done", 0, 0, 1), (done["status"], done["loaded"], done["refused"], done["withdrawn"]))
        self.assertIn("is removed (version 2)", done["message"])
        self.assertEqual((before[0] + 1, before[1] + 1), self.written())
        self.assertEqual([(1, "content", "sync", self.local.principal_id, 1), (2, "withdrawn", "remove", self.local.principal_id, 1)], self.versions())
        self.assertIn("first words", self.db.query("SELECT body FROM user_document_versions WHERE document_id=? AND version=1", (DOCUMENT,))[0]["body"])
        run = self.db.query("SELECT intent_id,actor,via,loaded,refused,withdrawn,unchanged FROM docs_sync_runs WHERE via='remove'")
        self.assertEqual(1, len(run))
        self.assertEqual((done["intent_id"], self.local.principal_id, "remove", 0, 0, 1, 0), tuple(run[0]))
        self.assertIn("docs.remove", self.audit("INTENT_ACCEPTED")[-1]["details_json"])
        self.assertEqual(done["intent_id"], self.audit("INTENT_COMPLETED")[-1]["intent_id"])
        self.assertFalse(self.live())

    def test_the_author_removes_their_own_document_and_an_administrator_removes_a_members(self) -> None:
        self.write("mine.md", markdown("Mine"))
        self.write("yours.md", markdown("Yours"))
        alice = self.member("alice")
        self.synced(alice)
        self.assertEqual("alice", self.db.query("SELECT author FROM user_documents WHERE document_id=?", (DOCUMENT,))[0]["author"])
        removed = self.remove(alice, DOCUMENT)
        self.assertEqual(("done", 1), (removed["status"], removed["withdrawn"]))
        self.assertEqual("alice", self.versions()[-1][3])
        self.assertEqual("done", self.remove(self.local, "local-yours")["status"])      # (loaded by alice's sync as well)
        self.assertEqual(self.local.principal_id, self.versions("local-yours")[-1][3])


class RefusalTests(RemoveWorld):
    def check_refused(self, principal: Principal, document_id: str, words: str) -> dict:
        before = self.written()
        done = self.remove(principal, document_id)
        self.assertEqual(("refused", 1, 0), (done["status"], done["refused"], done["withdrawn"]))
        self.assertIn(words, done["message"])
        self.assertEqual(before, self.written())
        return done

    def test_a_member_removing_another_persons_document_is_refused_naming_the_author(self) -> None:
        self.write("mine.md", markdown("Mine"))
        self.synced(self.member("alice"))
        done = self.check_refused(self.member("bob"), DOCUMENT, f"{DOCUMENT} was created by alice; only its author or an administrator can update it")
        self.assertTrue(done["message"].endswith("so nothing was removed"))
        self.assertTrue(self.live())

    def test_a_shipped_document_is_refused(self) -> None:
        self.synced()
        self.assertEqual([("sign-in", "shipped")], [(r["document_id"], r["origin"]) for r in self.db.query("SELECT document_id,origin FROM user_documents")])
        self.check_refused(self.local, "sign-in", "sign-in is a shipped document, which cannot be removed here")
        self.assertTrue(self.live("sign-in"))

    def test_a_mounted_document_is_refused(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO user_documents(document_id,path,origin,author,created_at) VALUES('ops-guide','docs/ops-guide.md','mounted','mounted','2026-01-01T00:00:00Z')")
        self.check_refused(self.member("alice"), "ops-guide", "ops-guide is a mounted document, which cannot be removed here")

    def test_an_unknown_document_is_refused(self) -> None:
        self.check_refused(self.local, "no-such-document", "There is no document named 'no-such-document'")

    def test_an_already_removed_document_is_refused_and_nothing_is_written(self) -> None:
        self.write("mine.md", markdown("Mine"))
        self.synced()
        self.remove(self.local)
        self.check_refused(self.local, DOCUMENT, f"{DOCUMENT} is already removed")
        self.assertEqual(2, len(self.versions()))

    def test_a_target_that_is_not_a_document_name_is_not_accepted(self) -> None:
        with self.assertRaises(IntentError) as caught:
            self.service.submit(self.local, self.bound("docs.remove", "Not A Name/../x", {}))
        self.assertIn("document's name", str(caught.exception))


class WhoMayRemoveTests(RemoveWorld):
    def check_refused_before_anything(self, principal: Principal) -> None:
        self.write("mine.md", markdown("Mine"))
        self.synced()
        before = self.written()
        with self.assertRaises(IntentError) as caught:
            self.service.submit(principal, self.bound("docs.remove", DOCUMENT, {}))
        self.assertTrue(str(caught.exception))
        self.assertEqual(before, self.written())
        self.assertTrue(self.live())

    def test_a_reader_is_refused(self) -> None:
        self.check_refused_before_anything(self.member("reader", "read"))

    def test_an_automation_principal_is_refused_even_when_it_holds_the_scope(self) -> None:
        self.check_refused_before_anything(Principal("robot-two", "automation", frozenset({"read", "docs:write"}), "token", "t-robot"))

    def test_a_token_without_docs_write_is_refused(self) -> None:
        self.check_refused_before_anything(self.member("old-phone", *OLD_ACTIONS))


class SyncAfterRemovalTests(RemoveWorld):
    def test_a_removed_document_stays_removed_while_the_file_is_unchanged_and_returns_when_it_changes(self) -> None:
        self.write("mine.md", markdown("Mine", "first words"))
        self.assertEqual(1, self.synced()["loaded"])
        self.remove(self.local)
        stays = self.synced()
        self.assertEqual((0, 0, 1), (stays["loaded"], stays["refused"], stays["unchanged"]))
        self.assertIn(f"{DOCUMENT} stays removed (removed by {self.local.principal_id}); change the file or add it again to show it.", [item["message"] for item in stays["log"]])
        self.assertFalse(self.live())
        self.assertEqual(2, len(self.versions()))
        self.write("mine.md", markdown("Mine", "second words"))
        back = self.synced()
        self.assertEqual((1, 0), (back["loaded"], back["refused"]))
        self.assertEqual([(1, "content", "sync", self.local.principal_id, 1), (2, "withdrawn", "remove", self.local.principal_id, 1), (3, "content", "sync", self.local.principal_id, 1)], self.versions())
        self.assertTrue(self.live())

    def test_an_upload_after_a_removal_brings_the_document_back_as_a_new_version(self) -> None:
        self.write("mine.md", markdown("Mine"))
        self.synced()
        self.remove(self.local)
        from forgecommand import docs_sync
        done = docs_sync.upload(self.db, "mine.md", markdown("Mine").encode(), actor=self.local.principal_id, is_admin=True)
        self.assertEqual(("done", 1), (done["status"], done["loaded"]))
        self.assertEqual(["content", "withdrawn", "content"], [row[1] for row in self.versions()])
        self.assertEqual("upload", self.versions()[-1][2])
        self.assertTrue(self.live())

    def test_a_member_cannot_bring_back_another_persons_removed_document_with_a_changed_file(self) -> None:
        self.write("mine.md", markdown("Mine", "first words"))
        self.synced(self.member("alice"))
        self.remove(self.local)
        self.write("mine.md", markdown("Mine", "bob words"))
        refused = self.synced(self.member("bob"))
        self.assertEqual((0, 1), (refused["loaded"], refused["refused"]))
        self.assertFalse(self.live())


class CommandTests(RemoveWorld):
    def test_docs_add_adds_a_file_and_docs_remove_removes_it(self) -> None:
        source = self.state_dir / "notes.md"
        source.write_text(markdown("Notes"), encoding="utf-8")
        code, out, err = self.cli("docs", "add", str(source), "--path", "team/notes.md", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Loaded as local-team-notes, version 1.", out)
        self.assertEqual(("uploaded", self.local.principal_id), tuple(self.db.query("SELECT origin,author FROM user_documents WHERE document_id='local-team-notes'")[0]))
        code, out, err = self.cli("docs", "remove", "local-team-notes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("local-team-notes is removed (version 2); its history is kept.", out)
        self.assertFalse(self.live("local-team-notes"))

    def test_docs_add_without_a_path_uses_the_file_name(self) -> None:
        source = self.state_dir / "setup.md"
        source.write_text(markdown("Setup"), encoding="utf-8")
        code, out, err = self.cli("docs", "add", str(source), json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertEqual("docs/setup.md", self.db.query("SELECT path FROM user_documents WHERE origin='uploaded'")[0]["path"])

    def test_docs_add_with_findings_prints_them_and_exits_non_zero(self) -> None:
        source = self.state_dir / "bad.md"
        source.write_text("no title here\n\n<div>raw</div>\n", encoding="utf-8")
        code, out, err = self.cli("docs", "add", str(source), json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("Nothing was added:", out)
        self.assertRegex(out, r"\[title\]  The document must start with a single # title line\.")
        self.assertEqual([], self.db.query("SELECT 1 FROM user_documents WHERE origin='uploaded'"))

    def test_docs_add_of_a_missing_file_says_so_and_exits_non_zero(self) -> None:
        code, out, err = self.cli("docs", "add", str(self.state_dir / "missing.md"), json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("is not a file, so nothing was added", out + err)

    def test_docs_remove_of_an_unknown_document_says_nothing_was_removed_and_exits_non_zero(self) -> None:
        code, out, err = self.cli("docs", "remove", "no-such-document", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("Nothing was removed: There is no document named 'no-such-document'", out)
        self.assertIn("No document was changed.", out)
        self.assertEqual((0, 0), self.written())

    def test_json_output_carries_the_result_and_the_same_exit_code(self) -> None:
        code, out, err = self.cli("docs", "remove", "no-such-document")
        self.assertEqual(1, code, out + err)
        shown = json.loads(out[:out.rindex("}") + 1])
        self.assertEqual(("refused", 1), (shown["status"], shown["refused"]))


if __name__ == "__main__":
    unittest.main()
