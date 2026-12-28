"""FC-40.1d1: ``POST /api/v1/docs`` adds one Markdown document as the intent ``docs.add``.

What is frozen here: who may add a document (a signed-in person's session, or a token issued with ``docs:write``; never a reader, a restricted device, an automation principal, or an older token that
lacks the scope, and for those the body is never read), what is judged before the body is read (host, scope, path header, size, framing), that the engine applies the rules a sync applies (authorship,
shipped documents, unchanged text, findings, limits), that a sync never withdraws an uploaded version, and that the text of an upload is in no row of the intent or its audit trail.  Every test builds a
scratch controller; the only port is the scratch listener the world opens.
"""
from __future__ import annotations

import http.client
import json
import time
import unittest
from unittest import mock
from urllib.parse import quote

from forgecommand import docs_sync, user_docs
from forgecommand.intents import TOKEN_PRESETS, IntentError, IntentTooLarge, IntentUnavailable, Principal
from tests import fast_fixtures
from tests.test_dashboard_actions import ActionWorld
from tests.test_docs_sync import markdown, shipped_set
from tests.test_docs_sync_intent import OLD_ACTIONS, DocsWorld

SESSION = {"principal_id": "alice", "session_id": "s" * 8, "restricted": False}
BIG = (10**12, 10**13)
HTML_FINDING = "# Title\n\nA summary sentence.\n\n## Section\n\n<script>alert(1)</script>\n"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RouteWorld(ActionWorld):
    def add(self, path: str | None, data: bytes, token: str | None = None, **headers: str) -> tuple[int, dict, dict]:
        merged = {**self.bearer(token if token is not None else self.phone), **headers} if token != "" else dict(headers)
        if path is not None:
            merged["X-ForgeCommand-Document-Path"] = quote(path)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request("POST", "/api/v1/docs", body=data, headers=merged)
            response = connection.getresponse()
            raw = response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, json.loads(raw)
        finally:
            connection.close()

    def counts(self) -> tuple[int, int, int]:      # type: ignore[override]
        return tuple(self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("user_documents", "docs_sync_runs", "controller_intents"))     # type: ignore[return-value]


class WhoMayAddTests(RouteWorld):
    def test_a_token_issued_before_the_scope_existed_is_told_to_issue_a_new_one(self) -> None:
        old, _ = self.token_principal("old-phone", "human", *OLD_ACTIONS)
        status, _h, body = self.add("notes.md", markdown("Notes").encode(), old)
        self.assertEqual((403, "forbidden"), (status, body["error"]))
        for words in ("This token may not add documents", "docs:write", "Issue a new token", "forgecommand token issue", "--preset dashboard-actions"):
            self.assertIn(words, body["message"])
        self.assertEqual((0, 0, 0), self.counts())

    def test_a_newly_issued_dashboard_actions_token_adds_a_document(self) -> None:
        fresh, _ = self.token_principal("fresh-phone", "human", *TOKEN_PRESETS["dashboard-actions"])
        status, _h, body = self.add("notes.md", markdown("Notes").encode(), fresh)
        self.assertEqual(200, status, body)
        self.assertEqual(("done", 1, 0), (body["status"], body["loaded"], body["refused"]))
        self.assertEqual(set(body), {"schema_version", "intent_id", "run_id", "status", "message", "loaded", "refused", "withdrawn", "unchanged", "log", "log_total"})
        row = self.db.query("SELECT document_id,origin,author FROM user_documents WHERE origin<>'shipped'")[0]
        self.assertEqual(("local-notes", "uploaded", "fresh-phone"), tuple(row))

    def test_a_signed_in_session_adds_a_document(self) -> None:
        with mock.patch.object(self.service.credentials, "authenticate", return_value=SESSION):
            status, _h, body = self.add("notes.md", markdown("Notes").encode(), "fcs1.example")
        self.assertEqual((200, "done"), (status, body["status"]), body)
        self.assertEqual("alice", self.db.query("SELECT author FROM user_documents WHERE origin<>'shipped'")[0]["author"])

    def test_a_restricted_device_a_read_only_session_a_reader_and_automation_are_refused_before_the_body(self) -> None:
        restricted, _ = self.token_principal("restricted-phone", "human", *TOKEN_PRESETS["dashboard-actions"])
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES(?,?,?)", ("restricted-phone", "2026-01-01T00:00:00Z", "test"))
        reader, _ = self.token_principal("reader", "human", "read")
        robot, _ = self.token_principal("robot-two", "automation", "read", "docs:write")
        cases = [("restricted device", restricted, 403), ("reader", reader, 403), ("automation", robot, 403)]
        for label, token, expected in cases:
            with self.subTest(label):
                status, _h, body = self.add("notes.md", markdown("Notes").encode(), token)
                self.assertEqual(expected, status, body)
        with mock.patch.object(self.service.credentials, "authenticate", return_value={**SESSION, "restricted": True}):
            status, _h, body = self.add("notes.md", markdown("Notes").encode(), "fcs1.example")
        self.assertEqual(403, status, body)
        self.assertIn("read-only", body["message"])
        self.assertEqual((0, 0, 0), self.counts())

    def test_no_credential_and_a_wrong_origin_are_refused(self) -> None:
        self.assertEqual(401, self.add("notes.md", markdown("N").encode(), "")[0])
        self.assertEqual(403, self.add("notes.md", markdown("N").encode(), Origin="https://evil.example")[0])
        self.assertEqual((0, 0, 0), self.counts())


class BeforeTheBodyTests(RouteWorld):
    def test_an_oversized_document_is_refused_before_its_body_is_read(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        started = time.monotonic()
        connection.request("POST", "/api/v1/docs", headers={**self.bearer(self.phone), "Content-Length": str(user_docs.MAX_BYTES + 1), "X-ForgeCommand-Document-Path": "big.md"})
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()
        self.assertEqual((413, "too_large"), (response.status, body["error"]))
        self.assertIn("512 KB", body["message"])
        self.assertLess(time.monotonic() - started, 5.0)      # no body was sent and the server did not wait for one
        self.assertEqual((0, 0, 0), self.counts())

    def test_a_missing_or_bad_path_header_is_refused_in_plain_words(self) -> None:
        body = markdown("Notes").encode()
        status, _h, answer = self.add(None, body)
        self.assertEqual(400, status)
        self.assertIn("X-ForgeCommand-Document-Path", answer["message"])
        for bad in ("../notes.md", "a/../b.md", "/notes.md", "notes.txt", "a/b/c.md", "a//b.md", ".md", "a\\b.md", "x" * 396 + ".md", "ctl\u0007.md"):
            with self.subTest(bad[:20]):
                status, _h, answer = self.add(bad, body)
                self.assertEqual((400, "invalid_intent"), (status, answer["error"]), answer)
        status, _h, answer = self.add(None, body, **{"X-ForgeCommand-Document-Path": "%ff%fe.md"})
        self.assertEqual(400, status)
        self.assertIn("percent-encoded", answer["message"])
        status, _h, answer = self.add(None, body, **{"X-ForgeCommand-Document-Path": "café.md"})
        self.assertEqual(400, status)
        self.assertEqual((0, 0, 0), self.counts())

    def test_a_query_chunked_framing_and_an_empty_body_are_refused(self) -> None:
        body = markdown("Notes").encode()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/api/v1/docs?x=1", body=body, headers={**self.bearer(self.phone), "X-ForgeCommand-Document-Path": "n.md"})
        self.assertEqual(400, connection.getresponse().status)
        connection.close()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/api/v1/docs", headers={**self.bearer(self.phone), "Transfer-Encoding": "chunked", "X-ForgeCommand-Document-Path": "n.md"})
        self.assertEqual(400, connection.getresponse().status)
        connection.close()
        self.assertEqual(400, self.add("n.md", b"")[0])
        self.assertEqual((0, 0, 0), self.counts())

    def test_a_full_disk_is_refused_before_the_body_is_read(self) -> None:
        with mock.patch.object(docs_sync, "_free_space_refusal", return_value="Only 1 MB of disk space is free."):
            status, _h, answer = self.add("n.md", markdown("Notes").encode())
        self.assertEqual((503, "unavailable"), (status, answer["error"]))
        self.assertEqual((0, 0, 0), self.counts())

    def test_a_refused_document_answers_422_with_the_same_answer_shape(self) -> None:
        status, _h, answer = self.add("bad.md", HTML_FINDING.encode())
        self.assertEqual((422, "refused", 1, 0), (status, answer["status"], answer["refused"], answer["loaded"]))
        self.assertIn("findings", answer["message"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM user_documents WHERE origin<>'shipped'")[0][0])
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM docs_sync_runs WHERE via='upload'")[0][0])


class RulesWorld(DocsWorld):
    def add(self, principal: Principal, path: str, text: str | bytes) -> dict:
        return self.service.add_document(principal, path, text.encode() if isinstance(text, str) else text)

    def versions(self, document_id: str) -> list:
        return self.db.query("SELECT version,kind,via,accepted,body,body_pruned_at,disk_uid,actor FROM user_document_versions WHERE document_id=? ORDER BY version", (document_id,))

    def alice(self) -> Principal:
        return self.member("alice")

    def bob(self) -> Principal:
        return self.member("bob")


class EngineRuleTests(RulesWorld):
    def test_a_new_document_is_uploaded_with_no_disk_owner_and_an_upload_run(self) -> None:
        done = self.add(self.alice(), "guides/mine.md", markdown("Mine"))
        self.assertEqual(("done", 1), (done["status"], done["loaded"]))
        document = self.db.query("SELECT document_id,path,origin,author FROM user_documents WHERE origin<>'shipped'")[0]
        self.assertEqual(("local-guides-mine", "docs/guides/mine.md", "uploaded", "alice"), tuple(document))
        (version,) = self.versions("local-guides-mine")
        self.assertEqual((1, "content", "upload", 1, None, "alice"), (version["version"], version["kind"], version["via"], version["accepted"], version["disk_uid"], version["actor"]))
        self.assertIn("Some text.", version["body"])
        run = self.runs()[0]
        self.assertEqual(("upload", "alice", 1, done["run_id"]), (run["via"], run["actor"], run["loaded"], run["run_id"]))
        self.assertEqual(self.db.query("SELECT intent_id FROM controller_intents WHERE intent_type='docs.add'")[0]["intent_id"], run["intent_id"])

    def test_a_member_at_a_shipped_path_is_refused_and_an_administrator_keeps_a_new_version(self) -> None:
        refused = self.add(self.alice(), "guides/sign-in.md", markdown("Sign in", "member words"))
        self.assertEqual(("refused", 1, 0), (refused["status"], refused["refused"], refused["loaded"]))
        self.assertEqual("sign-in was created by shipped; only its author or an administrator can update it", refused["message"])
        kept = self.add(self.local, "guides/sign-in.md", markdown("Sign in", "admin words"))
        self.assertEqual(("done", 1), (kept["status"], kept["loaded"]))
        rows = self.versions("sign-in")
        self.assertEqual([("shipped", 1), ("upload", 1)], [(r["via"], r["accepted"]) for r in rows])
        self.assertIn("admin words", rows[-1]["body"])
        self.assertEqual("shipped", self.db.query("SELECT author FROM user_documents WHERE document_id='sign-in'")[0]["author"])

    def test_another_members_document_is_refused_with_the_author_words_and_an_administrator_may_update_it(self) -> None:
        self.add(self.alice(), "mine.md", markdown("Mine", "first"))
        refused = self.add(self.bob(), "mine.md", markdown("Mine", "bobs words"))
        self.assertEqual(("refused", "local-mine was created by alice; only its author or an administrator can update it"), (refused["status"], refused["message"]))
        self.assertEqual(1, len(self.versions("local-mine")))
        self.assertEqual("done", self.add(self.alice(), "mine.md", markdown("Mine", "second"))["status"])
        self.assertEqual("done", self.add(self.local, "mine.md", markdown("Mine", "third"))["status"])
        self.assertEqual(3, len(self.versions("local-mine")))

    def test_an_unchanged_digest_writes_no_version(self) -> None:
        self.add(self.alice(), "mine.md", markdown("Mine"))
        again = self.add(self.alice(), "mine.md", markdown("Mine"))
        self.assertEqual(("done", 0, 1, 0), (again["status"], again["loaded"], again["unchanged"], again["refused"]))
        self.assertEqual(1, len(self.versions("local-mine")))
        self.assertEqual(2, len(self.runs()))

    def test_findings_refuse_the_upload_and_keep_the_previous_version(self) -> None:
        first = self.add(self.alice(), "mine.md", HTML_FINDING)
        self.assertEqual(("refused", 0), (first["status"], len(self.db.query("SELECT 1 FROM user_documents WHERE origin<>'shipped'"))))      # (a new document with findings is not created)
        self.add(self.alice(), "mine.md", markdown("Mine", "good"))
        refused = self.add(self.alice(), "mine.md", HTML_FINDING)
        self.assertEqual("refused", refused["status"])
        self.assertTrue([i for i in refused["log"] if i["rule"] == "html"])
        rows = self.versions("local-mine")
        self.assertEqual([(1, 1), (2, 0)], [(r["version"], r["accepted"]) for r in rows])
        self.assertEqual((None, True), (rows[1]["body"], rows[1]["body_pruned_at"] is not None))      # (the refused text is never kept)
        self.assertNotIn("alert(1)", json.dumps([dict(i) for i in refused["log"]]))
        current = self.db.query("SELECT body FROM user_document_versions WHERE document_id='local-mine' AND accepted=1 ORDER BY version DESC LIMIT 1")[0]["body"]
        self.assertIn("good", current)

    def test_a_secret_and_a_text_that_is_not_utf8_are_refused_in_plain_words(self) -> None:
        secret = markdown("Keys", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        refused = self.add(self.alice(), "keys.md", secret)
        self.assertEqual(("refused", [], 0), (refused["status"], [], len(self.db.query("SELECT 1 FROM user_documents WHERE origin<>'shipped'"))))
        self.assertTrue([i for i in refused["log"] if i["rule"] == "secret"], refused["log"])
        refused = self.add(self.alice(), "bytes.md", b"# Title\n\n\xff\xfe not text\n")
        self.assertEqual("refused", refused["status"])
        self.assertIn("not valid UTF-8", json.dumps(refused["log"]))
        self.assertEqual(0, len(self.db.query("SELECT 1 FROM user_documents WHERE origin<>'shipped'")))

    def test_the_limits_are_two_hundred_documents_per_author_and_twenty_kept_texts(self) -> None:
        for number in range(docs_sync.MAX_DOCUMENTS_PER_AUTHOR):
            done = docs_sync.upload(self.db, f"d{number}.md", markdown(f"Doc {number}").encode(), actor="carol", is_admin=False, shipped=shipped_set(), free_space=BIG)
            self.assertEqual("done", done["status"], number)
        over = docs_sync.upload(self.db, "one-more.md", markdown("More").encode(), actor="carol", is_admin=False, shipped=shipped_set(), free_space=BIG)
        self.assertEqual("refused", over["status"])
        self.assertIn("200 documents", over["message"])
        for number in range(25):
            docs_sync.upload(self.db, "d0.md", markdown("Doc 0", f"edit {number}").encode(), actor="carol", is_admin=False, shipped=shipped_set(), free_space=BIG)
        rows = self.versions("local-d0")
        self.assertEqual((26, 20), (len(rows), len([r for r in rows if r["body"] is not None])))
        self.assertIsNotNone(rows[-1]["body"])

    def test_a_full_disk_and_a_bad_path_write_a_refused_run_and_change_nothing(self) -> None:
        full = docs_sync.upload(self.db, "mine.md", markdown("Mine").encode(), actor="alice", is_admin=False, shipped=shipped_set(), free_space=(1, 10**9))
        bad = docs_sync.upload(self.db, "../mine.md", markdown("Mine").encode(), actor="alice", is_admin=False, shipped=shipped_set(), free_space=BIG)
        self.assertEqual(("refused", "refused"), (full["status"], bad["status"]))
        self.assertIn("an upload needs", full["message"])
        self.assertEqual([], self.db.query("SELECT 1 FROM user_documents WHERE origin<>'shipped'"))
        self.assertEqual(["upload", "upload"], [r["via"] for r in self.runs()])

    def test_the_run_history_shares_the_thousand_run_bound(self) -> None:
        for number in range(docs_sync.MAX_RUNS + 3):
            docs_sync.upload(self.db, "mine.md", markdown("Mine").encode(), actor="alice", is_admin=False, shipped=shipped_set(), free_space=BIG, now=f"2026-01-01T00:{number // 60:02d}:{number % 60:02d}Z")
        self.assertEqual(docs_sync.MAX_RUNS, self.db.query("SELECT COUNT(*) FROM docs_sync_runs")[0][0])


class SyncAndAuditTests(RulesWorld):
    def test_a_later_sync_never_withdraws_an_uploaded_document(self) -> None:
        self.add(self.alice(), "mine.md", markdown("Mine"))
        self.write("other.md", markdown("Other"))
        done = self.send(self.local)["result"]      # (the folder holds one file of its own and none of the uploaded document)
        self.assertEqual((1, 0), (done["loaded"], done["withdrawn"]))
        self.assertEqual([("content", "upload")], [(r["kind"], r["via"]) for r in self.versions("local-mine")])

    def test_a_synced_document_whose_current_version_was_uploaded_is_not_withdrawn_when_its_file_goes(self) -> None:
        self.write("mine.md", markdown("Mine", "from the folder"))
        self.assertEqual(1, self.send(self.local)["result"]["loaded"])
        (self.folder / "mine.md").unlink()
        self.assertEqual("done", self.add(self.local, "mine.md", markdown("Mine", "uploaded words"))["status"])
        done = self.send(self.local)["result"]
        self.assertEqual(0, done["withdrawn"])
        self.assertEqual(["sync", "upload"], [r["via"] for r in self.versions("local-mine")])

    def test_a_synced_document_whose_file_goes_is_still_withdrawn(self) -> None:
        self.write("mine.md", markdown("Mine"))
        self.send(self.local)
        (self.folder / "mine.md").unlink()
        self.assertEqual(1, self.send(self.local)["result"]["withdrawn"])

    def test_the_audit_trail_holds_the_path_digest_and_size_and_never_the_text(self) -> None:
        marker = "ZEBRA-MARKER-4471"
        accepted = self.add(self.alice(), "mine.md", markdown("Mine", marker))
        refused = self.add(self.alice(), "bad.md", HTML_FINDING.replace("alert(1)", marker))
        self.assertEqual(("done", "refused"), (accepted["status"], refused["status"]))
        intents = self.db.query("SELECT * FROM controller_intents WHERE intent_type='docs.add' ORDER BY created_at,rowid")
        self.assertEqual(["SUCCEEDED", "SUCCEEDED"], [r["outcome"] for r in intents])
        for table in ("controller_intents", "audit_events", "docs_sync_runs"):
            text = json.dumps([[str(value) for value in row] for row in self.db.query(f"SELECT * FROM {table}")])
            self.assertNotIn(marker, text, table)
        details = [json.loads(row["details_json"]) for row in self.audit("INTENT_ACCEPTED") if "docs.add" in row["details_json"]]
        self.assertEqual(("docs.add", "documents"), (details[0]["intent_type"], details[0]["target"]))
        self.assertRegex(details[0]["request_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(2, len([row for row in self.audit("INTENT_ACCEPTED") if "docs.add" in row["details_json"]]))
        self.assertEqual(2, len(self.audit("INTENT_COMPLETED")))
        self.assertEqual(2, len(self.db.query("SELECT 1 FROM docs_sync_runs WHERE via='upload'")))

    def test_the_intent_cannot_be_sent_without_a_body_through_the_intents_route(self) -> None:
        params = {"path": "mine.md", "digest": "0" * 64, "size": 3}
        with self.assertRaises(IntentError) as caught:
            self.service.submit(self.alice(), self.bound("docs.add", "documents", params))
        self.assertIn("POST /api/v1/docs", str(caught.exception))
        self.assertEqual([], self.db.query("SELECT 1 FROM user_documents WHERE origin<>'shipped'"))

    def test_the_checks_before_the_body_name_each_refusal(self) -> None:
        with self.assertRaises(IntentTooLarge):
            self.service.require_docs_add(self.alice(), user_docs.MAX_BYTES + 1)
        with mock.patch.object(docs_sync, "_free_space_refusal", return_value="Only 1 MB of disk space is free."), self.assertRaises(IntentUnavailable):
            self.service.require_docs_add(self.alice(), 10)
        with self.assertRaises(IntentError):
            self.service.require_docs_add(Principal("robot-two", "automation", frozenset({"read", "docs:write"}), "token", "t-robot"), 10)
        self.assertEqual([], self.db.query("SELECT 1 FROM docs_sync_runs"))


if __name__ == "__main__":
    unittest.main()
