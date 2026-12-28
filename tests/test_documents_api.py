"""Stage 17c (D-036): the document routes and the body limits, over HTTP exactly as the dashboard and the gateway use them.

``POST /api/v1/documents`` takes the file as the raw body with its name in a header; ``GET /api/v1/documents/<id>`` returns it as an attachment.  The server judges who may do
either, what the file is and how large it may be; the long-body allowance belongs to exactly two intents.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import stat
import time

from tests import fast_fixtures
from tests.document_world import DocumentMixin
from tests.intent_world import REPOSITORY
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_documents import ELF, PDF, PLAN, PNG
from tests.test_intent_transports import UnixConnection, call
from tests.test_request_flow import RequestWorld, sorted_as


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class DocumentWorld(DocumentMixin, RequestWorld):
    pass


class UploadTests(DocumentWorld):
    def test_a_person_uploads_a_file_and_gets_what_the_page_needs(self) -> None:
        status, headers, body = self.upload("My plan.md", PLAN)
        self.assertEqual(200, status, body)
        self.assertRegex(body["document_id"], r"^doc-[0-9a-f]{16}$")
        self.assertEqual(("My plan.md", "text/markdown", len(PLAN), hashlib.sha256(PLAN).hexdigest()), (body["name"], body["media_type"], body["size"], body["digest"]))
        self.assertEqual("clean", body["scan"]["status"])
        self.assertEqual("no-store", headers["cache-control"])
        stored = self.controller.settings.runtime_dir / "documents"
        self.assertEqual(0o700, stat.S_IMODE(stored.stat().st_mode))
        self.assertEqual(PLAN, (stored / body["digest"]).read_bytes())
        self.assertEqual(1, len(self.audit_rows("DOCUMENT_UPLOADED")))

    def test_the_server_judges_the_content_not_the_name_or_the_declared_type(self) -> None:
        for name, data, declared, words in (("notes.txt", ELF, "text/plain", "program|not one of the kinds|binary"), ("page.html", b"<!doctype html><p>x</p>", "text/plain", "active content"),
                                            ("pic.png", PLAN, "image/png", "says it is image/png"), ("x.md", PLAN, "text/html", "active content"), ("empty.txt", b"", "text/plain", "empty")):
            with self.subTest(name):
                status, _h, body = self.upload(name, data, content_type=declared)
                self.assertEqual(400, status, body)
                self.assertRegex(body["message"], words)
        self.assertFalse((self.controller.settings.runtime_dir / "documents").exists() and os.listdir(self.controller.settings.runtime_dir / "documents"))
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM request_documents")[0][0])

    def test_an_oversized_file_is_refused_before_its_body_is_read(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        started = time.monotonic()
        connection.request("POST", "/api/v1/documents", headers={**self.bearer(self.phone), "Content-Length": str(10 * 1024 * 1024 + 1), "X-ForgeCommand-Document-Name": "big.txt", "Content-Type": "text/plain"})
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()
        self.assertEqual((413, "too_large"), (response.status, body["error"]))
        self.assertIn("10 MB", body["message"])
        self.assertLess(time.monotonic() - started, 5.0)           # no body was ever sent, and the server did not wait for one

    def test_a_missing_or_bad_name_and_a_missing_length_are_refused_in_plain_words(self) -> None:
        status, _h, body = self.upload("x", PLAN, **{"X-ForgeCommand-Document-Name": ""})
        self.assertEqual(400, status)
        self.assertIn("needs a name", body["message"])
        status, _h, body = self.upload("x", PLAN, **{"X-ForgeCommand-Document-Name": "a" * 201})
        self.assertEqual(400, status)
        self.assertIn("longer than 200", body["message"])
        status, _h, body = self.upload("x", PLAN, **{"X-ForgeCommand-Document-Name": "%ff%fe"})
        self.assertEqual(400, status)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/api/v1/documents", headers={**self.bearer(self.phone), "Transfer-Encoding": "chunked", "X-ForgeCommand-Document-Name": "a.txt"})
        self.assertEqual(400, connection.getresponse().status)
        connection.close()

    def test_only_a_person_who_can_submit_work_may_upload(self) -> None:
        reader, _ = self.token_principal("reader", "human", "read")
        robot, _ = self.token_principal("robot", "automation", "read", *ACTION_SCOPES)
        for label, token, expected in (("read only", reader, 403), ("automation", robot, 403), ("no credential", "", 401), ("a wrong credential", "fct1." + "0" * 16 + "." + "0" * 64, 401)):
            with self.subTest(label):
                status, _h, body = self.upload("a.md", PLAN, token)
                self.assertEqual(expected, status, body)
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM request_documents")[0][0])

    def test_a_cross_origin_upload_is_refused_and_a_wrong_host_too(self) -> None:
        self.assertEqual(403, self.upload("a.md", PLAN, Origin="https://evil.example")[0])
        self.assertEqual(403, self.upload("a.md", PLAN, Origin="null")[0])
        self.assertEqual(200, self.upload("a.md", PLAN, Origin=f"http://127.0.0.1:{self.port}")[0])

    def test_a_disabled_account_cannot_upload(self) -> None:
        tokens = self.make_people()
        self.assertEqual(200, self.upload("a.md", PLAN, tokens["sam-phone"])[0])
        self.service.accounts.set_state("Sam", "disabled", actor="test")
        status, _h, body = self.upload("b.md", PLAN, tokens["sam-phone"])
        self.assertEqual((403, "account_disabled"), (status, body["error"]))
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM request_documents")[0][0])

    def test_the_twenty_first_upload_in_ten_minutes_is_told_to_wait(self) -> None:
        for number in range(20):
            self.assertEqual(200, self.upload(f"n{number}.md", f"note {number}".encode())[0])
        status, headers, body = self.upload("n21.md", b"one more")
        self.assertEqual((429, "rate_limited"), (status, body["error"]))
        self.assertGreaterEqual(int(headers["retry-after"]), 1)

    def stalled_upload(self, token: str, size: int = 5000) -> socket.socket:
        """An upload that has sent its headers and a little of its body and then waits: it holds an upload slot until it is closed."""
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall((f"POST /api/v1/documents HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nAuthorization: Bearer {token}\r\nContent-Length: {size}\r\n"
                      "X-ForgeCommand-Document-Name: slow.md\r\nContent-Type: text/markdown\r\n\r\n# slow").encode())
        return sock

    def test_slow_uploads_use_their_own_small_set_of_slots_and_the_wait_is_told_plainly(self) -> None:
        tokens = self.make_people()
        held = [self.stalled_upload(tokens["alex-phone"]), self.stalled_upload(tokens["alex-phone"])]
        try:
            time.sleep(0.5)                                                                        # let the server take both slots
            status, headers, body = self.upload("third.md", PLAN, tokens["alex-phone"])
            self.assertEqual((429, "rate_limited"), (status, body["error"]))                       # at most two for one person
            self.assertIn("Other files are being uploaded right now", body["message"])
            self.assertEqual("5", headers["retry-after"])
            self.assertEqual(200, self.upload("sam.md", PLAN, tokens["sam-phone"])[0])             # another person is not held up by Alex's slow uploads
            self.assertEqual(200, self.get("/api/v1/session", tokens["alex-phone"])[0])            # nor are ordinary requests: uploads never take the shared request slots
        finally:
            for sock in held:
                sock.close()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:                                                         # the slots come back once the stalled uploads are closed
            if self.upload("again.md", PLAN, tokens["alex-phone"])[0] == 200:
                break
            time.sleep(0.2)
        else:
            self.fail("the upload slots were not given back")

    def test_uploads_work_on_the_control_socket_for_the_workstation(self) -> None:
        path = self.control_socket()
        connection = UnixConnection(path)
        connection.request("POST", "/api/v1/documents", body=PLAN, headers={"X-ForgeCommand-Document-Name": "plan.md", "Content-Type": "text/markdown"})
        response = connection.getresponse()
        body = json.loads(response.read())
        connection.close()
        self.assertEqual(200, response.status, body)
        self.assertEqual("plan.md", body["name"])

    def test_other_methods_and_paths_on_the_documents_route_stay_unavailable(self) -> None:
        for method in ("PUT", "DELETE", "PATCH"):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            connection.request(method, "/api/v1/documents", headers=self.bearer(self.phone))
            self.assertEqual(405, connection.getresponse().status, method)
            connection.close()
        status, _h, _b = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", "/api/v1/documents/doc-0123456789abcdef", headers=self.bearer(self.phone), body=b"x")
        self.assertEqual(404, status)


class DownloadTests(DocumentWorld):
    def attached(self, token: str | None = None) -> tuple[str, str]:
        status, _h, uploaded = self.upload("plan.md", PLAN, token)
        self.assertEqual(200, status, uploaded)
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        status, _h, answer = self.act("work.submit", "work", {"request": "Tidy the docs", "kind": "WORK", "repository_id": REPOSITORY, "risk": "LOW", "document_ids": [uploaded["document_id"]]}, token)
        self.assertEqual((200, "SUCCEEDED"), (status, answer.get("outcome")), answer)
        return uploaded["document_id"], answer["result"]["request_id"]

    def test_the_uploader_can_fetch_a_waiting_file_and_nobody_else(self) -> None:
        tokens = self.make_people()
        _s, _h, uploaded = self.upload("plan.md", PLAN, tokens["alex-phone"])
        self.assertEqual(200, self.download(uploaded["document_id"], tokens["alex-phone"])[0])
        status, _h, body = self.download(uploaded["document_id"], tokens["sam-phone"])
        self.assertEqual(404, status)
        self.assertEqual(404, self.download("doc-0123456789abcdef", tokens["sam-phone"])[0])       # the same answer as a file that does not exist

    def test_a_reader_of_the_request_downloads_it_as_an_attachment_and_nobody_else_can(self) -> None:
        tokens = self.make_people()
        document_id, request_id = self.attached(tokens["alex-phone"])
        status, headers, data = self.download(document_id, tokens["alex-phone"])
        self.assertEqual((200, PLAN), (status, data))
        self.assertEqual("application/octet-stream", headers["content-type"])
        self.assertTrue(headers["content-disposition"].startswith('attachment; filename="plan.md"'))
        self.assertEqual("nosniff", headers["x-content-type-options"])
        self.assertEqual(hashlib.sha256(PLAN).hexdigest(), headers["x-forgecommand-document-digest"])
        self.assertEqual("no-store", headers["cache-control"])
        self.assertEqual("sandbox", headers["content-security-policy"])      # (FC-32.3: a download is never a page)
        self.assertEqual(404, self.download(document_id, tokens["sam-phone"])[0])                 # Sam has no access to Alex's project: "not known", like a missing file
        self.service.accounts.grant(REPOSITORY, "Sam", "read", actor="test")
        self.assertEqual((200, PLAN), self.download(document_id, tokens["sam-phone"])[::2])        # shared with read access: Sam may read the request, so its files
        listed = self.get(f"/api/v1/requests/{request_id}", tokens["alex-phone"])[2]["request"]["documents"]
        self.assertEqual([("plan.md", "text/markdown", len(PLAN))], [(item["name"], item["media_type"], item["size_bytes"]) for item in listed])
        self.assertEqual(f"/api/v1/documents/{document_id}", listed[0]["download"])

    def test_every_kind_of_file_comes_back_as_a_download_that_a_browser_will_not_display(self) -> None:
        for name, data in (("shot.png", PNG), ("brief.pdf", PDF), ("notes.txt", b"plain notes\n")):
            with self.subTest(name):
                status, _h, uploaded = self.upload(name, data, content_type=None)
                self.assertEqual(200, status, uploaded)
                status, headers, body = self.download(uploaded["document_id"])
                self.assertEqual((200, data), (status, body))
                self.assertEqual("application/octet-stream", headers["content-type"])             # never the file's own type, so a browser cannot render it as a page
                self.assertTrue(headers["content-disposition"].startswith(f'attachment; filename="{name}"'))
                self.assertEqual("nosniff", headers["x-content-type-options"])
                self.assertEqual("sandbox", headers["content-security-policy"])      # (FC-32.3: a download is never a page)

    def test_a_removed_document_is_not_known(self) -> None:
        document_id, request_id = self.attached()
        self.service.documents.remove_for_request(request_id, "the request was removed after its keep time")
        self.assertEqual(404, self.download(document_id)[0])

    def test_downloading_needs_the_read_scope_and_a_valid_id(self) -> None:
        document_id, _request = self.attached()
        self.assertEqual(401, self.download(document_id, "")[0])
        writer, _ = self.token_principal("writer", "human", "control:switch")
        self.assertEqual(403, self.download(document_id, writer)[0])
        self.assertEqual(404, self.download("doc-nothexnothexnoth")[0])


class BodyLimitTests(DocumentWorld):
    def padded(self, intent: str, target: str, params: dict, padding: int) -> tuple[int, dict]:
        envelope = self.service.new_envelope(intent, target, {**params, "padding": "x" * padding}, idempotency_key="k-" + os.urandom(6).hex())
        status, _h, body = self.post(envelope)
        return status, body

    def test_only_a_request_and_a_direction_may_exceed_sixteen_kib(self) -> None:
        for intent, target in (("controller.pause", "controller"), ("request.cancel", "rq-0123456789abcdef"), ("work.confirm", "wp-0123456789abcdef"), ("task.cancel", "T1")):
            with self.subTest(intent):
                status, body = self.padded(intent, target, {}, 20_000)
                self.assertEqual((413, "too_large"), (status, body["error"]))
                self.assertIn("Only a request for new work and a direction", body["message"])
        # the two that may be longer reach validation (which refuses the stray field), proving the body was accepted at this size
        for intent, target, params in (("work.submit", "work", {"request": "Tidy"}), ("request.direction", "rq-0123456789abcdef", {"direction": "Tidy"})):
            with self.subTest(intent):
                status, body = self.padded(intent, target, params, 20_000)
                self.assertEqual((400, "invalid_intent"), (status, body["error"]))
                self.assertIn("padding", body["message"])

    def test_nothing_exceeds_512_kib_and_a_credential_without_the_submit_scope_stays_at_sixteen(self) -> None:
        status, body = self.padded("work.submit", "work", {"request": "Tidy"}, 524_288)
        self.assertEqual((413, "too_large"), (status, body["error"]))
        self.assertIn("524288", body["message"])
        controller_only, _ = self.token_principal("switcher", "human", "read", "control:switch")
        envelope = self.service.new_envelope("work.submit", "work", {"request": "x" * 30_000}, idempotency_key="k-" + os.urandom(6).hex())
        status, _h, body = self.post(envelope, controller_only)
        self.assertEqual(413, status)
        self.assertIn("16384", body["message"])

    def test_a_100000_character_request_in_a_512_kib_body_is_accepted_for_text_of_any_width(self) -> None:
        # The browser sends UTF-8 as it is (JSON.stringify does not escape letters), so 100,000 characters are at most 400,000 bytes of body.
        for text in ("a" * 100_000, "\u00e9" * 100_000, "\u2603" * 100_000, "\U0001f600" * 100_000):
            with self.subTest(text[:1]):
                self.sort_content = sorted_as("WORK", repository=REPOSITORY)
                reading = self.get("/api/v1/intents/precondition?type=work.submit&target=work")[2]
                envelope = self.service.new_envelope("work.submit", "work", {"request": text, "kind": "WORK", "repository_id": REPOSITORY, "risk": "LOW"},
                                                     idempotency_key="k-" + os.urandom(6).hex(), precondition_digest=reading["precondition_digest"])
                payload = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
                self.assertLess(len(payload), 524_288)
                self.assertGreater(len(payload), 16_384)
                status, _h, body = self.api_post(self.port, self.phone, payload)
                self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
                request = self.view(body["result"]["request_id"])
                self.assertEqual(100_000, request["text_chars"])
                listed = {item["request_id"]: item for item in self.get("/api/v1/requests")[2]["requests"]}[body["result"]["request_id"]]
                self.assertEqual((text[:2000], True), (listed["text"], listed["text_truncated"]))      # the list carries a preview; the request itself carries all of it
                self.assertEqual(text, request["text"])


if __name__ == "__main__":
    import unittest
    unittest.main()
