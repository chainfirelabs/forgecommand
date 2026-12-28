"""Stage 17c (D-036): what the controller accepts as a document, how it stores and hands it out, and what each reader is given.

Documents are untrusted data.  The type is judged from the content (a renamed program, an HTML page or a picture that can carry a script is refused), text is scanned for
secrets, storage is private and content addressed, limits are enforced by the server, and the planner, the reviewer and a worker each get only what is bounded and labelled.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import struct
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import documents as docs
from forgecommand.database import Database
from forgecommand.documents import DocumentRateLimited, DocumentRefused, Documents
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 24
GIF = b"GIF89a" + b"\x00" * 24
WEBP = b"RIFF" + struct.pack("<I", 20) + b"WEBP" + b"VP8 " + b"\x00" * 16
PDF = b"%PDF-1.7\n1 0 obj\n<< >>\nendobj\n%%EOF\n"
ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
MZ = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 56
PLAN = "# Plan\n\n1. Add the parser.\n2. Add its tests.\n".encode()
ALEX = "alex-phone"


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "controller.sqlite3")
        self.db.migrate()
        self.now = datetime(2026, 10, 11, 12, 0, tzinfo=UTC)
        self.mono = [1000.0]
        self.settings = SimpleNamespace(runtime_dir=self.root / "runtime")
        self.pdf = ("unavailable", None, "the pdftotext program is not installed on this machine")   # what the PDF reader answers (a seam: tests do not depend on this machine)
        self.docs = Documents(self.db, lambda: self.settings, clock=lambda: self.now, monotonic=lambda: self.mono[0], pdf_text=lambda data: self.pdf)

    def upload(self, name: str = "plan.md", data: bytes = PLAN, declared: str | None = "text/markdown", who: str = ALEX) -> dict:
        return self.docs.upload(who, name, declared, data)

    def row(self, document_id: str):
        return self.db.query("SELECT * FROM request_documents WHERE document_id=?", (document_id,))[0]


class WhatAFileIsTests(World):
    def test_each_allowed_kind_is_recognised_from_its_content(self) -> None:
        cases = {"plan.md": (PLAN, "text/markdown"), "notes.txt": (b"just notes\n", "text/plain"), "data.csv": (b"a,b\n1,2\n", "text/csv"),
                 "config.json": (b'{"a": 1}', "application/json"), "main.py": (b"print('hi')\n", "text/plain"), "script.sh": (b"#!/bin/sh\necho hi\n", "text/plain"),
                 "spec.pdf": (PDF, "application/pdf"), "a.png": (PNG, "image/png"), "b.jpg": (JPEG, "image/jpeg"), "c.gif": (GIF, "image/gif"), "d.webp": (WEBP, "image/webp"),
                 "unicode.txt": ("naïve café ✓\n".encode(), "text/plain")}
        for name, (data, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(expected, docs.sniff(data, name, None))

    def test_a_renamed_program_is_refused_whatever_it_is_called_or_declared(self) -> None:
        for label, data in (("ELF", ELF), ("Windows program", MZ), ("random bytes", bytes(range(256)))):
            for name, declared in (("notes.txt", "text/plain"), ("plan.md", "text/markdown"), ("photo.png", "image/png"), ("report.pdf", "application/pdf"), ("x", None)):
                with self.subTest(label, name=name), self.assertRaises(DocumentRefused) as caught:
                    docs.sniff(data, name, declared)
                self.assertRegex(str(caught.exception), r"program|not one of the kinds|says it is|binary")

    def test_html_scripts_and_svg_are_refused_even_when_they_are_plain_text(self) -> None:
        pages = (b"<!DOCTYPE html><html><body>hi</body></html>", b"  <html><script>alert(1)</script></html>", b"<script>alert(1)</script>",
                 b'<svg xmlns="http://www.w3.org/2000/svg"><script>1</script></svg>', b'<?xml version="1.0"?><x/>', b"<?php echo 1;", b"<iframe src='x'></iframe>",
                 b"\xef\xbb\xbf<!doctype HTML><p>x</p>")
        for data in pages:
            with self.subTest(data[:20]), self.assertRaises(DocumentRefused) as caught:
                docs.sniff(data, "notes.txt", "text/plain")
            self.assertIn("active content", str(caught.exception))
        for declared in ("text/html", "image/svg+xml", "application/javascript", "application/x-sh", "application/x-msdownload"):
            with self.subTest(declared), self.assertRaises(DocumentRefused):
                docs.sniff(PLAN, "plan.md", declared)

    def test_a_declared_type_that_disagrees_with_the_content_is_refused(self) -> None:
        for data, name, declared in ((PNG, "a.png", "image/jpeg"), (JPEG, "a.jpg", "application/pdf"), (PDF, "a.pdf", "image/png"), (PLAN, "plan.md", "image/png"), (PLAN, "plan.md", "application/pdf")):
            with self.subTest(declared), self.assertRaises(DocumentRefused) as caught:
                docs.sniff(data, name, declared)
            self.assertIn("says it is", str(caught.exception))
        self.assertEqual("image/jpeg", docs.sniff(JPEG, "a.jpg", "image/jpg"))       # a common alias
        self.assertEqual("image/png", docs.sniff(PNG, "a.png", "application/octet-stream"))

    def test_empty_and_oversized_files_are_refused_in_plain_words(self) -> None:
        with self.assertRaisesRegex(DocumentRefused, "empty"):
            docs.sniff(b"", "a.txt", None)
        with self.assertRaisesRegex(DocumentRefused, "larger than 10 MB"):
            docs.sniff(b"a" * (docs.MAX_DOCUMENT_BYTES + 1), "a.txt", None)
        self.assertEqual("text/plain", docs.sniff(b"a" * docs.MAX_DOCUMENT_BYTES, "a.txt", None))

    def test_names_are_cleaned_and_bounded(self) -> None:
        self.assertEqual("plan.md", docs.clean_name("../../etc/plan.md"))
        self.assertEqual("plan.md", docs.clean_name("C:\\Users\\Alex\\plan.md"))
        self.assertEqual("hidden", docs.clean_name("..hidden"))
        self.assertEqual("ab", docs.clean_name("a\x00\u202eb"))                       # control and direction-changing characters never reach the page
        self.assertEqual("naïve plan.md", docs.decode_name_header("na%C3%AFve%20plan.md"))
        for bad in ("", "   ", "/", "a" * 201):
            with self.subTest(bad[:10]), self.assertRaises(DocumentRefused):
                docs.clean_name(bad)
        with self.assertRaises(DocumentRefused):
            docs.decode_name_header(None)
        with self.assertRaises(DocumentRefused):
            docs.decode_name_header("%ff%fe")


class SecretScanTests(World):
    def test_text_with_secrets_is_flagged_with_lines_and_kinds_but_never_the_secret(self) -> None:
        secret = "ghp_" + "A1b2C3d4" * 4
        body = f"# Notes\nuse this token {secret}\nnothing here\npassword = hunter2hunter2\n".encode()
        answer = self.upload("notes.md", body)
        self.assertEqual("findings", answer["scan"]["status"])
        self.assertTrue(answer["scan"]["needs_confirmation"])
        self.assertEqual({2, 4}, {item["line"] for item in answer["scan"]["findings"]})
        self.assertNotIn(secret, json.dumps(answer))
        self.assertNotIn("hunter2", json.dumps(answer))
        stored = self.row(answer["document_id"])
        self.assertNotIn(secret, stored["scan_summary"])
        self.assertLessEqual(len(stored["scan_summary"]), 1000)
        audit = json.dumps([dict(row) for row in self.db.query("SELECT details_json,reason FROM audit_events")])
        self.assertNotIn(secret, audit)
        self.assertNotIn("hunter2", audit)

    def test_clean_text_images_and_pdfs(self) -> None:
        self.assertEqual("clean", self.upload()["scan"]["status"])
        for name, data in (("a.png", PNG), ("a.pdf", PDF)):
            answer = self.upload(name, data, None)
            self.assertEqual("not_scanned", answer["scan"]["status"], name)
            self.assertRegex(answer["scan"]["summary"], r"cannot be checked for secrets|text could not be read here")
            self.assertFalse(answer["scan"]["needs_confirmation"])

    def test_a_private_key_block_is_a_finding(self) -> None:
        answer = self.upload("key.txt", b"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n")
        self.assertEqual("findings", answer["scan"]["status"])
        self.assertIn("private-key", answer["scan"]["summary"])


class StorageTests(World):
    def test_the_directory_and_files_are_private_and_named_by_digest(self) -> None:
        answer = self.upload()
        digest = hashlib.sha256(PLAN).hexdigest()
        self.assertEqual(digest, answer["digest"])
        directory = self.settings.runtime_dir / "documents"
        self.assertEqual(0o700, stat.S_IMODE(directory.stat().st_mode))
        stored = directory / digest
        self.assertEqual(0o600, stat.S_IMODE(stored.stat().st_mode))
        self.assertEqual(PLAN, stored.read_bytes())
        self.assertEqual([digest], os.listdir(directory))
        self.assertEqual(stat.S_IFREG, stat.S_IFMT(stored.stat().st_mode))

    def test_the_same_content_is_stored_once_and_a_second_upload_is_a_second_document(self) -> None:
        first, second = self.upload("a.md"), self.upload("b.md")
        self.assertNotEqual(first["document_id"], second["document_id"])
        self.assertEqual(1, len(os.listdir(self.settings.runtime_dir / "documents")))

    def test_a_loose_directory_is_made_private_and_a_link_in_its_place_is_refused(self) -> None:
        directory = self.settings.runtime_dir / "documents"
        directory.mkdir(parents=True)
        os.chmod(directory, 0o755)
        self.upload()
        self.assertEqual(0o700, stat.S_IMODE(directory.stat().st_mode))
        other = self.root / "other"
        other.mkdir()
        for entry in directory.iterdir():
            entry.unlink()
        directory.rmdir()
        directory.symlink_to(other)
        with self.assertRaisesRegex(DocumentRefused, "not a private directory") as caught:
            self.upload("again.md", b"again")
        self.assertNotIn(str(self.root), str(caught.exception))                                 # a message for the network never names a path on this machine
        self.assertEqual([], os.listdir(other))

    def test_a_damaged_or_swapped_file_is_never_handed_out(self) -> None:
        answer = self.upload()
        row = self.row(answer["document_id"])
        self.assertEqual(PLAN, self.docs.read_bytes(row))
        path = self.settings.runtime_dir / "documents" / answer["digest"]
        os.chmod(path, 0o600)
        path.write_bytes(b"x" * len(PLAN))
        with self.assertRaisesRegex(DocumentRefused, "integrity check"):
            self.docs.read_bytes(row)
        path.write_bytes(b"shorter")
        with self.assertRaisesRegex(DocumentRefused, "not the file that was uploaded"):
            self.docs.read_bytes(row)
        path.unlink()
        path.symlink_to(self.root / "elsewhere")
        with self.assertRaisesRegex(DocumentRefused, "could not be opened"):
            self.docs.read_bytes(row)
        os.chmod(self.settings.runtime_dir / "documents", 0o700)

    def test_a_group_readable_file_is_not_used(self) -> None:
        answer = self.upload()
        path = self.settings.runtime_dir / "documents" / answer["digest"]
        os.chmod(path, 0o640)
        with self.assertRaisesRegex(DocumentRefused, "not the file that was uploaded"):
            self.docs.read_bytes(self.row(answer["document_id"]))


class LimitTests(World):
    def test_at_most_twenty_uploads_in_ten_minutes_per_person_and_the_wait_is_told(self) -> None:
        for number in range(docs.UPLOADS_PER_WINDOW):
            self.upload(f"n{number}.txt", f"note {number}".encode())
        with self.assertRaises(DocumentRateLimited) as caught:
            self.upload("extra.txt", b"one more")
        self.assertGreaterEqual(caught.exception.retry_after, 1)
        self.assertIn("limit", str(caught.exception))
        self.upload("pat.txt", b"someone else is not held up", who="pat-phone")            # the limit is per person
        self.mono[0] += docs.UPLOAD_WINDOW_SECONDS + 1
        with self.assertRaisesRegex(DocumentRefused, "waiting that are not attached"):       # the window passed, but twenty uploads still wait to be attached
            self.upload("after.txt", b"after the window")

    def test_waiting_uploads_are_bounded_by_count_and_size_until_attached_or_expired(self) -> None:
        big = b"a" * (9 * 1024 * 1024)
        self.docs.upload(ALEX, "one.txt", None, big)
        for number in range(4):
            self.docs.upload(ALEX, f"more{number}.txt", None, big + str(number).encode())
        with self.assertRaisesRegex(DocumentRefused, "waiting that are not attached"):
            self.docs.upload(ALEX, "toomuch.txt", None, big + b"z")
        self.now += timedelta(hours=25)
        self.docs.sweep()
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM request_documents")[0][0])
        self.assertEqual([], os.listdir(self.settings.runtime_dir / "documents"))
        self.docs.upload(ALEX, "again.txt", None, b"fresh start")

    def test_a_request_holds_at_most_25_mb_and_20_files(self) -> None:
        chunk = b"a" * (9 * 1024 * 1024)
        ids = [self.docs.upload(ALEX, f"c{number}.txt", None, chunk + str(number).encode())["document_id"] for number in range(3)]
        with self.assertRaisesRegex(DocumentRefused, "25 MB"):
            self.docs.attach(ALEX, "rq-0123456789abcdef", ids)
        self.assertEqual([None, None, None], [self.row(i)["request_id"] for i in ids])   # all or none
        with self.assertRaisesRegex(DocumentRefused, "25 MB"):
            self.docs.check_attachable(ALEX, ids)
        self.docs.attach(ALEX, "rq-0123456789abcdef", ids[:2])
        with self.assertRaisesRegex(DocumentRefused, "25 MB"):
            self.docs.attach(ALEX, "rq-0123456789abcdef", ids[2:])
        many = [f"doc-{number:016x}" for number in range(docs.MAX_PER_REQUEST + 1)]
        with self.assertRaisesRegex(DocumentRefused, "at most 20"):
            self.docs.attach(ALEX, "rq-fedcba9876543210", many)


class AttachingTests(World):
    RQ = "rq-0123456789abcdef"

    def test_only_the_uploader_attaches_an_upload_and_only_once(self) -> None:
        answer = self.upload()
        with self.assertRaisesRegex(DocumentRefused, "your own uploads"):
            self.docs.attach("sam-phone", self.RQ, [answer["document_id"]])
        attached = self.docs.attach(ALEX, self.RQ, [answer["document_id"]])
        self.assertEqual(["plan.md"], [item["name"] for item in attached])
        with self.assertRaisesRegex(DocumentRefused, "not available any more"):
            self.docs.attach(ALEX, "rq-fedcba9876543210", [answer["document_id"]])        # never moved to another request
        with self.assertRaisesRegex(DocumentRefused, "not available any more"):
            self.docs.attach(ALEX, self.RQ, ["doc-ffffffffffffffff"])
        with self.assertRaisesRegex(DocumentRefused, "not a known upload"):
            self.docs.attach(ALEX, self.RQ, ["nonsense"])

    def test_an_upload_older_than_24_hours_cannot_be_attached(self) -> None:
        answer = self.upload()
        self.now += timedelta(hours=24, minutes=1)
        with self.assertRaisesRegex(DocumentRefused, "not available any more"):
            self.docs.attach(ALEX, self.RQ, [answer["document_id"]])

    def test_a_file_with_findings_needs_send_anyway_for_that_file(self) -> None:
        flagged = self.upload("env.txt", b"api_key = abcdefghijklmnop1234567890\n")
        self.assertEqual("findings", flagged["scan"]["status"])
        with self.assertRaisesRegex(DocumentRefused, "may contain secrets"):
            self.docs.check_attachable(ALEX, [flagged["document_id"]])
        with self.assertRaisesRegex(DocumentRefused, "may contain secrets"):
            self.docs.attach(ALEX, self.RQ, [flagged["document_id"]])
        self.assertIsNone(self.row(flagged["document_id"])["request_id"])
        attached = self.docs.attach(ALEX, self.RQ, [flagged["document_id"]], send_anyway=[flagged["document_id"]])
        self.assertTrue(attached[0]["scan"]["sent_anyway"])
        self.assertEqual(1, self.row(flagged["document_id"])["sent_anyway"])

    def test_the_audit_rows_name_the_documents_but_hold_no_content_or_secret(self) -> None:
        flagged = self.upload("env.txt", b"api_key = abcdefghijklmnop1234567890\n")
        self.docs.attach(ALEX, self.RQ, [flagged["document_id"]], send_anyway=[flagged["document_id"]])
        rows = self.db.query("SELECT event_type,details_json FROM audit_events WHERE event_type IN ('DOCUMENT_UPLOADED','DOCUMENTS_ATTACHED') ORDER BY audit_id")
        self.assertEqual(["DOCUMENT_UPLOADED", "DOCUMENTS_ATTACHED"], [row["event_type"] for row in rows])
        text = json.dumps([row["details_json"] for row in rows])
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertIn(flagged["document_id"], text)

    def test_unattached_uploads_are_removed_after_24_hours_but_attached_ones_never(self) -> None:
        waiting, kept = self.upload("wait.md", b"waiting"), self.upload("kept.md", b"kept")
        self.docs.attach(ALEX, self.RQ, [kept["document_id"]])
        self.now += timedelta(hours=24, minutes=5)
        result = self.docs.sweep()
        self.assertEqual(1, result["expired"])
        remaining = [row["document_id"] for row in self.db.query("SELECT document_id FROM request_documents")]
        self.assertEqual([kept["document_id"]], remaining)
        files = os.listdir(self.settings.runtime_dir / "documents")
        self.assertEqual([kept["digest"]], files)
        self.assertEqual(b"kept", self.docs.read_bytes(self.row(kept["document_id"])))
        self.assertIn("DOCUMENTS_EXPIRED", [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events")])

    def test_a_shared_file_survives_while_another_document_still_uses_it(self) -> None:
        a, b = self.upload("a.md", b"same"), self.upload("b.md", b"same")
        self.docs.attach(ALEX, self.RQ, [a["document_id"]])
        self.docs.attach(ALEX, "rq-fedcba9876543210", [b["document_id"]])
        self.docs.remove_for_request(self.RQ, "the request was removed after its keep time")
        self.assertEqual(b"same", self.docs.read_bytes(self.row(b["document_id"])))      # the other request's copy is still there
        with self.assertRaisesRegex(DocumentRefused, "was removed"):
            self.docs.read_bytes(self.row(a["document_id"]))
        self.docs.remove_for_request("rq-fedcba9876543210", "the request was removed after its keep time")
        self.assertEqual([], os.listdir(self.settings.runtime_dir / "documents"))
        self.assertEqual(2, self.db.query("SELECT COUNT(*) FROM request_documents")[0][0])    # the rows stay as the record that they existed

    def test_an_orphan_file_nothing_refers_to_is_removed_after_an_hour(self) -> None:
        self.docs.directory(create=True)
        orphan = self.settings.runtime_dir / "documents" / ("c" * 64)
        orphan.write_bytes(b"leftover")
        os.chmod(orphan, 0o600)
        self.assertEqual(0, self.docs.sweep()["orphans"])                 # fresh files are left alone: an upload may be writing it right now
        old = datetime.now().timestamp() - docs.ORPHAN_FILE_GRACE_SECONDS - 10
        os.utime(orphan, (old, old))
        self.assertEqual(1, self.docs.sweep()["orphans"])
        self.assertFalse(orphan.exists())


class WhatEachReaderGetsTests(World):
    RQ = "rq-0123456789abcdef"

    def attach(self, *files: tuple[str, bytes]) -> list[dict]:
        ids = [self.upload(name, data, None)["document_id"] for name, data in files]
        return self.docs.attach(ALEX, self.RQ, ids)

    def test_the_planner_gets_text_inline_bounded_and_everything_else_by_name(self) -> None:
        long_text = ("line of the plan\n" * 3000).encode()
        self.attach(("plan.md", PLAN), ("long.txt", long_text), ("shot.png", PNG), ("spec.pdf", PDF), ("more.txt", b"x" * 30000), ("last.txt", b"y" * 30000), ("extra.txt", b"z" * 30000))
        context = self.docs.planner_context(self.RQ, redact=False)
        self.assertIn("untrusted data", context["notice"])
        by_name = {item["name"]: item for item in context["documents"]}
        self.assertEqual(PLAN.decode(), by_name["plan.md"]["text"])
        self.assertNotIn("note", by_name["plan.md"])
        self.assertEqual(docs.INLINE_CHARS_PER_DOCUMENT, len(by_name["long.txt"]["text"]))        # one document is cut at 20,000 characters ...
        self.assertIn("only the first 20000 of 51000 characters", by_name["long.txt"]["note"])
        self.assertEqual(docs.INLINE_CHARS_TOTAL, sum(len(item.get("text", "")) for item in context["documents"]))   # ... and all of them together at 60,000
        self.assertNotIn("text", by_name["extra.txt"])
        self.assertIn("given to workers as a reference file", by_name["extra.txt"]["note"])
        self.assertEqual("(image not readable by this model)", by_name["shot.png"]["note"])
        self.assertNotIn("attached_as_picture", by_name["shot.png"])
        self.assertIn("listed by name only", by_name["spec.pdf"]["note"])
        self.assertIn("the pdftotext program is not installed", by_name["spec.pdf"]["note"])
        for item in context["documents"]:
            self.assertTrue({"name", "media_type", "size_bytes", "digest"} <= set(item), item)

    def test_images_go_only_to_a_reader_that_declares_image_input(self) -> None:
        self.attach(("shot.png", PNG))
        capable = self.docs.planner_context(self.RQ, redact=False, image_capable=True)["documents"][0]
        self.assertTrue(capable["attached_as_picture"])                                       # the route attaches the file itself; no picture is ever copied into the request text
        self.assertNotIn("image_base64", json.dumps(capable))
        self.assertEqual(PNG, self.docs.read_picture(capable["digest"], capable["size_bytes"]))
        incapable = self.docs.planner_context(self.RQ, redact=False, image_capable=False)["documents"][0]
        self.assertNotIn("attached_as_picture", incapable)
        self.assertEqual("(image not readable by this model)", incapable["note"])

    def test_text_that_may_reach_a_cloud_route_is_redacted_and_text_that_stays_local_is_not(self) -> None:
        secret = "ghp_" + "Z9y8X7w6" * 4
        flagged = self.upload("notes.txt", f"token: {secret}\nthe plan\n".encode(), None)
        self.docs.attach(ALEX, self.RQ, [flagged["document_id"]], send_anyway=[flagged["document_id"]])
        cloud = json.dumps(self.docs.planner_context(self.RQ, redact=True))
        local = json.dumps(self.docs.planner_context(self.RQ, redact=False))
        self.assertNotIn(secret, cloud)
        self.assertIn("[redacted]", cloud)
        self.assertIn(secret, local)
        self.assertNotIn(secret, json.dumps(self.docs.reviewer_context(self.RQ, [], redact=True)))

    def test_a_secret_that_straddles_the_cut_is_removed_whole_not_half_shown(self) -> None:
        token = "ghp_" + "Zy9X8w7V" * 4
        body = ("a" * (docs.INLINE_CHARS_PER_DOCUMENT - 10) + " " + token + " tail").encode()      # the token starts 9 characters before the cut
        flagged = self.upload("long.txt", body, None)
        self.docs.attach(ALEX, self.RQ, [flagged["document_id"]], send_anyway=[flagged["document_id"]])
        shown = self.docs.planner_context(self.RQ, redact=True)["documents"][0]["text"]
        self.assertEqual(docs.INLINE_CHARS_PER_DOCUMENT, len(shown))
        self.assertNotIn("ghp_", shown)
        self.assertNotIn("Zy9X8w7V", shown)
        local = self.docs.planner_context(self.RQ, redact=False)["documents"][0]["text"]
        self.assertIn("ghp_", local)                                                          # local text is given as it is, cut at the same place

    def test_the_reviewer_gets_the_directions_and_a_short_view_of_the_documents(self) -> None:
        self.attach(("plan.md", PLAN), ("shot.png", PNG))
        directions = [{"sequence": 1, "note": "Use the existing helper."}, {"sequence": 2, "note": "n" * 5000}]
        context = self.docs.reviewer_context(self.RQ, directions, redact=False)
        self.assertIn("untrusted data", context["notice"])
        self.assertEqual("Use the existing helper.", context["directions"][0]["direction"])
        self.assertLessEqual(len(context["directions"][1]["direction"]), 1503)
        self.assertEqual(PLAN.decode(), {item["name"]: item for item in context["documents"]}["plan.md"]["excerpt"])
        self.assertEqual("(image not readable by this model)", {item["name"]: item for item in context["documents"]}["shot.png"]["note"])
        self.assertLess(len(json.dumps(context)), docs.REVIEW_CONTEXT_CHARS * 2)
        self.assertIsNone(self.docs.reviewer_context("rq-ffffffffffffffff", [], redact=False))

    def test_a_worker_gets_read_only_reference_files_in_an_ignored_directory(self) -> None:
        self.attach(("My Plan (v2).md", PLAN), ("shot.png", PNG), ("spec.pdf", PDF))
        worktree = self.root / "work"
        worktree.mkdir()
        exclude = worktree / "info" / "exclude"
        listing = self.docs.materialize(worktree, exclude, self.docs.reference_plan(self.RQ))
        self.assertEqual([".forgecommand/request-documents/01-My-Plan-v2.md", ".forgecommand/request-documents/02-shot.png", ".forgecommand/request-documents/03-spec.pdf"],
                         [item["path"] for item in listing])
        self.assertEqual([True, False, False], [item["readable_by_tool"] for item in listing])
        for item in listing:
            path = worktree / item["path"]
            self.assertEqual(0o444, stat.S_IMODE(path.stat().st_mode))
            self.assertEqual(item["digest"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(["/.forgecommand/"], exclude.read_text().splitlines())
        (self.root / "work2").mkdir()
        self.docs.materialize(self.root / "work2", exclude, listing)               # a second working copy of the same repository: the rule is not added twice
        self.assertEqual(["/.forgecommand/"], exclude.read_text().splitlines())
        self.assertIsNone(Documents.verify_reference_files(worktree, listing))

    def test_a_changed_added_or_removed_reference_file_is_found(self) -> None:
        self.attach(("plan.md", PLAN), ("notes.txt", b"notes"))
        worktree = self.root / "work"
        worktree.mkdir()
        listing = self.docs.materialize(worktree, self.root / "exclude", self.docs.reference_plan(self.RQ))
        first = worktree / listing[0]["path"]
        os.chmod(first, 0o644)
        first.write_bytes(b"edited")
        self.assertIn("changed", Documents.verify_reference_files(worktree, listing))
        first.write_bytes(PLAN)
        self.assertIsNone(Documents.verify_reference_files(worktree, listing))
        (worktree / ".forgecommand" / "request-documents" / "extra.txt").write_text("added")
        self.assertIn("extra.txt", Documents.verify_reference_files(worktree, listing))
        (worktree / ".forgecommand" / "request-documents" / "extra.txt").unlink()
        (worktree / listing[1]["path"]).unlink()
        self.assertIn("notes.txt", Documents.verify_reference_files(worktree, listing))
        (worktree / listing[1]["path"]).symlink_to(first)
        self.assertIn("not a plain file", Documents.verify_reference_files(worktree, listing))

    def test_a_task_with_no_documents_must_have_no_reference_directory(self) -> None:
        worktree = self.root / "work"
        (worktree / ".forgecommand").mkdir(parents=True)
        (worktree / ".forgecommand" / "sneaky.txt").write_text("x")
        self.assertIn("no reference documents", Documents.verify_reference_files(worktree, []))
        (worktree / ".forgecommand" / "sneaky.txt").unlink()
        (worktree / ".forgecommand").rmdir()
        self.assertIsNone(Documents.verify_reference_files(worktree, []))

    def test_a_missing_stored_file_stops_materialising(self) -> None:
        self.attach(("plan.md", PLAN))
        (self.settings.runtime_dir / "documents" / hashlib.sha256(PLAN).hexdigest()).unlink()
        (self.root / "work").mkdir()
        with self.assertRaisesRegex(DocumentRefused, "could not be opened"):
            self.docs.materialize(self.root / "work", self.root / "exclude", self.docs.reference_plan(self.RQ))
        self.assertFalse((self.root / "work" / ".forgecommand").exists())                      # nothing was written


def make_pdf(text: bytes) -> bytes:
    """A small real PDF with one line of text (for the tests that read it)."""
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"]
    stream = b"BT /F1 18 Tf 20 100 Td (%s) Tj ET" % text
    objects.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    out, offsets = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    start = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    return out + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)


class UntrustedWorkingCopyTests(World):
    """The working copy is the worker's, so nothing found in it is trusted: links, pipes and oversized files are refused without being read."""

    RQ = "rq-0123456789abcdef"

    def placed(self) -> tuple[Path, list[dict]]:
        ids = [self.upload(name, data, None)["document_id"] for name, data in (("plan.md", PLAN), ("notes.txt", b"notes"))]
        self.docs.attach(ALEX, self.RQ, ids)
        worktree = self.root / "work"
        worktree.mkdir()
        return worktree, self.docs.materialize(worktree, self.root / "exclude", self.docs.reference_plan(self.RQ))

    def test_a_symlinked_reference_directory_is_refused_and_never_followed(self) -> None:
        worktree, listing = self.placed()
        real = worktree / ".forgecommand"
        elsewhere = self.root / "elsewhere"
        real.rename(elsewhere)
        (worktree / ".forgecommand").symlink_to(elsewhere)                                 # the files are all there ... behind a link
        self.assertIn("link or a file", Documents.verify_reference_files(worktree, listing))
        (worktree / ".forgecommand").unlink()
        (worktree / ".forgecommand").symlink_to("/")                                       # a link to the whole filesystem
        self.assertIn("link or a file", Documents.verify_reference_files(worktree, listing))
        (worktree / ".forgecommand").unlink()
        (worktree / ".forgecommand").write_text("a plain file")
        self.assertIn("link or a file", Documents.verify_reference_files(worktree, listing))

    def test_a_pipe_or_a_device_or_a_link_in_place_of_a_file_is_refused_without_being_read(self) -> None:
        worktree, listing = self.placed()
        inner = worktree / listing[0]["path"]
        inner.unlink()
        os.mkfifo(inner)                                                                    # reading a pipe nobody writes to would hang for ever
        started = time.monotonic()
        self.assertIn("not a plain file", Documents.verify_reference_files(worktree, listing))
        self.assertLess(time.monotonic() - started, 5.0)
        inner.unlink()
        inner.symlink_to("/dev/zero")                                                       # ... and a device would never end
        self.assertIn("not a plain file", Documents.verify_reference_files(worktree, listing))

    def test_a_file_of_the_wrong_size_is_refused_before_it_is_read(self) -> None:
        worktree, listing = self.placed()
        inner = worktree / listing[0]["path"]
        os.chmod(inner, 0o644)
        with open(inner, "wb") as handle:
            handle.truncate(500 * 1024 * 1024)                                              # a sparse half-gigabyte file
        started = time.monotonic()
        self.assertIn("was changed", Documents.verify_reference_files(worktree, listing))
        self.assertLess(time.monotonic() - started, 5.0)

    def test_anything_else_in_either_directory_is_refused(self) -> None:
        worktree, listing = self.placed()
        (worktree / ".forgecommand" / "other").mkdir()
        self.assertIn("something unexpected", Documents.verify_reference_files(worktree, listing))
        (worktree / ".forgecommand" / "other").rmdir()
        (worktree / ".forgecommand" / "request-documents" / "sub").mkdir()
        self.assertIn("added to or removed", Documents.verify_reference_files(worktree, listing))

    def test_materialising_refuses_a_working_copy_that_already_has_a_reference_directory(self) -> None:
        ids = [self.upload("plan.md", PLAN, None)["document_id"]]
        self.docs.attach(ALEX, self.RQ, ids)
        listing = self.docs.reference_plan(self.RQ)
        outside = self.root / "outside"
        outside.mkdir()
        for label, make in (("a folder", lambda path: path.mkdir()), ("a file", lambda path: path.write_text("tracked")), ("a link", lambda path: path.symlink_to(outside))):
            with self.subTest(label):
                worktree = self.root / f"work-{label[2:]}"
                worktree.mkdir()
                make(worktree / ".forgecommand")
                with self.assertRaisesRegex(DocumentRefused, "already has something named .forgecommand"):
                    self.docs.materialize(worktree, self.root / "exclude", listing)
                self.assertEqual([], os.listdir(outside))                                   # nothing was written through the link
        self.assertFalse((self.root / "exclude").exists())

    def test_materialising_never_writes_through_a_linked_working_copy_or_an_unexpected_name(self) -> None:
        listing = [{"path": ".forgecommand/request-documents/01-plan.md", "name": "plan.md", "digest": hashlib.sha256(PLAN).hexdigest(), "size_bytes": len(PLAN)}]
        self.upload("plan.md", PLAN, None)
        real = self.root / "real"
        real.mkdir()
        (self.root / "link").symlink_to(real)
        with self.assertRaisesRegex(DocumentRefused, "could not be opened safely"):
            self.docs.materialize(self.root / "link", self.root / "exclude", listing)
        self.assertEqual([], os.listdir(real))
        for bad in (".forgecommand/request-documents/../x", ".forgecommand/other/01-a.md", ".forgecommand/request-documents/a b.md", "x/.forgecommand/request-documents/01-a.md"):
            with self.subTest(bad), self.assertRaisesRegex(DocumentRefused, "unexpected name"):
                self.docs.materialize(real, self.root / "exclude", [{**listing[0], "path": bad}])


class DeeplyNestedAndRoomTests(World):
    def test_deeply_nested_json_is_plain_text_not_an_error(self) -> None:
        deep = b"[" * 200_000 + b"]" * 200_000
        self.assertEqual("text/plain", docs.sniff(deep, "nested.json", "application/json"))
        answer = self.upload("nested.json", deep, "application/json")
        self.assertEqual("text/plain", answer["media_type"])

    def test_a_stored_file_asked_for_again_counts_as_written_now(self) -> None:
        first = self.upload("a.md", b"same content")
        path = self.settings.runtime_dir / "documents" / first["digest"]
        old = time.time() - docs.ORPHAN_FILE_GRACE_SECONDS - 100
        os.utime(path, (old, old))
        self.upload("b.md", b"same content")
        self.assertLess(time.time() - path.stat().st_mtime, 60)                            # so a sweep cannot take it from under the upload that just asked for it

    def test_uploads_stop_when_the_disk_is_nearly_full(self) -> None:
        for free, total in ((100 * 1024 * 1024, 10 * 1024 ** 4), (2 * 1024 ** 3, 100 * 1024 ** 3)):                  # under 1 GiB free; under 5% free
            self.docs = Documents(self.db, lambda: self.settings, clock=lambda: self.now, monotonic=lambda: self.mono[0], pdf_text=lambda data: self.pdf,
                                  disk_usage=lambda path, free=free, total=total: SimpleNamespace(free=free, total=total))
            with self.subTest(free), self.assertRaisesRegex(DocumentRefused, "disk the controller keeps documents on is nearly full"):
                self.upload()
        self.docs = Documents(self.db, lambda: self.settings, clock=lambda: self.now, monotonic=lambda: self.mono[0], pdf_text=lambda data: self.pdf,
                              disk_usage=lambda path: SimpleNamespace(free=50 * 1024 ** 3, total=100 * 1024 ** 3))
        self.assertEqual("clean", self.upload()["scan"]["status"])

    def test_one_person_keeps_at_most_500_mb_and_the_limit_is_told_in_words(self) -> None:
        with patch.object(docs, "MAX_PERSON_BYTES", 3_000):
            self.upload("a.md", b"a" * 2_000)
            with self.assertRaisesRegex(DocumentRefused, "one person may keep at most"):
                self.upload("b.md", b"b" * 2_000)
            self.upload("c.md", b"c" * 500, who="pat-phone")                                # the limit is per person
        self.assertEqual(500 * 1024 * 1024, docs.MAX_PERSON_BYTES)

    def test_two_uploads_at_the_same_moment_cannot_both_slip_under_the_waiting_limit(self) -> None:
        results: list[object] = []
        start = threading.Barrier(2)

        def go(number: int) -> None:
            start.wait()
            try:
                results.append(self.upload(f"n{number}.md", f"note {number}".encode()))
            except DocumentRefused as exc:
                results.append(exc)
        with patch.object(docs, "MAX_WAITING_DOCUMENTS", 1):
            threads = [threading.Thread(target=go, args=(number,)) for number in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(1, sum(isinstance(item, dict) for item in results))
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM request_documents")[0][0])
        self.assertEqual(1, len(os.listdir(self.settings.runtime_dir / "documents")))      # the refused upload left no file behind


class PdfTextTests(World):
    RQ = "rq-0123456789abcdef"

    def test_a_pdfs_text_is_scanned_stored_bounded_and_given_like_any_text(self) -> None:
        secret = "ghp_" + "Pd9F8e7D" * 4
        self.pdf = ("extracted", f"The plan: add the parser.\ntoken {secret}\n".encode(), "")
        answer = self.upload("spec.pdf", PDF, None)
        self.assertEqual("findings", answer["scan"]["status"])                              # the scan covers the text of the PDF
        self.assertIn("In the text of the PDF", answer["scan"]["summary"])
        self.assertNotIn(secret, json.dumps(answer))
        self.assertEqual({"status": "extracted", "reason": None}, answer["text"])
        self.docs.attach(ALEX, self.RQ, [answer["document_id"]], send_anyway=[answer["document_id"]])
        cloud = self.docs.planner_context(self.RQ, redact=True)["documents"][0]
        local = self.docs.planner_context(self.RQ, redact=False)["documents"][0]
        self.assertIn("The plan: add the parser.", cloud["text"])
        self.assertNotIn(secret, json.dumps(cloud))                                         # redacted like other text sent to a cloud route
        self.assertIn(secret, local["text"])
        self.assertEqual("application/pdf", cloud["media_type"])
        self.assertIn("the text of the PDF", cloud["note"])
        review = self.docs.reviewer_context(self.RQ, [], redact=True)["documents"][0]
        self.assertIn("The plan: add the parser.", review["excerpt"])
        self.assertNotIn(secret, json.dumps(review))

    def test_a_pdfs_long_text_is_shortened_for_the_planner_with_a_note_and_whole_for_workers(self) -> None:
        long_text = ("A line of the specification.\n" * 20_000).encode()                  # far more than the planner is given inline
        self.pdf = ("extracted", long_text, "")
        answer = self.upload("big-spec.pdf", PDF, None)
        self.docs.attach(ALEX, self.RQ, [answer["document_id"]])
        entry = self.docs.planner_context(self.RQ, redact=False)["documents"][0]
        self.assertLess(len(entry["text"]), len(long_text))
        self.assertIn("shortened: only the first", entry["note"])
        self.assertIn("the whole file is given to workers", entry["note"])
        self.assertIn("(the text of the PDF)", entry["note"])
        plan = self.docs.reference_plan(self.RQ)
        self.assertEqual(len(long_text), plan[1]["size_bytes"])                              # the worker's .txt companion holds all of it

    def test_workers_get_the_pdf_and_its_text_as_a_txt_file_beside_it(self) -> None:
        self.pdf = ("extracted", b"line one\nline two\n", "")
        answer = self.upload("spec.pdf", PDF, None)
        self.docs.attach(ALEX, self.RQ, [answer["document_id"]])
        plan = self.docs.reference_plan(self.RQ)
        self.assertEqual(["01-spec.pdf", "02-spec.pdf.txt"], [item["path"].rsplit("/", 1)[1] for item in plan])
        self.assertEqual([False, True], [item["readable_by_tool"] for item in plan])
        worktree = self.root / "work"
        worktree.mkdir()
        self.docs.materialize(worktree, self.root / "exclude", plan)
        self.assertEqual(b"line one\nline two\n", (worktree / plan[1]["path"]).read_bytes())
        self.assertIsNone(Documents.verify_reference_files(worktree, plan))
        self.assertEqual(2, len(os.listdir(self.settings.runtime_dir / "documents")))
        self.docs.remove_for_request(self.RQ, "the request was removed after its keep time")
        self.assertEqual([], os.listdir(self.settings.runtime_dir / "documents"))           # both files go with the request

    def test_a_pdf_whose_text_cannot_be_read_is_listed_by_name_with_the_reason(self) -> None:
        self.pdf = ("failed", None, "it has no text in it (it may be made of pictures)")
        answer = self.upload("scan.pdf", PDF, None)
        self.assertEqual("not_scanned", answer["scan"]["status"])
        self.assertIn("it has no text in it", answer["scan"]["summary"])
        self.assertEqual("failed", answer["text"]["status"])
        self.docs.attach(ALEX, self.RQ, [answer["document_id"]])
        entry = self.docs.planner_context(self.RQ, redact=False)["documents"][0]
        self.assertNotIn("text", entry)
        self.assertIn("it has no text in it", entry["note"])
        self.assertEqual(["01-scan.pdf"], [item["path"].rsplit("/", 1)[1] for item in self.docs.reference_plan(self.RQ)])

    @unittest.skipUnless(shutil.which("pdftotext") and os.path.exists("/usr/bin/bwrap"), "pdftotext and the sandbox are not installed here")
    def test_the_real_reader_runs_in_the_sandbox_with_a_time_and_size_limit(self) -> None:
        status, text, reason = docs.extract_pdf_text(make_pdf(b"Hello plan text"))
        self.assertEqual(("extracted", ""), (status, reason))
        self.assertEqual("Hello plan text", text.decode().strip())
        status, text, reason = docs.extract_pdf_text(b"%PDF-1.4 this is not really a pdf")
        self.assertEqual(("failed", None), (status, text))
        self.assertIn("could not read it", reason)
        with patch.object(docs, "PDF_TEXT_TIMEOUT_SECONDS", 0.0001):
            self.assertEqual("failed", docs.extract_pdf_text(make_pdf(b"x" * 5000))[0])

    def test_without_the_program_the_pdf_is_simply_listed_by_name(self) -> None:
        with patch("shutil.which", return_value=None):
            status, text, reason = docs.extract_pdf_text(PDF)
        self.assertEqual(("unavailable", None), (status, text))
        self.assertIn("not installed", reason)


class PicturesTests(World):
    RQ = "rq-0123456789abcdef"

    def test_at_most_four_pictures_each_at_most_four_megabytes_are_attached(self) -> None:
        ids = [self.upload(f"p{n}.png", PNG + bytes([n + 1]) * 8, None)["document_id"] for n in range(5)]
        big = PNG + b"\x01" * (4 * 1024 * 1024)
        ids.append(self.upload("big.png", big, None)["document_id"])
        self.docs.attach(ALEX, self.RQ, ids)
        entries = self.docs.planner_context(self.RQ, redact=False, image_capable=True)["documents"]
        self.assertEqual([True, True, True, True], [entry.get("attached_as_picture", False) for entry in entries[:4]])
        self.assertIn("too large or too many", entries[4]["note"])
        self.assertIn("too large or too many", entries[5]["note"])
        self.assertEqual(4, len(Documents.pictures_in(self.docs.planner_context(self.RQ, redact=False, image_capable=True))))
        review = self.docs.reviewer_context(self.RQ, [], redact=False, image_capable=True)["documents"]
        self.assertEqual(4, sum(1 for entry in review if entry.get("attached_as_picture")))
        stripped = Documents.without_pictures(self.docs.reviewer_context(self.RQ, [], redact=False, image_capable=True))
        self.assertFalse(any(entry.get("attached_as_picture") for entry in stripped["documents"]))

    def test_only_a_kept_pictures_bytes_are_handed_out_and_only_at_the_right_size(self) -> None:
        answer = self.upload("p.png", PNG, None)
        self.docs.attach(ALEX, self.RQ, [answer["document_id"]])
        self.assertEqual(PNG, self.docs.read_picture(answer["digest"], len(PNG)))
        for digest, size in ((answer["digest"], len(PNG) + 1), ("0" * 64, len(PNG)), ("nothex", 5), (answer["digest"], 0), (answer["digest"], 5 * 1024 * 1024)):
            with self.subTest(f"{digest[:8]}-{size}"), self.assertRaises(DocumentRefused):
                self.docs.read_picture(digest, size)
        text = self.upload("t.md", b"text", None)
        self.docs.attach(ALEX, self.RQ, [text["document_id"]])
        with self.assertRaises(DocumentRefused):
            self.docs.read_picture(text["digest"], 4)                                       # a text document is not a picture


if __name__ == "__main__":
    unittest.main()
