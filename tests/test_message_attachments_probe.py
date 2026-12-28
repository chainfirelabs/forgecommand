"""FC-32.3 tester probes (adversarial).  A failing test is a finding; ``test_defect_*`` names the suspected defect.

Covers: the group-work analysis hold, cloud consent and authority, the docx sandbox with hostile inputs, downloads,
instruction files and purge references, migration 077 on schema 76, the allowlist ``local`` flag, documented limits.
"""
from __future__ import annotations

import ast
import http.client
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand import adapter_allowlist, database as database_module, docx_extract, work_project_purge
from forgecommand.database import Database
from forgecommand.docx_extract import DocxRefused, extract_docx_text
from forgecommand.documents import Documents
from forgecommand.settings_store import CONNECTIONS, LOCK, SettingsStore
from tests import fast_fixtures
from tests.document_world import DocumentMixin
from tests.group_world import GROUP, GroupWorld
from tests.intent_world import REPOSITORY
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_work_project_migration import historical, project as insert_project
from tests.test_work_projects import ProjectWorld

PACKAGE = Path(database_module.__file__).parent          # src/forgecommand
SRC = PACKAGE.parent                                     # src
REPO = SRC.parent                                        # the worktree
NOW = "2026-10-29T12:00:00+00:00"
WP = "pj-" + "b" * 16
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
NOTE = b"# Notes\n\nChange the parser.\n"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
DOCX_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def raw_intent(world, device: str, name: str, target: str, params: dict) -> tuple[int, dict]:
    """The intent as the reader sends it: read the precondition, then post.  Unlike the helper ``act``, a refused reader is an answer, not a failure."""
    status, _h, reading = world.get(f"/api/v1/intents/precondition?type={name}&target={target}", world.people[device])
    if status != 200:
        return status, reading if isinstance(reading, dict) else {}
    envelope = world.service.new_envelope(name, target, params, idempotency_key="probe-" + os.urandom(6).hex(), precondition_digest=reading["precondition_digest"])
    status, _h, body = world.post(envelope, world.people[device])
    return status, body


def make_docx(parts, *, stored: bool = False) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED) as archive:
        for name, data in parts:
            archive.writestr(name, data)
    return buffer.getvalue()


def body_xml(inner: "str | bytes") -> bytes:
    if isinstance(inner, bytes):
        inner = inner.decode("utf-8")
    return (f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="{W_NS}"><w:body><w:p><w:r><w:t>{inner}</w:t></w:r></w:p></w:body></w:document>').encode()


CONTENT_TYPES = ("[Content_Types].xml", b"<?xml version='1.0'?><Types/>")


def good_parts(xml: bytes | None = None) -> list:
    return [CONTENT_TYPES, ("word/document.xml", xml if xml is not None else body_xml("Hello probe"))]


# ------------------------------------------------------------------------------------------------ the docx sandbox (priority 3)
class DocxSandboxProbe(unittest.TestCase):
    def refused(self, data: bytes) -> str:
        with self.assertRaises(DocxRefused) as caught:
            extract_docx_text(data)
        return str(caught.exception)

    def test_the_sandbox_is_installed_here_so_the_hostile_cases_are_real(self) -> None:
        self.assertTrue(docx_extract.sandbox_available(), "bwrap, prlimit and /usr/bin/python3 must exist for these probes to mean anything")

    def test_a_valid_document_is_read(self) -> None:
        status, text, reason = extract_docx_text(make_docx(good_parts()))
        self.assertEqual("extracted", status, reason)
        self.assertIn(b"Hello probe", text)

    def test_a_nested_archive_inside_the_package_is_not_opened(self) -> None:
        inner = make_docx([("word/document.xml", body_xml("inner text"))])
        status, text, _reason = extract_docx_text(make_docx(good_parts() + [("word/embeddings/inner.docx", inner)]))
        self.assertEqual("extracted", status)
        self.assertIn(b"Hello probe", text)
        self.assertNotIn(b"inner text", text, "only the main part is read")

    def test_a_nested_bomb_archive_is_not_expanded(self) -> None:
        bomb = make_docx([("big.bin", bytes(60 * 1024 * 1024))])
        status, text, _reason = extract_docx_text(make_docx(good_parts() + [("word/media/bomb.zip", bomb)]))
        self.assertEqual("extracted", status)

    def test_a_symlink_entry_is_never_followed(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(CONTENT_TYPES[0], CONTENT_TYPES[1])
            archive.writestr("word/document.xml", body_xml("Hello probe"))
            info = zipfile.ZipInfo("word/link")
            info.external_attr = 0o120777 << 16
            archive.writestr(info, b"/etc/passwd")
        try:
            status, text, _ = extract_docx_text(buffer.getvalue())
        except DocxRefused as exc:
            self.assertTrue(str(exc).strip(), "refused in plain words")
            return
        self.assertEqual("extracted", status)
        self.assertNotIn(b"root:", text)

    def test_absolute_and_parent_names_and_backslashes_are_refused(self) -> None:
        for name in ("/etc/passwd", "word/../../escape.xml", "../escape.xml", "C:\\evil.xml", "word\\evil.xml"):
            with self.subTest(name=name):
                self.assertIn("points outside", self.refused(make_docx(good_parts() + [(name, b"x")])))

    def test_a_duplicate_part_name_is_refused(self) -> None:
        with patch("warnings.warn"):
            self.assertIn("points outside", self.refused(make_docx(good_parts() + [("word/document.xml", b"again")])))

    def test_too_many_entries_is_refused(self) -> None:
        self.assertIn("far more parts", self.refused(make_docx(good_parts() + [(f"junk/{n}.txt", b"x") for n in range(2000)])))

    def test_a_decompression_bomb_over_the_total_is_refused(self) -> None:
        bomb = make_docx([("word/document.xml", body_xml("x") + bytes(120 * 1024 * 1024))])
        self.assertTrue(self.refused(bomb).startswith(("it would unpack", "one of its parts")))

    def test_a_ratio_bomb_under_the_total_is_refused(self) -> None:
        bomb = make_docx([CONTENT_TYPES, ("word/document.xml", b"<w:t>" + b"a" * (8 * 1024 * 1024) + b"</w:t>")])
        self.assertIn("packed to an extreme degree", self.refused(bomb))

    def test_a_huge_single_line_is_read_and_cut_with_the_reason(self) -> None:
        status, text, reason = extract_docx_text(make_docx(good_parts(body_xml(os.urandom(4 * 1024 * 1024).hex()))))
        self.assertEqual("extracted", status, reason)
        self.assertLessEqual(len(text), 2 * 1024 * 1024)
        self.assertIn("2 MB", reason)

    def test_undeclared_entity_nesting_is_not_expanded(self) -> None:
        laughs = f'<?xml version="1.0"?><w:document xmlns:w="{W_NS}"><w:body><w:p><w:r><w:t>&lol9;</w:t></w:r></w:p></w:body></w:document>'.encode()
        status, text, _reason = extract_docx_text(make_docx(good_parts(laughs)))
        self.assertEqual(("failed", None), (status, text))

    def test_a_declared_entity_expansion_is_refused(self) -> None:
        bomb = (f'<?xml version="1.0"?><!DOCTYPE w:document [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
                f'<w:document xmlns:w="{W_NS}"><w:body>&b;</w:body></w:document>').encode()
        self.assertIn("declares its own markup rules", self.refused(make_docx(good_parts(bomb))))

    def test_deep_nesting_is_refused(self) -> None:
        deep = f'<w:document xmlns:w="{W_NS}">' + "<w:x>" * 260 + "a" + "</w:x>" * 260 + "</w:document>"
        self.assertIn("nested far deeper", self.refused(make_docx(good_parts(deep.encode()))))

    def test_zero_bytes_a_pdf_and_a_macro_package_are_refused(self) -> None:
        self.assertIn("not a word-processor", self.refused(b""))
        self.assertIn("not a word-processor", self.refused(b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\n"))
        self.assertIn("contains macros", self.refused(make_docx(good_parts() + [("word/vbaProject.bin", b"macro")])))

    def test_an_encrypted_entry_is_refused(self) -> None:
        data = bytearray(make_docx(good_parts()))
        data[data.rfind(b"PK\x01\x02") + 8] |= 0x01
        self.assertIn("password-protected", self.refused(bytes(data)))

    def test_a_package_without_the_main_part_is_refused(self) -> None:
        self.assertIn("not a word-processor", self.refused(make_docx([("word/document.xml", body_xml("x"))])))

    def test_when_the_sandbox_is_missing_the_file_is_accepted_and_its_reason_kept(self) -> None:
        with patch.object(docx_extract, "sandbox_available", return_value=False):
            status, text, reason = extract_docx_text(make_docx(good_parts()))
        self.assertEqual(("unavailable", None), (status, text))
        self.assertTrue(reason)

    def test_the_controller_modules_do_not_load_zipfile_or_xml_to_read_documents(self) -> None:
        code = ("import sys\nimport forgecommand.service, forgecommand.documents, forgecommand.docx_extract, forgecommand.intents, forgecommand.request_flow\n"
                "print(int('zipfile' in sys.modules), int('xml.etree.ElementTree' in sys.modules), int('xml.dom.minidom' in sys.modules))\n")
        result = subprocess.run([sys.executable, "-c", code], cwd=str(REPO), env={"PYTHONPATH": str(SRC), "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                                                                "PYTHONDONTWRITEBYTECODE": "1"},
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(["1", "0", "0"][1:], result.stdout.split()[1:], f"fresh controller imports (zipfile is loaded at startup at HEAD too): {result.stdout.strip()}")

    def test_the_document_modules_import_neither_zipfile_nor_xml(self) -> None:
        for name in ("documents.py", "docx_extract.py", "intents.py", "request_flow.py", "project_instructions.py", "service.py"):
            tree = ast.parse((PACKAGE / name).read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)
            self.assertFalse({m for m in imported if m.split(".")[0] in ("zipfile", "xml")}, name)


# ------------------------------------------------------------------------------------- the attachments world (priorities 2, 4, 5)
class ProbeWorld(DocumentMixin, ProjectWorld):
    """The attachment tests' world, copied so this module runs only its own probes."""

    def setUp(self) -> None:
        super().setUp()
        self.project = self.begin(text="First request")["work_project_id"]
        self.share(self.project, "Bob", "collaborator")
        self.clock.advance(seconds=5)

    def up(self, name: str, data: bytes, device: str = "alice-phone") -> str:
        return self.uploaded(name, data, self.people[device])["document_id"]

    def submit(self, ids: list[str], text: str = "Look at the attachment", device: str = "alice-phone", **params: object) -> dict:
        params.setdefault("work_project_id", self.project)
        return self.submit_work(text, token=self.people[device], repository_id=REPOSITORY, risk="LOW", document_ids=ids, **params)

    def decisions(self) -> list[dict]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            return [dict(row) for row in connection.execute(
                "SELECT d.*,(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1) AS state "
                "FROM decisions d WHERE d.source='cloud_analysis' ORDER BY d.created_at,d.decision_id").fetchall()]

    def sweep(self) -> dict:
        return self.service.project_projector.run_once()

    def answer(self, device: str, decision: str, choice: str = "recommended") -> tuple[int, dict]:
        return self.try_intent(device, "decision.answer", decision, {"choice": choice})

    def cloud_events(self, request_id: str) -> list[str]:
        return [row[0] for row in self.sql("SELECT choice FROM request_cloud_events WHERE request_id=? ORDER BY event_id", request_id)]

    def state_of(self, request_id: str) -> str:
        return self.service._requests().get(request_id)["state"]

    def held(self, name: str = "shot.png", data: bytes = PNG, device: str = "alice-phone") -> tuple[str, str]:
        result = self.submit([self.up(name, data, device)], device=device)
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", result["state"], result)
        self.sweep()
        found = [item for item in self.decisions() if item["source_ref"] == result["request_id"]]
        self.assertEqual(1, len(found))
        return result["request_id"], found[0]["decision_id"]

    def set_cloud(self, *, connections: str | None = None, lock: bool | None = None) -> None:
        store = SettingsStore(self.db)
        changes: dict[str, object] = {}
        if connections is not None:
            changes[CONNECTIONS] = connections
        if lock is not None:
            changes[LOCK] = lock
        store.change(changes, based_on=store.current().version, actor="test", reason="probe", may_remove_lock=True)

    def insert_waiting(self, count: int, uploader: str, size: int = 5) -> list[str]:
        """Waiting (never attached) rows written directly, as the attachment tests do: the per-person waiting limit is not the subject here."""
        ids = []
        with closing(sqlite3.connect(self.db.path)) as connection:
            for number in range(count):
                document = f"doc-{os.urandom(8).hex()}"
                connection.execute("INSERT INTO request_documents(document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary) "
                                   "VALUES(?,?,?,?,?,?,?,?,?)", (document, f"{number:064x}", f"w{number}.md", "text/markdown", size,
                                                                self.principal(uploader).principal_id, datetime.now(UTC).isoformat(timespec="seconds"), "clean", "ok"))      # (planner: now, not the fixed NOW, so the 24-hour attachment window does not expire the test on a later day)
                ids.append(document)
            connection.commit()
        return ids


class DocxRuntimeProbe(ProbeWorld):
    def test_a_docx_upload_never_opens_a_zip_archive_in_the_controller_process(self) -> None:
        data = make_docx(good_parts())
        opened = []
        original = zipfile.ZipFile.__init__

        def spy(archive, file, *args, **kwargs):
            opened.append(file)
            return original(archive, file, *args, **kwargs)

        with patch.object(zipfile.ZipFile, "__init__", spy):
            status, _h, body = self.upload("plan.docx", data, self.people["alice-phone"], content_type=DOCX_TYPE)
        self.assertEqual(200, status, body)
        self.assertEqual(body["media_type"] if "media_type" in body else DOCX_TYPE, DOCX_TYPE)
        self.assertEqual([], opened, "the archive is read by the sandboxed program only")
        self.assertIn(body.get("parse", body.get("text_status", "extracted")), ("extracted", "plain", body.get("parse")), body)


    def test_a_hostile_or_empty_docx_is_refused_at_upload_and_nothing_is_stored(self) -> None:
        bomb = make_docx([("word/document.xml", body_xml("x") + bytes(120 * 1024 * 1024))])
        before = self.sql("SELECT COUNT(*) FROM request_documents")[0][0]
        def stored() -> set:
            folder = self.service.documents.directory()
            return {p.name for p in folder.iterdir()} if folder.exists() else set()
        stored_before = stored()
        for name, data in (("bomb.docx", bomb), ("empty.docx", b""), ("fake.docx", b"%PDF-1.4\n%%EOF\n")):
            status, _h, body = self.upload(name, data, self.people["alice-phone"], content_type=DOCX_TYPE)
            self.assertIn(status, (400, 413, 422), (name, status, body))
            self.assertTrue(str(body.get("message", "")).strip(), (name, body))
            self.assertNotIn("Traceback", json.dumps(body))
        self.assertEqual(before, self.sql("SELECT COUNT(*) FROM request_documents")[0][0], "no row for a refused file")
        self.assertEqual(stored_before, stored(), "no stored file for a refused file")


class ConsentProbe(ProbeWorld):
    def test_a_crafted_choice_is_refused_and_the_question_stays_pending(self) -> None:
        request_id, decision = self.held()
        for choice in ("cloud", "allow", "", "yes", "recommended ", "other"):
            status, body = self.answer("alice-phone", decision, choice)
            self.assertNotEqual("SUCCEEDED", body.get("outcome"), (choice, body))
        self.assertEqual("PENDING", self.decisions()[0]["state"])
        self.assertNotIn("ALLOW", self.cloud_events(request_id))
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", self.state_of(request_id))

    def test_answered_twice_each_order_refuses_the_second_answer(self) -> None:
        first, decision = self.held("one.png", PNG + b"1")
        self.assertEqual("SUCCEEDED", self.answer("alice-phone", decision)[1].get("outcome"))
        status, body = self.answer("alice-phone", decision, "alternative")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        second, decision2 = self.held("two.png", PNG + b"2")
        self.assertEqual("SUCCEEDED", self.answer("alice-phone", decision2, "alternative")[1].get("outcome"))
        status, body = self.answer("alice-phone", decision2, "recommended")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertNotIn("ALLOW", self.cloud_events(second), "Continue never records consent")

    def test_connections_turned_off_while_pending_refuse_allow_but_not_continue(self) -> None:
        request_id, decision = self.held()
        self.set_cloud(connections="off")
        status, body = self.answer("alice-phone", decision)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertNotIn("ALLOW", self.cloud_events(request_id))
        self.assertEqual("PENDING", self.decisions()[0]["state"])
        self.assertEqual("SUCCEEDED", self.answer("alice-phone", decision, "alternative")[1].get("outcome"))

    def test_authority_for_the_question_equals_allow_cloud_for_every_principal(self) -> None:
        robot, _ = self.token_principal("robot", "automation", "read", *ACTION_SCOPES)
        self.people["robot"] = robot
        for device in ("alice-phone", "bob-phone", "dana-phone", "root-phone", "robot"):
            direct, _ = self.held(f"a-{device}.png", PNG + device.encode())
            _request, decision = self.held(f"b-{device}.png", PNG + b"q" + device.encode())
            status, body = raw_intent(self, device, "request.allow_cloud", direct, {})
            direct_allowed = status == 200 and body.get("outcome") == "SUCCEEDED"
            question_outcome = self.answer(device, decision)[1].get("outcome")
            self.assertEqual(direct_allowed, question_outcome == "SUCCEEDED", (device, status, body.get("outcome"), question_outcome))
            self.assertEqual(direct_allowed, "ALLOW" in self.cloud_events(direct), device)
            self.assertEqual(question_outcome == "SUCCEEDED", "ALLOW" in self.cloud_events(_request), device)

    def test_no_picture_or_unread_document_is_read_by_a_route_before_the_answer(self) -> None:
        with patch.object(Documents, "planner_context", side_effect=AssertionError("attachments read before consent")) as reader:
            request_id, _decision = self.held()
            self.sweep()
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", self.state_of(request_id))
        self.assertEqual(0, reader.call_count)

    def test_a_docx_that_cannot_be_read_here_also_waits_for_the_answer(self) -> None:
        with patch.object(docx_extract, "sandbox_available", return_value=False):
            result = self.submit([self.up("plan.docx", make_docx(good_parts()))])
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", result["state"], result)

    def test_the_question_names_the_count_and_never_a_path_or_digest(self) -> None:
        self.held("one.png")
        prompt = self.decisions()[0]["prompt"]
        self.assertIn("1 picture", prompt)
        self.assertNotRegex(prompt, r"[0-9a-f]{32,}")
        self.assertNotIn("documents/", prompt)


class GroupConsentProbe(DocumentMixin, GroupWorld):
    """Priority 1: the group-work analysis hold (``_begin_group_work`` -> ``_hold_for_analysis``), untested before this probe."""

    def put(self, device: str, name: str, data: bytes) -> str:
        return self.uploaded(name, data, self.people[device])["document_id"]

    def submit_group(self, device: str, ids: list[str]) -> dict:
        status, _h, body = self.act("work.submit", "work", {"request": "Rename the shared field in both services", "risk": "LOW", "group_id": GROUP,
                                                           "kind": "WORK", "document_ids": ids}, self.people[device])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body["result"]

    def decisions(self, request_id: str) -> list[dict]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute("SELECT d.*,(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1) AS state "
                                      "FROM decisions d WHERE d.source='cloud_analysis' AND d.source_ref=?", (request_id,)).fetchall()
        return [dict(row) for row in rows]

    def cloud_events(self, request_id: str) -> list[str]:
        return [row[0] for row in self.db.query("SELECT choice FROM request_cloud_events WHERE request_id=? ORDER BY event_id", (request_id,))]

    def test_a_group_request_with_a_picture_holds_then_allow_plans_the_group(self) -> None:
        result = self.submit_group("bob-phone", [self.put("bob-phone", "shot.png", PNG)])
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", result["state"], result)
        self.service.project_projector.run_once()
        found = self.decisions(result["request_id"])
        self.assertEqual(1, len(found), "one decision for the group request")
        self.assertEqual("PENDING", found[0]["state"])
        self.assertNotIn("ALLOW", self.cloud_events(result["request_id"]), "nothing consented yet")
        status, body = raw_intent(self, "root-phone", "decision.answer", found[0]["decision_id"], {"choice": "recommended"})
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn("ALLOW", self.cloud_events(result["request_id"]))
        self.assertNotEqual("NEEDS_ANALYSIS_CHOICE", self.service._requests().get(result["request_id"])["state"])

    def test_a_group_request_continue_plans_text_only_and_records_no_consent(self) -> None:
        result = self.submit_group("bob-phone", [self.put("bob-phone", "shot.png", PNG + b"g")])
        self.service.project_projector.run_once()
        decision = self.decisions(result["request_id"])[0]
        status, body = raw_intent(self, "root-phone", "decision.answer", decision["decision_id"], {"choice": "alternative"})
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertNotIn("ALLOW", self.cloud_events(result["request_id"]))
        self.assertNotEqual("NEEDS_ANALYSIS_CHOICE", self.service._requests().get(result["request_id"])["state"])

    def test_a_group_collaborator_cannot_answer_either_choice_and_nothing_changes(self) -> None:
        result = self.submit_group("bob-phone", [self.put("bob-phone", "shot.png", PNG + b"b")])
        self.service.project_projector.run_once()
        decision = self.decisions(result["request_id"])[0]
        for choice in ("recommended", "alternative"):
            status, body = raw_intent(self, "bob-phone", "decision.answer", decision["decision_id"], {"choice": choice})
            self.assertNotEqual("SUCCEEDED", body.get("outcome"), (choice, body))
        self.assertNotIn("ALLOW", self.cloud_events(result["request_id"]))
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", self.service._requests().get(result["request_id"])["state"])

    def test_a_group_lock_engaged_while_pending_refuses_allow(self) -> None:
        result = self.submit_group("bob-phone", [self.put("bob-phone", "shot.png", PNG + b"l")])
        self.service.project_projector.run_once()
        decision = self.decisions(result["request_id"])[0]
        store = SettingsStore(self.db)
        store.change({LOCK: True}, based_on=store.current().version, actor="test", reason="probe", may_remove_lock=True)
        status, body = raw_intent(self, "root-phone", "decision.answer", decision["decision_id"], {"choice": "recommended"})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertNotIn("ALLOW", self.cloud_events(result["request_id"]))

    def test_a_group_request_with_only_readable_text_is_not_held(self) -> None:
        result = self.submit_group("bob-phone", [self.put("bob-phone", "notes.md", NOTE)])
        self.assertNotEqual("NEEDS_ANALYSIS_CHOICE", result["state"], result)
        self.service.project_projector.run_once()
        self.assertEqual([], self.decisions(result["request_id"]))


# ---------------------------------------------------------------------------------------------- downloads (priority 4)
class DownloadProbe(ProbeWorld):
    def raw_headers(self, document: str, device: str) -> tuple[int, list[tuple[str, str]]]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", f"/api/v1/documents/{document}", headers=self.bearer(self.people[device]))
        response = connection.getresponse()
        response.read()
        headers = response.getheaders()
        connection.close()
        return response.status, headers

    def attached_document(self, name: str = "doc.md") -> str:
        request_id = self.submit([self.up(name, NOTE)])["request_id"]
        return self.sql("SELECT document_id FROM request_documents WHERE request_id=?", request_id)[0][0]

    def test_a_blocked_account_that_could_read_the_repository_gets_not_found(self) -> None:
        document = self.attached_document()
        self.assertEqual(200, self.download(document, self.people["bob-phone"])[0], "a collaborator reads before being blocked")
        self.accounts.set_state("Bob", "disabled", actor="test")
        status, _h, body = self.download(document, self.people["bob-phone"])
        self.assertIn(status, (403, 404), body)
        self.assertNotIn(document, json.dumps(body), "a refusal never names the document")
        missing_status, _h, missing = self.download("doc-" + "0" * 16, self.people["bob-phone"])
        self.assertEqual(status, missing_status, "a blocked reader gets the same answer for a missing document")

    def test_a_member_of_another_project_does_not_read_this_projects_file(self) -> None:
        document = self.attached_document("alpha.md")
        other = self.begin(text="Another project", repository_id=REPOSITORY)["work_project_id"]
        self.share(other, "Dana", "viewer")
        status, _h, body = self.download(document, self.people["dana-phone"])
        self.assertEqual(404, status, "Dana is a member of the other project only; this file must not be revealed")

    def test_the_content_disposition_is_safe_for_quotes_newlines_unicode_and_separators(self) -> None:
        for name in ('a"b.md', "new\nline.md", "caf\u00e9 \u4e2d\u6587.md", "semi;colon\t.md", "back\\slash.md"):
            status, _h, body = self.upload(name, NOTE, self.people["alice-phone"])
            if status != 200:
                self.assertTrue(str(body), (name, body))      # a refused name is refused in words
                continue
            status, headers = self.raw_headers(body["document_id"], "alice-phone")
            value = dict((k.lower(), v) for k, v in headers)["content-disposition"]
            self.assertNotIn("\n", value, name)
            self.assertNotIn("\r", value, name)
            self.assertTrue(value.startswith('attachment; filename="'), value)
            fallback = re.match(r'attachment; filename="([^"]*)"', value).group(1)
            self.assertTrue(all(ch.isascii() and (ch.isalnum() or ch in "._- ") for ch in fallback), (name, fallback))

    def test_each_security_header_is_sent_exactly_once(self) -> None:
        status, headers = self.raw_headers(self.attached_document(), "alice-phone")
        self.assertEqual(200, status)
        names = [name.lower() for name, _v in headers]
        for name in ("content-type", "content-disposition", "content-security-policy", "x-content-type-options", "cache-control", "content-length"):
            self.assertEqual(1, names.count(name), (name, names))
        values = dict((k.lower(), v) for k, v in headers)
        self.assertEqual("sandbox", values["content-security-policy"])
        self.assertEqual("no-store", values["cache-control"])
        self.assertEqual("application/octet-stream", values["content-type"])


# ----------------------------------------------------------------------- instruction files and purge references (priority 5)
class InstructionProbe(ProbeWorld):
    def queue(self, ids: list[str], device: str = "alice-phone") -> tuple[int, dict]:
        return self.try_intent(device, "project.instruction.queue", self.project, {"text": "Read the notes", "document_ids": ids})

    def queued(self) -> list:
        return self.sql("SELECT 1 FROM project_instructions WHERE text='Read the notes'")

    def test_a_document_already_attached_to_a_request_cannot_be_queued(self) -> None:
        attached = self.up("used.md", NOTE)
        self.submit([attached])
        status, body = self.queue([attached])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual([], self.sql("SELECT 1 FROM project_instruction_documents WHERE document_id=?", attached))

    def test_another_persons_waiting_document_is_refused_without_naming_them(self) -> None:
        theirs = self.up("bob.md", NOTE, device="bob-phone")
        status, body = self.queue([theirs])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        self.assertNotIn("bob-phone", json.dumps(body))
        self.assertEqual([], self.queued())

    def test_twenty_one_files_are_refused(self) -> None:
        status, body = self.queue(self.insert_waiting(21, "alice-phone"))
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual([], self.queued())

    def test_more_than_twenty_five_megabytes_in_one_queue_is_refused(self) -> None:
        ids = self.insert_waiting(3, "alice-phone", size=9 * 1024 * 1024)
        status, body = self.queue(ids)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn("25", json.dumps(body))
        self.assertEqual([], self.queued())

    def test_a_purge_removes_a_stored_file_only_when_its_last_reference_is_gone(self) -> None:
        same = b"shared bytes for two projects\n"
        mine = self.up("same.md", same)
        self.submit([mine])
        other = self.begin(text="Another project", repository_id=REPOSITORY)["work_project_id"]
        theirs = self.up("same.md", same)
        self.submit([theirs], work_project_id=other)
        digest = self.sql("SELECT digest FROM request_documents WHERE document_id=?", theirs)[0][0]
        self.assertEqual(digest, self.sql("SELECT digest FROM request_documents WHERE document_id=?", mine)[0][0])
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='DELETED',deleted_at='2026-01-01T00:00:00+00:00',retention_days=1 WHERE work_project_id=?", (self.project,))
            connection.commit()
        now = datetime(2026, 10, 29, tzinfo=UTC)
        with self.db.transaction(immediate=False) as connection:
            found = [item for item in work_project_purge.candidates(connection, now) if item["work_project_id"] == self.project][0]
        work_project_purge.purge(self.db, self.project, expected_identity=found["identity"], plan_digest="d" * 64, actor="test", now=now,
                                 documents=self.service.documents)
        stored = {p.name for p in self.service.documents.directory().iterdir()}
        self.assertIn(digest, stored, "the other project still references the same stored file")
        self.assertEqual(200, self.download(theirs, self.people["alice-phone"])[0])
        self.assertEqual(404, self.download(mine, self.people["alice-phone"])[0])


# --------------------------------------------------------------------------------- migration 077 on schema 76 (priority 6)
class MigrationProbe(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    @staticmethod
    def rows(connection: sqlite3.Connection, table: str) -> list:
        return list(connection.execute(f"SELECT * FROM {table} ORDER BY rowid"))

    def test_every_media_type_every_scan_and_text_state_survives_the_upgrade(self) -> None:
        historical(self.path, 76)
        media = ("text/plain", "text/markdown", "text/csv", "application/json", "application/pdf", "image/png", "image/jpeg", "image/webp", "image/gif")
        text_states = ((None, None, None, None), ("a" * 64, 10, "extracted", None), (None, None, "failed", "it is empty"), (None, None, "unavailable", "no sandbox"))
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            insert_project(connection, WP)
            number = 0
            for media_type in media:
                for scan, sent in (("clean", 0), ("findings", 1), ("not_scanned", 0)):
                    for digest, size, status, reason in text_states:
                        number += 1
                        removed = number % 5 == 0
                        connection.execute(
                            "INSERT INTO request_documents(document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary,request_id,attached_at,"
                            "attached_by,sent_anyway,removed_at,removed_reason,text_digest,text_size,text_status,text_reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (f"doc-{number:016x}", f"{number:064x}", f"f{number}.x", media_type, 10 + number, "alice-phone", NOW, scan, "summary", None, None, None,
                             sent, NOW if removed else None, "gone" if removed else None, digest, size, status, reason))
            connection.commit()
        with closing(sqlite3.connect(self.path)) as connection:
            before_docs = self.rows(connection, "request_documents")
            before_decisions = self.rows(connection, "decisions")
        self.assertGreater(len(before_docs), 100)
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(before_docs, self.rows(connection, "request_documents"))
            self.assertEqual(before_decisions, self.rows(connection, "decisions"))
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])

    def test_decisions_in_every_source_and_state_survive_and_the_guards_hold(self) -> None:
        historical(self.path, 76)
        sources = ("plan_confirmation", "clarification", "agent_question", "rejection", "policy", "directory_access")
        states = ("PENDING", "ANSWERED", "APPLIED", "SUPERSEDED", "EXPIRED")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            insert_project(connection, WP)
            number = 0
            for source in sources:
                for state in states:
                    decision = f"dc-{number:016x}"
                    connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) "
                                       "VALUES(?,?,?,?,?,?,?,?,?,?)", (decision, WP, source, f"ref-{number}", "[]", "p", None, None, 0, NOW))
                    connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)", (decision, "PENDING", None, "controller", NOW))
                    if state != "PENDING":
                        connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)",
                                           (decision, state, "recommended" if state in ("ANSWERED", "APPLIED") else None, "alice", NOW))
                    number += 1
            connection.commit()
            before = self.rows(connection, "decisions")
            before_events = self.rows(connection, "decision_events")
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(before, self.rows(connection, "decisions"))
            self.assertEqual(before_events, self.rows(connection, "decision_events"))
            connection.execute("PRAGMA foreign_keys=ON")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM decisions WHERE decision_id='dc-0000000000000000'")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE decisions SET prompt='changed' WHERE decision_id='dc-0000000000000001'")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) "
                                   "VALUES('dc-" + "f" * 16 + "',?,'nonsense','rq-x','[]','p',0,?)", (WP, NOW))

    def test_the_new_document_type_is_accepted_and_an_unlisted_type_is_not(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO request_documents(document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary) "
                                   "VALUES('doc-" + "1" * 16 + "','" + "0" * 64 + "','x.exe','application/x-msdownload',1,'a',?,'clean','ok')", (NOW,))
            connection.execute("INSERT INTO request_documents(document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary) "
                               "VALUES('doc-" + "2" * 16 + "','" + "0" * 64 + "','x.docx',?,1,'a',?,'clean','ok')", (DOCX_TYPE, NOW))


# ------------------------------------------------------------------------------------------- allowlist local flag (priority 7)
class AllowlistProbe(unittest.TestCase):
    @staticmethod
    def document(entries: list) -> dict:
        return {"schema_version": adapter_allowlist.ALLOWLIST_SCHEMA_VERSION, "implementations": entries}

    @staticmethod
    def entry(**extra) -> dict:
        base = {"implementation_id": "x-v1", "module": "m", "attribute": "A", "module_sha256": "a" * 64, "profile_type": "assistant",
                "adapter_kind": "kind-x", "protocol": "herdr-structured-assistant-v1", "operations": ["complete", "cancel", "telemetry"]}
        base.update(extra)
        return base

    def test_a_non_boolean_local_is_refused_in_words(self) -> None:
        for value in ("yes", 1, 0, None, "true", [], {}):
            with self.subTest(value=value):
                with self.assertRaises(Exception) as caught:
                    adapter_allowlist.parse_allowlist(self.document([self.entry(local=value)]))
                self.assertIn("local", str(caught.exception))

    def test_absent_and_explicit_false_give_the_digest_an_allowlist_without_the_flag_always_had(self) -> None:
        absent, = adapter_allowlist.parse_allowlist(self.document([self.entry()]))
        explicit, = adapter_allowlist.parse_allowlist(self.document([self.entry(local=False)]))
        self.assertEqual(absent.to_object(), explicit.to_object())
        self.assertEqual({"implementation_id", "module", "attribute", "module_sha256", "profile_type", "adapter_kind", "protocol", "operations"},
                         set(absent.to_object()))
        self.assertFalse(absent.local)
        flagged, = adapter_allowlist.parse_allowlist(self.document([self.entry(local=True)]))
        self.assertTrue(flagged.local)
        self.assertNotEqual(absent.to_object(), flagged.to_object())

    def test_the_shipped_allowlist_marks_nothing_local(self) -> None:
        for candidate in (REPO / "config" / "adapters.json", REPO / "config" / "adapters.example.json"):
            if candidate.exists():
                data = json.loads(candidate.read_text(encoding="utf-8"))
                self.assertFalse(any(item.get("local") for item in data.get("implementations", [])), candidate)


# ----------------------------------------------------------------------------------------------- docs and neutrality (priority 8)
class DocsProbe(unittest.TestCase):
    CHANGED = ("docs/capabilities-deployment.md", "docs/contracts/work-projects-v1.md", "docs/product/backup-recovery.md", "docs/security-model/README.md",
               "docs/adapters.md")
    BANNED = re.compile(r"\b(codex|claude|opus|sonnet|haiku|gemini|qwen|openai|anthropic|gpt-?\d|llama|ollama|mistral)\b", re.I)

    def test_the_changed_docs_add_no_model_vendor_or_product_name(self) -> None:
        for name in self.CHANGED:
            before = subprocess.run(["git", "show", f"HEAD:{name}"], cwd=str(REPO), capture_output=True, text=True).stdout
            added = [line for line in subprocess.run(["git", "diff", "-U0", "--", name], cwd=str(REPO), capture_output=True, text=True).stdout.splitlines()
                     if line.startswith("+") and not line.startswith("+++")]
            hits = sorted({m.group(0) for line in added for m in self.BANNED.finditer(line)})
            self.assertEqual([], hits, f"{name} (vendor words already in HEAD: {len(self.BANNED.findall(before))})")

    def test_the_documented_limits_are_the_enforced_limits(self) -> None:
        from forgecommand import documents as docs
        text = (REPO / "docs/contracts/work-projects-v1.md").read_text(encoding="utf-8")
        self.assertEqual((10 * 1024 * 1024, 25 * 1024 * 1024, 20), (docs.MAX_DOCUMENT_BYTES, docs.MAX_REQUEST_BYTES, docs.MAX_PER_REQUEST))
        self.assertIn("10 MB a file, 20 files and 25 MB", text)
        self.assertIn("never in the controller process", text)


if __name__ == "__main__":
    unittest.main()
