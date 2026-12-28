"""FC-32.3: the word-processor (.docx) reader.

A .docx is a ZIP of XML, so it can be hostile in ways a text file cannot (a zip bomb, millions of entries, a path-traversal name, an entity declaration).  The controller never opens one itself: the
bytes are read by a small program in the same kind of sandbox the PDF reader uses (no network, a read-only system, limits).  These tests run that sandbox for real where it is installed (they are
skipped with a reason where it is not) and check the rest with the seam.

* A good file gives its text; paragraphs, tabs and line breaks are kept; only ``word/document.xml`` is read.
* A hostile file is refused with plain words and nothing is stored: a bomb, too many entries, an unsafe name, a DOCTYPE or entity declaration, macros, an encrypted entry, a non-UTF-8 text part, a part
  nested too deeply.  A package that is not a word-processor file at all is refused as such.
* A file with no text (or damaged XML) is accepted and listed with the reason ("could not be read as text"), never silently dropped.
* The controller process never parses the archive: ``zipfile`` and the XML parsers are not even imported by ``docx_extract`` or ``documents``.
* The sandbox missing is not a failure: the file is attached, unread, with the reason kept.
"""
from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from forgecommand import docx_extract
from forgecommand.database import Database
from forgecommand.documents import DOCX_TYPE, DocumentRefused, Documents
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


WORD = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
SANDBOX = docx_extract.sandbox_available()


def package(files: dict[str, str | bytes], *, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def document(body: str, head: str = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>') -> str:
    return f"{head}<w:document {WORD}><w:body>{body}</w:body></w:document>"


def good(body: str = "<w:p><w:r><w:t>Hello</w:t></w:r></w:p>") -> bytes:
    return package({"[Content_Types].xml": "<Types/>", "word/document.xml": document(body)})


@unittest.skipUnless(SANDBOX, "the sandbox (bwrap, prlimit) or python3 is not installed on this machine")
class SandboxTests(unittest.TestCase):
    def test_a_good_file_gives_its_paragraphs_tabs_and_breaks(self) -> None:
        data = good("<w:p><w:r><w:t>Plan</w:t></w:r></w:p><w:p><w:r><w:t>one</w:t><w:tab/><w:t>two</w:t><w:br/><w:t>three</w:t></w:r></w:p>")
        status, text, reason = docx_extract.extract_docx_text(data)
        self.assertEqual(("extracted", "Plan\none\ttwo\nthree", ""), (status, text.decode(), reason))

    def test_only_the_main_text_part_is_read(self) -> None:
        data = package({"[Content_Types].xml": "<Types/>", "word/document.xml": document("<w:p><w:r><w:t>Body</w:t></w:r></w:p>"),
                        "word/comments.xml": document("<w:p><w:r><w:t>SECRET-COMMENT</w:t></w:r></w:p>"), "word/media/image1.png": b"\x89PNG"})
        status, text, _reason = docx_extract.extract_docx_text(data)
        self.assertEqual("extracted", status)
        self.assertNotIn(b"SECRET-COMMENT", text)

    def test_control_characters_are_removed_and_the_text_is_cut_at_two_megabytes(self) -> None:
        self.assertEqual(b"a b", docx_extract.extract_docx_text(good("<w:p><w:r><w:t>a b</w:t></w:r></w:p>"))[1])
        import random
        rng = random.Random(7)      # (letters that do not compress like a bomb: a real document of this size is mostly different words)
        many = "".join("<w:p><w:r><w:t>" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz ") for _ in range(1000)) + "</w:t></w:r></w:p>" for _ in range(2600))
        status, text, reason = docx_extract.extract_docx_text(good(many))
        self.assertEqual("extracted", status)
        self.assertLessEqual(len(text), docx_extract.DOCX_TEXT_MAX_BYTES)
        self.assertIn("2 MB", reason)

    def refused(self, data: bytes, expected: str) -> None:
        with self.assertRaises(docx_extract.DocxRefused) as caught:
            docx_extract.extract_docx_text(data)
        self.assertIn(expected, str(caught.exception))

    def test_a_decompression_bomb_is_refused(self) -> None:
        self.refused(package({"[Content_Types].xml": "<Types/>", "word/document.xml": "<a>" + "A" * (60 * 1024 * 1024) + "</a>"}), "packed to an extreme degree")

    def test_too_many_entries_are_refused(self) -> None:
        files = {f"f{number}": "x" for number in range(2100)}
        files.update({"[Content_Types].xml": "<Types/>", "word/document.xml": document("")})
        self.refused(package(files), "far more parts")

    def test_the_total_claimed_size_is_bounded(self) -> None:
        files = {f"part{number}.bin": os.urandom(1) * 1 for number in range(3)}
        files["[Content_Types].xml"] = "<Types/>"
        files["word/document.xml"] = document("")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            for name, content in files.items():
                archive.writestr(name, content)
        raw = bytearray(buffer.getvalue())
        # claim 60 MB for each of the three small parts (the central directory is what the reader trusts for the sum)
        for match in re.finditer(rb"PK\x01\x02", bytes(raw)):
            start = match.start()
            name_length = int.from_bytes(raw[start + 28:start + 30], "little")
            name = bytes(raw[start + 46:start + 46 + name_length])
            if name.startswith(b"part"):
                raw[start + 20:start + 24] = (1024 * 1024).to_bytes(4, "little")      # stored size 1 MB, unpacked size 60 MB: a ratio of 60, under the bomb ratio, but 180 MB together
                raw[start + 24:start + 28] = (60 * 1024 * 1024).to_bytes(4, "little")
        self.refused(bytes(raw), "unpack to far more data")

    def test_unsafe_names_are_refused(self) -> None:
        for name in ("../evil.xml", "/etc/passwd", "word\\..\\x", "C:/windows/x", "a/../../b"):
            with self.subTest(name=name):
                buffer = io.BytesIO()
                with zipfile.ZipFile(buffer, "w") as archive:
                    archive.writestr("[Content_Types].xml", "<Types/>")
                    archive.writestr("word/document.xml", document(""))
                    info = zipfile.ZipInfo("placeholder")
                    info.filename = name
                    archive.writestr(info, "x")
                self.refused(buffer.getvalue(), "points outside the document")

    def test_a_declaration_of_entities_or_a_doctype_is_refused(self) -> None:
        bomb = '<!DOCTYPE d [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
        for head in (bomb, "<!DOCTYPE d>", "<!doctype d>", '<!ENTITY x "y">'):
            with self.subTest(head=head[:24]):
                data = package({"[Content_Types].xml": "<Types/>", "word/document.xml": f"{head}<w:document {WORD}><w:t>&b;</w:t></w:document>"})
                self.refused(data, "declares its own markup rules")

    def test_macros_encryption_and_odd_encodings_are_refused(self) -> None:
        self.refused(package({"[Content_Types].xml": "<Types/>", "word/document.xml": document(""), "word/vbaProject.bin": b"x"}), "macros")
        utf16 = document("<w:p><w:r><w:t>x</w:t></w:r></w:p>").encode("utf-16")
        self.refused(package({"[Content_Types].xml": "<Types/>", "word/document.xml": utf16}), "not plain UTF-8")
        latin = document("<w:p><w:r><w:t>x</w:t></w:r></w:p>", head='<?xml version="1.0" encoding="cp037"?>')
        self.refused(package({"[Content_Types].xml": "<Types/>", "word/document.xml": latin}), "not plain UTF-8")

    def test_a_part_nested_far_too_deeply_is_refused(self) -> None:
        self.refused(package({"[Content_Types].xml": "<Types/>", "word/document.xml": "<a>" * 400 + "</a>" * 400}), "nested far deeper")

    def test_something_that_is_not_a_word_processor_file_is_refused(self) -> None:
        self.refused(package({"a.txt": "hello"}), "not a word-processor")
        self.refused(b"PK\x03\x04 not really a zip", "not a word-processor")
        self.refused(package({"[Content_Types].xml": "<Types/>", "xl/workbook.xml": "<x/>"}), "not a word-processor")

    def test_a_file_without_text_or_with_damaged_xml_is_attached_unread_with_the_reason(self) -> None:
        status, text, reason = docx_extract.extract_docx_text(good(""))
        self.assertEqual(("failed", None), (status, text))
        self.assertIn("no text in it", reason)
        damaged = package({"[Content_Types].xml": "<Types/>", "word/document.xml": f"<w:document {WORD}><w:t>unclosed"})
        status, text, reason = docx_extract.extract_docx_text(damaged)
        self.assertEqual(("failed", None), (status, text))
        self.assertIn("could not be read", reason)

    def test_the_program_runs_without_the_network_and_outside_the_controller_process(self) -> None:
        # the program is a separate process under bwrap with --unshare-net; the controller side never imports an archive or XML reader
        source = Path(docx_extract.__file__).read_text(encoding="utf-8")
        head = source.split("SCRIPT = r'''")[0]
        self.assertNotRegex(head, r"(?m)^(import|from)\s+(zipfile|xml|lxml|defusedxml)")
        self.assertIn("--unshare-net", source)
        self.assertIn('"-I", "-S", "-c", SCRIPT', source)
        documents_source = (Path(docx_extract.__file__).parent / "documents.py").read_text(encoding="utf-8")
        self.assertNotRegex(documents_source, r"(?m)^\s*(import|from)\s+(zipfile|xml|lxml)")


class SeamTests(unittest.TestCase):
    """The upload path with the reader replaced, so these do not depend on this machine."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "controller.sqlite3")
        self.db.migrate()
        self.answer: tuple | Exception = ("extracted", b"Plan\nfirst step\n", "")
        self.calls = 0

        def reader(data: bytes) -> tuple:
            self.calls += 1
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer
        self.docs = Documents(self.db, lambda: SimpleNamespace(runtime_dir=self.root / "runtime"), clock=lambda: datetime(2026, 10, 29, 12, 0, tzinfo=UTC), docx_text=reader)

    def upload(self, name: str = "plan.docx", declared: str | None = DOCX_TYPE, data: bytes | None = None) -> dict:
        return self.docs.upload("alex-phone", name, declared, data if data is not None else good())

    def test_a_docx_is_recognised_by_its_content_and_name_or_declared_type(self) -> None:
        for name, declared in (("plan.docx", DOCX_TYPE), ("plan.docx", "application/octet-stream"), ("plan.docx", None), ("renamed.bin", DOCX_TYPE)):
            with self.subTest(name=name, declared=declared):
                self.assertEqual(DOCX_TYPE, self.upload(name, declared)["media_type"])

    def test_a_zip_that_is_not_called_a_docx_is_not_accepted(self) -> None:
        for name, declared in (("backup.zip", "application/zip"), ("data.bin", None), ("sheet.xlsx", None)):
            with self.subTest(name=name), self.assertRaises(DocumentRefused) as caught:
                self.upload(name, declared)
            self.assertIn("ZIP archives and other packaged files are not accepted", str(caught.exception))
        self.assertEqual(0, self.calls, "the reader was never started for them")

    def test_macro_enabled_files_and_a_docx_that_is_not_a_zip_are_refused(self) -> None:
        with self.assertRaises(DocumentRefused):
            self.upload("a.docm", "application/vnd.ms-word.document.macroenabled.12")
        with self.assertRaises(DocumentRefused) as caught:
            self.upload("a.docx", DOCX_TYPE, b"just text, not an archive")
        self.assertIn("content is not", str(caught.exception))

    def test_the_text_is_stored_scanned_and_reported_like_a_pdfs(self) -> None:
        shown = self.upload()
        self.assertEqual({"status": "extracted", "reason": None}, shown["text"])
        self.assertEqual("clean", shown["scan"]["status"])
        self.assertIn("text of the document", shown["scan"]["summary"])
        row = self.db.query("SELECT * FROM request_documents WHERE document_id=?", (shown["document_id"],))[0]
        self.assertIsNotNone(row["text_digest"])
        self.assertEqual("docx", Documents.public(row)["kind"])
        self.assertEqual("read", Documents.parse_status(row)["state"])

    def test_a_secret_in_the_text_is_flagged_and_needs_send_anyway(self) -> None:
        self.answer = ("extracted", b"password: AKIAABCDEFGHIJKLMNOP\n", "")
        shown = self.upload()
        self.assertEqual("findings", shown["scan"]["status"])
        self.assertTrue(shown["scan"]["needs_confirmation"])
        self.assertIn("In the text of the document", shown["scan"]["summary"])

    def test_a_hostile_file_is_refused_in_plain_words_and_nothing_is_stored(self) -> None:
        self.answer = docx_extract.DocxRefused("it is password-protected or encrypted")
        with self.assertRaises(DocumentRefused) as caught:
            self.upload()
        self.assertIn("This file was not accepted: it is password-protected or encrypted. Nothing was attached.", str(caught.exception))
        self.assertEqual([], self.db.query("SELECT 1 FROM request_documents"))
        self.assertFalse(list((self.root / "runtime" / "documents").glob("*")) if (self.root / "runtime" / "documents").exists() else [])

    def test_an_unreadable_file_stays_attached_with_the_reason(self) -> None:
        for answer, state in ((("failed", None, "it has no text in it (it may be made of pictures)"), "unread"), (("unavailable", None, "the sandbox the program must run in is not installed"), "unread")):
            self.answer = answer
            shown = self.upload()
            self.assertEqual(answer[0], shown["text"]["status"])
            self.assertEqual("not_scanned", shown["scan"]["status"])
            row = self.db.query("SELECT * FROM request_documents WHERE document_id=?", (shown["document_id"],))[0]
            status = Documents.parse_status(row)
            self.assertEqual(state, status["state"])
            self.assertIn("Could not be read as text", status["words"])
            self.assertEqual({"pictures": 0, "unread": 0}, self.docs.needs_reading("rq-" + "0" * 16))

    def test_the_text_companion_and_the_planner_context_work_for_a_docx(self) -> None:
        shown = self.upload()
        self.docs.attach("alex-phone", "rq-" + "1" * 16, [shown["document_id"]])
        plan = self.docs.reference_plan("rq-" + "1" * 16)
        self.assertEqual([DOCX_TYPE, "text/plain"], [item["media_type"] for item in plan])
        self.assertTrue(plan[1]["companion"])
        context = self.docs.planner_context("rq-" + "1" * 16, redact=False)
        self.assertEqual("Plan\nfirst step\n", context["documents"][0]["text"])
        self.assertEqual("the text of the document (pictures inside it are not shown)", context["documents"][0]["note"])


if __name__ == "__main__":
    unittest.main()
