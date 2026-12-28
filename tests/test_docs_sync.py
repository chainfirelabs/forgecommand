"""FC-40.1c2: the documents-directory sync engine (``forgecommand.docs_sync``).

One test class per frozen decision: how the folder is read (S2), ids and paths, one transaction, lint and refusals, authorship, unchanged digests, withdrawal (S4), the shipped supersede (S5),
the bounds (S3) and the run row.  Every test builds a scratch database and folder; nothing touches a live controller, a port or the network.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from forgecommand import docs_sync, user_docs
from forgecommand.database import Database

BIG = (10**12, 10**13)
EMPTY_SHIPPED = {"index": {"documents": []}, "texts": {}}
T0 = "2026-11-06T10:00:00+00:00"
SECRET = "Password: huntertwo"


def markdown(title: str = "Title", body: str = "Some text.") -> str:
    return f"# {title}\n\nA summary sentence.\n\n## Section\n\n{body}\n"


def shipped_set(*documents: tuple[str, str, str]) -> dict:
    """A shipped set from (id, path, text) triples."""
    return {"index": {"documents": [{"id": i, "path": p, "sha256": hashlib.sha256(t.encode()).hexdigest(), "title": i, "findings": 0, "lint_version": 2} for i, p, t in documents]},
            "texts": {p: t.encode() for _i, p, t in documents}}


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "state" / "c.db")
        self.db.migrate()
        self.folder = self.root / "state" / "docs"
        self.folder.mkdir()
        self.outside = self.root / "outside"
        self.outside.mkdir()

    def write(self, rel: str, text: str) -> Path:
        path = self.folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def sync(self, *, actor: str = "alice", is_admin: bool = False, shipped: dict | None = None, free_space=BIG, **extra) -> dict:  # noqa: ANN001
        return docs_sync.sync(self.db, self.folder, actor=actor, is_admin=is_admin, shipped=EMPTY_SHIPPED if shipped is None else shipped, free_space=free_space, **extra)

    def rows(self, sql: str, *args: object) -> list[sqlite3.Row]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            return connection.execute(sql, args).fetchall()

    def versions(self, document_id: str) -> list[sqlite3.Row]:
        return self.rows("SELECT * FROM user_document_versions WHERE document_id=? ORDER BY version", document_id)

    def current_text(self, document_id: str) -> str | None:
        found = self.rows("SELECT body FROM user_document_versions WHERE document_id=? AND accepted=1 ORDER BY version DESC LIMIT 1", document_id)
        return found[0]["body"] if found else None

    def count(self, table: str) -> int:
        return int(self.rows(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"])  # noqa: S608 - fixed table names

    def whole_database_text(self) -> str:
        with closing(sqlite3.connect(self.db.path)) as connection:
            return "\n".join(connection.iterdump())

    def messages(self, result: dict, rule: str) -> list[str]:
        return [item["message"] for item in result["log"] if item["rule"] == rule]


class ReadingTheFolderTests(Base):
    def test_files_directly_in_the_folder_and_one_level_below_load_and_deeper_ones_do_not(self) -> None:
        self.write("a.md", markdown("A"))
        self.write("guides/b.md", markdown("B"))
        self.write("guides/deeper/c.md", markdown("C"))
        self.write("notes.txt", "not markdown")
        result = self.sync()
        self.assertEqual((result["status"], result["loaded"], result["refused"]), ("done", 2, 0))
        self.assertEqual({r["path"] for r in self.rows("SELECT path FROM user_documents")}, {"docs/a.md", "docs/guides/b.md"})
        self.assertEqual(len(self.messages(result, "ignored")), 1)

    def test_a_symlinked_file_is_ignored_and_the_text_it_points_at_is_never_read(self) -> None:
        (self.outside / "secret.md").write_text(markdown("Outside", "outside-marker-text"), encoding="utf-8")
        (self.folder / "link.md").symlink_to(self.outside / "secret.md")
        (self.folder / "dotdot.md").symlink_to("../../outside/secret.md")
        self.write("ok.md", markdown())
        result = self.sync()
        self.assertEqual(result["loaded"], 1)
        self.assertEqual(len(self.messages(result, "ignored")), 2)
        self.assertNotIn("outside-marker-text", self.whole_database_text())

    def test_a_symlinked_subdirectory_and_a_special_file_are_ignored(self) -> None:
        (self.outside / "x.md").write_text(markdown("Outside", "outside-marker-text"), encoding="utf-8")
        (self.folder / "linked").symlink_to(self.outside, target_is_directory=True)
        os.mkfifo(self.folder / "pipe.md")
        result = self.sync()
        self.assertEqual((result["status"], result["loaded"]), ("done", 0))
        self.assertEqual(len(self.messages(result, "ignored")), 2)
        self.assertNotIn("outside-marker-text", self.whole_database_text())

    def test_the_documents_folder_itself_may_not_be_a_link_or_missing(self) -> None:
        link = self.root / "state" / "docs-link"
        link.symlink_to(self.outside, target_is_directory=True)
        (self.outside / "x.md").write_text(markdown(), encoding="utf-8")
        for target, words in ((link, "real folder"), (self.root / "missing", "does not exist")):
            result = docs_sync.sync(self.db, target, actor="alice", is_admin=False, shipped=EMPTY_SHIPPED, free_space=BIG)
            self.assertEqual(result["status"], "refused")
            self.assertIn(words, result["message"])
        self.assertEqual(self.count("user_documents"), 0)
        self.assertEqual(self.count("docs_sync_runs"), 2)

    def test_s2_a_subdirectory_swapped_for_a_symlink_after_the_listing_is_refused_and_nothing_outside_is_read(self) -> None:
        self.write("guides/a.md", markdown("A", "inside-marker-text"))
        self.assertEqual(self.sync()["loaded"], 1)
        (self.outside / "stolen.md").write_text(markdown("Stolen", "outside-marker-text"), encoding="utf-8")

        def swap(stage: str, directory: object) -> None:
            if stage == "listed":
                os.rename(self.folder / "guides", self.folder / "guides.moved")
                (self.folder / "guides").symlink_to(self.outside, target_is_directory=True)

        with mock.patch.object(docs_sync, "_checkpoint", swap):
            result = self.sync()
        self.assertEqual((result["loaded"], result["withdrawn"]), (0, 0))
        self.assertEqual(len(self.messages(result, "refused")), 2)
        self.assertIn("changed while it was being read", self.messages(result, "refused")[0])
        self.assertIn("was not withdrawn", self.messages(result, "refused")[1])
        self.assertNotIn("outside-marker-text", self.whole_database_text())
        self.assertEqual(self.current_text("local-guides-a"), markdown("A", "inside-marker-text"))
        self.assertEqual(len(self.versions("local-guides-a")), 1)

    def test_a_file_swapped_for_a_symlink_before_it_is_opened_is_refused(self) -> None:
        self.write("a.md", markdown("A"))
        (self.outside / "stolen.md").write_text(markdown("Stolen", "outside-marker-text"), encoding="utf-8")

        def swap(stage: str, directory: object) -> None:
            if stage == "counted":
                (self.folder / "a.md").unlink()
                (self.folder / "a.md").symlink_to(self.outside / "stolen.md")

        with mock.patch.object(docs_sync, "_checkpoint", swap):
            result = self.sync()
        self.assertEqual((result["loaded"], result["refused"]), (0, 1))
        self.assertEqual(self.count("user_documents"), 0)
        self.assertNotIn("outside-marker-text", self.whole_database_text())

    def test_more_than_200_files_refuses_the_whole_sync_and_writes_only_the_run_row(self) -> None:
        for number in range(201):
            self.write(f"d{number:03}.md", markdown(f"D{number}"))
        result = self.sync(shipped=shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in"))))
        self.assertEqual(result["status"], "refused")
        self.assertIn("201 Markdown files", result["message"])
        self.assertEqual((self.count("user_documents"), self.count("user_document_versions"), self.count("docs_sync_runs")), (0, 0, 1))

    def test_exactly_200_files_load(self) -> None:
        for number in range(200):
            self.write(f"d{number:03}.md", markdown(f"D{number}"))
        result = self.sync()
        self.assertEqual((result["status"], result["loaded"]), ("done", 200))

    def test_a_file_over_512_kb_is_refused_without_a_version_row(self) -> None:
        self.write("small.md", markdown("Small"))
        self.write("huge.md", markdown("Huge", "x" * (user_docs.MAX_BYTES + 1)))
        self.assertEqual(self.sync()["loaded"], 1)
        self.write("small.md", markdown("Small", "now changed"))
        self.write("huge.md", markdown("Huge", "y" * (user_docs.MAX_BYTES + 1)))
        result = self.sync()
        self.assertEqual((result["loaded"], result["refused"]), (1, 1))
        self.assertEqual(self.count("user_documents"), 1)
        self.assertEqual([item["rule"] for item in result["log"] if item["file"] == "docs/huge.md"][0], "size")

    def test_an_oversize_file_is_refused_from_its_size_before_any_of_its_body_is_read(self) -> None:
        self.write("huge.md", markdown("Huge", "x" * (user_docs.MAX_BYTES * 2)))
        reads: list[int] = []
        real = os.read

        def counting(fd: int, length: int) -> bytes:
            reads.append(length)
            return real(fd, length)

        with mock.patch.object(docs_sync.os, "read", counting):
            self.sync()
        self.assertEqual(reads, [])


class IdsAndPathsTests(Base):
    def test_a_local_file_gets_a_local_id_and_a_docs_path(self) -> None:
        self.write("Guides/My Notes_v2.md", markdown())
        self.sync()
        row = self.rows("SELECT document_id,path,origin,author FROM user_documents")[0]
        self.assertEqual((row["document_id"], row["path"], row["origin"], row["author"]), ("local-guides-my-notes-v2", "docs/Guides/My Notes_v2.md", "synced", "alice"))
        self.assertTrue(user_docs.is_document_id(row["document_id"]))

    def test_a_shipped_path_is_that_shipped_document_for_an_administrator(self) -> None:
        shipped = shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in")))
        self.write("guides/sign-in.md", markdown("Sign in", "Changed by an administrator."))
        result = self.sync(actor="root", is_admin=True, shipped=shipped)
        self.assertEqual(result["loaded"], 1)
        self.assertEqual(self.count("user_documents"), 1)
        self.assertEqual(self.rows("SELECT document_id,origin,author FROM user_documents")[0]["document_id"], "sign-in")
        self.assertEqual([v["via"] for v in self.versions("sign-in")], ["shipped", "sync"])

    def test_a_name_that_is_not_a_valid_id_is_refused_alone(self) -> None:
        self.write("a" * 100 + ".md", markdown())
        self.write("fine.md", markdown())
        result = self.sync()
        self.assertEqual((result["loaded"], result["refused"]), (1, 1))
        self.assertIn("cannot become a document name", self.messages(result, "refused")[0])

    def test_a_second_file_mapping_to_a_taken_id_is_refused_alone(self) -> None:
        self.write("a b.md", markdown("First"))
        self.write("a-b.md", markdown("Second"))
        self.write("other.md", markdown("Other"))
        result = self.sync()
        self.assertEqual((result["loaded"], result["refused"]), (2, 1))
        self.assertIn("already uses", self.messages(result, "refused")[0])
        self.assertEqual({r["path"] for r in self.rows("SELECT path FROM user_documents")}, {"docs/a b.md", "docs/other.md"})

    def test_an_id_already_held_by_a_document_at_another_path_is_refused(self) -> None:
        self.write("a b.md", markdown())
        self.sync()
        (self.folder / "a b.md").unlink()
        self.write("a-b.md", markdown("Other"))
        result = self.sync()
        self.assertEqual((result["loaded"], result["refused"], result["withdrawn"]), (0, 1, 1))
        self.assertIn("already used by a different document", self.messages(result, "refused")[0])

    def test_a_shipped_document_whose_path_a_local_document_holds_is_not_added(self) -> None:
        self.write("guides/sign-in.md", markdown("Mine"))
        self.sync()
        self.assertEqual(self.rows("SELECT document_id FROM user_documents")[0]["document_id"], "local-guides-sign-in")
        result = self.sync(shipped=shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in"))))
        self.assertEqual(self.count("user_documents"), 1)
        self.assertIn("already used by the document local-guides-sign-in", self.messages(result, "shipped")[0])


class TransactionTests(Base):
    def test_every_write_is_one_transaction_and_a_failure_leaves_nothing(self) -> None:
        self.write("a.md", markdown("A"))
        self.write("b.md", markdown("B"))
        with mock.patch.object(docs_sync, "_write_run", side_effect=sqlite3.OperationalError("disk I/O error")), self.assertRaises(sqlite3.OperationalError):
            self.sync(shipped=shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in"))))
        self.assertEqual((self.count("user_documents"), self.count("user_document_versions"), self.count("docs_sync_runs")), (0, 0, 0))

    def test_every_file_is_read_before_the_first_write(self) -> None:
        self.write("a.md", markdown("A"))
        self.write("b.md", markdown("B"))
        seen: list[int] = []

        def checkpoint(stage: str, directory: object) -> None:
            if stage == "counted":
                seen.append(self.count("user_documents"))

        with mock.patch.object(docs_sync, "_checkpoint", checkpoint):
            self.sync()
        self.assertEqual(seen, [0])

    def test_the_arguments_are_checked(self) -> None:
        for bad in ("", "shipped", "mounted", "x" * 201):
            with self.assertRaises(ValueError):
                self.sync(actor=bad)
        with self.assertRaises(ValueError):
            self.sync(via="upload")


class LintAndRefusalTests(Base):
    def test_a_file_with_findings_is_refused_the_last_good_version_stays_and_the_rest_load(self) -> None:
        self.write("a.md", markdown("A", "good text"))
        self.write("b.md", markdown("B"))
        self.sync()
        self.write("a.md", markdown("A", "<script>alert(1)</script>"))
        self.write("b.md", markdown("B", "changed"))
        result = self.sync()
        self.assertEqual((result["loaded"], result["refused"]), (1, 1))
        self.assertEqual(self.current_text("local-a"), markdown("A", "good text"))
        self.assertEqual(self.current_text("local-b"), markdown("B", "changed"))
        rule = [i for i in result["log"] if i["file"] == "docs/a.md" and i["rule"] == "html"]
        self.assertEqual(len(rule), 2)

    def test_a_refused_file_for_an_existing_document_is_a_pruned_unaccepted_row(self) -> None:
        self.write("a.md", markdown("A"))
        self.sync()
        text = markdown("A", "<script>alert(1)</script>")
        self.write("a.md", text)
        self.sync()
        first, second = self.versions("local-a")
        self.assertEqual((second["version"], second["kind"], second["accepted"], second["body"], second["via"]), (2, "content", 0, None, "sync"))
        self.assertIsNotNone(second["body_pruned_at"])
        self.assertEqual((second["digest"], second["size"]), (hashlib.sha256(text.encode()).hexdigest(), len(text.encode())))
        self.assertEqual({f["rule"] for f in json.loads(second["findings_json"])}, {"html"})
        self.assertIsNotNone(first["body"])
        self.assertNotIn("<script>", self.whole_database_text())

    def test_a_refused_file_with_no_document_yet_writes_no_document_row(self) -> None:
        self.write("a.md", markdown("A", "<script>alert(1)</script>"))
        result = self.sync()
        self.assertEqual((result["loaded"], result["refused"]), (0, 1))
        self.assertEqual((self.count("user_documents"), self.count("user_document_versions")), (0, 0))
        self.assertNotIn("<script>", self.whole_database_text())

    def test_a_file_with_a_secret_is_stored_pruned_with_no_body_and_the_secret_is_nowhere(self) -> None:
        self.write("a.md", markdown("A"))
        self.sync()
        self.write("a.md", markdown("A", SECRET))
        result = self.sync()
        self.assertEqual(result["refused"], 1)
        version = self.versions("local-a")[1]
        self.assertEqual((version["accepted"], version["body"]), (0, None))
        self.assertEqual({f["rule"] for f in json.loads(version["findings_json"])}, {"secret"})
        self.assertNotIn("huntertwo", self.whole_database_text())
        self.assertNotIn("huntertwo", json.dumps(result))

    def test_hostile_markdown_in_code_is_stored_as_text_and_outside_code_is_refused(self) -> None:
        code = "```\n<script>alert(1)</script>\n<img src=x onerror=alert(1)>\njavascript:alert(1)\n```\n\nInline `<script>` too."
        self.write("code.md", markdown("Code", code))
        self.write("loose-script.md", markdown("Loose", "<script>alert(1)</script>"))
        self.write("loose-image.md", markdown("Image", '<img src=x onerror="alert(1)">'))
        self.write("loose-link.md", markdown("Link", "[click](javascript:alert(1))"))
        result = self.sync()
        self.assertEqual((result["loaded"], result["refused"]), (1, 3))
        self.assertEqual(self.current_text("local-code"), markdown("Code", code))
        self.assertEqual(self.count("user_documents"), 1)
        self.assertEqual({i["rule"] for i in result["log"] if i["rule"] in {"html", "link-scheme"}}, {"html", "link-scheme"})


class AuthorshipTests(Base):
    def test_a_new_documents_author_is_the_actor_and_the_disk_owner_is_recorded(self) -> None:
        self.write("a.md", markdown())
        self.sync(actor="alice")
        document = self.rows("SELECT * FROM user_documents")[0]
        version = self.versions("local-a")[0]
        self.assertEqual((document["author"], document["origin"]), ("alice", "synced"))
        self.assertEqual((version["actor"], version["disk_uid"], version["via"], version["accepted"]), ("alice", os.getuid(), "sync", 1))

    def test_a_member_cannot_change_anothers_document_and_the_rest_of_the_sync_goes_ahead(self) -> None:
        self.write("a.md", markdown("A"))
        self.sync(actor="alice")
        self.write("a.md", markdown("A", "bob's edit"))
        self.write("b.md", markdown("B"))
        result = self.sync(actor="bob")
        self.assertEqual((result["loaded"], result["refused"]), (1, 1))
        self.assertEqual(self.messages(result, "refused"), ["local-a was created by alice; only its author or an administrator can update it"])
        self.assertEqual(len(self.versions("local-a")), 1)
        self.assertEqual(self.rows("SELECT author FROM user_documents WHERE document_id='local-b'")[0]["author"], "bob")

    def test_the_author_comes_from_the_stored_row_never_from_the_file(self) -> None:
        self.write("a.md", markdown("A"))
        self.sync(actor="alice")
        self.write("a.md", markdown("A", "Author: alice\nCreated by alice."))
        result = self.sync(actor="bob")
        self.assertEqual(result["refused"], 1)
        self.assertEqual(len(self.versions("local-a")), 1)

    def test_an_administrator_may_change_anothers_document_and_the_author_stays(self) -> None:
        self.write("a.md", markdown("A"))
        self.sync(actor="alice")
        self.write("a.md", markdown("A", "admin edit"))
        result = self.sync(actor="root", is_admin=True)
        self.assertEqual(result["loaded"], 1)
        self.assertEqual(self.rows("SELECT author FROM user_documents")[0]["author"], "alice")
        self.assertEqual([(v["actor"], v["version"]) for v in self.versions("local-a")], [("alice", 1), ("root", 2)])

    def test_a_members_file_at_a_shipped_path_is_refused_alone(self) -> None:
        shipped = shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in", "shipped words")))
        self.write("guides/sign-in.md", markdown("Sign in", "member words"))
        self.write("mine.md", markdown("Mine"))
        result = self.sync(actor="alice", shipped=shipped)
        self.assertEqual((result["loaded"], result["refused"]), (1, 1))
        self.assertEqual(self.messages(result, "refused"), ["sign-in was created by shipped; only its author or an administrator can update it"])
        self.assertEqual(self.current_text("sign-in"), markdown("Sign in", "shipped words"))
        self.assertEqual([v["via"] for v in self.versions("sign-in")], ["shipped"])

    def test_an_administrators_file_at_a_shipped_path_is_a_new_version(self) -> None:
        shipped = shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in", "shipped words")))
        self.write("guides/sign-in.md", markdown("Sign in", "admin words"))
        self.assertEqual(self.sync(actor="root", is_admin=True, shipped=shipped)["loaded"], 1)
        self.assertEqual(self.current_text("sign-in"), markdown("Sign in", "admin words"))
        self.assertEqual(self.rows("SELECT author FROM user_documents")[0]["author"], "shipped")


class UnchangedTests(Base):
    def test_an_unchanged_file_writes_no_row_and_is_counted(self) -> None:
        self.write("a.md", markdown())
        self.sync()
        before = self.count("user_document_versions")
        result = self.sync()
        self.assertEqual((result["loaded"], result["unchanged"]), (0, 1))
        self.assertEqual(self.count("user_document_versions"), before)

    def test_a_refused_file_unchanged_since_its_refusal_writes_no_second_row(self) -> None:
        self.write("a.md", markdown())
        self.sync()
        self.write("a.md", markdown("A", "<b>x</b>"))
        self.sync()
        result = self.sync()
        self.assertEqual((result["unchanged"], result["refused"]), (1, 0))
        self.assertEqual(len(self.versions("local-a")), 2)

    def test_a_file_changed_back_to_the_earlier_text_is_a_new_version(self) -> None:
        self.write("a.md", markdown("A", "one"))
        self.sync()
        self.write("a.md", markdown("A", "two"))
        self.sync()
        self.write("a.md", markdown("A", "one"))
        self.assertEqual(self.sync()["loaded"], 1)
        self.assertEqual([v["version"] for v in self.versions("local-a")], [1, 2, 3])


class WithdrawalTests(Base):
    def test_add_sync_remove_sync_recreate(self) -> None:
        path = self.write("a.md", markdown("A", "first"))
        self.assertEqual(self.sync()["loaded"], 1)
        path.unlink()
        result = self.sync()
        self.assertEqual((result["withdrawn"], result["loaded"]), (1, 0))
        withdrawn = self.versions("local-a")[1]
        self.assertEqual((withdrawn["kind"], withdrawn["version"], withdrawn["accepted"], withdrawn["body"], withdrawn["digest"], withdrawn["actor"], withdrawn["via"]),
                         ("withdrawn", 2, 1, None, None, "alice", "sync"))
        self.assertEqual(self.sync()["withdrawn"], 0)
        self.write("a.md", markdown("A", "first"))
        self.assertEqual(self.sync()["loaded"], 1)
        kinds = [(v["version"], v["kind"], v["accepted"]) for v in self.versions("local-a")]
        self.assertEqual(kinds, [(1, "content", 1), (2, "withdrawn", 1), (3, "content", 1)])
        self.assertEqual(self.current_text("local-a"), markdown("A", "first"))

    def test_a_members_removal_of_anothers_document_is_refused_and_an_administrators_is_not(self) -> None:
        path = self.write("a.md", markdown("A"))
        self.sync(actor="alice")
        path.unlink()
        result = self.sync(actor="bob")
        self.assertEqual((result["withdrawn"], result["refused"]), (0, 1))
        self.assertEqual(self.messages(result, "refused"), ["local-a was created by alice; only its author or an administrator can update it"])
        self.assertEqual(len(self.versions("local-a")), 1)
        self.assertEqual(self.sync(actor="root", is_admin=True)["withdrawn"], 1)

    def test_uploaded_and_shipped_documents_are_never_withdrawn_by_sync(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO user_documents VALUES('local-up','docs/up.md','uploaded','alice',?)", (T0,))
            connection.execute("INSERT INTO user_document_versions(document_id,version,kind,digest,size,body,actor,via,lint_version,findings_json,accepted,created_at) "
                               "VALUES('local-up',1,'content',?,2,'hi','alice','upload',2,'[]',1,?)", ("ab" * 32, T0))
        shipped = shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in")))
        result = self.sync(actor="root", is_admin=True, shipped=shipped)
        self.assertEqual(result["withdrawn"], 0)
        self.assertEqual([v["kind"] for v in self.versions("local-up")], ["content"])
        self.assertEqual([v["kind"] for v in self.versions("sign-in")], ["content"])

    def test_a_folder_that_could_not_be_read_safely_withdraws_nothing(self) -> None:
        self.write("guides/a.md", markdown("A"))
        self.sync()

        def swap(stage: str, directory: object) -> None:
            if stage == "listed":
                os.rename(self.folder / "guides", self.folder / "guides.moved")
                (self.folder / "guides").symlink_to(self.outside, target_is_directory=True)

        with mock.patch.object(docs_sync, "_checkpoint", swap):
            result = self.sync()
        self.assertEqual(result["withdrawn"], 0)
        self.assertEqual([v["kind"] for v in self.versions("local-guides-a")], ["content"])

    def test_a_file_replaced_by_a_link_or_refused_is_not_withdrawn(self) -> None:
        path = self.write("a.md", markdown("A"))
        self.write("b.md", markdown("B"))
        self.sync()
        path.unlink()
        path.symlink_to(self.outside / "nothing.md")
        self.write("b.md", markdown("B", "<b>x</b>"))
        result = self.sync()
        self.assertEqual(result["withdrawn"], 0)

    def test_withdrawing_after_many_versions_keeps_the_last_text_readable(self) -> None:
        path = self.write("a.md", markdown("A", "v0"))
        for number in range(1, docs_sync.MAX_KEPT_TEXTS + 3):
            self.write("a.md", markdown("A", f"v{number}"))
            self.sync()
        path.unlink()
        self.assertEqual(self.sync()["withdrawn"], 1)
        last = self.versions("local-a")[-2]
        self.assertEqual((last["kind"], last["body"]), ("content", markdown("A", f"v{docs_sync.MAX_KEPT_TEXTS + 2}")))


class ShippedSupersedeTests(Base):
    def test_each_shipped_document_gets_a_row_and_a_shipped_version(self) -> None:
        shipped = shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in")), ("ref-bad", "docs/bad.md", markdown("Bad", "<b>x</b>")))
        result = self.sync(shipped=shipped)
        self.assertEqual((result["loaded"], result["refused"]), (0, 0))
        rows = self.rows("SELECT document_id,origin,author FROM user_documents ORDER BY document_id")
        self.assertEqual([(r["document_id"], r["origin"], r["author"]) for r in rows], [("ref-bad", "shipped", "shipped"), ("sign-in", "shipped", "shipped")])
        good, bad = self.versions("sign-in")[0], self.versions("ref-bad")[0]
        self.assertEqual((good["via"], good["actor"], good["accepted"], good["body"], good["disk_uid"], good["run_id"]), ("shipped", "shipped", 1, markdown("Sign in"), None, None))
        self.assertEqual((bad["accepted"], bad["body"]), (0, None))
        self.assertEqual(self.sync(shipped=shipped)["unchanged"], 0)
        self.assertEqual(len(self.versions("sign-in")), 1)

    def test_s5_shipped_v1_then_an_administrators_version_then_shipped_v2(self) -> None:
        path = "docs/guides/sign-in.md"
        v1, v2 = markdown("Sign in", "shipped one"), markdown("Sign in", "shipped two")
        self.sync(shipped=shipped_set(("sign-in", path, v1)))
        self.write("guides/sign-in.md", markdown("Sign in", "admin version"))
        self.sync(actor="root", is_admin=True, shipped=shipped_set(("sign-in", path, v1)))
        self.assertEqual(self.current_text("sign-in"), markdown("Sign in", "admin version"))
        result = self.sync(actor="root", is_admin=True, shipped=shipped_set(("sign-in", path, v2)))
        self.assertEqual(self.current_text("sign-in"), v2)
        self.assertEqual([(v["version"], v["via"], v["accepted"]) for v in self.versions("sign-in")], [(1, "shipped", 1), (2, "sync", 1), (3, "shipped", 1)])
        self.assertEqual(self.versions("sign-in")[1]["body"], markdown("Sign in", "admin version"))
        self.assertEqual(self.rows("SELECT author FROM user_documents")[0]["author"], "shipped")
        self.assertIn("was superseded by the shipped version", self.messages(result, "superseded")[0])
        self.assertEqual(result["unchanged"], 1)
        self.assertEqual(result["loaded"], 0)
        again = self.sync(actor="root", is_admin=True, shipped=shipped_set(("sign-in", path, v2)))
        self.assertEqual((again["loaded"], again["unchanged"]), (0, 1))
        self.assertEqual(self.current_text("sign-in"), v2)
        self.assertEqual(len(self.versions("sign-in")), 3)

    def test_the_administrators_version_stays_current_until_a_new_shipped_digest(self) -> None:
        path = "docs/guides/sign-in.md"
        v1 = markdown("Sign in", "shipped one")
        self.sync(shipped=shipped_set(("sign-in", path, v1)))
        self.write("guides/sign-in.md", markdown("Sign in", "admin version"))
        self.sync(actor="root", is_admin=True, shipped=shipped_set(("sign-in", path, v1)))
        result = self.sync(actor="root", is_admin=True, shipped=shipped_set(("sign-in", path, v1)))
        self.assertEqual(self.current_text("sign-in"), markdown("Sign in", "admin version"))
        self.assertEqual(self.messages(result, "superseded"), [])

    def test_a_shipped_text_that_does_not_match_its_digest_is_skipped(self) -> None:
        shipped = shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in")))
        shipped["texts"]["docs/guides/sign-in.md"] = markdown("Sign in", "tampered").encode()
        result = self.sync(shipped=shipped)
        self.assertEqual(self.count("user_documents"), 0)
        self.assertIn("does not match its recorded digest", self.messages(result, "shipped")[0])

    def test_the_default_shipped_set_is_the_package_copy(self) -> None:
        result = docs_sync.sync(self.db, self.folder, actor="alice", is_admin=False, free_space=BIG)
        index = json.loads((Path(user_docs.__file__).parent / user_docs.SHIPPED_DIR / "index.json").read_text(encoding="utf-8"))["documents"]
        self.assertEqual(result["status"], "done")
        self.assertEqual(self.count("user_documents"), len(index))
        accepted = {r["document_id"] for r in self.rows("SELECT document_id FROM user_document_versions WHERE accepted=1 AND via='shipped' AND body IS NOT NULL")}
        self.assertEqual(accepted, {entry["id"] for entry in index if entry["findings"] == 0})
        self.assertEqual(self.count("user_document_versions"), len(index))


class BoundsTests(Base):
    def test_only_20_versions_keep_their_text_and_the_current_one_is_readable(self) -> None:
        for number in range(25):
            self.write("a.md", markdown("A", f"edit {number}"))
            self.sync()
        versions = self.versions("local-a")
        self.assertEqual(len(versions), 25)
        kept = [v["version"] for v in versions if v["body"] is not None]
        self.assertEqual(kept, list(range(6, 26)))
        pruned = versions[0]
        self.assertEqual((pruned["body"], pruned["digest"], pruned["accepted"]), (None, hashlib.sha256(markdown("A", "edit 0").encode()).hexdigest(), 1))
        self.assertIsNotNone(pruned["body_pruned_at"])
        self.assertEqual(self.current_text("local-a"), markdown("A", "edit 24"))

    def seed_documents(self, author: str, number: int) -> None:
        with self.db.transaction() as connection:
            for index in range(number):
                connection.execute("INSERT INTO user_documents VALUES(?,?,?,?,?)", (f"seed-{index}", f"docs/seed-{index}.md", "uploaded", author, T0))
                connection.execute("INSERT INTO user_document_versions(document_id,version,kind,digest,size,body,actor,via,lint_version,findings_json,accepted,created_at) "
                                   "VALUES(?,1,'content',?,2,'hi',?,'upload',2,'[]',1,?)", (f"seed-{index}", "ab" * 32, author, T0))

    def test_a_new_document_is_refused_when_its_author_already_has_200_live_ones(self) -> None:
        self.seed_documents("alice", 200)
        self.write("new.md", markdown("New"))
        result = self.sync(actor="alice")
        self.assertEqual((result["loaded"], result["refused"]), (0, 1))
        self.assertIn("already has 200 documents", self.messages(result, "refused")[0])
        self.assertEqual(self.count("user_documents"), 200)
        self.assertEqual(self.current_text("seed-0"), "hi")
        other = self.sync(actor="bob")
        self.assertEqual(other["loaded"], 1)

    def test_withdrawn_documents_do_not_count_toward_the_200(self) -> None:
        self.seed_documents("alice", 200)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO user_document_versions(document_id,version,kind,actor,via,lint_version,findings_json,accepted,created_at) "
                               "VALUES('seed-0',2,'withdrawn','alice','remove',2,'[]',1,?)", (T0,))
        self.write("new.md", markdown("New"))
        self.assertEqual(self.sync(actor="alice")["loaded"], 1)

    def test_bringing_back_a_withdrawn_document_counts_toward_the_200_too(self) -> None:
        self.write("a.md", markdown("A"))
        self.sync()
        (self.folder / "a.md").unlink()
        self.sync()
        self.seed_documents("alice", 200)
        self.write("a.md", markdown("A", "back"))
        result = self.sync()
        self.assertEqual((result["loaded"], result["refused"]), (0, 1))
        self.assertEqual(self.versions("local-a")[-1]["kind"], "withdrawn")

    def test_only_1000_runs_are_kept_oldest_first_and_the_versions_stay(self) -> None:
        self.write("a.md", markdown())
        with self.db.transaction() as connection:
            for index in range(1000):
                connection.execute("INSERT INTO docs_sync_runs VALUES(?,NULL,'x','sync',?,?,0,0,0,0,'[]')", (f"old-{index:04}", f"2026-01-01T00:{index // 60:02}:{index % 60:02}+00:00", f"2026-01-01T00:{index // 60:02}:{index % 60:02}+00:00"))
        result = self.sync(now=T0)
        self.assertEqual(self.count("docs_sync_runs"), 1000)
        runs = {r["run_id"] for r in self.rows("SELECT run_id FROM docs_sync_runs")}
        self.assertIn(result["run_id"], runs)
        self.assertNotIn("old-0000", runs)
        self.assertIn("old-0999", runs)
        self.assertEqual(self.current_text("local-a"), markdown())

    def test_a_sync_is_refused_below_5_percent_or_512_mb_free_and_nothing_but_the_run_row_is_written(self) -> None:
        self.write("a.md", markdown())
        self.assertEqual(self.sync()["loaded"], 1)
        self.write("a.md", markdown("A", "changed"))
        for free in ((4 * 10**9, 10**11), (600 * 1024 * 1024, 10**13), (511 * 1024 * 1024, 10**9)):
            result = self.sync(free_space=free, shipped=shipped_set(("sign-in", "docs/guides/sign-in.md", markdown("Sign in"))))
            self.assertEqual(result["status"], "refused")
            self.assertIn("5% and 512 MB", result["message"])
        self.assertEqual((self.count("user_documents"), self.count("user_document_versions"), self.count("docs_sync_runs")), (1, 1, 4))
        self.assertEqual(self.current_text("local-a"), markdown())

    def test_exactly_enough_free_space_is_allowed_and_a_function_works_too(self) -> None:
        self.write("a.md", markdown())
        result = self.sync(free_space=lambda: (docs_sync.MIN_FREE_BYTES, docs_sync.MIN_FREE_BYTES * 20))
        self.assertEqual((result["status"], result["loaded"]), ("done", 1))

    def test_the_default_free_space_is_the_state_file_system(self) -> None:
        self.write("a.md", markdown())
        small = mock.Mock(f_bavail=10, f_frsize=4096, f_blocks=1000)
        large = mock.Mock(f_bavail=10**9, f_frsize=4096, f_blocks=2 * 10**9)
        with mock.patch.object(docs_sync.os, "statvfs", return_value=small) as statvfs:
            refused = docs_sync.sync(self.db, self.folder, actor="alice", is_admin=False, shipped=EMPTY_SHIPPED)
        self.assertEqual(refused["status"], "refused")
        self.assertEqual(statvfs.call_args.args[0], self.db.path)
        with mock.patch.object(docs_sync.os, "statvfs", return_value=large):
            done = docs_sync.sync(self.db, self.folder, actor="alice", is_admin=False, shipped=EMPTY_SHIPPED)
        self.assertEqual((done["status"], done["loaded"]), ("done", 1))


class RunRowTests(Base):
    def test_a_run_row_is_written_with_the_counts_and_a_valid_log(self) -> None:
        self.write("a.md", markdown("A"))
        self.write("b.md", markdown("B", "<b>x</b>"))
        result = self.sync(actor="alice", intent_id="intent-1", now=T0)
        row = self.rows("SELECT * FROM docs_sync_runs")[0]
        self.assertEqual((row["run_id"], row["intent_id"], row["actor"], row["via"], row["started_at"], row["finished_at"]), (result["run_id"], "intent-1", "alice", "sync", T0, T0))
        self.assertEqual((row["loaded"], row["refused"], row["withdrawn"], row["unchanged"]), (1, 1, 0, 0))
        log = json.loads(row["log_json"])
        self.assertEqual(log, result["log"])
        self.assertTrue(all(set(item) == {"file", "line", "rule", "message"} for item in log))
        self.assertEqual([i["rule"] for i in log if i["file"] == "docs/a.md"], ["loaded"])

    def test_a_refused_sync_also_writes_a_run_row(self) -> None:
        result = self.sync(free_space=(1, 100))
        row = self.rows("SELECT * FROM docs_sync_runs")[0]
        self.assertEqual((result["status"], row["run_id"], (row["loaded"], row["refused"], row["withdrawn"], row["unchanged"])), ("refused", result["run_id"], (0, 0, 0, 0)))
        self.assertEqual(json.loads(row["log_json"])[-1]["rule"], "refused")

    def test_the_log_is_capped_under_one_mebibyte(self) -> None:
        noisy = markdown("Noisy", "\n\n".join("<b>raw</b>" for _ in range(300)))
        for number in range(200):
            self.write(f"n{number:03}.md", noisy)
        result = self.sync()
        stored = self.rows("SELECT log_json FROM docs_sync_runs")[0]["log_json"]
        self.assertLess(len(stored.encode()), 1024 * 1024)
        self.assertEqual(result["log"][-1]["rule"], "log-truncated")
        self.assertEqual(result["refused"], 200)

    def test_the_log_carries_no_file_text(self) -> None:
        self.write("a.md", markdown("A", SECRET))
        result = self.sync()
        self.assertNotIn("huntertwo", json.dumps(result["log"]))
        self.assertEqual(result["refused"], 1)

    def test_a_file_name_with_a_control_character_is_ignored_and_the_log_stays_printable(self) -> None:
        self.write("bad\x07name.md", markdown("A"))
        result = self.sync()
        self.assertEqual((result["loaded"], self.count("user_documents")), (0, 0))
        self.assertEqual(len(self.messages(result, "ignored")), 1)
        self.assertTrue(all(item["file"].isprintable() for item in result["log"]))


if __name__ == "__main__":
    unittest.main()
