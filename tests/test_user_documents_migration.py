"""FC-40.1c1: the user documents, their versions and the sync runs (schema 85).

* A fresh install and an upgrade from schema 84 end with the same objects, and the verifier accepts them.
* The verifier refuses a changed column, a missing or weakened trigger, a missing index and a table with a check taken out.
* Every CHECK refuses its bad value.
* A document is never updated or deleted; a version is never deleted and its only update takes a content body away, once, with every other column unchanged;
  a sync run is never updated but may be deleted.  The unique version number and the unique path hold.
Nothing here uses a table yet: the sync (40.1c2), the command (c3) and the page (c4) come later.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import SCHEMA85_NEW_KEYS, SCHEMA85_TABLES, drop_schema85_objects

SCRIPT = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations" / "085_user_documents.sql"
T0, T1, T2 = "2026-11-06T10:00:00+00:00", "2026-11-06T11:00:00+00:00", "2026-11-07T10:00:00+00:00"
DIGEST = "ab" * 32
DOC = "guides/first.md"
NAMES = {name for (_kind, name) in SCHEMA85_NEW_KEYS}
LIMIT = 524288
MIB = 1048576


def objects(connection: sqlite3.Connection) -> dict:
    marks = ",".join("?" * len(NAMES))
    return {(row[0], row[1]): row[2] for row in connection.execute(f"SELECT type,name,sql FROM sqlite_master WHERE name IN ({marks}) ORDER BY type,name", sorted(NAMES))}


class UserDocumentsMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "c.db"
        Database(self.path).migrate()
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)
        self.connection.execute("PRAGMA foreign_keys=ON")

    def insert(self, table: str, row: dict) -> None:
        self.connection.execute(f"INSERT INTO {table}({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))

    def document(self, document_id: str = DOC, **over) -> None:
        self.insert("user_documents", {"document_id": document_id, "path": document_id, "origin": "synced", "author": "alice", "created_at": T0} | over)

    def content(self, document_id: str = DOC, version: int = 1, **over) -> int:
        row = {"document_id": document_id, "version": version, "kind": "content", "digest": DIGEST, "size": 5, "body": "hello", "body_pruned_at": None, "disk_uid": 1000,
               "actor": "alice", "via": "sync", "lint_version": 1, "findings_json": "[]", "accepted": 1, "run_id": "run-1", "created_at": T0} | over
        self.insert("user_document_versions", row)
        return int(self.connection.execute("SELECT last_insert_rowid()").fetchone()[0])

    def withdrawn(self, document_id: str = DOC, version: int = 2, **over) -> int:
        row = {"document_id": document_id, "version": version, "kind": "withdrawn", "digest": None, "size": None, "body": None, "body_pruned_at": None, "disk_uid": None,
               "actor": "alice", "via": "remove", "lint_version": 1, "findings_json": "[]", "accepted": 1, "run_id": "run-2", "created_at": T1} | over
        self.insert("user_document_versions", row)
        return int(self.connection.execute("SELECT last_insert_rowid()").fetchone()[0])

    def sync_run(self, run_id: str = "run-1", **over) -> None:
        self.insert("docs_sync_runs", {"run_id": run_id, "intent_id": "intent-1", "actor": "alice", "via": "sync", "started_at": T0, "finished_at": T1, "loaded": 1, "refused": 0,
                                       "withdrawn": 0, "unchanged": 2, "log_json": "{}"} | over)

    def refused(self, statement: str, params: tuple = ()) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(statement, params)

    def row(self, version_id: int) -> tuple:
        return tuple(self.connection.execute("SELECT * FROM user_document_versions WHERE version_id=?", (version_id,)).fetchone())

    # registration, fresh install, upgrade, verifier

    def test_the_script_is_registered_and_a_fresh_install_passes_the_verifier(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[85])
        self.assertTrue(MIGRATION_STEPS[85].atomic)
        self.assertEqual(("_verify_user_documents_shape_85",), MIGRATION_STEPS[85].verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 85;"))
        self.assertEqual(99,self.connection.execute("PRAGMA user_version").fetchone()[0])
        self.assertEqual(SCHEMA85_NEW_KEYS, set(objects(self.connection)))
        self.assertEqual(set(SCHEMA85_TABLES), {name for (kind, name) in SCHEMA85_NEW_KEYS if kind == "table"})
        Database._verify_user_documents_shape(self.connection)
        self.assertEqual([], list(self.connection.execute("PRAGMA foreign_key_check")))

    def test_an_upgrade_from_schema_84_adds_the_same_objects(self) -> None:
        fresh = objects(self.connection)
        self.connection.close()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema85_objects(connection)
            connection.execute("PRAGMA user_version=84")
            connection.commit()
            self.assertEqual({}, objects(connection))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(fresh, objects(connection))
            Database._verify_user_documents_shape(connection)
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)

    def test_the_verifier_refuses_a_damaged_shape(self) -> None:
        self.connection.close()
        pristine = self.path.read_bytes()
        weak_prune = ("CREATE TRIGGER user_document_versions_prune_only BEFORE UPDATE ON user_document_versions WHEN NEW.version<>OLD.version "
                      "BEGIN SELECT RAISE(ABORT,'immutable ledger row: a version only loses its body, once'); END")
        for label, statements in (
                ("the prune trigger missing", ["DROP TRIGGER user_document_versions_prune_only"]),
                ("a weaker prune trigger", ["DROP TRIGGER user_document_versions_prune_only", weak_prune]),
                ("the version delete refusal missing", ["DROP TRIGGER user_document_versions_no_delete"]),
                ("the document update refusal missing", ["DROP TRIGGER user_documents_no_update"]),
                ("the document delete refusal missing", ["DROP TRIGGER user_documents_no_delete"]),
                ("the run update refusal missing", ["DROP TRIGGER docs_sync_runs_no_update"]),
                ("a changed column", ["ALTER TABLE user_documents ADD COLUMN extra TEXT"]),
                ("the author index missing", ["DROP INDEX user_documents_author_idx"]),
                ("the started index on another column", ["DROP INDEX docs_sync_runs_started_idx", "CREATE INDEX docs_sync_runs_started_idx ON docs_sync_runs(finished_at)"]),
                ("a table missing", ["DROP TABLE docs_sync_runs"]),
                ("a check taken out", ["DROP TABLE docs_sync_runs",
                                       "CREATE TABLE docs_sync_runs(run_id TEXT PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 128), intent_id TEXT CHECK(intent_id IS NULL OR length(intent_id) BETWEEN 1 AND 128), "
                                       "actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200), via TEXT NOT NULL CHECK(via IN ('sync','upload','remove')), "
                                       "started_at TEXT NOT NULL CHECK(length(started_at) BETWEEN 10 AND 40), finished_at TEXT NOT NULL CHECK(length(finished_at) BETWEEN 10 AND 40), "
                                       "loaded INTEGER NOT NULL CHECK(loaded >= 0), refused INTEGER NOT NULL CHECK(refused >= 0), withdrawn INTEGER NOT NULL CHECK(withdrawn >= 0), "
                                       "unchanged INTEGER NOT NULL CHECK(unchanged >= 0), log_json TEXT NOT NULL CHECK(json_valid(log_json) AND length(CAST(log_json AS BLOB)) <= 1048576))"])):
            self.path.write_bytes(pristine)
            with self.subTest(label=label), closing(sqlite3.connect(self.path)) as connection:
                for statement in statements:
                    connection.execute(statement)
                with self.assertRaises(ConfigurationError):
                    Database._verify_user_documents_shape(connection)
        self.path.write_bytes(pristine)
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)

    # the checks

    def test_every_check_of_a_document_refuses_its_bad_value(self) -> None:
        for label, over in (
                ("an empty id", {"document_id": "", "path": "a"}), ("a long id", {"document_id": "d" * 201, "path": "a"}), ("an id with a space", {"document_id": "a b", "path": "a"}),
                ("an id with a colon", {"document_id": "a:b", "path": "a"}), ("an id with a backslash", {"document_id": "a\\b", "path": "a"}), ("an id with a non-ASCII letter", {"document_id": "café", "path": "a"}),
                ("an id with a newline", {"document_id": "a\nb", "path": "a"}), ("an empty path", {"path": ""}), ("a long path", {"path": "p" * 401}),
                ("an absolute path", {"path": "/etc/passwd"}), ("an unknown origin", {"origin": "pasted"}), ("an upper-case origin", {"origin": "SYNCED"}),
                ("an empty author", {"author": ""}), ("a long author", {"author": "a" * 201}), ("a short date", {"created_at": "2026-11-0"}), ("a long date", {"created_at": "2" * 41}),
                ("a missing path", {"path": None}), ("a missing author", {"author": None})):
            with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                self.document(**over)
        self.assertEqual(0, self.connection.execute("SELECT count(*) FROM user_documents").fetchone()[0])

    def test_a_document_takes_each_good_boundary_value(self) -> None:
        for number, over in enumerate((
                {"document_id": "A-Za-z0-9._/-", "path": "p1"}, {"document_id": "d" * 200, "path": "p2"}, {"document_id": "i3", "path": "p" * 400},
                {"document_id": "i4", "path": "p4", "origin": "shipped", "author": "shipped"}, {"document_id": "i5", "path": "p5", "origin": "uploaded"},
                {"document_id": "i6", "path": "p6", "origin": "mounted", "author": "mounted"}, {"document_id": "i7", "path": "p7", "author": "a" * 200},
                {"document_id": "i8", "path": "p8", "created_at": "2" * 40})):
            with self.subTest(number=number):
                self.document(**over)
        self.assertEqual(8, self.connection.execute("SELECT count(*) FROM user_documents").fetchone()[0])

    def test_every_check_of_a_version_refuses_its_bad_value(self) -> None:
        self.document()
        for label, over in (
                ("version zero", {"version": 0}), ("a negative version", {"version": -1}), ("no version", {"version": None}), ("an unknown kind", {"kind": "draft"}), ("a missing kind", {"kind": None}),
                ("a content row without a digest", {"digest": None}), ("a short digest", {"digest": "ab" * 31}), ("a long digest", {"digest": "ab" * 33}),
                ("a digest in upper case", {"digest": "AB" * 32}), ("a digest that is not hexadecimal", {"digest": "zz" * 32}), ("a content row without a size", {"size": None}),
                ("a negative size", {"size": -1}), ("a size over the limit", {"size": LIMIT + 1}), ("a body over the limit", {"size": 10, "body": "x" * (LIMIT + 1)}),
                ("a body over the limit in bytes", {"size": 10, "body": "é" * (LIMIT // 2 + 1)}),
                ("a content body missing without a prune time", {"body": None}), ("a content body present with a prune time", {"body_pruned_at": T1}),
                ("a content body missing with a short prune time", {"body": None, "body_pruned_at": "short"}),
                ("a negative disk owner", {"disk_uid": -1}), ("an upload with a disk owner", {"via": "upload", "disk_uid": 1000}), ("a shipped version with a disk owner", {"via": "shipped", "disk_uid": 0}),
                ("an unknown way", {"via": "paste"}), ("a missing way", {"via": None}), ("an empty actor", {"actor": ""}), ("a long actor", {"actor": "a" * 201}), ("no actor", {"actor": None}),
                ("a negative lint version", {"lint_version": -1}), ("no lint version", {"lint_version": None}), ("findings that are not JSON", {"findings_json": "{not json"}),
                ("empty findings", {"findings_json": ""}), ("findings over one MiB", {"findings_json": '"' + "x" * (MIB - 1) + '"'}), ("no findings", {"findings_json": None}),
                ("an accepted value of two", {"accepted": 2}), ("a negative accepted value", {"accepted": -1}), ("no accepted value", {"accepted": None}),
                ("an empty run id", {"run_id": ""}), ("a long run id", {"run_id": "r" * 129}), ("a short date", {"created_at": "2026-11-0"}), ("a long date", {"created_at": "2" * 41}),
                ("no date", {"created_at": None}), ("a document that does not exist", {"document_id": "missing.md"}), ("no document", {"document_id": None})):
            with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                self.content(**over)
        for label, over in (
                ("a withdrawn row with a digest", {"digest": DIGEST}), ("a withdrawn row with a size", {"size": 0}), ("a withdrawn row with a body", {"body": "text"}),
                ("a withdrawn row with an empty body", {"body": ""}), ("a withdrawn row with a prune time", {"body_pruned_at": T1}), ("a withdrawn row that is not accepted", {"accepted": 0}),
                ("a withdrawn upload with a disk owner", {"via": "upload", "disk_uid": 1})):
            with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                self.withdrawn(**over)
        self.assertEqual(0, self.connection.execute("SELECT count(*) FROM user_document_versions").fetchone()[0])

    def test_a_version_takes_each_good_boundary_value(self) -> None:
        self.document()
        self.content(version=1, size=0, body="")
        self.content(version=2, size=LIMIT, body="x" * LIMIT)
        self.content(version=3, size=LIMIT, body="é" * (LIMIT // 2))
        self.content(version=4, findings_json='"' + "x" * (MIB - 2) + '"')
        self.content(version=5, accepted=0, body="refused text", size=12, findings_json='[{"rule":"x"}]')
        self.content(version=6, via="upload", disk_uid=None, run_id=None)
        self.content(version=7, via="shipped", disk_uid=None, run_id=None, actor="shipped")
        self.content(version=8, body=None, body_pruned_at=T1)
        self.content(version=9, disk_uid=0, run_id="r" * 128, actor="a" * 200)
        self.withdrawn(version=10)
        self.withdrawn(version=11, via="sync", disk_uid=1000, run_id=None)
        self.assertEqual(11, self.connection.execute("SELECT count(*) FROM user_document_versions").fetchone()[0])

    def test_every_check_of_a_run_refuses_its_bad_value(self) -> None:
        for label, over in (
                ("an empty run id", {"run_id": ""}), ("a long run id", {"run_id": "r" * 129}), ("an empty intent", {"intent_id": ""}), ("a long intent", {"intent_id": "i" * 129}),
                ("an empty actor", {"actor": ""}), ("a long actor", {"actor": "a" * 201}), ("no actor", {"actor": None}), ("a way a run does not have", {"via": "shipped"}),
                ("an unknown way", {"via": "paste"}), ("a short start", {"started_at": "short"}), ("a long start", {"started_at": "2" * 41}), ("a short finish", {"finished_at": "short"}),
                ("a finish before the start", {"started_at": T1, "finished_at": T0}), ("no finish", {"finished_at": None}), ("a negative loaded count", {"loaded": -1}),
                ("a negative refused count", {"refused": -1}), ("a negative withdrawn count", {"withdrawn": -1}), ("a negative unchanged count", {"unchanged": -1}),
                ("no count", {"loaded": None}), ("a log that is not JSON", {"log_json": "{not json"}), ("an empty log", {"log_json": ""}),
                ("a log over one MiB", {"log_json": '"' + "x" * (MIB - 1) + '"'}), ("no log", {"log_json": None})):
            with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                self.sync_run(**over)
        self.assertEqual(0, self.connection.execute("SELECT count(*) FROM docs_sync_runs").fetchone()[0])

    def test_a_run_takes_each_good_boundary_value(self) -> None:
        self.sync_run("r1", intent_id=None)
        self.sync_run("r" * 128, intent_id="i" * 128, actor="a" * 200)
        self.sync_run("r3", via="upload", started_at=T1, finished_at=T1, loaded=0, refused=0, withdrawn=0, unchanged=0)
        self.sync_run("r4", via="remove", log_json='"' + "x" * (MIB - 2) + '"')
        self.sync_run("r5", loaded=10**9, started_at="2" * 40, finished_at="3" * 40)
        self.assertEqual(5, self.connection.execute("SELECT count(*) FROM docs_sync_runs").fetchone()[0])

    # what never changes

    def test_a_document_is_never_updated_or_deleted(self) -> None:
        self.document()
        for column, value in (("document_id", "other.md"), ("path", "other.md"), ("origin", "uploaded"), ("author", "bob"), ("created_at", T2)):
            with self.subTest(column=column):
                self.refused(f"UPDATE user_documents SET {column}=? WHERE document_id=?", (value, DOC))
        self.refused("UPDATE user_documents SET path=path")
        self.refused("DELETE FROM user_documents WHERE document_id=?", (DOC,))
        self.refused("DELETE FROM user_documents")
        self.assertEqual((DOC, DOC, "synced", "alice", T0), tuple(self.connection.execute("SELECT * FROM user_documents").fetchone()))

    def test_a_version_is_never_deleted(self) -> None:
        self.document()
        content, withdrawn = self.content(), self.withdrawn()
        self.refused("DELETE FROM user_document_versions WHERE version_id=?", (content,))
        self.refused("DELETE FROM user_document_versions WHERE version_id=?", (withdrawn,))
        self.refused("DELETE FROM user_document_versions")
        self.assertEqual(2, self.connection.execute("SELECT count(*) FROM user_document_versions").fetchone()[0])

    def test_the_only_update_of_a_version_takes_its_body_away_once(self) -> None:
        self.document()
        accepted, refused = self.content(version=1), self.content(version=2, accepted=0, digest="cd" * 32)
        before = {version_id: self.row(version_id) for version_id in (accepted, refused)}
        for version_id in (accepted, refused):
            self.connection.execute("UPDATE user_document_versions SET body=NULL, body_pruned_at=? WHERE version_id=?", (T1, version_id))
            after = self.row(version_id)
            columns = [row[1] for row in self.connection.execute("PRAGMA table_info(user_document_versions)")]
            changed = {name for name, old, new in zip(columns, before[version_id], after) if old != new}
            self.assertEqual({"body", "body_pruned_at"}, changed)
            self.assertEqual((None, T1), (after[columns.index("body")], after[columns.index("body_pruned_at")]))

    def test_a_second_prune_is_refused(self) -> None:
        self.document()
        version_id = self.content()
        self.connection.execute("UPDATE user_document_versions SET body=NULL, body_pruned_at=? WHERE version_id=?", (T1, version_id))
        pruned = self.row(version_id)
        self.refused("UPDATE user_document_versions SET body=NULL, body_pruned_at=? WHERE version_id=?", (T2, version_id))
        self.refused("UPDATE user_document_versions SET body=NULL, body_pruned_at=? WHERE version_id=?", (T1, version_id))
        self.refused("UPDATE user_document_versions SET body_pruned_at=NULL WHERE version_id=?", (version_id,))
        self.refused("UPDATE user_document_versions SET body='back again' WHERE version_id=?", (version_id,))
        self.refused("UPDATE user_document_versions SET body='back again', body_pruned_at=NULL WHERE version_id=?", (version_id,))
        self.assertEqual(pruned, self.row(version_id))

    def test_a_prune_that_changes_another_column_is_refused(self) -> None:
        self.document()
        self.document("other.md")
        version_id = self.content()
        original = self.row(version_id)
        for column, value in (
                ("version_id", 99), ("document_id", "other.md"), ("version", 7), ("kind", "withdrawn"), ("digest", "cd" * 32), ("digest", None), ("size", 6), ("size", None),
                ("disk_uid", 1001), ("disk_uid", None), ("actor", "bob"), ("via", "upload"), ("lint_version", 2), ("findings_json", "[1]"), ("accepted", 0), ("run_id", "run-9"),
                ("run_id", None), ("created_at", T2)):
            with self.subTest(column=column, value=value):
                self.refused(f"UPDATE user_document_versions SET body=NULL, body_pruned_at=?, {column}=? WHERE version_id=?", (T1, value, version_id))
        self.assertEqual(original, self.row(version_id))

    def test_any_other_update_of_a_version_is_refused(self) -> None:
        self.document()
        version_id = self.content()
        original = self.row(version_id)
        for assignment in ("body='changed'", "body=NULL", "body_pruned_at='2026-11-06T12:00:00+00:00'", "actor='bob'", "accepted=0", "findings_json='[]'", "version=2", "digest=digest"):
            with self.subTest(assignment=assignment):
                self.refused(f"UPDATE user_document_versions SET {assignment} WHERE version_id=?", (version_id,))
        self.assertEqual(original, self.row(version_id))

    def test_a_withdrawn_row_cannot_be_pruned(self) -> None:
        self.document()
        version_id = self.withdrawn()
        original = self.row(version_id)
        self.refused("UPDATE user_document_versions SET body=NULL, body_pruned_at=? WHERE version_id=?", (T1, version_id))
        self.refused("UPDATE user_document_versions SET body_pruned_at=? WHERE version_id=?", (T1, version_id))
        self.refused("UPDATE user_document_versions SET actor='bob' WHERE version_id=?", (version_id,))
        self.assertEqual(original, self.row(version_id))

    def test_a_run_is_never_updated_but_may_be_deleted(self) -> None:
        self.sync_run("r1")
        self.sync_run("r2")
        original = tuple(self.connection.execute("SELECT * FROM docs_sync_runs WHERE run_id='r1'").fetchone())
        for assignment in ("run_id='r9'", "intent_id=NULL", "actor='bob'", "via='upload'", "started_at='2026-11-05T10:00:00+00:00'", "finished_at='2026-11-08T10:00:00+00:00'", "loaded=5",
                           "refused=5", "withdrawn=5", "unchanged=5", "log_json='[]'", "loaded=loaded"):
            with self.subTest(assignment=assignment):
                self.refused(f"UPDATE docs_sync_runs SET {assignment} WHERE run_id='r1'")
        self.assertEqual(original, tuple(self.connection.execute("SELECT * FROM docs_sync_runs WHERE run_id='r1'").fetchone()))
        self.assertEqual(1, self.connection.execute("DELETE FROM docs_sync_runs WHERE run_id='r1'").rowcount)
        self.assertEqual(1, self.connection.execute("DELETE FROM docs_sync_runs").rowcount)
        self.assertEqual(0, self.connection.execute("SELECT count(*) FROM docs_sync_runs").fetchone()[0])

    def test_a_version_keeps_its_run_id_when_the_run_is_deleted(self) -> None:
        self.document()
        self.sync_run("run-1")
        version_id = self.content(run_id="run-1")
        original = self.row(version_id)
        self.connection.execute("DELETE FROM docs_sync_runs WHERE run_id='run-1'")
        self.assertEqual(original, self.row(version_id))

    # what stays unique

    def test_a_version_number_is_unique_for_a_document(self) -> None:
        self.document()
        self.document("second.md")
        first = self.content(version=1)
        self.refused_insert(lambda: self.content(version=1))
        self.refused_insert(lambda: self.withdrawn(version=1))
        second = self.content("second.md", version=1)
        third = self.content(version=2)
        self.assertEqual(3, len({first, second, third}))
        self.assertEqual(3, self.connection.execute("SELECT count(*) FROM user_document_versions").fetchone()[0])

    def refused_insert(self, insert) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            insert()

    def test_a_document_id_and_a_path_are_unique(self) -> None:
        self.document()
        self.refused_insert(lambda: self.document())
        self.refused_insert(lambda: self.document(DOC, path="another.md"))
        self.refused_insert(lambda: self.document("another.md", path=DOC))
        self.document("another.md")
        self.assertEqual(2, self.connection.execute("SELECT count(*) FROM user_documents").fetchone()[0])

    def test_a_run_id_is_unique(self) -> None:
        self.sync_run("r1")
        self.refused_insert(lambda: self.sync_run("r1"))
        self.assertEqual(1, self.connection.execute("SELECT count(*) FROM docs_sync_runs").fetchone()[0])

    def test_version_ids_only_grow(self) -> None:
        self.document()
        first, second = self.content(version=1), self.content(version=2)
        self.assertLess(first, second)
        index = self.connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='user_document_versions' AND sql LIKE '%AUTOINCREMENT%'").fetchone()
        self.assertIsNotNone(index)


if __name__ == "__main__":
    unittest.main()
