"""FC-40.1e4: schema 86, a mounted document's versions say via='mounted'.

* An upgrade of a schema-85 database that holds mounted rows (content, refused, pruned, withdrawn) stored as shipped, plus shipped, synced, uploaded and removed rows, changes only the mounted ones, and only their via:
  version_id, order, bodies, prune state and the numbering are kept, and the triggers still refuse an update or a delete.
* A fresh install and the upgrade end with the same objects.
* The verifier refuses a rebuild that lost, gained or changed a row, and a table that still lacks the mounted value.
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
from tests.schema_downgrade import drop_schema85_objects

MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations"
SCRIPT_85 = MIGRATIONS / "085_user_documents.sql"
SCRIPT_86 = MIGRATIONS / "086_mounted_document_versions.sql"
T0, T1 = "2026-11-06T10:00:00+00:00", "2026-11-06T11:00:00+00:00"
DIGEST = "cd" * 32
NAMES = ("user_document_versions", "user_document_versions_no_delete", "user_document_versions_prune_only", "user_documents", "docs_sync_runs")


def squash(text: str) -> str:
    return "".join(str(text).lower().replace('"', "").split())


def shape(connection: sqlite3.Connection) -> dict:
    marks = ",".join("?" * len(NAMES))
    return {(row[0], row[1]): squash(row[2]) for row in connection.execute(f"SELECT type,name,sql FROM sqlite_master WHERE name IN ({marks}) ORDER BY type,name", NAMES)}


def versions(connection: sqlite3.Connection) -> list[tuple]:
    return [tuple(row) for row in connection.execute("SELECT * FROM user_document_versions ORDER BY rowid")]


class MountedVersionsMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.fresh_path = Path(self.directory.name) / "fresh.db"
        Database(self.fresh_path).migrate()
        self.path = Path(self.directory.name) / "up.db"
        self.path.write_bytes(self.fresh_path.read_bytes())
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema85_objects(connection)
            connection.executescript(SCRIPT_85.read_text(encoding="utf-8"))   # the schema-85 tables exactly; user_version = 85
            self.seed(connection)
            connection.commit()

    @staticmethod
    def seed(connection: sqlite3.Connection) -> None:
        for document_id, origin, author in (("local-m", "mounted", "mounted"), ("sh", "shipped", "shipped"), ("sy", "synced", "alice"), ("up", "uploaded", "bob"), ("local-n", "mounted", "mounted")):
            connection.execute("INSERT INTO user_documents VALUES(?,?,?,?,?)", (document_id, document_id, origin, author, T0))

        def add(document_id: str, version: int, kind: str = "content", **over) -> None:
            row = {"document_id": document_id, "version": version, "kind": kind, "digest": DIGEST if kind == "content" else None, "size": 5 if kind == "content" else None,
                   "body": "hello" if kind == "content" else None, "body_pruned_at": None, "disk_uid": None, "actor": "mounted", "via": "shipped", "lint_version": 1,
                   "findings_json": "[]", "accepted": 1, "run_id": None, "created_at": T0} | over
            connection.execute(f"INSERT INTO user_document_versions({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))

        add("local-m", 1)                                                                            # mounted content (rewritten)
        add("local-m", 2, accepted=0, findings_json='[{"rule":"x"}]', body=None, body_pruned_at=T1)   # mounted refused and pruned (rewritten)
        add("local-m", 3, actor="root", via="sync", disk_uid=1000)                                    # an administrator's sync at the mounted path (kept)
        add("local-m", 4)                                                                            # superseded back by the mount (rewritten)
        add("local-m", 5, "withdrawn")                                                               # mounted withdrawn (rewritten)
        add("sh", 1, actor="shipped")                                                                # shipped (kept)
        add("sh", 2, actor="alice", via="sync", disk_uid=1000)                                       # synced over it (kept)
        add("sy", 1, actor="alice", via="sync", disk_uid=1000)
        add("sy", 2, actor="mounted", via="shipped")                                                 # actor mounted but not a mounted document (kept)
        add("up", 1, actor="bob", via="upload")
        add("up", 2, "withdrawn", actor="root", via="remove")
        add("local-n", 1, "withdrawn", actor="mounted", via="shipped")                               # a second mounted document (rewritten)
        connection.execute("DELETE FROM sqlite_sequence WHERE name='user_document_versions'")
        connection.execute("INSERT INTO sqlite_sequence VALUES('user_document_versions',40)")        # numbering ahead of the rows must survive

    def upgrade(self) -> None:
        Database(self.path).migrate()

    def test_registration(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT_86.read_bytes()).hexdigest(), MIGRATION_DIGESTS[86])
        step = MIGRATION_STEPS[86]
        self.assertEqual((True, ("_snapshot_document_versions_86",), ("_verify_user_documents_shape",)), (step.atomic, step.pre_hooks, step.verifiers))
        self.assertTrue(SCRIPT_86.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 86;"))

    def test_the_upgrade_rewrites_only_the_mounted_versions_and_only_their_via(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            before = versions(connection)
            self.assertEqual(85, connection.execute("PRAGMA user_version").fetchone()[0])
        self.upgrade()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            after = versions(connection)
            via = {(row[1], row[2]): row[10] for row in after}
            self.assertEqual([("mounted", 1), ("mounted", 2), ("sync", 3), ("mounted", 4), ("mounted", 5), ("shipped", 1), ("sync", 2), ("sync", 1), ("shipped", 2), ("upload", 1), ("remove", 2),
                              ("mounted", 1)], [(row[10], row[2]) for row in after])
            self.assertEqual(via[("local-m", 3)], "sync")
            self.assertEqual(via[("sy", 2)], "shipped")
            self.assertEqual(len(before), len(after))
            for old, new in zip(before, after, strict=True):
                self.assertEqual(old[:10] + old[11:], new[:10] + new[11:])                     # everything but via, in the same order, with the same version_id
                self.assertEqual(old[10] == "shipped" and old[9] == "mounted" and old[1] in ("local-m", "local-n"), new[10] == "mounted")
            self.assertEqual([None, T1], [row[7] for row in after[:2]])                         # prune state and bodies kept
            self.assertEqual([("local-m", "hello"), ("local-m", None)], [(row[1], row[6]) for row in after[:2]])
            self.assertEqual(40, connection.execute("SELECT seq FROM sqlite_sequence WHERE name='user_document_versions'").fetchone()[0])
            connection.execute("INSERT INTO user_document_versions(document_id,version,kind,digest,size,body,actor,via,lint_version,findings_json,accepted,created_at) "
                               "VALUES('local-m',6,'content',?,1,'x','mounted','mounted',1,'[]',1,?)", (DIGEST, T1))
            self.assertEqual(41, connection.execute("SELECT MAX(version_id) FROM user_document_versions").fetchone()[0])
            Database._verify_user_documents_shape(connection)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))

    def test_the_triggers_and_checks_still_hold_after_the_upgrade(self) -> None:
        self.upgrade()
        with closing(sqlite3.connect(self.path)) as connection:
            with self.assertRaises(sqlite3.DatabaseError):
                connection.execute("DELETE FROM user_document_versions WHERE version_id=1")
            with self.assertRaises(sqlite3.DatabaseError):
                connection.execute("UPDATE user_document_versions SET via='shipped' WHERE version_id=1")
            with self.assertRaises(sqlite3.DatabaseError):
                connection.execute("UPDATE user_document_versions SET body=NULL WHERE version_id=2")   # already pruned: nothing more may change
            connection.execute("UPDATE user_document_versions SET body=NULL,body_pruned_at=? WHERE version_id=1", (T1,))   # the one allowed update
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO user_document_versions(document_id,version,kind,digest,size,body,disk_uid,actor,via,lint_version,findings_json,accepted,created_at) "
                                   "VALUES('local-m',9,'content',?,1,'x',1000,'mounted','mounted',1,'[]',1,?)", (DIGEST, T1))   # a mounted version has no disk owner
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO user_document_versions(document_id,version,kind,digest,size,body,actor,via,lint_version,findings_json,accepted,created_at) "
                                   "VALUES('local-m',9,'content',?,1,'x','mounted','elsewhere',1,'[]',1,?)", (DIGEST, T1))

    def test_a_fresh_install_and_the_upgrade_end_with_the_same_objects(self) -> None:
        self.upgrade()
        with closing(sqlite3.connect(self.fresh_path)) as fresh, closing(sqlite3.connect(self.path)) as upgraded:
            self.assertEqual(shape(fresh), shape(upgraded))
            names = lambda c: sorted(tuple(r) for r in c.execute("SELECT type,name,tbl_name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"))  # noqa: E731
            self.assertEqual(names(fresh), names(upgraded))

    def rebuilt_with_snapshot(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA foreign_keys=OFF")
        Database._snapshot_document_versions_86(connection)
        connection.executescript("BEGIN IMMEDIATE;\n" + SCRIPT_86.read_text(encoding="utf-8"))
        return connection

    def test_the_verifier_accepts_the_exact_rebuild(self) -> None:
        connection = self.rebuilt_with_snapshot()
        Database._verify_user_documents_shape(connection)
        self.assertIsNone(connection.execute("SELECT name FROM sqlite_temp_master WHERE name='_schema86_version_snapshot'").fetchone())

    def test_the_verifier_refuses_a_tampered_rebuild(self) -> None:
        cases = {
            "a lost row": "DROP TRIGGER user_document_versions_no_delete; DELETE FROM user_document_versions WHERE version_id=11",
            "a gained row": "INSERT INTO user_document_versions(document_id,version,kind,digest,size,body,actor,via,lint_version,findings_json,accepted,created_at) "
                            "VALUES('sy',9,'content','" + DIGEST + "',1,'x','alice','sync',1,'[]',1,'" + T1 + "')",
            "a changed body": "DROP TRIGGER user_document_versions_prune_only; UPDATE user_document_versions SET body='changed' WHERE version_id=1",
            "a mounted version left as shipped": "DROP TRIGGER user_document_versions_prune_only; UPDATE user_document_versions SET via='shipped' WHERE version_id=1",
            "a shipped version made mounted": "DROP TRIGGER user_document_versions_prune_only; UPDATE user_document_versions SET via='mounted' WHERE document_id='sh' AND version=1",
            "a changed order": "DROP TRIGGER user_document_versions_prune_only; UPDATE user_document_versions SET version_id=version_id+100",
        }
        for name, statement in cases.items():
            with self.subTest(name):
                self.setUp()
                connection = self.rebuilt_with_snapshot()
                connection.executescript(statement + ";")
                with self.assertRaises(ConfigurationError):
                    Database._verify_user_documents_shape(connection)

    def test_the_verifier_refuses_a_table_without_the_mounted_value(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            with self.assertRaises(ConfigurationError):
                Database._verify_user_documents_shape(connection)          # still the schema-85 table
            Database._verify_user_documents_shape_85(connection)


if __name__ == "__main__":
    unittest.main()
