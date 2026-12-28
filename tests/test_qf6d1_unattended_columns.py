"""FC-QUAL-FAST QF-6d1: schema 89 gives a Fleet requalification job what unattended renewal needs (NEEDS_PERSON, trigger, renewal_setting_version, renewal_enabled_by)."""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import database as database_module, fleet_requalify as fr
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from tests.schema_downgrade import drop_schema89_objects
from tests.test_schema_upgrade_equivalence import _snapshot

NEW_COLUMNS = ("trigger", "renewal_setting_version", "renewal_enabled_by")


def job_row(state: str = "FAILED", job_id: str = "rj-" + "1" * 16, **overrides) -> dict:
    row = {"job_id": job_id, "state": state, "fleet_id": "fleet-one", "manifest_digest": "a" * 64, "activation_event_id": "e1", "cause": "EXPIRING", "actor": "x",
           "dispatch_before_json": "{}", "endpoints_json": "[]", "created_at": "2026-11-01T00:00:00+00:00", "updated_at": "2026-11-01T00:00:00+00:00"}
    if state in fr.TERMINAL_STATES:
        row["finished_at"] = "2026-11-01T00:00:00+00:00"
    if state in ("READY_TO_ACTIVATE", "ACTIVATING", "ACTIVATED"):
        row.update(plan_json="{}", plan_digest="b" * 64)
    row.update(overrides)
    return row


def unattended(state: str = "REQUALIFYING", **overrides) -> dict:
    return job_row(state, **{"trigger": "unattended", "renewal_setting_version": 3, "renewal_enabled_by": "admin-1", "renewal_key": "c" * 64, **overrides})


def insert(connection: sqlite3.Connection, row: dict) -> None:
    connection.execute(f"INSERT INTO fleet_requalify_jobs({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))


class UnattendedColumnTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()

    def test_the_script_and_plan_are_pinned(self) -> None:
        script = Path(database_module.__file__).parent / "migrations" / "089_requalify_unattended.sql"
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), MIGRATION_DIGESTS[89])
        self.assertEqual(("_verify_requalify_unattended_shape",), MIGRATION_STEPS[89].verifiers)
        self.assertEqual((), MIGRATION_STEPS[89].open_verifiers)      # (schema 90 checks the table at open)
        self.assertTrue(MIGRATION_STEPS[89].atomic)
        self.assertTrue(script.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 89;"))

    def test_an_upgrade_from_88_keeps_every_row_and_old_rows_read_attended(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema89_objects(connection)
            connection.execute("PRAGMA user_version=88")
            insert(connection, job_row("FAILED", "rj-" + "7" * 16, hold_deadline_at="2026-11-01T00:00:00+00:00"))
            insert(connection, job_row("DECLINED", "rj-" + "8" * 16))
            insert(connection, job_row("REQUALIFYING"))
            connection.commit()
            before = list(connection.execute("SELECT * FROM fleet_requalify_jobs ORDER BY rowid"))
            self.assertEqual(3, len(before))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            after = list(connection.execute("SELECT * FROM fleet_requalify_jobs ORDER BY rowid"))
            self.assertEqual([tuple(row) + ("attended", None, None, None) for row in before], [tuple(row) for row in after])
            self.assertEqual(NEW_COLUMNS, tuple(row[1] for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)"))[-4:-1])
            self.assertEqual({"fleet_requalify_jobs_one_active_idx", "fleet_requalify_jobs_created_idx"},
                             {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='fleet_requalify_jobs' AND sql IS NOT NULL")})
            self.assertEqual({"fleet_requalify_jobs_immutable_fields", "fleet_requalify_jobs_immutable_finished", "fleet_requalify_jobs_immutable_delete", "fleet_requalify_jobs_renewal_key_insert"},
                             {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='fleet_requalify_jobs'")})
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):          # the hold-deadline rule of schema 87 is kept
                connection.execute("UPDATE fleet_requalify_jobs SET hold_deadline_at='2026-10-01T00:00:00+00:00' WHERE job_id=?", ("rj-" + "7" * 16,))
        Database(self.path).migrate()                                                    # a current database opens again unchanged

    def test_a_fresh_install_equals_an_upgrade_from_88(self) -> None:
        fresh = _snapshot(self.path)
        other = Path(self.temp.name) / "upgraded.sqlite3"
        Database(other).migrate()
        with closing(sqlite3.connect(other)) as connection:
            drop_schema89_objects(connection)
            connection.execute("PRAGMA user_version=88")
            connection.commit()
        Database(other).migrate()
        self.assertEqual(fresh, _snapshot(other))

    def test_each_check_is_refused(self) -> None:
        bad = {
            "unattended without a version": job_row(trigger="unattended", renewal_enabled_by="a"),
            "unattended without who enabled it": job_row(trigger="unattended", renewal_setting_version=1),
            "attended with a version": job_row(renewal_setting_version=1),
            "attended with who enabled it": job_row(renewal_enabled_by="a"),
            "unknown trigger": job_row(trigger="robot", renewal_setting_version=1, renewal_enabled_by="a"),
            "version zero": unattended(renewal_setting_version=0),
            "empty enabled_by": unattended(renewal_enabled_by=""),
            "enabled_by too long": unattended(renewal_enabled_by="x" * 201),
            "NEEDS_PERSON without finished_at": job_row("NEEDS_PERSON", finished_at=None),
            "finished_at on an active job": job_row("REQUALIFYING", finished_at="t"),
        }
        with closing(sqlite3.connect(self.path)) as connection:
            for name, row in bad.items():
                with self.subTest(name), self.assertRaises(sqlite3.IntegrityError):
                    insert(connection, row)
            insert(connection, unattended("NEEDS_PERSON", job_id="rj-" + "2" * 16))     # the good shapes are accepted
            insert(connection, unattended(renewal_enabled_by="x" * 200, job_id="rj-" + "3" * 16, state="FAILED", finished_at="t"))
            insert(connection, job_row("NEEDS_PERSON", job_id="rj-" + "4" * 16, plan_json="{}", plan_digest="b" * 64))

    def test_each_new_column_is_immutable(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            insert(connection, unattended())
            for statement in ("UPDATE fleet_requalify_jobs SET trigger='attended', renewal_setting_version=NULL, renewal_enabled_by=NULL",
                              "UPDATE fleet_requalify_jobs SET renewal_setting_version=4", "UPDATE fleet_requalify_jobs SET renewal_enabled_by='someone-else'"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):
                    connection.execute(statement)
            connection.execute("UPDATE fleet_requalify_jobs SET message='working'")      # the rest of an active job still changes
        with closing(sqlite3.connect(self.path)) as connection:
            insert(connection, job_row("FAILED", "rj-" + "5" * 16))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):
                connection.execute("UPDATE fleet_requalify_jobs SET trigger='unattended',renewal_setting_version=1,renewal_enabled_by='a' WHERE job_id=?", ("rj-" + "5" * 16,))

    def test_a_needs_person_job_settles_and_is_not_active(self) -> None:
        self.assertIn(fr.NEEDS_PERSON, fr.TERMINAL_STATES)
        self.assertNotIn(fr.NEEDS_PERSON, fr.ACTIVE_STATES)
        self.assertEqual("Needs a person: renew from the Status page", fr.STATE_WORDS[fr.NEEDS_PERSON])
        with closing(sqlite3.connect(self.path)) as connection:
            connection.row_factory = sqlite3.Row
            insert(connection, unattended())
            active = fr.read_active_job(connection)
            self.assertEqual(("unattended", 3, "admin-1"), (active["trigger"], active["renewal_setting_version"], active["renewal_enabled_by"]))
            connection.execute("UPDATE fleet_requalify_jobs SET state='NEEDS_PERSON',finished_at='2026-11-01T00:05:00+00:00',message='a person must renew'")
            self.assertIsNone(fr.read_active_job(connection))
            latest = fr.read_latest_job(connection)
            self.assertEqual("NEEDS_PERSON", latest["state"])
            view = fr.view(latest)
            self.assertEqual(("unattended", "admin-1", False, False), (view["trigger"], view["renewal_enabled_by"], view["active"], view["can_cancel"]))
            self.assertNotIn("renewal_setting_version", view)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):          # settled for good
                connection.execute("UPDATE fleet_requalify_jobs SET message='again'")
            insert(connection, job_row("REQUALIFYING", "rj-" + "9" * 16))               # a new job can start
            self.assertEqual("rj-" + "9" * 16, fr.read_active_job(connection)["job_id"])
            self.assertEqual("attended", fr.read_active_job(connection)["trigger"])

    def test_the_verifier_notices_a_weakened_object(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            Database._verify_requalify_renewal_key_shape(connection)
            definition = connection.execute("SELECT sql FROM sqlite_master WHERE name='fleet_requalify_jobs_immutable_fields'").fetchone()[0]
            connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_fields")
            connection.execute(definition.replace(" OR NEW.renewal_enabled_by IS NOT OLD.renewal_enabled_by", ""))
            with self.assertRaises(Exception):
                Database._verify_requalify_renewal_key_shape(connection)


if __name__ == "__main__":
    unittest.main()
