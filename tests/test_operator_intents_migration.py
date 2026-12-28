"""Schema 39: operator principals, hashed tokens, token events, controller intents, and audit_events.intent_id."""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests.schema_downgrade import drop_schema39_objects

MIGRATION = Path(database_module.__file__).parent / "migrations" / "039_authenticated_intents.sql"
HEX = "a" * 64


class SchemaThirtyNineMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('probe','kept','now')")
            drop_schema39_objects(connection)
            connection.execute(
                "INSERT INTO audit_events(occurred_at,actor,event_type,reason,policy_version,controller_version,details_json) VALUES('then','a','OLD','r','p','v','{}')")
            connection.execute("PRAGMA user_version=38")

    def backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v38-*.sqlite"))

    def test_schema_is_at_least_39_and_script_matches_its_pin(self) -> None:
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 39)
        self.assertEqual(hashlib.sha256(MIGRATION.read_bytes()).hexdigest(), MIGRATION_DIGESTS[39])
        self.assertTrue(MIGRATION_STEPS[39].atomic and MIGRATION_STEPS[39].verifiers and MIGRATION_STEPS[39].open_verifiers)

    def test_upgrade_adds_tables_keeps_old_rows_and_makes_a_verified_backup(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"operator_principals", "operator_tokens", "operator_token_events", "controller_intents"} <= names)
            self.assertIn("intent_id", {row[1] for row in connection.execute("PRAGMA table_info(audit_events)")})
            self.assertIsNone(connection.execute("SELECT intent_id FROM audit_events WHERE event_type='OLD'").fetchone()[0])
            self.assertEqual("kept", connection.execute("SELECT value FROM controller_metadata WHERE key='probe'").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            # The schema-38 audit immutability survives the ALTER.
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE audit_events SET intent_id='x'")
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(38, connection.execute("PRAGMA user_version").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(1, len(self.backups()))

    def test_failing_step_leaves_v38_and_a_verified_backup(self) -> None:
        with patch.object(Database, "_verify_operator_intents_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-39 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(38, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='controller_intents'").fetchone())
            self.assertNotIn("intent_id", {row[1] for row in connection.execute("PRAGMA table_info(audit_events)")})
        self.assertEqual(1, len(self.backups()))

    def test_edited_039_script_is_refused_before_anything_changes(self) -> None:
        scripts = Path(self.temp.name) / "scripts"
        shutil.copytree(MIGRATION.parent, scripts)
        with (scripts / MIGRATION.name).open("a", encoding="utf-8") as handle:
            handle.write("\nDROP TABLE leases;\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "039 does not match its pinned digest"):
                Database(self.path).migrate()
        self.assertEqual([], self.backups())

    def _migrated(self) -> sqlite3.Connection:
        Database(self.path).migrate()
        connection = sqlite3.connect(self.path)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("INSERT INTO operator_principals VALUES('alice','human','t','admin')")
        connection.execute("INSERT INTO operator_tokens VALUES('0123456789abcdef','alice',?,'[\"read\"]','2026-01-01T00:00:00+00:00','2026-02-01T00:00:00+00:00','admin')", (HEX,))
        connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES('0123456789abcdef','ISSUED','t','admin','r')")
        return connection

    def _intent(self, connection: sqlite3.Connection, key: str = "k1", **overrides: object) -> None:
        values = {"intent_id": "intent-aaaaaaaa", "principal_id": "alice", "principal_kind": "human", "auth_method": "token", "intent_type": "controller.pause",
                  "target": "controller", "request_digest": HEX, "idempotency_key": key, "issued_at": "t", "expires_at": "t", "precondition_digest": None,
                  "created_at": "t", "outcome": "PENDING", "result_json": None, "completed_at": None}
        values.update(overrides)
        connection.execute(f"INSERT INTO controller_intents({','.join(values)}) VALUES({','.join('?' for _ in values)})", tuple(values.values()))

    def test_principals_tokens_and_token_events_are_immutable_and_token_events_are_unique(self) -> None:
        with self._migrated() as connection:
            for statement in ("UPDATE operator_principals SET principal_kind='automation'", "DELETE FROM operator_principals",
                              "UPDATE operator_tokens SET expires_at='2099-01-01'", "DELETE FROM operator_tokens",
                              "UPDATE operator_token_events SET reason='x'", "DELETE FROM operator_token_events"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES('0123456789abcdef','REVOKED','t','admin','r')")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES('0123456789abcdef','REVOKED','t','admin','again')")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES('0123456789abcdef','EDITED','t','admin','r')")

    def test_token_and_principal_columns_are_checked(self) -> None:
        with self._migrated() as connection:
            for statement, args in (
                ("INSERT INTO operator_principals VALUES('bad name','human','t','a')", ()),
                ("INSERT INTO operator_principals VALUES('bob','robot','t','a')", ()),
                ("INSERT INTO operator_tokens VALUES('short','alice',?,'[\"read\"]','a','b','c')", (HEX,)),
                ("INSERT INTO operator_tokens VALUES('1123456789abcdef','alice','nothex','[\"read\"]','a','b','c')", ()),
                ("INSERT INTO operator_tokens VALUES('1123456789abcdef','alice',?,'not json','a','b','c')", ("b" * 64,)),
                ("INSERT INTO operator_tokens VALUES('1123456789abcdef','alice',?,'[\"read\"]','2026-02-01','2026-01-01','c')", ("b" * 64,)),
                ("INSERT INTO operator_tokens VALUES('1123456789abcdef','ghost',?,'[\"read\"]','a','b','c')", ("b" * 64,)),
            ):
                with self.subTest(statement), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(statement, args)
            # Only the hash column exists: there is nowhere to store a secret.
            self.assertNotIn("token", {row[1] for row in connection.execute("PRAGMA table_info(operator_tokens)")})

    def test_intents_are_unique_per_principal_and_key_and_finalize_exactly_once(self) -> None:
        with self._migrated() as connection:
            self._intent(connection)
            with self.assertRaises(sqlite3.IntegrityError):
                self._intent(connection, intent_id="intent-bbbbbbbb")  # same principal and key
            self._intent(connection, intent_id="intent-cccccccc", key="k2")  # another key is fine
            self._intent(connection, intent_id="intent-dddddddd", key="k1", principal_id="bob")  # another principal is fine
            for bad in ({"outcome": "SOMETHING"}, {"auth_method": "cookie"}, {"request_digest": "xyz"}, {"outcome": "SUCCEEDED"}, {"result_json": "{}"}):
                with self.subTest(bad), self.assertRaises(sqlite3.IntegrityError):
                    self._intent(connection, intent_id="intent-eeeeeeee", key="k3", **bad)
            with self.assertRaises(sqlite3.IntegrityError):
                self._intent(connection, intent_id="intent-ffffffff", key="k4", outcome="SUCCEEDED", result_json="x" * 70000, completed_at="t")
            for statement in ("UPDATE controller_intents SET target='other' WHERE intent_id='intent-aaaaaaaa'",
                              "UPDATE controller_intents SET request_digest=NULL WHERE intent_id='intent-aaaaaaaa'",
                              "UPDATE controller_intents SET outcome='PENDING' WHERE intent_id='intent-aaaaaaaa'",
                              "DELETE FROM controller_intents"):
                with self.subTest(statement), self.assertRaises(sqlite3.DatabaseError):
                    connection.execute(statement)
            connection.execute("UPDATE controller_intents SET outcome='SUCCEEDED',result_json='{}',completed_at='t' WHERE intent_id='intent-aaaaaaaa'")
            for statement in ("UPDATE controller_intents SET outcome='FAILED',result_json='{}',completed_at='u' WHERE intent_id='intent-aaaaaaaa'",
                              "UPDATE controller_intents SET result_json='{\"x\":1}' WHERE intent_id='intent-aaaaaaaa'"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)

    def test_audit_intent_id_is_checked_and_indexed(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            base = "INSERT INTO audit_events(occurred_at,actor,event_type,reason,policy_version,controller_version,details_json,intent_id) VALUES('t','a','E','r','p','v','{}',?)"
            for bad in ("", "x" * 257):
                with self.subTest(bad), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(base, (bad,))
            connection.execute(base, ("intent-1234abcd",))
            self.assertIsNotNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='audit_events_intent_id_idx'").fetchone())

    def test_open_verifier_detects_weakened_intent_tables(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE name='controller_intents_finalize_once'").fetchone()[0]
            connection.execute("DROP TRIGGER controller_intents_finalize_once")
        with self.assertRaisesRegex(ConfigurationError, "schema-39"):
            Database(self.path).connect()
        with sqlite3.connect(self.path) as connection:
            connection.execute(trigger.replace("OR NEW.target IS NOT OLD.target", ""))  # a weakened body is not accepted either
        with self.assertRaisesRegex(ConfigurationError, "schema-39"):
            Database(self.path).connect()
        with sqlite3.connect(self.path) as connection:
            connection.execute("DROP TRIGGER controller_intents_finalize_once")
            connection.execute(trigger)
            kept = connection.execute("SELECT sql FROM sqlite_master WHERE name='operator_tokens_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER operator_tokens_immutable_update")
        with self.assertRaisesRegex(ConfigurationError, "schema-39"):
            Database(self.path).connect()
        with sqlite3.connect(self.path) as connection:
            connection.execute(kept)
        Database(self.path).connect().close()


if __name__ == "__main__":
    unittest.main()
