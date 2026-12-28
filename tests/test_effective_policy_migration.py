"""Schema 37: the append-only effective policy ledger and its nullable references."""
from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.environment_contracts import canonical_json_bytes, payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.profiles import effective_policy_for
from tests.schema_downgrade import SCHEMA37_COLUMN_TABLES, drop_schema37_objects

POLICIES = {"schema_version": "1.0", "version": "t", "profiles": {"p": {"controller_can_push": True}}}
HEX = "a" * 64


def recorded(connection: sqlite3.Connection, digest: str | None = None) -> str:
    effective = effective_policy_for(POLICIES, "p")
    connection.execute(
        "INSERT INTO effective_policies(digest,schema_version,payload_json,repository_profile_id,repository_profile_digest,operating_profile_id,operating_profile_digest,security_floor_digest,recorded_at) VALUES(?,?,?,?,?,?,?,?,?)",
        (effective.digest, "1.0", effective.payload_json(), "p", effective.repository_profile_digest, None, None, effective.security_floor_digest, "now"),
    )
    return effective.digest


class SchemaThirtySevenMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('probe','kept','now')")
            drop_schema37_objects(connection)
            # An attempt written before schema 37, with its real owning task and repository.
            connection.execute("INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('p','1.0','t','{}','now')")
            connection.execute(
                "INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,credential_profile,policy_profile,created_at,updated_at) VALUES('r','1.0','github','o','u','origin','/c','main','private','c','p','now','now')")
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES('t','r','QUEUED','o','LOW','none','[]','[]','now','now')")
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES('old','t',1,'d',?,'/x','{}','v','p','1','VERIFIED')",
                ("b" * 40,),
            )
            connection.execute("PRAGMA user_version=36")

    def backups(self) -> list[Path]:
        return sorted(self.path.parent.glob(f"{self.path.name}.pre-v36-*.sqlite"))

    def test_upgrade_adds_the_ledger_and_columns_keeps_data_and_makes_a_verified_backup(self) -> None:
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 37)
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("kept", connection.execute("SELECT value FROM controller_metadata WHERE key='probe'").fetchone()[0])
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM effective_policies").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            for table in SCHEMA37_COLUMN_TABLES:
                self.assertIn("effective_policy_digest", {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}, table)
            # Pre-existing rows keep NULL.
            self.assertIsNone(connection.execute("SELECT effective_policy_digest FROM attempts WHERE attempt_id='old'").fetchone()[0])
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(36, connection.execute("PRAGMA user_version").fetchone()[0])
        Database(self.path).migrate()
        self.assertEqual(1, len(self.backups()))

    def test_failing_step_leaves_v36_and_a_verified_backup(self) -> None:
        with patch.object(Database, "_verify_effective_policies_shape", side_effect=ConfigurationError("injected verifier failure")):
            with self.assertRaisesRegex(ConfigurationError, r"schema-37 immutable ledger migration failed.*injected verifier failure.*pre-upgrade backup"):
                Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(36, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master WHERE name='effective_policies'").fetchone())
            self.assertNotIn("effective_policy_digest", {row[1] for row in connection.execute("PRAGMA table_info(attempts)")})
            self.assertEqual("kept", connection.execute("SELECT value FROM controller_metadata WHERE key='probe'").fetchone()[0])
        self.assertEqual(1, len(self.backups()))
        with sqlite3.connect(f"{self.backups()[0].as_uri()}?mode=ro", uri=True) as connection:
            self.assertEqual(36, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_edited_037_script_is_refused_before_anything_changes(self) -> None:
        scripts = Path(self.temp.name) / "scripts"
        shutil.copytree(Path(database_module.__file__).parent / "migrations", scripts)
        with (scripts / "037_effective_policies.sql").open("a", encoding="utf-8") as handle:
            handle.write("\nDROP TABLE leases;\n")
        with patch.object(database_module, "_migration_directory", lambda: scripts):
            with self.assertRaisesRegex(ConfigurationError, "037 does not match its pinned digest"):
                Database(self.path).migrate()
        self.assertEqual([], self.backups())
        self.assertEqual(hashlib.sha256((Path(database_module.__file__).parent / "migrations" / "037_effective_policies.sql").read_bytes()).hexdigest(), MIGRATION_DIGESTS[37])

    def test_ledger_is_append_only_and_bounded(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            digest = recorded(connection)
            connection.commit()
            for statement in ("UPDATE effective_policies SET recorded_at='later'", "DELETE FROM effective_policies"):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            # INSERT OR IGNORE by digest is idempotent and never rewrites the row.
            before = connection.execute("SELECT * FROM effective_policies").fetchall()
            connection.execute("INSERT OR IGNORE INTO effective_policies SELECT digest,schema_version,payload_json,repository_profile_id,repository_profile_digest,operating_profile_id,operating_profile_digest,security_floor_digest,'other' FROM effective_policies")
            self.assertEqual(before, connection.execute("SELECT * FROM effective_policies").fetchall())
            for label, row in {
                "bad digest": ("Z" * 64, "{}"), "short digest": ("a" * 63, "{}"), "not json": (HEX, "{nope"), "oversize": (HEX, json.dumps({"x": "y" * 70000})),
            }.items():
                with self.subTest(label), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute("INSERT INTO effective_policies VALUES(?,?,?,?,?,?,?,?,?)", (row[0], "1.0", row[1], "p", HEX, None, None, HEX, "now"))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO effective_policies VALUES(?,?,?,?,?,?,?,?,?)", ("b" * 64, "1.0", "{}", "p", HEX, "op-v1", None, HEX, "now"))  # id without digest
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE attempts SET effective_policy_digest='short' WHERE attempt_id='old'")

    def test_plan_entry_and_open_verifiers_detect_a_weakened_ledger(self) -> None:
        self.assertTrue(MIGRATION_STEPS[37].atomic and MIGRATION_STEPS[37].verifiers)
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            sql = connection.execute("SELECT sql FROM sqlite_master WHERE name='effective_policies_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER effective_policies_immutable_update")
        with self.assertRaisesRegex(ConfigurationError, "schema-37"):
            Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute(sql)
            index = connection.execute("SELECT sql FROM sqlite_master WHERE name='attempts_effective_policy_idx'").fetchone()[0]
            connection.execute("DROP INDEX attempts_effective_policy_idx")
        with self.assertRaisesRegex(ConfigurationError, "schema-37"):
            Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute(index)
        Database(self.path).migrate()  # restored: opens again

    def test_open_replay_detects_a_tampered_payload_and_a_dangling_reference(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            digest = recorded(connection)
            connection.execute("UPDATE attempts SET effective_policy_digest=? WHERE attempt_id='old'", (digest,))
            connection.commit()
        Database(self.path).migrate()  # a resolving reference replays cleanly
        with sqlite3.connect(self.path) as connection:
            connection.execute("UPDATE attempts SET effective_policy_digest=? WHERE attempt_id='old'", ("c" * 64,))
        with self.assertRaisesRegex(ConfigurationError, "names an effective policy that is not recorded"):
            Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("UPDATE attempts SET effective_policy_digest=? WHERE attempt_id='old'", (digest,))
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE name='effective_policies_immutable_update'").fetchone()[0]
            connection.execute("DROP TRIGGER effective_policies_immutable_update")
            body = json.loads(connection.execute("SELECT payload_json FROM effective_policies").fetchone()[0])
            body["policy"]["publish_permitted"] = False
            connection.execute("UPDATE effective_policies SET payload_json=?", (canonical_json_bytes(body).decode(),))
            connection.execute(trigger)
        with self.assertRaisesRegex(ConfigurationError, "canonical replay failed"):
            Database(self.path).migrate()
        self.assertNotEqual(payload_sha256(body), digest)


if __name__ == "__main__":
    unittest.main()
