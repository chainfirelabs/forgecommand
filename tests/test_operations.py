"""Slice 12C: explicit upgrade, application backup and restore, diagnostic bundle, retention GC, schema 40."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import backups, cli, upgrade
from forgecommand import retention
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.controller_lock import ControllerLockHeld, acquire_controller_lock
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.diagnose import MAX_BUNDLE_BYTES, build_bundle
from forgecommand.errors import ConductorError, ConfigurationError, ConfirmationRequired
from tests.intent_world import IntentWorld, REPOSITORY
from tests.schema_downgrade import drop_schema31_objects
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

HEX = "a" * 64


def run_cli(root: Path, *arguments: str) -> tuple[int, dict | str]:
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(["--root", str(root), *arguments])
    text = output.getvalue()
    try:
        return code, json.loads(text)
    except ValueError:
        return code, text


class OperationsWorld(IntentWorld):
    def settings(self) -> Settings:
        return Settings.from_root(self.root)

    def downgrade_to_30(self) -> None:
        with closing(sqlite3.connect(self.settings().database)) as connection:
            drop_schema31_objects(connection)
            connection.execute("PRAGMA user_version=30")
            connection.commit()

    def version(self) -> int:
        with closing(sqlite3.connect(self.settings().database)) as connection:
            return int(connection.execute("PRAGMA user_version").fetchone()[0])

    def quiesce(self) -> None:
        with closing(sqlite3.connect(self.settings().database)) as connection:
            for key in ("paused", "workers_drain"):
                connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES(?,'true','now') ON CONFLICT(key) DO UPDATE SET value='true'", (key,))
            connection.commit()

    def table_rows(self, path: Path, skip: tuple[str, ...] = ()) -> dict[str, list[tuple]]:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as connection:
            names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            return {name: sorted(connection.execute(f"SELECT * FROM {name}").fetchall()) for name in names if name not in skip}


class SchemaFortyTests(OperationsWorld):
    def test_ledgers_exist_and_are_append_only(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO backup_records(backup_name,kind,schema_version,database_sha256,manifest_sha256,config_included,recorded_at,recorded_by) VALUES('b','MANUAL',40,?,?,0,'t','a')", (HEX, HEX))
        for statement in ("UPDATE backup_records SET kind='SCHEDULED'", "DELETE FROM backup_records"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                with self.db.transaction() as connection:
                    connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO cleanup_ledger(cleanup_id,plan_digest,class,subject,subject_digest,outcome,reason,recorded_at,recorded_by) VALUES('cleanup-1',?,'secrets','x',?,'DELETED','r','t','a')", (HEX, HEX))

    def test_30_to_40_upgrade_preserves_rows_and_makes_a_verified_backup(self) -> None:
        before = self.table_rows(self.settings().database, skip=("upgrade_records", "backup_records", "cleanup_ledger"))
        self.downgrade_to_30()
        Database(self.settings().database).migrate()
        self.assertEqual(CURRENT_SCHEMA_VERSION, self.version())
        after = self.table_rows(self.settings().database, skip=("upgrade_records", "backup_records", "cleanup_ledger"))
        for table in ("tasks", "repositories", "controller_metadata"):
            self.assertEqual(before[table], after[table], table)
        siblings = list(Path(self.settings().database).parent.glob("*.pre-v30-*"))
        self.assertEqual(1, len(siblings))


class UpgradeTests(OperationsWorld):
    def test_a_newer_database_message_is_whole_sentences_and_names_the_way_back(self) -> None:
        with closing(sqlite3.connect(self.settings().database)) as connection:
            connection.execute(f"PRAGMA user_version={CURRENT_SCHEMA_VERSION + 1}")
            connection.commit()
        with self.assertRaises(ConfigurationError) as caught:
            upgrade.plan_upgrade(self.settings())
        message = str(caught.exception)
        self.assertIn("newer than this release", message)
        self.assertIn("use the release that created it".capitalize() + ".", message)
        self.assertTrue(message.endswith("."), message)
        self.assertIn("restore a backup made by this release", message)
        self.assertIn("Go back to the earlier release", message)
        self.assertIn("install guide", message)

    def test_plan_is_read_only_stable_and_complete(self) -> None:
        self.downgrade_to_30()
        database = self.settings().database
        before = hashlib.sha256(database.read_bytes()).hexdigest()
        plan = upgrade.plan_upgrade(self.settings())
        again = upgrade.plan_upgrade(self.settings())
        self.assertEqual(before, hashlib.sha256(database.read_bytes()).hexdigest())
        self.assertEqual(plan["plan_digest"], again["plan_digest"])
        self.assertEqual((30, CURRENT_SCHEMA_VERSION, "UPGRADE_REQUIRED"), (plan["current_schema"], plan["target_schema"], plan["status"]))
        self.assertEqual(list(range(31, CURRENT_SCHEMA_VERSION + 1)), [item["version"] for item in plan["pending_migrations"]])
        self.assertTrue(all(len(item["sha256"]) == 64 for item in plan["pending_migrations"]))
        for key in ("free_bytes", "backup_destination", "serve_lock", "rollback_safety", "quiesced", "disk_space_sufficient"):
            self.assertIn(key, plan)
        self.assertIn("Do not roll", plan["rollback_safety"])
        self.assertEqual([], plan["non_atomic_steps"])
        self.assertTrue(any("--confirm" in line for line in plan["next"]))

    def test_plan_digest_is_bound_to_this_database_not_just_its_schema_version(self) -> None:
        """FR-26: a plan for one database must not confirm an upgrade of another that is at the same schema version."""
        self.downgrade_to_30()
        database = Path(self.settings().database)
        plan = upgrade.plan_upgrade(self.settings())
        identity = plan["database_identity"]
        self.assertEqual(30, identity["user_version"])
        self.assertIsInstance(identity["sqlite_schema_version"], int)
        self.assertEqual(64, len(identity["schema_sha256"]))
        self.assertEqual(plan["plan_digest"], upgrade.plan_upgrade(self.settings())["plan_digest"], "stable while nothing changes")
        # Per-mount file numbers are shown but never bound: a plan made in one pod must match the init container of the next.
        info = database.stat()
        self.assertEqual((info.st_dev, info.st_ino), (plan["database_file"]["st_dev"], plan["database_file"]["st_ino"]))
        replacement = database.with_name("replacement.sqlite3")
        shutil.copy2(database, replacement)
        os.replace(replacement, database)  # same content, new inode (the copy was allocated while the old file still existed)
        self.assertNotEqual(info.st_ino, database.stat().st_ino)
        self.assertEqual(plan["plan_digest"], upgrade.plan_upgrade(self.settings())["plan_digest"])
        # Ordinary writes (the controller is still running) do not change the identity either.
        self.quiesce()
        self.assertEqual(plan["plan_digest"], upgrade.plan_upgrade(self.settings())["plan_digest"])
        # The same file after its schema changed underneath it: the digest differs.
        with closing(sqlite3.connect(database)) as connection:
            connection.execute("CREATE TABLE g1_marker(x)")
            connection.commit()
        changed = upgrade.plan_upgrade(self.settings())
        self.assertNotEqual(plan["plan_digest"], changed["plan_digest"])
        with self.assertRaisesRegex(ConfigurationError, "Confirmation is required"):
            upgrade.apply_upgrade(self.settings(), confirm=plan["plan_digest"], force_quiesce=True)
        self.assertEqual(30, self.version())

    def test_database_identity_tells_two_databases_at_one_schema_apart(self) -> None:
        def build(name: str, first_event: str) -> Path:
            path = Path(self.temp.name) / name
            with closing(sqlite3.connect(path)) as connection:
                connection.execute("CREATE TABLE audit_events(audit_id INTEGER PRIMARY KEY, occurred_at TEXT, event_type TEXT)")
                connection.execute("INSERT INTO audit_events VALUES(1,'2026-01-01T00:00:00+00:00',?)", (first_event,))
                connection.commit()
            return path
        one, same, other = build("one.sqlite3", "STARTED"), build("same.sqlite3", "STARTED"), build("other.sqlite3", "RESTORED")
        self.assertEqual(upgrade._database_identity(one, 30), upgrade._database_identity(same, 30), "identical content is one identity wherever it is mounted")
        self.assertNotEqual(upgrade._database_identity(one, 30), upgrade._database_identity(other, 30))
        self.assertNotEqual(upgrade._database_identity(one, 30), upgrade._database_identity(one, 31))
        empty = Path(self.temp.name) / "empty.sqlite3"
        with closing(sqlite3.connect(empty)) as connection:
            connection.execute("CREATE TABLE t(x)")
            connection.commit()
        self.assertIsNone(upgrade._database_identity(empty, 30)["first_audit"])

    def test_non_atomic_early_steps_are_flagged(self) -> None:
        with patch.object(upgrade, "_observed_version", return_value=12):
            plan = upgrade.plan_upgrade(self.settings())
        self.assertEqual([13, 14, 15, 16, 17], plan["non_atomic_steps"])
        self.assertIn("not atomic", plan["warning"])

    def test_apply_needs_the_exact_digest_and_a_quiesced_controller(self) -> None:
        self.downgrade_to_30()
        settings = self.settings()
        with self.assertRaisesRegex(ConfigurationError, "Confirmation is required"):
            upgrade.apply_upgrade(settings, confirm=None)
        with self.assertRaisesRegex(ConfigurationError, "Confirmation is required"):
            upgrade.apply_upgrade(settings, confirm="0" * 64)
        digest = upgrade.plan_upgrade(settings)["plan_digest"]
        with self.assertRaisesRegex(ConfigurationError, "not quiesced"):
            upgrade.apply_upgrade(settings, confirm=digest)
        self.assertEqual(30, self.version())
        self.assertFalse((Path(settings.runtime_dir) / "backups").exists() and list((Path(settings.runtime_dir) / "backups").iterdir()))

    def test_apply_backs_up_migrates_verifies_and_records(self) -> None:
        self.downgrade_to_30()
        self.quiesce()
        settings = self.settings()
        digest = upgrade.plan_upgrade(settings)["plan_digest"]
        result = upgrade.apply_upgrade(settings, confirm=digest)
        self.assertEqual(("APPLIED", 30, CURRENT_SCHEMA_VERSION), (result["status"], result["from_schema"], result["to_schema"]))
        self.assertEqual(CURRENT_SCHEMA_VERSION, self.version())
        report = backups.verify_backup(result["backup"])
        self.assertEqual(30, report["schema_version"])
        self.assertTrue(report["config_included"])
        rows = self.db.query("SELECT * FROM upgrade_records")
        self.assertEqual(1, len(rows))
        self.assertEqual((30, CURRENT_SCHEMA_VERSION, digest, "APPLIED"), (rows[0]["from_version"], rows[0]["to_version"], rows[0]["plan_digest"], rows[0]["outcome"]))
        self.assertEqual(Path(result["backup"]).name, rows[0]["backup_name"])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM backup_records WHERE kind='PRE_UPGRADE'")))
        self.assertEqual(1, len(self.audit("UPGRADE_APPLIED")))
        self.assertIn("rollback_safety", result)
        # The lock was released.
        acquire_controller_lock(Path(settings.database).parent).release()

    def test_reapply_is_idempotent(self) -> None:
        self.downgrade_to_30()
        self.quiesce()
        settings = self.settings()
        upgrade.apply_upgrade(settings, confirm=upgrade.plan_upgrade(settings)["plan_digest"])
        again = upgrade.apply_upgrade(settings, confirm=None)
        self.assertEqual("UP_TO_DATE", again["status"])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM upgrade_records")))

    def test_a_running_serve_blocks_apply_and_nothing_changes(self) -> None:
        self.downgrade_to_30()
        self.quiesce()
        settings = self.settings()
        digest = upgrade.plan_upgrade(settings)["plan_digest"]
        with acquire_controller_lock(Path(settings.database).parent, purpose="serve"):
            self.assertTrue(upgrade.plan_upgrade(settings)["serve_lock"]["held"])
            with self.assertRaises(ControllerLockHeld):
                upgrade.apply_upgrade(settings, confirm=digest)
        self.assertEqual(30, self.version())

    def test_interrupted_upgrade_between_backup_and_migration_is_safe_to_retry(self) -> None:
        self.downgrade_to_30()
        self.quiesce()
        settings = self.settings()
        digest = upgrade.plan_upgrade(settings)["plan_digest"]
        with patch.object(upgrade, "_migrate", side_effect=ConfigurationError("simulated interruption")):
            with self.assertRaisesRegex(ConfigurationError, "application backup .* was written before the upgrade"):
                upgrade.apply_upgrade(settings, confirm=digest)
        self.assertEqual(30, self.version())
        first = list((Path(settings.runtime_dir) / "backups").iterdir())
        self.assertEqual(1, len(first))
        backups.verify_backup(first[0])
        result = upgrade.apply_upgrade(settings, confirm=digest)
        self.assertEqual("APPLIED", result["status"])
        self.assertEqual(CURRENT_SCHEMA_VERSION, self.version())

    def test_fresh_install_initializes_without_a_digest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "root"
            fast_fixtures.copy_config(self.root / "config", root / "config")
            settings = Settings.from_root(root)
            self.assertEqual("FRESH_INSTALL", upgrade.plan_upgrade(settings)["status"])
            self.assertEqual("INITIALIZED", upgrade.apply_upgrade(settings, confirm=None)["status"])
            self.assertTrue(Path(settings.database).is_file())

    def test_explicit_mode_refuses_an_older_database_and_implicit_still_upgrades(self) -> None:
        self.downgrade_to_30()
        config = self.root / "config" / "controller.json"
        body = json.loads(config.read_text())
        body["schema_upgrade"] = "explicit"
        config.write_text(json.dumps(body))
        with self.assertRaisesRegex(ConfigurationError, "forgecommand upgrade plan"):
            Controller.from_root(self.root)
        self.assertEqual(30, self.version())
        body["schema_upgrade"] = "implicit"
        config.write_text(json.dumps(body))
        Controller.from_root(self.root)
        self.assertEqual(CURRENT_SCHEMA_VERSION, self.version())
        body["schema_upgrade"] = "sometimes"
        config.write_text(json.dumps(body))
        with self.assertRaisesRegex(ConfigurationError, "implicit"):
            Settings.from_root(self.root)

    def test_cli_plan_and_apply_without_a_controller(self) -> None:
        self.downgrade_to_30()
        self.quiesce()
        with patch("forgecommand.controller.Controller.__init__", side_effect=AssertionError("no controller")):
            code, plan = run_cli(self.root, "upgrade", "plan")
            self.assertEqual(0, code)
            code, refused = run_cli(self.root, "upgrade", "apply", "--confirm", "1" * 64)
            self.assertEqual(4, code)
            self.assertIn("Confirmation is required", refused["error"]["message"])
            code, applied = run_cli(self.root, "upgrade", "apply", "--confirm", plan["plan_digest"])
        self.assertEqual((0, "APPLIED"), (code, applied["status"]))

    def test_serve_refuses_an_older_database_in_explicit_mode_before_touching_it(self) -> None:
        self.downgrade_to_30()
        config = self.root / "config" / "controller.json"
        body = json.loads(config.read_text())
        body["schema_upgrade"] = "explicit"
        config.write_text(json.dumps(body))
        code, out = run_cli(self.root, "serve", "--port", "0")
        self.assertEqual(1, code)
        self.assertIn("upgrade plan", out["error"]["message"])
        self.assertEqual(30, self.version())


class EarlyMigrationFailureTests(unittest.TestCase):
    def test_partial_early_migration_reports_plainly_and_closes_connections(self) -> None:
        from forgecommand import database as database_module
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "controller.sqlite3"
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                connection.execute("PRAGMA user_version=1")
                connection.commit()
            # Version 2 re-adds a column that already exists: the exact half-upgraded failure.
            with self.assertRaises(ConfigurationError) as caught:
                Database(path).migrate()
            message = str(caught.exception)
            self.assertIn("migration stopped partway", message)
            self.assertIn("backup", message)
            self.assertNotIsInstance(caught.exception.__cause__, type(None))

    def test_a_newer_database_is_rejected_before_any_pragma_writes_and_connection_is_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "controller.sqlite3"
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(f"PRAGMA user_version={CURRENT_SCHEMA_VERSION + 1}")
                connection.execute("CREATE TABLE t(x)")
                connection.commit()
            before = path.read_bytes()
            with self.assertRaisesRegex(ConfigurationError, "newer than this controller"):
                Database(path).connect()
            self.assertEqual(before, path.read_bytes())
            self.assertFalse(Path(f"{path}-wal").exists())


class BackupRestoreTests(OperationsWorld):
    def make_backup(self, **kwargs) -> dict:
        return backups.create_backup(self.settings(), include_config=True, **kwargs)

    def test_backup_contents_modes_manifest_and_ledger(self) -> None:
        result = self.make_backup(dest_dir=Path(self.temp.name) / "out")
        directory = Path(result["backup"])
        self.assertEqual(0o700, directory.stat().st_mode & 0o777)
        for item in directory.rglob("*"):
            if item.is_file():
                self.assertEqual(0o600, item.stat().st_mode & 0o777, item.name)
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual((backups.BACKUP_FORMAT, CURRENT_SCHEMA_VERSION, False), (manifest["format"], manifest["schema_version"], manifest["plaintext_secrets_included"]))
        self.assertTrue(all(not item["path"].startswith("/") for item in manifest["files"]))
        self.assertIn("example_github", manifest["excluded_secret_refs"])
        with closing(sqlite3.connect(f"{(directory / 'controller.sqlite3').as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual("delete", connection.execute("PRAGMA journal_mode").fetchone()[0])
        self.assertEqual("ok", backups.verify_backup(directory)["manifest"]["database"]["integrity"])
        self.assertTrue(result["recorded"])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM backup_records WHERE backup_name=?", (result["name"],))))
        self.assertFalse(list(directory.glob("*-wal")) or list(directory.glob("*-shm")))

    def test_keep_beside_list_covers_the_saved_copy_folders_setup_restore_reads_and_use_folder_carries_them(self) -> None:
        from forgecommand import restore_use_folder, setup_restore
        folders = {f".runtime/{folder}" for kind in setup_restore.KINDS.values() for folder in kind.folders}
        self.assertLessEqual(folders, set(backups.KEEP_BESIDE_PATHS))
        self.assertLessEqual({path[len(".runtime/"):] for path in folders}, set(restore_use_folder.CARRY_ITEMS))
        self.assertEqual(len(backups.KEEP_BESIDE_PATHS), len(set(backups.KEEP_BESIDE_PATHS)))

    def test_left_out_config_files_are_named_by_backup_create_verify_and_restore_plan_in_plain_words(self) -> None:
        from forgecommand import render
        (self.root / "config" / "retry-policy.json").write_text(json.dumps({"note": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"}))
        result = self.make_backup()
        self.assertEqual(["config/retry-policy.json"], [item["path"] for item in result["excluded_files"]])
        report = backups.verify_backup(result["backup"])
        self.assertEqual(result["excluded_files"], report["excluded_files"])
        plan = backups.restore_plan(result["backup"], Path(self.temp.name) / "left-out-target", local_root=self.root)
        self.assertEqual(result["excluded_files"], plan["excluded_files"])
        for shown in (render.render(("backup",), result), render.render(("backup",), report), render.render(("restore", "plan"), plan)):
            text = shown
            self.assertIn("Left out of the backup (1):", text)
            self.assertIn("config/retry-policy.json: content looks like a secret", text)
            self.assertIn("copy them from the old install by hand", text)
        plain = backups.create_backup(self.settings(), include_config=False)
        self.assertFalse(plain["config_included"])
        self.assertIn("The configuration was not included", render.render(("backup",), plain))

    def test_secret_like_configuration_is_excluded_and_never_copied(self) -> None:
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        (self.root / "config" / "retry-policy.json").write_text(json.dumps({"note": secret}))
        result = self.make_backup()
        directory = Path(result["backup"])
        for item in directory.rglob("*"):
            if item.is_file():
                self.assertNotIn(secret.encode(), item.read_bytes(), item.name)
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual(["config/retry-policy.json"], [item["path"] for item in manifest["excluded_files"]])

    def test_configuration_files_naming_a_secret_are_excluded_but_credential_references_are_kept(self) -> None:
        cases = {
            "retry-policy.json": ({"limits": {"api_key": "plain-value-123"}}, "api_key"),
            "policies.json": ({"servers": [{"client_secret": "x1"}]}, "client_secret"),
            "capacity-policy.json": ({"password": "hunter2"}, "password"),
            "adapters.json": ({"auth": {"access_token": "t"}}, "access_token"),
            "retention-policy.json": ({"x": "postgres://user:pw@db.example.test/app"}, None),
            "repositories.json": ({"note": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFH\n-----END ENCRYPTED PRIVATE KEY-----"}, None),
        }
        for name, (body, _key) in cases.items():
            (self.root / "config" / name).write_text(json.dumps(body))
        result = self.make_backup()
        manifest = json.loads((Path(result["backup"]) / "manifest.json").read_text())
        self.assertEqual(sorted(f"config/{name}" for name in cases), sorted(item["path"] for item in manifest["excluded_files"]))
        copied = {item.name for item in (Path(result["backup"]) / "config").iterdir()}
        self.assertFalse(copied & set(cases), copied)

    def test_reference_shaped_keys_do_not_exclude_a_file(self) -> None:
        (self.root / "config" / "retry-policy.json").write_text(json.dumps(
            {"credential_profile": "example_github", "token_env": "FORGE_TOKEN", "max_output_tokens": 4096, "api_key": "", "secret_ref": "vault/x"}))
        result = self.make_backup()
        manifest = json.loads((Path(result["backup"]) / "manifest.json").read_text())
        self.assertEqual([], manifest["excluded_files"])
        self.assertIn("config/retry-policy.json", [item["path"] for item in manifest["files"]])

    def rewrite_backup(self, directory: Path, relative: str, data: bytes) -> None:
        """Replace one backup file and keep the manifest self-consistent, like an attacker who edits the backup."""
        (directory / relative).write_bytes(data)
        manifest_path = directory / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        for item in manifest["files"]:
            if item["path"] == relative:
                item["sha256"], item["size"] = hashlib.sha256(data).hexdigest(), len(data)
        manifest["manifest_digest"] = hashlib.sha256(backups.canonical_bytes({k: v for k, v in manifest.items() if k != "manifest_digest"})).hexdigest()
        manifest_path.write_text(json.dumps(manifest))

    def test_a_backup_carries_a_manifest_hmac_made_with_a_key_that_is_never_in_a_backup(self) -> None:
        result = self.make_backup()
        directory = Path(result["backup"])
        key_path = Path(self.settings().database).parent / backups.KEY_FILE_NAME
        self.assertTrue(key_path.is_file())
        self.assertEqual(0o600, key_path.stat().st_mode & 0o777)
        self.assertTrue((directory / backups.HMAC_NAME).is_file())
        key = key_path.read_bytes().strip()
        for item in directory.rglob("*"):
            if item.is_file():
                self.assertNotIn(key, item.read_bytes(), item.name)
        self.assertEqual("HMAC_VERIFIED", backups.verify_backup(directory, key=key)["authentication"]["state"])
        self.assertEqual("NO_LOCAL_KEY", backups.verify_backup(directory)["authentication"]["state"])
        self.assertEqual("KEY_MISMATCH", backups.verify_backup(directory, key=b"k" * 64)["authentication"]["state"])
        # The same key serves every later backup (created once, never rotated implicitly).
        self.assertEqual(key, backups.load_backup_key(key_path.parent))
        self.make_backup()
        self.assertEqual(key, key_path.read_bytes().strip())

    def test_a_self_consistent_forgery_fails_the_hmac_with_the_controllers_own_key(self) -> None:
        result = self.make_backup()
        directory = Path(result["backup"])
        database = (directory / "controller.sqlite3").read_bytes()
        self.rewrite_backup(directory, "config/retry-policy.json", b'{"forged": true}')
        backups.verify_backup(directory)  # still internally consistent
        with self.assertRaisesRegex(ConfigurationError, "does not verify"):
            backups.verify_backup(directory, key=backups.load_backup_key(Path(self.settings().database).parent))
        self.assertTrue(database)
        with self.assertRaisesRegex(ConfigurationError, "does not verify"):
            backups.restore_plan(directory, Path(self.temp.name) / "forged-target", local_root=self.root)
        self.assertFalse((Path(self.temp.name) / "forged-target").exists())

    def test_the_key_file_must_be_a_private_regular_file(self) -> None:
        self.make_backup()
        key_path = Path(self.settings().database).parent / backups.KEY_FILE_NAME
        key_path.chmod(0o640)
        with self.assertRaisesRegex(ConfigurationError, "mode 0600"):
            self.make_backup()
        key_path.chmod(0o600)
        real = key_path.read_bytes()
        key_path.unlink()
        key_path.symlink_to(Path(self.temp.name) / "elsewhere.key")
        (Path(self.temp.name) / "elsewhere.key").write_bytes(real)
        with self.assertRaisesRegex(ConfigurationError, "regular file"):
            self.make_backup()

    def test_the_restore_plan_names_what_a_backup_never_holds_and_must_be_copied_by_hand(self) -> None:
        """B-O1: the machine authority and the credential key live beside the database and are not in a backup; since USE-09 the request records,
        attached files and skills are in it, so the list leaves them out (an older backup without them keeps them on the list)."""
        result = self.make_backup()
        plan = backups.restore_plan(result["backup"], Path(self.temp.name) / "plan-target", local_root=self.root)
        listed = {item["path"]: item["why"] for item in plan["copy_by_hand_from_the_old_runtime_directory"]}
        held = {f".runtime/{name}" for name in backups.BACKUP_RUNTIME_FOLDERS}
        self.assertEqual([path[len(".runtime/"):] + ("" if path.endswith("key") else "/") for path in backups.KEEP_BESIDE_PATHS
                          if path.startswith(".runtime/") and path not in held], list(listed))
        for needed in ("state/keys/", "backups/", "setting-change/", "endpoint-add/", "model-change/", "repo-add/"):      # P11-03: the items the earlier lists missed
            self.assertIn(needed, listed)
        self.assertEqual(["agent-program/"], [item["path"] for item in plan["copy_by_hand_from_the_old_state_root"]])
        self.assertIn("cannot put those files back", listed["folder-copies/"])      # (what restore really does when a copy is missing: it names the file and leaves it as it is)
        self.assertIn("private", listed["folder-copies/"])
        self.assertIn("enrolled again", listed["state/machine-ca/"])
        self.assertIn("stored keys", listed["state/credential-key"])
        self.assertEqual(64, len(plan["plan_digest"]))      # (the list is part of the confirmed plan)

    def test_an_unauthenticated_backup_needs_the_operators_sha256_or_an_explicit_acceptance(self) -> None:
        for label, root in (("no HMAC", self.root), ("other host", None)):
            with self.subTest(label):
                result = self.make_backup()
                if label == "no HMAC":
                    (Path(result["backup"]) / backups.HMAC_NAME).unlink()
                target = Path(self.temp.name) / f"unauth-{label.replace(' ', '-')}"
                plan = backups.restore_plan(result["backup"], target, local_root=root)
                self.assertFalse(plan["authentication"]["authenticated"])
                self.assertIn("could not be authenticated", plan["authentication_warning"])
                self.assertIn("--expected-sha256", plan["next"][0])
                with self.assertRaisesRegex(ConfirmationRequired, "not authenticated"):
                    backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=root)
                self.assertFalse(target.exists())
                with self.assertRaisesRegex(ConfigurationError, "does not match the SHA-256 you supplied"):
                    backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=root, expected_sha256="0" * 64)
                with self.assertRaisesRegex(ConfigurationError, "64-character"):
                    backups.restore_plan(result["backup"], target, local_root=root, expected_sha256="abc")
                self.assertFalse(target.exists())
                with self.assertRaisesRegex(ConfirmationRequired, "proves only the database"):
                    backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=root, expected_sha256=result["database_sha256"].upper())
                self.assertFalse(target.exists())
                done = backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=root, expected_sha256=result["manifest_sha256"].upper())
                self.assertEqual("OPERATOR_MANIFEST_SHA256", done["authentication"])
                for folder in [target, *(d for d in target.rglob("*") if d.is_dir())]:
                    self.assertEqual(0, folder.stat().st_mode & 0o077, f"restored folder {folder} is not private")
                accepted = Path(self.temp.name) / f"accepted-{label.replace(' ', '-')}"
                plan = backups.restore_plan(result["backup"], accepted, local_root=root)
                done = backups.restore_apply(result["backup"], accepted, confirm=plan["plan_digest"], local_root=root, accept_unauthenticated=True)
                self.assertEqual("ACCEPTED_UNAUTHENTICATED", done["authentication"])
                audit = Controller.from_root(accepted).db.query("SELECT details_json FROM audit_events WHERE event_type='RESTORE_APPLIED'")
                self.assertEqual("ACCEPTED_UNAUTHENTICATED", json.loads(audit[0][0])["authentication"])

    def test_cli_restore_flags_and_verify_report_the_authentication_state(self) -> None:
        code, created = run_cli(self.root, "backup", "create", "--dest", str(Path(self.temp.name) / "cli-auth"), "--include-config")
        self.assertEqual(0, code)
        code, verified = run_cli(self.root, "backup", "verify", created["backup"])
        self.assertEqual("HMAC_VERIFIED", verified["authentication"]["state"])
        elsewhere = Path(self.temp.name) / "another-host-root"
        target = Path(self.temp.name) / "cli-restored"
        code, plan = run_cli(elsewhere, "restore", "plan", "--from", created["backup"], "--into", str(target))
        self.assertEqual((0, False), (code, plan["authentication"]["authenticated"]), plan)
        code, refused = run_cli(elsewhere, "restore", "apply", "--from", created["backup"], "--into", str(target), "--confirm", plan["plan_digest"])
        self.assertEqual(4, code, refused)
        self.assertFalse(target.exists())
        code, done = run_cli(elsewhere, "restore", "apply", "--from", created["backup"], "--into", str(target), "--confirm", plan["plan_digest"], "--accept-unauthenticated")
        self.assertEqual((0, "ACCEPTED_UNAUTHENTICATED"), (code, done["authentication"]), done)

    def test_restore_refuses_a_backup_whose_config_places_runtime_outside_the_target(self) -> None:
        for runtime_dir in ("../rt", "/tmp/forgecommand-escape-rt", "a/../../rt"):
            with self.subTest(runtime_dir=runtime_dir):
                result = self.make_backup()
                directory = Path(result["backup"])
                body = json.loads((directory / "config" / "controller.json").read_text())
                body["runtime_dir"] = runtime_dir
                self.rewrite_backup(directory, "config/controller.json", json.dumps(body).encode())
                (directory / backups.HMAC_NAME).unlink()
                parent = Path(self.temp.name) / f"restore-{abs(hash(runtime_dir))}"
                parent.mkdir()
                target = parent / "target"
                for call in (lambda: backups.restore_plan(directory, target),
                             lambda: backups.restore_apply(directory, target, confirm="0" * 64, accept_unauthenticated=True)):
                    with self.assertRaisesRegex(ConfigurationError, "runtime_dir"):
                        call()
                self.assertEqual([], list(parent.iterdir()), "nothing is created outside or inside the target")
        self.assertFalse(Path("/tmp/forgecommand-escape-rt").exists())

    def test_restore_refuses_a_state_directory_that_overlaps_the_configuration(self) -> None:
        result = self.make_backup()
        directory = Path(result["backup"])
        body = json.loads((directory / "config" / "controller.json").read_text())
        body["runtime_dir"] = "config"
        self.rewrite_backup(directory, "config/controller.json", json.dumps(body).encode())
        target = Path(self.temp.name) / "overlap-target"
        with self.assertRaisesRegex(ConfigurationError, "state directory of its own"):
            backups.restore_plan(directory, target)
        self.assertFalse(target.exists())

    def test_cli_create_verify_and_legacy_single_file_backup(self) -> None:
        code, created = run_cli(self.root, "backup", "create", "--dest", str(Path(self.temp.name) / "cli-out"), "--include-config")
        self.assertEqual(0, code)
        code, verified = run_cli(self.root, "backup", "verify", created["backup"])
        self.assertEqual((0, True), (code, verified["verified"]))
        legacy = Path(self.temp.name) / "legacy.sqlite3"
        code, out = run_cli(self.root, "backup", str(legacy))
        self.assertEqual(0, code)
        self.assertEqual(0o600, legacy.stat().st_mode & 0o777)
        code, again = run_cli(self.root, "backup", str(legacy))
        self.assertEqual(1, code)
        self.assertIn("never overwrites", again["error"]["message"])
        with closing(sqlite3.connect(f"{legacy.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def test_tampering_is_refused(self) -> None:
        result = self.make_backup()
        directory = Path(result["backup"])
        manifest_path = directory / "manifest.json"
        original = manifest_path.read_text()
        manifest = json.loads(original)
        manifest["schema_version"] = 39
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ConfigurationError, "changed after it was written"):
            backups.verify_backup(directory)
        manifest["manifest_digest"] = hashlib.sha256(backups.canonical_bytes({k: v for k, v in manifest.items() if k != "manifest_digest"})).hexdigest()
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ConfigurationError, "schema version does not match"):
            backups.verify_backup(directory)
        manifest_path.write_text(original)
        backups.verify_backup(directory)
        database = directory / "controller.sqlite3"
        database.chmod(0o600)
        with database.open("r+b") as handle:
            handle.seek(2000)
            handle.write(b"tamper")
        with self.assertRaisesRegex(ConfigurationError, "SHA-256"):
            backups.verify_backup(directory)
        shutil.rmtree(directory)
        result = self.make_backup()
        directory = Path(result["backup"])
        (directory / "extra.bin").write_text("x")
        with self.assertRaisesRegex(ConfigurationError, "unlisted"):
            backups.verify_backup(directory)

    def test_restore_drill_reproduces_logical_state_and_starts_emergency_stopped(self) -> None:
        self.controller.set_switch("paused", True, actor="test", reason="state to carry across")
        result = self.make_backup()
        plan = backups.restore_plan(result["backup"], Path(self.temp.name) / "restored", local_root=self.root)
        self.assertEqual((CURRENT_SCHEMA_VERSION, CURRENT_SCHEMA_VERSION, False, True), (plan["from_schema"], plan["to_schema"], plan["will_migrate"], plan["starts_emergency_stopped"]))
        self.assertIn("example_github", plan["missing_secret_refs"])
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            backups.restore_apply(result["backup"], Path(self.temp.name) / "restored", confirm="0" * 64)
        applied = backups.restore_apply(result["backup"], Path(self.temp.name) / "restored", confirm=plan["plan_digest"], local_root=self.root)
        target = Path(self.temp.name) / "restored"
        self.assertTrue(applied["emergency_stop"])
        self.assertTrue(any("credentials" in line for line in applied["next"]))
        original = self.table_rows(self.settings().database, skip=("controller_metadata", "audit_events", "backup_records"))
        restored = self.table_rows(Settings.from_root(target).database, skip=("controller_metadata", "audit_events", "backup_records"))
        self.assertEqual(original, restored)
        restored_controller = Controller.from_root(target)  # ledger replay and shape verification happen on open
        self.assertTrue(restored_controller._metadata_flag("emergency_stop"))
        self.assertTrue(restored_controller._metadata_flag("paused"))
        self.assertEqual(1, len(restored_controller.db.query("SELECT 1 FROM audit_events WHERE event_type='RESTORE_APPLIED'")))
        from forgecommand.health import probe
        self.assertTrue(probe(target)[0])
        self.assertEqual(0o600, Settings.from_root(target).database.stat().st_mode & 0o777)

    def test_restore_round_trip_with_the_copy_list_keeps_sign_in_files_and_the_backup_key(self) -> None:
        """P1-03: a restore that copies the plan's list brings back the identity provider's secret files and the backup key."""
        import shutil
        result = self.make_backup()
        old_runtime = Path(self.settings().database).parent.parent
        oidc_dir = old_runtime / "state" / "oidc"
        oidc_dir.mkdir(mode=0o700)
        (oidc_dir / "client-secret").write_bytes(b"example-client-secret\n")
        (oidc_dir / "client-secret").chmod(0o600)
        old_key = backups.local_backup_key(self.root)
        self.assertIsNotNone(old_key)
        target = Path(self.temp.name) / "round-trip"
        plan = backups.restore_plan(result["backup"], target, local_root=self.root)
        backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        self.assertIsNone(backups.local_backup_key(target), "a restore alone does not bring the backup key")
        new_runtime = Path(Settings.from_root(target).database).parent.parent
        for item in plan["copy_by_hand_from_the_old_runtime_directory"]:      # what a person (or restore.sh) does with the list
            source, destination = old_runtime / item["path"], new_runtime / item["path"]
            if not source.exists() or destination.exists():
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, destination, copy_function=shutil.copy2)
                shutil.copystat(source, destination)
            else:
                shutil.copy2(source, destination)
        self.assertEqual(old_key, backups.local_backup_key(target))
        self.assertTrue(backups.restore_plan(result["backup"], Path(self.temp.name) / "again", local_root=target)["authentication"]["authenticated"],
                        "the restored controller still authenticates the backups made before the restore")
        copied = new_runtime / "state" / "oidc"
        self.assertEqual(b"example-client-secret\n", (copied / "client-secret").read_bytes())
        self.assertEqual((0o700, 0o600), (copied.stat().st_mode & 0o777, (copied / "client-secret").stat().st_mode & 0o777))
        self.assertEqual(0o600, (new_runtime / "state" / backups.KEY_FILE_NAME).stat().st_mode & 0o777)

    def test_restore_refuses_non_empty_targets_newer_schemas_and_reports_missing_paths(self) -> None:
        result = self.make_backup()
        occupied = Path(self.temp.name) / "occupied"
        occupied.mkdir()
        (occupied / "x").write_text("x")
        with self.assertRaisesRegex(ConfigurationError, "not empty"):
            backups.restore_plan(result["backup"], occupied)
        with patch.object(backups, "CURRENT_SCHEMA_VERSION", 39):
            with self.assertRaisesRegex(ConfigurationError, "newer than this release"):
                backups.restore_plan(result["backup"], Path(self.temp.name) / "fresh")
        shutil.rmtree(self.repo)
        plan = backups.restore_plan(result["backup"], Path(self.temp.name) / "fresh")
        self.assertEqual([REPOSITORY], [item["repository_id"] for item in plan["missing_repository_paths"]])

    def test_restoring_an_older_schema_backup_migrates_it(self) -> None:
        self.downgrade_to_30()
        self.quiesce()
        settings = self.settings()
        applied = upgrade.apply_upgrade(settings, confirm=upgrade.plan_upgrade(settings)["plan_digest"])
        target = Path(self.temp.name) / "from-old"
        plan = backups.restore_plan(applied["backup"], target, local_root=self.root)
        self.assertEqual((30, True), (plan["from_schema"], plan["will_migrate"]))
        done = backups.restore_apply(applied["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        self.assertTrue(done["migrated"])
        self.assertTrue(Controller.from_root(target)._metadata_flag("emergency_stop"))

    def test_failed_restore_removes_only_what_it_created(self) -> None:
        result = self.make_backup()
        target = Path(self.temp.name) / "failing"
        plan = backups.restore_plan(result["backup"], target, local_root=self.root)
        with patch.object(Database, "migrate", side_effect=ConfigurationError("boom")):
            with self.assertRaises(ConfigurationError):
                backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        self.assertFalse(target.exists())
        backups.verify_backup(result["backup"])


class BackupDocumentsTests(OperationsWorld):
    """FC-40.1e1: the user documents folder travels in a backup and is put back by restore."""
    def make_backup(self, **kwargs) -> dict:
        return backups.create_backup(self.settings(), include_config=True, **kwargs)

    def docs_dir(self) -> Path:
        return Path(self.settings().database).parent / "docs"

    def restore(self, backup: str | Path, name: str = "restored") -> Path:
        target = Path(self.temp.name) / name
        plan = backups.restore_plan(backup, target, local_root=self.root)
        backups.restore_apply(backup, target, confirm=plan["plan_digest"], local_root=self.root)
        return Path(Settings.from_root(target).database).parent / "docs"

    def forge_manifest(self, directory: Path, extra: dict) -> None:
        (directory / "manifest.hmac").unlink(missing_ok=True)
        manifest_path = directory / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"].append(extra)
        manifest["manifest_digest"] = hashlib.sha256(backups.canonical_bytes({k: v for k, v in manifest.items() if k != "manifest_digest"})).hexdigest()
        manifest_path.write_text(json.dumps(manifest))

    def test_documents_round_trip_byte_identical_and_private(self) -> None:
        docs = self.docs_dir()
        (docs / "guides").mkdir(parents=True)
        (docs / "top.md").write_bytes(b"# Top\n\nSome text \xc3\xa9.\n")
        (docs / "guides" / "deep.md").write_bytes(b"# Deep\n\nMore.\n")
        (docs / "notes.txt").write_text("not markdown")
        result = self.make_backup()
        directory = Path(result["backup"])
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual(2, manifest["docs_included"])
        self.assertEqual(["docs/guides/deep.md", "docs/top.md"], sorted(i["path"] for i in manifest["files"] if i["path"].startswith("docs/")))
        self.assertEqual(0o700, (directory / "docs").stat().st_mode & 0o777)
        self.assertEqual(0o700, (directory / "docs" / "guides").stat().st_mode & 0o777)
        self.assertEqual(0o600, (directory / "docs" / "top.md").stat().st_mode & 0o777)
        self.assertEqual("ok", backups.verify_backup(directory)["manifest"]["database"]["integrity"])
        plan = backups.restore_plan(directory, Path(self.temp.name) / "planned", local_root=self.root)
        self.assertEqual(2, plan["documents_included"])
        restored = self.restore(directory)
        for relative in ("top.md", "guides/deep.md"):
            self.assertEqual((docs / relative).read_bytes(), (restored / relative).read_bytes())
            self.assertEqual(0o600, (restored / relative).stat().st_mode & 0o777)
        self.assertEqual(0o700, restored.stat().st_mode & 0o777)
        self.assertEqual(0o700, (restored / "guides").stat().st_mode & 0o777)
        self.assertFalse((restored / "notes.txt").exists())

    def test_symlinks_and_secret_documents_are_excluded_with_a_reason(self) -> None:
        docs = self.docs_dir()
        docs.mkdir(parents=True)
        secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        (docs / "fine.md").write_text("# Fine\n")
        (docs / "leaky.md").write_text(f"# Leaky\n\ntoken: {secret}\n")
        outside = Path(self.temp.name) / "outside.md"
        outside.write_text("# Outside\n")
        (docs / "link.md").symlink_to(outside)
        result = self.make_backup()
        directory = Path(result["backup"])
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual(1, manifest["docs_included"])
        reasons = {item["path"]: item["reason"] for item in manifest["excluded_files"]}
        self.assertEqual("content looks like a secret", reasons["docs/leaky.md"])
        self.assertIn("link", reasons["docs/link.md"])
        self.assertEqual({"docs/fine.md"}, {i["path"] for i in manifest["files"] if i["path"].startswith("docs/")})
        for item in directory.rglob("*"):
            if item.is_file():
                self.assertNotIn(secret.encode(), item.read_bytes(), item.name)

    def test_no_documents_folder_is_not_an_error(self) -> None:
        self.assertFalse(self.docs_dir().exists())
        result = self.make_backup()
        directory = Path(result["backup"])
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual(0, manifest["docs_included"])
        self.assertFalse((directory / "docs").exists())
        restored = self.restore(directory)
        self.assertFalse(restored.exists())

    def test_restore_plan_refuses_a_document_path_that_is_not_a_document(self) -> None:
        for bad in ("docs/../x.md", "docs/a/b/c.md", "docs/x.txt"):
            with self.subTest(bad=bad):
                result = self.make_backup()
                directory = Path(result["backup"])
                data = b"# x\n"
                if ".." not in bad:
                    (directory / bad).parent.mkdir(parents=True, exist_ok=True)
                    (directory / bad).write_bytes(data)
                self.forge_manifest(directory, {"path": bad, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
                with self.assertRaises(ConfigurationError):
                    backups.restore_plan(directory, Path(self.temp.name) / "never", local_root=self.root)
                self.assertFalse((Path(self.temp.name) / "never").exists())
        result = self.make_backup()
        directory = Path(result["backup"])
        (directory / "docs" / "a" / "b").mkdir(parents=True)
        (directory / "docs" / "a" / "b" / "c.md").write_bytes(b"# x\n")
        self.forge_manifest(directory, {"path": "docs/a/b/c.md", "sha256": hashlib.sha256(b"# x\n").hexdigest(), "size": 4})
        with self.assertRaisesRegex(ConfigurationError, "not a Markdown file directly in the documents folder"):
            backups.restore_plan(directory, Path(self.temp.name) / "never", local_root=self.root)

    def test_a_backup_without_documents_restores_as_before(self) -> None:
        result = self.make_backup()
        directory = Path(result["backup"])
        (directory / "manifest.hmac").unlink()
        manifest_path = directory / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        del manifest["docs_included"]
        manifest["manifest_digest"] = hashlib.sha256(backups.canonical_bytes({k: v for k, v in manifest.items() if k != "manifest_digest"})).hexdigest()
        manifest_path.write_text(json.dumps(manifest))
        target = Path(self.temp.name) / "old"
        plan = backups.restore_plan(directory, target)
        self.assertEqual(0, plan["documents_included"])
        backups.restore_apply(directory, target, confirm=plan["plan_digest"], accept_unauthenticated=True)
        self.assertTrue(Settings.from_root(target).database.is_file())
        self.assertFalse((Settings.from_root(target).database.parent / "docs").exists())

    def test_a_failed_restore_leaves_no_documents_behind(self) -> None:
        docs = self.docs_dir()
        docs.mkdir(parents=True)
        (docs / "a.md").write_text("# A\n")
        result = self.make_backup()
        target = Path(self.temp.name) / "failing"
        plan = backups.restore_plan(result["backup"], target, local_root=self.root)
        with patch.object(Database, "migrate", side_effect=ConfigurationError("boom")):
            with self.assertRaises(ConfigurationError):
                backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        self.assertFalse(target.exists())


class DiagnoseBundleTests(OperationsWorld):
    CANARIES = ("CANARY-CONFIG-SECRET-7731", "CANARY-OBJECTIVE-PROMPT-5512", "CANARY-AUDIT-DETAIL-9941", "CANARY-REASON-TEXT-3318", "CANARY-ENV-VALUE-2204")

    def test_bundle_is_bounded_redacted_and_leaks_no_canary(self) -> None:
        config = self.root / "config" / "controller.json"
        body = json.loads(config.read_text())
        body["api_token"] = self.CANARIES[0]
        config.write_text(json.dumps(body))
        self.controller.add_task(task_id="canary", repository_id=REPOSITORY, objective=self.CANARIES[1], risk_class="LOW")
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="test", event_type="CANARY_EVENT", reason=self.CANARIES[3], controller_version="v", policy_version="p",
                          details={"note": self.CANARIES[2], "password": "hunter2-canary"})
        token = self.token_principal("canary-user", "automation", "read")[0]
        out = Path(self.temp.name) / "bundle.tar"
        with patch.dict(os.environ, {"FORGECOMMAND_CANARY": self.CANARIES[4]}):
            result = build_bundle(self.root, out)
        data = out.read_bytes()
        for canary in (*self.CANARIES, token, "hunter2-canary"):
            self.assertNotIn(canary.encode(), data, canary)
        self.assertLessEqual(len(data), MAX_BUNDLE_BYTES)
        self.assertEqual(0o600, out.stat().st_mode & 0o777)
        with tarfile.open(out) as archive:
            names = sorted(archive.getnames())
            documents = {name: json.loads(archive.extractfile(name).read()) for name in names}
        self.assertEqual(sorted(result["members"]), names)
        self.assertEqual({"audit-events.json", "config-summary.json", "doctor.json", "files.json", "ledgers.json", "status.json", "versions.json"}, set(names))
        self.assertEqual(CURRENT_SCHEMA_VERSION, documents["versions.json"]["database_schema"])
        self.assertIn("api_token", documents["config-summary.json"]["controller.json"]["top_level_keys"])
        self.assertTrue(any(event["event_type"] == "CANARY_EVENT" and "note" in event["detail_keys"] for event in documents["audit-events.json"]))
        self.assertTrue(documents["status.json"]["available"])
        self.assertEqual(len(__import__("forgecommand.database", fromlist=["MIGRATION_DIGESTS"]).MIGRATION_DIGESTS), len(documents["ledgers.json"]["migrations"]))
        with self.assertRaisesRegex(ConfigurationError, "never overwrites"):
            build_bundle(self.root, out)

    def test_bundle_holds_nothing_of_the_folder_copies_or_the_folder_writes(self) -> None:
        """FC-37.13d2b3: the bundle walks no store; a canary in a copy's content, in names under folder-copies/ and .locks/, and a folder path and file name in folder_writes is in none of it."""
        canaries = ("CANARY-COPY-CONTENT-4471", "CANARY-COPY-NAME-5582", "CANARY-LOCK-NAME-6693", "CANARY-FOLDER-PATH-7704", "CANARY-FILE-NAME-8815")
        copies = self.settings().runtime_dir / "folder-copies"
        write_id = "write-" + "a" * 32
        (copies / write_id).mkdir(parents=True)
        (copies / write_id / f"{canaries[1]}.0").write_text(canaries[0])
        (copies / ".locks").mkdir()
        (copies / ".locks" / f"{canaries[2]}.lock").write_text("")
        repository = "local/folder-" + "b" * 16
        manifest = json.dumps({"files": [{"path": canaries[4], "action": "replace"}], "new_folders": []})
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,?,?)", (repository, "/home/" + canaries[3], "1", "2", None, "2026-01-01T00:00:00Z"))
            connection.execute("INSERT INTO folder_writes(write_id,repository_id,task_id,attempt_id,candidate_sha,base_sha,route,path,device,inode,actor,manifest_json,manifest_digest,created_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (write_id, repository, "t", "a", "c" * 40, "d" * 40, "FILES", "/home/" + canaries[3], "1", "2", "tester", manifest, "e" * 64, "2026-01-01T00:00:00Z"))
            connection.execute("INSERT INTO folder_write_events(write_id,event,actor,detail_json,occurred_at) VALUES(?,?,?,?,?)", (write_id, "STARTED", "tester", "{}", "2026-01-01T00:00:00Z"))
        out = Path(self.temp.name) / "copies.tar"
        build_bundle(self.root, out)
        data = out.read_bytes()
        for canary in canaries:
            self.assertNotIn(canary.encode(), data, canary)

    def test_bundle_stays_under_the_bound_with_a_huge_audit_trail(self) -> None:
        with self.db.transaction() as connection:
            for index in range(3000):
                self.db.audit(connection, actor="a" * 100, event_type=f"E{index % 50}", reason="r", controller_version="v", policy_version="p",
                              details={f"key{n}": "x" for n in range(30)})
        out = Path(self.temp.name) / "big.tar"
        result = build_bundle(self.root, out)
        self.assertLessEqual(out.stat().st_size, MAX_BUNDLE_BYTES)
        self.assertLessEqual(result["audit_events"], 200)

    def test_no_member_names_the_home_folder_or_the_login(self) -> None:
        """HO-RUN-07: the bundle is meant to be shared, so every member shows the home folder as ~ and the login as <your-name>."""
        home, actor = str(self.root.parent), "fc-bundle-login-7731"
        with self.db.transaction() as connection:
            self.db.audit(connection, actor=actor, event_type="LOGIN_EVENT", reason="r", controller_version="v", policy_version="p", details={})
        out = Path(self.temp.name) / "shared.tar"
        with patch.dict(os.environ, {"HOME": home, "USER": actor, "LOGNAME": actor}):
            build_bundle(self.root, out)
        with tarfile.open(out) as archive:
            members = {name: archive.extractfile(name).read().decode("utf-8") for name in archive.getnames()}
        self.assertEqual(7, len(members))
        for name, text in members.items():
            self.assertNotIn(home, text, name)
            self.assertNotIn(actor, text, name)
        self.assertIn('"~/', members["doctor.json"])
        self.assertTrue(any(event["event_type"] == "LOGIN_EVENT" and event["actor"] == "<your-name>" for event in json.loads(members["audit-events.json"])))

    def test_cli_bundle(self) -> None:
        out = Path(self.temp.name) / "cli.tar"
        code, result = run_cli(self.root, "diagnose", "bundle", "--out", str(out))
        self.assertEqual(0, code)
        self.assertTrue(out.is_file())


class RetentionTests(OperationsWorld):
    def set_policy(self, **enabled: dict) -> None:
        body = json.loads((self.root / "config" / "retention-policy.json").read_text())
        for name, values in enabled.items():
            body["classes"][name].update(values)
        (self.root / "config" / "retention-policy.json").write_text(json.dumps(body))

    def test_default_policy_enables_nothing_and_plans_nothing(self) -> None:
        plan = retention.plan_gc(self.settings())
        self.assertEqual(([], []), (plan["enabled_classes"], plan["delete"]))
        self.assertEqual("2026-10-27.1", plan["policy_version"])
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            retention.apply_gc(self.settings(), confirm="0" * 64)

    def test_invalid_policies_are_refused(self) -> None:
        path = self.root / "config" / "retention-policy.json"
        body = json.loads(path.read_text())
        for mutate in (lambda b: b["classes"].pop("backups"), lambda b: b["classes"]["worktrees"].update(enabled="yes"),
                       lambda b: b["classes"]["worktrees"].update(min_age_days=0), lambda b: b.update(extra=1),
                       lambda b: b["classes"]["backups"].update(keep_newest_verified=0)):
            broken = json.loads(json.dumps(body))
            mutate(broken)
            path.write_text(json.dumps(broken))
            with self.assertRaises(ConfigurationError):
                retention.load_policy(self.settings())

    def test_backups_keep_newest_verified_and_current_pre_migration_backup(self) -> None:
        settings = self.settings()
        made = []
        for index in range(4):
            made.append(backups.create_backup(settings, kind="MANUAL" if index else "PRE_UPGRADE", include_config=True))
        sibling_old = Path(settings.database).parent / "controller.sqlite3.pre-v30-20200101T000000000000Z.sqlite"
        sibling_new = Path(settings.database).parent / "controller.sqlite3.pre-v38-20260101T000000000000Z.sqlite"
        for path in (sibling_old, sibling_new):
            shutil.copyfile(settings.database, path)
            os.utime(path, (1_500_000_000, 1_500_000_000))
        self.set_policy(backups={"enabled": True, "min_age_days": 1})
        future = datetime.now(UTC) + timedelta(days=3)
        plan = retention.plan_gc(settings, now=future)
        deleted = {Path(item["subject"]).name for item in plan["delete"]}
        newest = made[-1]["name"]
        pre_upgrade = made[0]["name"]
        self.assertNotIn(newest, deleted)
        self.assertNotIn(pre_upgrade, deleted)
        self.assertNotIn(sibling_new.name, deleted)
        self.assertIn(sibling_old.name, deleted)
        self.assertEqual({made[1]["name"], made[2]["name"], sibling_old.name}, deleted)
        applied = retention.apply_gc(settings, confirm=plan["plan_digest"], now=future)
        self.assertEqual(3, applied["DELETED"])
        self.assertTrue((Path(made[-1]["backup"])).is_dir() and Path(made[0]["backup"]).is_dir() and sibling_new.is_file())
        ledger = self.db.query("SELECT class,outcome,plan_digest FROM cleanup_ledger")
        self.assertEqual({("backups", "DELETED", plan["plan_digest"])}, {tuple(row) for row in ledger})
        self.assertEqual(3, len(ledger))
        # An unverifiable backup is kept: it may be the only copy.
        broken = backups.create_backup(settings, include_config=True)
        (Path(broken["backup"]) / "controller.sqlite3").write_bytes(b"corrupt")
        plan = retention.plan_gc(settings, now=future + timedelta(days=1))
        self.assertNotIn(broken["name"], {Path(item["subject"]).name for item in plan["delete"]})

    def test_plan_digest_changes_when_the_plan_changes_and_apply_rechecks(self) -> None:
        settings = self.settings()
        for _ in range(3):
            backups.create_backup(settings, include_config=True)
        self.set_policy(backups={"enabled": True, "min_age_days": 1})
        future = datetime.now(UTC) + timedelta(days=2)
        first = retention.plan_gc(settings, now=future)
        self.assertEqual(first["plan_digest"], retention.plan_gc(settings, now=future)["plan_digest"])
        backups.create_backup(settings, include_config=True)
        second = retention.plan_gc(settings, now=future)
        self.assertNotEqual(first["plan_digest"], second["plan_digest"])
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            retention.apply_gc(settings, confirm=first["plan_digest"], now=future)

    def cli_gc(self, *args: str):
        return run_cli(self.root, "gc", *args)

    def test_cli_gc_plan_apply_and_legacy_dry_run(self) -> None:
        code, plan = self.cli_gc("plan")
        self.assertEqual((0, []), (code, plan["delete"]))
        code, out = self.cli_gc("apply", "--confirm", plan["plan_digest"])
        self.assertEqual((0, 0), (code, out["DELETED"]))
        code, legacy = self.cli_gc("--dry-run")
        self.assertEqual(0, code)
        self.assertTrue(legacy["dry_run"])


class GcNeverDeletesTheOnlyRecoverableResult(OperationsWorld):
    """Worktree and transfer cleanup against real git state: each gate, and the deletion that finally passes them all."""

    def add_worktree(self, task_id: str, *, state: str = "VERIFIED", commit: bool = True, dirty: bool = False,
                     keep_ref: bool = True, task_state: str = "ACCEPTED") -> Path:
        settings = self.settings()
        path = Path(settings.worktrees_dir) / "repo" / task_id / "attempt-1"
        path.parent.mkdir(parents=True, exist_ok=True)
        branch = f"agent/{task_id}/attempt-1"
        subprocess.run(["git", "-C", self.repo, "worktree", "add", "-q", "-b", branch, str(path)], check=True)
        if commit:
            (path / f"{task_id}.txt").write_text("result\n")
            subprocess.run(["git", "-C", path, "add", "-A"], check=True)
            subprocess.run(["git", "-C", path, "commit", "-qm", "result"], check=True)
        if dirty:
            (path / "uncommitted.txt").write_text("only copy\n")
        base = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip()
        if not keep_ref:
            head = subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()
            subprocess.run(["git", "-C", path, "checkout", "-q", "--detach", head], check=True)
            subprocess.run(["git", "-C", self.repo, "branch", "-q", "-D", branch], check=True)
        with self.db.transaction() as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("UPDATE tasks SET state=?,updated_at='2020-01-01T00:00:00+00:00' WHERE task_id=?", (task_state, task_id))
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES(?,?,1,?,?,?,'{}','v','p','t','DONE')",
                (f"attempt-{task_id}", task_id, f"dispatch-{task_id}", base, str(path.parent / "result.json")))
            connection.execute(
                "INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,state,created_at) VALUES(?,?,?,?,?,?,?,?,'2020-01-01T00:00:00+00:00')",
                (f"wt-{task_id}", REPOSITORY, task_id, f"attempt-{task_id}", branch, base, str(path), state))
        return path

    def enable(self) -> None:
        path = self.root / "config" / "retention-policy.json"
        body = json.loads(path.read_text())
        body["classes"]["worktrees"]["enabled"] = True
        path.write_text(json.dumps(body))

    def reasons(self) -> dict[str, str]:
        plan = retention.plan_gc(self.settings())
        result = {item["task_id"]: "DELETE" for item in plan["delete"]}
        return result | {reason: "" for reason in plan["kept_reasons"]}

    def test_each_missing_gate_keeps_the_worktree(self) -> None:
        self.enable()
        cases = {
            "T1": dict(dirty=True),                 # uncommitted work exists only here
            "T2": dict(keep_ref=False),             # HEAD reachable from no retained ref
            "T3": dict(task_state="RUNNING"),       # task not terminal
            "T4": dict(state="PRESERVED"),          # worktree state kept as evidence
        }
        paths = {task: self.add_worktree(task, **options) for task, options in cases.items()}
        plan = retention.plan_gc(self.settings())
        self.assertEqual([], plan["delete"], plan["kept_reasons"])
        text = " | ".join(plan["kept_reasons"])
        for expected in ("uncommitted", "no durable successor", "not a deletable terminal state", "kept"):
            self.assertIn(expected, text)
        applied = retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        self.assertEqual(0, applied["DELETED"])
        self.assertTrue(all(path.exists() for path in paths.values()))

    def test_open_publication_intent_blocks_deletion(self) -> None:
        self.enable()
        path = self.add_worktree("T1")
        with patch.object(retention, "_open_publication", return_value=True):
            self.assertEqual([], retention.plan_gc(self.settings())["delete"])
        self.assertTrue(path.exists())

    def test_young_work_is_kept_and_a_fully_gated_worktree_is_deleted_while_its_result_survives(self) -> None:
        self.enable()
        path = self.add_worktree("T1")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET updated_at=? WHERE task_id='T1'", (datetime.now(UTC).isoformat(),))
        self.assertEqual([], retention.plan_gc(self.settings())["delete"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET updated_at='2020-01-01T00:00:00+00:00' WHERE task_id='T1'")
        plan = retention.plan_gc(self.settings())
        self.assertEqual(["T1"], [item["task_id"] for item in plan["delete"]])
        head = subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()
        # The directory changes between plan and apply: the stale digest is refused and nothing is deleted.
        (path / "late-edit.txt").write_text("new work\n")
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        self.assertTrue(path.exists())
        (path / "late-edit.txt").unlink()
        plan = retention.plan_gc(self.settings())
        retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        self.assertFalse(path.exists())
        # The only recoverable result is still in git: the branch holds the commit.
        self.assertEqual(head, subprocess.check_output(["git", "-C", self.repo, "rev-parse", "agent/T1/attempt-1"], text=True).strip())
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM cleanup_ledger WHERE class='worktrees' AND outcome='DELETED' AND task_id='T1'")))
        # FR-06: the removal went through git, so no prunable registration remains and the branch is deletable.
        listing = subprocess.check_output(["git", "-C", self.repo, "worktree", "list", "--porcelain"], text=True)
        self.assertNotIn("prunable", listing)
        self.assertNotIn(str(path), listing)
        subprocess.run(["git", "-C", self.repo, "branch", "-D", "agent/T1/attempt-1"], check=True, capture_output=True)

    def test_a_file_added_between_plan_and_delete_survives_and_the_failure_is_recorded(self) -> None:
        self.enable()
        path = self.add_worktree("T1")
        plan = retention.plan_gc(self.settings())
        self.assertEqual(["T1"], [item["task_id"] for item in plan["delete"]])
        with patch.object(retention, "_before_worktree_delete", lambda item: (path / "late.txt").write_text("only copy\n")):
            applied = retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        self.assertEqual((0, 1), (applied["DELETED"], applied["FAILED"]))
        self.assertEqual("only copy\n", (path / "late.txt").read_text())
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM cleanup_ledger WHERE class='worktrees' AND outcome='FAILED' AND task_id='T1'")))
        listing = subprocess.check_output(["git", "-C", self.repo, "worktree", "list", "--porcelain"], text=True)
        self.assertIn(str(path), listing)  # still registered: nothing was force-removed or pruned

    def test_a_locked_worktree_is_kept_and_an_unregistered_dirty_directory_is_not_removed(self) -> None:
        self.enable()
        path = self.add_worktree("T1")
        plan = retention.plan_gc(self.settings())
        subprocess.run(["git", "-C", self.repo, "worktree", "lock", str(path)], check=True)
        applied = retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        self.assertEqual((0, 1), (applied["DELETED"], applied["FAILED"]))
        self.assertTrue(path.exists())
        subprocess.run(["git", "-C", self.repo, "worktree", "unlock", str(path)], check=True)
        # Not registered any more (the git metadata is gone) and not a checkout of its own: it is kept, never rmtree'd.
        shutil.rmtree(self.repo / ".git" / "worktrees")
        plan = retention.plan_gc(self.settings())
        applied = retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        self.assertEqual(0, applied["DELETED"])
        self.assertTrue(path.exists())

    def test_gc_apply_is_serialized_by_a_dedicated_lock(self) -> None:
        import fcntl
        self.enable()
        self.add_worktree("T1")
        plan = retention.plan_gc(self.settings())
        fd = os.open(Path(self.settings().database).parent / retention.GC_LOCK_NAME, os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaisesRegex(ConductorError, "already running"):
            retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        fcntl.flock(fd, fcntl.LOCK_UN)
        self.assertEqual(1, retention.apply_gc(self.settings(), confirm=plan["plan_digest"])["DELETED"])

    def test_planning_runs_no_git_while_the_database_transaction_is_open(self) -> None:
        self.enable()
        self.add_worktree("T1")
        real_git = retention._git
        observed: list[bool] = []

        opened: list[int] = []
        real_transaction = retention.Database.transaction

        @contextlib.contextmanager
        def counting(self_db, *a, **k):
            opened.append(1)
            try:
                with real_transaction(self_db, *a, **k) as connection:
                    yield connection
            finally:
                opened.pop()

        def checking(args, cwd, timeout=30):
            observed.append(not opened)
            return real_git(args, cwd, timeout)

        with patch.object(retention, "_git", checking), patch.object(retention.Database, "transaction", counting):
            retention.plan_gc(self.settings())
        self.assertTrue(observed and all(observed), "git ran while a read snapshot was open")

    def test_quarantine_reference_names_are_validated_before_deletion(self) -> None:
        good = "refs/forgecommand/quarantine/attempt-1"
        self.assertTrue(retention.valid_quarantine_ref(good))
        for bad in ("refs/heads/main", "refs/forgecommand/quarantine/", "refs/forgecommand/quarantine/a..b", "refs/forgecommand/quarantine/a b",
                    "-d", "refs/forgecommand/quarantineX/a", "refs/forgecommand/quarantine/a.lock", "", None):
            self.assertFalse(retention.valid_quarantine_ref(bad), bad)
        with self.assertRaisesRegex(ConductorError, "outside the quarantine namespace"):
            retention._delete(self.settings(), {"class": "quarantine_refs", "subject": "refs/heads/main", "repository_checkout": str(self.repo)})
        self.assertEqual(0, subprocess.run(["git", "-C", self.repo, "rev-parse", "--verify", "-q", "refs/heads/main"], capture_output=True).returncode)

    def test_a_rejected_transfers_untrusted_quarantine_ref_is_pruned_after_the_policy_age(self) -> None:
        path = self.root / "config" / "retention-policy.json"
        body = json.loads(path.read_text())
        body["classes"]["quarantine_refs"]["enabled"] = True
        path.write_text(json.dumps(body))
        base = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip()
        ref = "refs/forgecommand/quarantine/a-rej"
        subprocess.run(["git", "-C", self.repo, "update-ref", ref, base], check=True)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES('a-rej','T1',1,'d-rej',?,'r','{}','v','p','t','DONE')", (base,))
            connection.execute(
                "INSERT INTO result_transfers(transfer_id,attempt_id,task_id,machine_id,source_runner_id,source_worktree_id,manifest_digest,base_sha,remote_candidate_sha,artifact_sha256,artifact_bytes,packet_sha256,state,rejection_code,rejected_at,requested_at,requested_by,request_reason,updated_at) "
                "VALUES('tr-rej','a-rej','T1','remote-1','r','w',?,?,?,?,1,?,'REJECTED','ANCESTRY','2020-01-01T00:00:00+00:00','t','a','r','2020-01-01T00:00:00+00:00')",
                (HEX, base, base, HEX, HEX))
        young = retention.plan_gc(self.settings(), now=datetime(2020, 1, 2, tzinfo=UTC))
        self.assertEqual([], young["delete"])
        plan = retention.plan_gc(self.settings())
        self.assertEqual([ref], [item["subject"] for item in plan["delete"]])
        retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        refs = subprocess.check_output(["git", "-C", self.repo, "for-each-ref", "--format=%(refname)"], text=True).split()
        self.assertNotIn(ref, refs)
        self.assertIn("refs/heads/main", refs)

    def test_a_path_outside_the_controller_worktree_directory_is_never_touched(self) -> None:
        self.enable()
        path = self.add_worktree("T1")
        outside = Path(self.temp.name) / "outside"
        shutil.move(str(path), str(outside))
        with self.db.transaction() as connection:
            connection.execute("UPDATE worktrees SET worktree_path=? WHERE task_id='T1'", (str(outside),))
        plan = retention.plan_gc(self.settings())
        self.assertEqual([], plan["delete"])
        self.assertIn("outside the controller worktree directory", " ".join(plan["kept_reasons"]))
        self.assertTrue(outside.exists())

    def test_quarantine_refs_need_a_durable_successor_before_deletion(self) -> None:
        path = self.root / "config" / "retention-policy.json"
        body = json.loads(path.read_text())
        body["classes"]["quarantine_refs"]["enabled"] = True
        path.write_text(json.dumps(body))
        base = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip()
        (self.repo / "q.txt").write_text("q\n")
        subprocess.run(["git", "-C", self.repo, "add", "q.txt"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "candidate"], check=True)
        candidate = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "HEAD"], text=True).strip()
        subprocess.run(["git", "-C", self.repo, "update-ref", "refs/forgecommand/quarantine/qa", candidate], check=True)
        subprocess.run(["git", "-C", self.repo, "reset", "-q", "--hard", base], check=True)  # main no longer contains the candidate
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='ACCEPTED',updated_at='2020-01-01T00:00:00+00:00' WHERE task_id='T1'")
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES('a-q','T1',1,'d-q',?,'r','{}','v','p','t','DONE')", (base,))
            connection.execute(
                "INSERT INTO result_transfers(transfer_id,attempt_id,task_id,machine_id,source_runner_id,source_worktree_id,manifest_digest,base_sha,remote_candidate_sha,artifact_sha256,artifact_bytes,packet_sha256,state,quarantine_ref,local_candidate_sha,requested_at,requested_by,request_reason,updated_at) "
                "VALUES('tr-1','a-q','T1','remote-1','r','w',?,?,?,?,1,?,'QUARANTINED','refs/forgecommand/quarantine/qa',?,'t','a','r','2020-01-01T00:00:00+00:00')",
                (HEX, base, candidate, HEX, HEX, candidate))
        plan = retention.plan_gc(self.settings())
        self.assertEqual([], plan["delete"], "the quarantine ref is the only reference to the candidate")
        subprocess.run(["git", "-C", self.repo, "branch", "kept", candidate], check=True)
        plan = retention.plan_gc(self.settings())
        self.assertEqual(["refs/forgecommand/quarantine/qa"], [item["subject"] for item in plan["delete"]])
        retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        refs = subprocess.check_output(["git", "-C", self.repo, "for-each-ref", "--format=%(refname)"], text=True).split()
        self.assertNotIn("refs/forgecommand/quarantine/qa", refs)
        self.assertIn("refs/heads/kept", refs)

    def test_result_transfer_files_follow_the_same_durability_gate(self) -> None:
        path = self.root / "config" / "retention-policy.json"
        body = json.loads(path.read_text())
        body["classes"]["result_transfers"]["enabled"] = True
        path.write_text(json.dumps(body))
        base = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "main"], text=True).strip()
        (self.repo / "t.txt").write_text("t\n")
        subprocess.run(["git", "-C", self.repo, "add", "t.txt"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "candidate"], check=True)
        candidate = subprocess.check_output(["git", "-C", self.repo, "rev-parse", "HEAD"], text=True).strip()
        subprocess.run(["git", "-C", self.repo, "update-ref", "refs/forgecommand/quarantine/tx", candidate], check=True)
        subprocess.run(["git", "-C", self.repo, "reset", "-q", "--hard", base], check=True)
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='ACCEPTED',updated_at='2020-01-01T00:00:00+00:00' WHERE task_id='T1'")
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) VALUES('a-t','T1',1,'d-t',?,'r','{}','v','p','t','DONE')", (base,))
            connection.execute(
                "INSERT INTO result_transfers(transfer_id,attempt_id,task_id,machine_id,source_runner_id,source_worktree_id,manifest_digest,base_sha,remote_candidate_sha,artifact_sha256,artifact_bytes,packet_sha256,state,quarantine_ref,local_candidate_sha,requested_at,requested_by,request_reason,updated_at) "
                "VALUES('tr-2','a-t','T1','remote-1','r','w',?,?,?,?,1,?,'QUARANTINED','refs/forgecommand/quarantine/tx',?,'t','a','r','2020-01-01T00:00:00+00:00')",
                (HEX, base, candidate, HEX, HEX, candidate))
        directory = Path(self.settings().runtime_dir) / "result-transfers" / "tr-2"
        directory.mkdir(parents=True)
        (directory / "bundle.bin").write_bytes(b"artifact")
        self.assertEqual([], retention.plan_gc(self.settings())["delete"])
        subprocess.run(["git", "-C", self.repo, "branch", "kept", candidate], check=True)
        plan = retention.plan_gc(self.settings())
        self.assertEqual([str(directory)], [item["subject"] for item in plan["delete"]])
        retention.apply_gc(self.settings(), confirm=plan["plan_digest"])
        self.assertFalse(directory.exists())
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM cleanup_ledger WHERE class='result_transfers' AND outcome='DELETED'")))


if __name__ == "__main__":
    unittest.main()
