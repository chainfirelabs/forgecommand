"""FC-32.2: directory grants (read-only directories the agents of a work project may read).

* **Roots** come only from the host's controller.json (``directory_grant_roots``, empty by default); a misconfigured root stops the start with a message naming the key.
* **Paths** are checked by a no-follow walk: a link in any component, ``..``, a path outside every root, a file, a duplicate and a ninth grant are each refused in plain words and write nothing.
* **Authority**: a member with edit asks; only the owner, an administrator or the workstation allows or revokes; a stale digest is a 412; the grant and the decision's answer are one transaction.
* **Ledger** (migration 076): revoke once, delete only in a purge, at most eight live, none for an archived or deleted project; the ``decisions`` rebuild keeps every row and trigger.
"""
from __future__ import annotations

import hashlib
import re
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import attention, folder_snapshot
from forgecommand import database as database_module
from forgecommand import directory_grants as grants
from forgecommand.config import Settings
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.directory_grants import DirectoryGrantError, check_path, load_roots
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA76_NEW_KEYS, SCHEMA87_CHANGED_KEYS, drop_schema76_objects
from tests.test_schema_upgrade_equivalence import _snapshot
from tests.test_work_project_migration import historical, project as insert_project
from tests.test_work_projects import ProjectWorld

SCRIPT = Path(database_module.__file__).parent / "migrations" / "076_directory_grants.sql"
WP, OTHER = "pj-0123456789abcdef", "pj-fedcba9876543210"
NOW = "2026-10-28T00:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Tree(unittest.TestCase):
    """A throwaway tree: ``root/shared/data`` (a directory with a file), ``root/other``, a file, and a folder outside every root."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name).resolve()
        self.base = base
        self.root = base / "root"
        (self.root / "shared" / "data" / "deep").mkdir(parents=True)
        (self.root / "shared" / "data" / "a.txt").write_text("alpha\n", encoding="utf-8")
        (self.root / "shared" / "data" / "deep" / "b.txt").write_text("beta\n", encoding="utf-8")
        (self.root / "other").mkdir()
        (self.root / "file.txt").write_text("not a directory\n", encoding="utf-8")
        self.outside = base / "outside"
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text("secret\n", encoding="utf-8")
        self.data = str(self.root / "shared" / "data")


# ============================================================================================ the path walk
class PathTests(Tree):
    def refused(self, path: object, *words: str, roots: tuple[str, ...] | None = None) -> str:
        with self.assertRaises(DirectoryGrantError) as caught:
            check_path(path, (str(self.root),) if roots is None else roots)
        message = str(caught.exception)
        for word in words:
            self.assertIn(word, message)
        self.assertTrue(message.endswith("Nothing was requested.") or "Nothing" in message, message)
        return message

    def test_a_plain_directory_inside_a_root_passes_and_reports_its_identity(self) -> None:
        found = check_path(self.data, (str(self.root),))
        details = os.stat(self.data)
        self.assertEqual((self.data, str(self.root), details.st_dev, details.st_ino), (found.path, found.root, found.dev, found.ino))
        self.assertEqual(str(self.root), check_path(str(self.root), (str(self.root),)).path, "a root itself may be granted")

    def test_a_link_in_the_last_component_is_refused(self) -> None:
        (self.root / "link").symlink_to(self.data)
        self.refused(str(self.root / "link"), "symbolic link")

    def test_a_link_in_a_middle_component_is_refused(self) -> None:
        (self.root / "hop").symlink_to(self.root / "shared")
        self.refused(str(self.root / "hop" / "data"), "symbolic link")

    def test_a_link_pointing_out_of_the_root_is_refused(self) -> None:
        (self.root / "escape").symlink_to(self.outside)
        self.refused(str(self.root / "escape"), "symbolic link")
        self.refused(str(self.root / "escape" / "secret.txt"), "symbolic link")

    def test_a_root_reached_through_a_link_refuses_every_path_under_it(self) -> None:
        alias = self.base / "alias"
        alias.symlink_to(self.root)
        self.refused(str(alias / "shared"), "symbolic link", roots=(str(alias),))

    def test_dot_dot_and_dot_are_refused_before_anything_is_opened(self) -> None:
        self.refused(f"{self.root}/shared/../other", "..")
        self.refused(f"{self.root}/shared/./data", "..")
        self.refused(f"{self.root}/../outside", "..")

    def test_a_relative_empty_doubled_or_trailing_slash_path_is_refused(self) -> None:
        for path in ("shared/data", "", f"{self.root}//shared", f"{self.data}/", "~/data", None, 7, ["x"]):
            with self.subTest(path=path):
                self.refused(path)

    def test_a_nul_and_an_overlong_path_are_refused(self) -> None:
        self.refused(self.data + "\x00x")
        self.refused(str(self.root) + "/" + "a" * 500, "longer than")

    def test_a_path_outside_every_root_is_refused_and_names_the_setting(self) -> None:
        self.refused(str(self.outside), "directory_grant_roots")
        (self.base / "rootfoo").mkdir()
        self.refused(str(self.base / "rootfoo"), "not inside", roots=(str(self.root),))      # (a longer name with the same start is not inside the root)

    def test_a_file_is_refused_with_the_directory_words(self) -> None:
        self.refused(str(self.root / "file.txt"), "not a directory")

    def test_a_missing_path_is_refused(self) -> None:
        self.refused(str(self.root / "nowhere"), "does not exist")

    def test_with_no_roots_nothing_can_be_requested(self) -> None:
        self.refused(self.data, "has not allowed any", roots=())

    def test_the_walk_reports_the_identity_of_the_directory_it_opened(self) -> None:
        descriptor = grants.open_directory(self.data)
        try:
            self.assertEqual(os.stat(self.data).st_ino, grants.identity_of(descriptor)[1])
        finally:
            os.close(descriptor)

    def test_the_reader_serves_plain_files_and_refuses_links_everywhere(self) -> None:
        dev, ino = grants.inspect_directory(self.data)
        reader = grants.GrantReader([grants.GrantMount("dg-" + "0" * 16, self.data, "/grants/1", dev, ino)])
        self.assertEqual("alpha\n", reader.read_text("/grants/1/a.txt"))
        self.assertEqual("beta\n", reader.read_text("/grants/1/deep/b.txt"))
        (Path(self.data) / "out").symlink_to(self.outside)
        (Path(self.data) / "leak.txt").symlink_to(self.outside / "secret.txt")
        for path, words in (("/grants/1/out/secret.txt", "link"), ("/grants/1/leak.txt", "link"), ("/grants/1/../x", "plain"), ("/grants/1/a/../a.txt", "plain"), ("/grants/2/a.txt", "not available"),
                            ("/grants/1/deep", "not a regular file"), ("/grants/1//a.txt", "plain"), ("/grants/1", "plain"), ("/grants/1/missing.txt", "could not be read")):
            with self.subTest(path=path), self.assertRaises(DirectoryGrantError) as caught:
                reader.read_text(path)
            self.assertIn(words, str(caught.exception))
        with self.assertRaises(DirectoryGrantError) as caught:
            reader.refuse_write("/grants/1/a.txt")
        self.assertIn("read-only", str(caught.exception))

    def test_the_reader_refuses_a_directory_that_was_replaced(self) -> None:
        dev, ino = grants.inspect_directory(self.data)
        reader = grants.GrantReader([grants.GrantMount("dg-" + "0" * 16, self.data, "/grants/1", dev, ino + 1)])
        with self.assertRaisesRegex(DirectoryGrantError, "replaced"):
            reader.read_text("/grants/1/a.txt")


# ============================================================================================ the roots in controller.json
class RootTests(Tree):
    def protected(self, controller: Path | None = None, workspace: Path | None = None, home: Path | None = None) -> list[tuple[str, str, bool]]:
        return [("the controller root", str(controller or self.base / "controller"), True), ("the workspace root", str(workspace or self.base / "workspace"), True),
                ("the home folder", str(home or self.base / "home"), False)]

    def roots(self, value: object, **kwargs: Path) -> tuple[str, ...]:
        return load_roots(value, protected=self.protected(**kwargs))

    def refused(self, value: object, *words: str, **kwargs: Path) -> None:
        with self.assertRaises(DirectoryGrantError) as caught:
            self.roots(value, **kwargs)
        for word in ("directory_grant_roots", *words):
            self.assertIn(word, str(caught.exception))

    def test_absent_and_empty_mean_no_roots(self) -> None:
        self.assertEqual((), self.roots(None))
        self.assertEqual((), self.roots([]))

    def test_a_good_root_is_kept_as_written(self) -> None:
        self.assertEqual((str(self.root), str(self.outside)), self.roots([str(self.root), str(self.outside)]))

    def test_the_value_must_be_a_list_of_plain_absolute_existing_directories(self) -> None:
        self.refused("/srv/example", "list")
        self.refused([7], "folder path")
        self.refused(["relative/dir"], "absolute")
        self.refused(["~/shared"], "absolute")
        self.refused([f"{self.root}/shared/../other"], "plain form")
        self.refused([str(self.root) + "/"], "plain form")
        self.refused([str(self.base / "nowhere")], "does not exist")
        self.refused([str(self.root / "file.txt")], "not a directory")
        self.refused([str(self.root), str(self.root)], "twice")
        self.refused([str(self.root)] * 17, "more than")

    def test_a_root_that_is_or_goes_through_a_link_is_refused(self) -> None:
        (self.base / "alias").symlink_to(self.root)
        self.refused([str(self.base / "alias")], "symbolic link")
        (self.root / "hop").symlink_to(self.outside)
        self.refused([str(self.root / "hop")], "symbolic link")

    def test_the_filesystem_root_and_system_directories_are_refused(self) -> None:
        self.refused(["/"], "filesystem root")
        for system in ("/usr", "/etc", "/proc", "/sys", "/dev", "/boot", "/run", "/var", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/usr/share", "/etc/ssl", "/var/tmp"):
            with self.subTest(root=system):
                self.refused([system], "system directory")

    def test_the_controller_root_the_workspace_root_and_their_neighbours_are_refused(self) -> None:
        controller, workspace, home = self.base / "controller", self.base / "workspace", self.base / "home"
        for path in (controller, controller / "runtime", workspace, workspace / "project-one", home):
            path.mkdir(parents=True, exist_ok=True)
        self.refused([str(controller)], "controller root")
        self.refused([str(controller / "runtime")], "controller root")
        self.refused([str(workspace)], "workspace root")
        self.refused([str(workspace / "project-one")], "workspace root")
        self.refused([str(self.base)], "controller root")      # (a folder above the controller root)
        self.refused([str(home)], "home folder")
        (home / "shared").mkdir()
        self.assertEqual((str(home / "shared"),), self.roots([str(home / "shared")]), "inside the home folder is fine; the home folder itself and its parents are not")

    def test_a_bad_root_stops_the_settings_with_a_message_naming_the_key(self) -> None:
        directory = Path(self.temp.name) / "ctl"
        config = {"schema_version": "1.0", "rollout_mode": "SHADOW", "repository_registry": "config/repositories.json", "policy_profiles": "config/policies.json", "retry_policy": "config/retry-policy.json",
                  "omp_executable": "/opt/test/bin/omp", "omp_configuration_root": "/opt/test/omp-config",
                  "omp_execution": {"schema_version": "1.0", "transport": "acp", "protocol_version": 1, "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"}}
        (directory / "config").mkdir(parents=True)

        def settings(value: object) -> Settings:
            body = dict(config)
            if value is not None:
                body["directory_grant_roots"] = value
            (directory / "config" / "controller.json").write_text(json.dumps(body))
            return Settings.from_root(directory)

        self.assertEqual((), settings(None).directory_grant_roots, "empty by default")
        self.assertEqual((str(self.root),), settings([str(self.root)]).directory_grant_roots)
        for bad in ("/", ["/usr"], [str(directory)], [str(directory / "runtime")], ["relative"], "nope", [str(self.root / "file.txt")]):
            with self.subTest(bad=bad), self.assertRaisesRegex(ConfigurationError, "directory_grant_roots"):
                settings(bad)


# ============================================================================================ migration 076
class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "controller.sqlite3"

    def connect(self) -> sqlite3.Connection:
        Database(self.path).migrate()
        connection = sqlite3.connect(self.path)
        connection.execute("PRAGMA foreign_keys=ON")
        self.addCleanup(connection.close)
        insert_project(connection, WP)
        connection.commit()
        return connection

    def decision(self, connection: sqlite3.Connection, project: str = WP, suffix: str = "a", source: str = "directory_access") -> str:
        identifier = "dc-" + suffix * 16
        connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,?,?, '[]', 'p', 0, ?)",
                           (identifier, project, source, f"{project}:{suffix}", NOW))
        for state in ("PENDING", "ANSWERED", "APPLIED"):      # (a decision that was answered with Allow, as the ledger requires of a grant's decision)
            connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)", (identifier, state, "recommended" if state != "PENDING" else None, "alice", NOW))
        return identifier

    def grant(self, connection: sqlite3.Connection, identifier: str, decision: str, path: str = "/srv/example/data", root: str = "/srv/example", project: str = WP) -> None:
        connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at) VALUES(?,?,?,?,?,?,?)", (identifier, project, path, root, decision, "alice", NOW))

    def test_the_step_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[76])
        self.assertTrue(MIGRATION_STEPS[76].atomic)
        self.assertEqual(("_verify_directory_grants_shape",), MIGRATION_STEPS[76].verifiers)
        self.assertEqual(("_snapshot_decisions_76",), MIGRATION_STEPS[76].pre_hooks)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 76;"))

    def test_the_upgrade_from_75_with_data_keeps_every_decision_row_and_every_trigger(self) -> None:
        historical(self.path, 75)
        with closing(sqlite3.connect(self.path)) as connection:
            insert_project(connection, WP)
            for number, source in enumerate(("plan_confirmation", "clarification", "agent_question", "rejection", "policy")):
                connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                   (f"dc-{number:016x}", WP, source, f"ref-{number}", '["T1"]', f"prompt {number}", '{"label":"a","action":"b"}', None, number % 2, NOW))
                connection.execute("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,?,?,?)", (f"dc-{number:016x}", "PENDING", "controller", NOW))
            connection.commit()
            before = list(connection.execute("SELECT * FROM decisions ORDER BY rowid"))
            triggers = {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN ('decisions','decision_events')")}
            events = list(connection.execute("SELECT * FROM decision_events ORDER BY event_id"))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(before, list(connection.execute("SELECT * FROM decisions ORDER BY rowid")), "every row, in order, with every value")
            self.assertEqual(events, list(connection.execute("SELECT * FROM decision_events ORDER BY event_id")))
            self.assertEqual(triggers, {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN ('decisions','decision_events')")}, "every trigger")
            for name in ("decisions_no_delete", "decision_events_no_delete"):
                sql = connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0]
                self.assertIn("work_project_purges", sql, f"{name} keeps schema 74's purge guard")
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])      # (the upgrade goes on to schema 83)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            connection.execute("PRAGMA foreign_keys=ON")
            for statement in ("UPDATE decisions SET prompt='changed'", "DELETE FROM decisions", "DELETE FROM decision_events"):
                with self.assertRaises(sqlite3.IntegrityError, msg=statement):
                    connection.execute(statement)
        backup, = self.root.glob("controller.sqlite3.pre-v75-*.sqlite")
        with closing(sqlite3.connect(backup)) as old:
            self.assertEqual(before, list(old.execute("SELECT * FROM decisions ORDER BY rowid")))

    def test_the_source_list_takes_the_new_value_and_nothing_else(self) -> None:
        connection = self.connect()
        self.decision(connection)
        with self.assertRaises(sqlite3.IntegrityError):
            self.decision(connection, suffix="b", source="anything_else")

    def test_an_upgrade_equals_a_fresh_install_and_the_downgrade_helper_removes_exactly_the_new_objects(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema76_objects(connection)
            connection.execute("PRAGMA user_version=75")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual(SCHEMA76_NEW_KEYS, {key for key in fresh if key not in gone})
        self.assertEqual({key: value for key, value in fresh.items() if key not in SCHEMA76_NEW_KEYS and key not in (("table", "decisions"), ("table", "request_documents"), ("table", "tasks")) and key not in SCHEMA87_CHANGED_KEYS},
                         {key: value for key, value in gone.items() if key not in (("table", "decisions"), ("table", "request_documents"), ("table", "tasks")) and key not in SCHEMA87_CHANGED_KEYS})
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

    def test_the_ledger_checks_hold(self) -> None:
        connection = self.connect()
        decision = self.decision(connection)
        for bad in (dict(path="relative"), dict(path="/srv/example/data/"), dict(path="/srv/other", root="/srv/example"), dict(path="/srv/examplefoo", root="/srv/example"), dict(grant="dg-xyz"), dict(path="/"),
                    dict(project=OTHER)):
            with self.subTest(bad=bad), self.assertRaises(sqlite3.IntegrityError):
                self.grant(connection, bad.pop("grant", "dg-" + "1" * 16), decision, **bad)
        self.grant(connection, "dg-" + "1" * 16, decision)
        row = connection.execute("SELECT * FROM project_path_grants").fetchone()
        self.assertEqual(("dg-" + "1" * 16, WP, "/srv/example/data", "/srv/example"), row[:4])

    def test_a_grant_needs_the_directory_decision_of_the_same_project(self) -> None:
        connection = self.connect()
        insert_project(connection, OTHER, owner="bob")
        elsewhere = self.decision(connection, project=OTHER, suffix="d")
        plain = self.decision(connection, suffix="e", source="agent_question")
        for decision in (elsewhere, plain, "dc-" + "f" * 16):
            with self.subTest(decision=decision), self.assertRaises(sqlite3.IntegrityError):
                self.grant(connection, "dg-" + "1" * 16, decision)

    def test_a_grant_needs_a_decision_that_was_answered_with_allow(self) -> None:
        connection = self.connect()
        allowed = self.decision(connection, suffix="e")
        events = {"waiting": [("PENDING", None)], "declined": [("PENDING", None), ("ANSWERED", "alternative"), ("APPLIED", "alternative")]}
        ids = {}
        for number, (label, history) in enumerate(events.items()):
            ids[label] = "dc-" + f"{number + 1:016x}"
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,'directory_access',?,'[]','p',0,?)",
                               (ids[label], WP, f"x:{label}", NOW))
            for state, choice in history:
                connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,'a',?)", (ids[label], state, choice, NOW))
        for label, decision in ids.items():
            with self.subTest(decision=label), self.assertRaisesRegex(sqlite3.IntegrityError, "answered with Allow"):
                self.grant(connection, "dg-" + "1" * 16, decision)
        self.grant(connection, "dg-" + "1" * 16, allowed)      # (answered with Allow: accepted)

    def test_a_revoke_is_recorded_once_and_nothing_else_can_change(self) -> None:
        connection = self.connect()
        self.grant(connection, "dg-" + "1" * 16, self.decision(connection))
        for statement in ("UPDATE project_path_grants SET path='/srv/example/other'", "UPDATE project_path_grants SET granted_by='mallory'", "UPDATE project_path_grants SET revoked_at='2026-10-29T00:00:00+00:00'",
                          "UPDATE project_path_grants SET revoked_at='2026-10-29T00:00:00+00:00',revoked_by='alice'", "UPDATE project_path_grants SET revoked_at=NULL"):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(statement)
        connection.execute("UPDATE project_path_grants SET revoked_at='2026-10-29T00:00:00+00:00',revoked_by='alice',revoke_reason='' WHERE grant_id=?", ("dg-" + "1" * 16,))
        for statement in ("UPDATE project_path_grants SET revoke_reason='again'", "UPDATE project_path_grants SET revoked_at=NULL,revoked_by=NULL,revoke_reason=NULL"):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):      # (a reason is at most 500 characters)
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at,revoked_at,revoked_by,revoke_reason) "
                               "VALUES('dg-3333333333333333',?,'/srv/example/x','/srv/example',?,'a',?,?,?,?)", (WP, self.decision(connection, suffix="9"), NOW, NOW, "a", "x" * 501))

    def test_nothing_deletes_a_grant_outside_a_purge(self) -> None:
        connection = self.connect()
        self.grant(connection, "dg-" + "1" * 16, self.decision(connection))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM project_path_grants")

    def test_at_most_eight_live_grants_and_a_live_path_only_once(self) -> None:
        connection = self.connect()
        for number in range(8):
            self.grant(connection, f"dg-{number:016x}", self.decision(connection, suffix=f"{number:x}"), path=f"/srv/example/d{number}")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "at most 8"):
            self.grant(connection, "dg-" + "9" * 16, self.decision(connection, suffix="9"), path="/srv/example/d9")
        connection.execute("UPDATE project_path_grants SET revoked_at=?,revoked_by='alice',revoke_reason='' WHERE grant_id=?", (NOW, f"dg-{0:016x}"))
        self.grant(connection, "dg-" + "b" * 16, self.decision(connection, suffix="b"), path="/srv/example/d0")      # (a revoked path may be granted again; a slot was freed)
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at) VALUES('dg-aaaaaaaaaaaaaaaa',?,'/srv/example/d0','/srv/example',?,'a',?)",
                               (WP, self.decision(connection, suffix="c"), NOW))

    def test_an_archived_or_deleted_project_accepts_no_new_grant(self) -> None:
        connection = self.connect()
        decision = self.decision(connection)
        for state in ("ARCHIVED", "DELETED"):
            connection.execute("UPDATE work_projects SET state=?,deleted_at=? WHERE work_project_id=?", (state, NOW if state == "DELETED" else None, WP))
            with self.subTest(state=state), self.assertRaisesRegex(sqlite3.IntegrityError, "accepts changes"):
                self.grant(connection, "dg-" + "1" * 16, decision)
        connection.execute("UPDATE work_projects SET state='ENDED',deleted_at=NULL WHERE work_project_id=?", (WP,))
        self.grant(connection, "dg-" + "1" * 16, decision)      # (an ended project still takes one; only archived and deleted do not)

    def tampered(self, name: str, old: str, new: str) -> Path:
        path = self.root / (hashlib.sha256((name + old + new).encode()).hexdigest()[:12] + ".sqlite3")
        Database(path).migrate()
        with closing(sqlite3.connect(path)) as connection:
            self.assertIn(old, connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0])
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute("UPDATE sqlite_master SET sql=replace(sql,?,?) WHERE name=?", (old, new, name))
            connection.execute("PRAGMA writable_schema=OFF")
            connection.commit()
        return path

    def test_the_shape_verifier_refuses_a_file_whose_guards_were_weakened(self) -> None:
        for name, old, new in (("project_path_grants_limit", ">= 8", ">= 9"), ("project_path_grants_no_delete", "WHEN NOT EXISTS", "WHEN 0 AND NOT EXISTS"),
                               ("decisions_no_delete", "p.finished_at IS NULL", "p.finished_at IS NOT NULL"), ("project_path_grants_open_project", "NOT IN ('ARCHIVED','DELETED')", "NOT IN ('DELETED')"),
                               ("project_path_grants_revoke_once", "OR NEW.revoke_reason IS NULL", ""), ("project_path_grants_live_path_idx", "WHERE revoked_at IS NULL", ""),
                               ("project_path_grants", "length(path) BETWEEN 2 AND 400", "length(path) BETWEEN 1 AND 4000"),
                               ("project_path_grants_decision_allowed", "e.choice='recommended'", "e.choice IS NOT NULL"),
                               ("decisions", "'policy','directory_access'", "'policy','directory_access','anything'")):
            with self.subTest(name=name):
                with self.assertRaises(ConfigurationError):
                    Database(self.tampered(name, old, new)).connect()


# ============================================================================================ the requests, the answers, the revoke
class GrantWorld(ProjectWorld, Tree):
    """Alice owns a project; Bob is a collaborator; Dana is no member; Root is an administrator.  The host allows ``root``."""

    def setUp(self) -> None:
        ProjectWorld.setUp(self)
        Tree.setUp(self)
        self.roots_patch = patch.object(self.service, "_grant_roots", return_value=(str(self.root),))
        self.roots_patch.start()
        self.addCleanup(self.roots_patch.stop)
        self.project = self.begin()["work_project_id"]
        self.share(self.project, "Bob", "collaborator")
        self.clock.advance(seconds=5)

    def request(self, device: str, path: str, why: str = "", project: str | None = None) -> tuple[int, dict]:
        params: dict[str, object] = {"path": path}
        if why:
            params["why"] = why
        return self.try_intent(device, "work_project.directory_request", project or self.project, params)

    def decisions(self, source: str = "directory_access") -> list[dict]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute("SELECT d.*,(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1) AS state FROM decisions d WHERE d.source=? ORDER BY d.created_at,d.decision_id", (source,)).fetchall()
        return [dict(row) for row in rows]

    def grants(self) -> list[tuple]:
        return self.sql("SELECT grant_id,path,root,granted_by,revoked_at FROM project_path_grants ORDER BY granted_at,grant_id")

    def asked(self, path: str | None = None, device: str = "bob-phone") -> str:
        status, body = self.request(device, path or self.data, "Need the examples")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.clock.advance(seconds=1)
        return self.decisions()[-1]["decision_id"]

    def answer(self, device: str, decision: str, choice: str = "recommended") -> tuple[int, dict]:
        return self.try_intent(device, "decision.answer", decision, {"choice": choice})

    def allow(self, path: str | None = None) -> str:
        decision = self.asked(path)
        status, body = self.answer("alice-phone", decision)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return self.grants()[-1][0]

    def revoke(self, device: str, grant: str, reason: str = "") -> tuple[int, dict]:
        return self.try_intent(device, "work_project.directory_revoke", self.project, {"grant_id": grant, **({"reason": reason} if reason else {})})


class RequestTests(GrantWorld):
    def test_a_collaborator_asks_and_a_pending_decision_with_the_exact_wording_appears(self) -> None:
        decision = self.asked()
        found, = self.decisions()
        self.assertEqual((decision, "PENDING", self.project, 0), (found["decision_id"], found["state"], found["work_project_id"], found["allows_text"]))
        self.assertEqual(f"Bob asks to read {self.data} and everything under it, read-only. Agents of this project will be able to read these files.\nReason given: Need the examples", found["prompt"])
        self.assertEqual({"label": "Allow read-only access", "action": "directory.allow", "path": self.data, "origin": "person"}, json.loads(found["recommended_json"]))
        self.assertEqual({"label": "Do not allow", "action": "directory.decline"}, json.loads(found["alternative_json"]))
        self.assertEqual([], self.grants(), "asking grants nothing")
        message = self.sql("SELECT kind,author,model_text FROM project_messages WHERE source_event=?", f"decision:{decision}:pending")[0]
        self.assertEqual(("decision", "controller", 0), message)

    def test_a_viewer_and_a_non_member_cannot_ask_and_nothing_is_created(self) -> None:
        self.share(self.project, "Dana", "viewer")
        status, body = self.request("dana-phone", self.data)
        self.assertEqual(403, status, body)
        other = self.begin("bob-phone", "Bob's own")["work_project_id"]
        status, body = self.request("dana-phone", self.data, project=other)
        self.assertEqual(404, status, body)
        self.assertEqual([], self.decisions())

    def test_an_invalid_request_gets_plain_words_and_creates_nothing(self) -> None:
        (self.root / "link").symlink_to(self.data)
        for path, words in ((str(self.root / "link"), "symbolic link"), (f"{self.root}/shared/../other", ".."), (str(self.outside), "not inside"), (str(self.root / "file.txt"), "not a directory"),
                            (str(self.root / "nowhere"), "does not exist"), ("relative/path", "absolute")):
            with self.subTest(path=path):
                before = self.sql("SELECT COUNT(*) FROM decisions")[0][0]
                status, body = self.request("bob-phone", path)
                self.assertEqual((422, "FAILED"), (status, body.get("outcome")), body)
                self.assertIn(words, body["error"]["message"])
                self.assertEqual(before, self.sql("SELECT COUNT(*) FROM decisions")[0][0])
        self.assertEqual([], self.grants())

    def test_with_no_roots_nothing_can_be_requested(self) -> None:
        self.roots_patch.stop()
        with patch.object(self.service, "_grant_roots", return_value=()):
            status, body = self.request("bob-phone", self.data)
        self.assertEqual("FAILED", body.get("outcome"), body)
        self.assertIn("has not allowed any", json.dumps(body))
        self.assertEqual([], self.decisions())
        self.roots_patch.start()

    def test_a_path_already_waiting_or_allowed_or_covered_is_refused(self) -> None:
        decision = self.asked()
        status, body = self.request("bob-phone", self.data)
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("already waiting", json.dumps(body))
        self.answer("alice-phone", decision)
        status, body = self.request("bob-phone", self.data)
        self.assertIn("already allowed", json.dumps(body))
        status, body = self.request("bob-phone", f"{self.data}/deep")
        self.assertIn("already readable through", json.dumps(body))
        self.assertEqual(1, len(self.decisions()))

    def test_the_ninth_directory_is_refused(self) -> None:
        for number in range(8):
            (self.root / f"d{number}").mkdir()
            self.allow(str(self.root / f"d{number}"))
        (self.root / "d8").mkdir()
        status, body = self.request("bob-phone", str(self.root / "d8"))
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("already has 8 directories", json.dumps(body))
        self.assertEqual(8, len(self.grants()))

    def test_an_archived_or_deleted_project_takes_no_request(self) -> None:
        for state in ("ARCHIVED", "DELETED"):
            with self.db.transaction() as connection:
                connection.execute("UPDATE work_projects SET state=?,deleted_at=? WHERE work_project_id=?", (state, "2026-10-28T00:00:00+00:00" if state == "DELETED" else None, self.project))
            status, body = self.request("alice-phone", self.data)
            self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), (state, body))
        self.assertEqual([], self.decisions())

    def test_the_reason_is_bounded_and_secrets_are_redacted_in_the_prompt(self) -> None:
        status, body = self.request("bob-phone", self.data, "x" * 501)
        self.assertEqual(400, status, body)
        self.request("bob-phone", self.data, "key AKIAABCDEFGHIJKLMNOP is in there")
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", self.decisions()[0]["prompt"])


class StartPageListTests(GrantWorld):
    """What the project page's header may say about a waiting project question: it is answered in the project, because the start page's list does not hold it."""

    def test_a_waiting_project_question_is_not_in_the_list_of_what_needs_you(self) -> None:
        decision = self.asked()
        for device in ("alice-phone", "root-phone"):
            status, body = self.read(device, f"/api/v1/work-projects/{self.project}")
            self.assertEqual(200, status, body)
            status, attention = self.read(device, "/api/v1/attention")
            self.assertEqual(200, status, attention)
            self.assertNotIn(decision, json.dumps(attention))
            self.assertNotIn(self.data, json.dumps(attention))
            status, found = self.read(device, f"/api/v1/decisions?work_project_id={self.project}&state=PENDING")
            self.assertEqual([decision], [item["decision_id"] for item in found["decisions"]])


class NoOtherModeTests(GrantWorld):
    def test_a_request_cannot_ask_for_a_mode_a_depth_or_a_root(self) -> None:
        for extra in ({"mode": "rw"}, {"recursive": False}, {"writable": True}, {"root": str(self.outside)}, {"destination": "/etc"}):
            with self.subTest(extra=extra):
                status, body = self.try_intent("bob-phone", "work_project.directory_request", self.project, {"path": self.data, **extra})
                self.assertEqual(400, status, body)
                self.assertIn("unsupported field", json.dumps(body))
        self.assertEqual([], self.decisions())

    def test_a_revoke_cannot_carry_a_path(self) -> None:
        status, body = self.try_intent("alice-phone", "work_project.directory_revoke", self.project, {"grant_id": "dg-" + "1" * 16, "path": "/etc"})
        self.assertEqual(400, status, body)

    def test_the_roots_cannot_be_set_from_a_settings_import_or_the_admin_page(self) -> None:
        from forgecommand.settings_store import SettingsInvalid
        settings = self.service.admin.settings
        document = settings.export()
        with self.assertRaises(SettingsInvalid):
            settings.import_plan({**document, "settings": {**document["settings"], "directory_grant_roots": [str(self.root)]}})
        with self.assertRaises(SettingsInvalid):
            settings.import_plan({**document, "directory_grant_roots": [str(self.root)]})
        self.assertFalse([name for name in self.service.admin.intents if "grant_root" in name or "directory" in name], "no admin change names the roots")
        self.assertEqual((str(self.root),), tuple(self.service._grant_roots()), "the roots are what the host's file said")


class AuthorityTests(GrantWorld):
    def test_the_owner_allows_and_the_grant_and_the_answer_are_written_together(self) -> None:
        decision = self.asked()
        status, body = self.answer("alice-phone", decision)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        result = body["result"]
        self.assertEqual(("directory.allow", True), (result["applied"], result["granted"]))
        grant, = self.grants()
        self.assertEqual((self.data, str(self.root)), (grant[1], grant[2]))
        self.assertEqual(["PENDING", "ANSWERED", "APPLIED"], [state for (state,) in self.sql("SELECT state FROM decision_events WHERE decision_id=? ORDER BY event_id", decision)])
        self.assertEqual(decision, self.sql("SELECT decision_id FROM project_path_grants")[0][0])
        self.assertEqual(1, len(self.audit("DIRECTORY_GRANTED")))

    def test_declining_answers_the_question_and_grants_nothing(self) -> None:
        decision = self.asked()
        status, body = self.answer("alice-phone", decision, "alternative")
        self.assertEqual((200, "SUCCEEDED", "directory.decline"), (status, body["outcome"], body["result"]["applied"]))
        self.assertEqual([], self.grants())
        self.assertEqual("APPLIED", self.decisions()[0]["state"])

    def test_an_answer_in_words_is_refused(self) -> None:
        decision = self.asked()
        status, body = self.try_intent("alice-phone", "decision.answer", decision, {"choice": "other", "text": "yes please"})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual([], self.grants())
        self.assertEqual("PENDING", self.decisions()[0]["state"])

    def test_a_collaborator_a_viewer_and_a_non_member_cannot_allow(self) -> None:
        decision = self.asked()
        self.share(self.project, "Dana", "viewer")
        status, body = self.answer("bob-phone", decision)
        self.assertEqual(403, status, body)
        self.assertIn("Only the project's owner or an administrator", json.dumps(body))
        status, body = self.answer("dana-phone", decision)
        self.assertEqual(403, status, body)      # (a viewer is refused already for the role, in the role's own words)
        outsider = self.begin("bob-phone", "Bob's own")["work_project_id"]
        self.assertNotEqual(outsider, self.project)
        self.assertEqual([], self.grants())
        self.assertEqual("PENDING", self.decisions()[0]["state"])

    def test_a_person_with_no_membership_is_told_it_is_not_known(self) -> None:
        decision = self.asked()
        status, body = self.answer("carol-phone" if "carol-phone" in self.people else "dana-phone", decision)
        self.assertIn(status, (403, 404))
        self.assertEqual([], self.grants())

    def test_an_administrator_and_the_workstation_may_allow_and_revoke(self) -> None:
        decision = self.asked()
        status, body = self.answer("root-phone", decision)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        grant = self.grants()[-1][0]
        status, body = self.revoke("root-phone", grant, "no longer needed")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        second = self.asked(str(self.root / "other"))
        envelope = self.bound("decision.answer", second, {"choice": "recommended"}, idempotency_key="local-allow")
        result = self.service.submit(self.local, envelope)
        self.assertEqual("SUCCEEDED", result["outcome"], result)
        status, body = self.revoke("alice-phone", self.grants()[-1][0])
        self.assertEqual("SUCCEEDED", body["outcome"])

    def test_only_the_owner_an_administrator_or_the_workstation_revokes(self) -> None:
        grant = self.allow()
        for device in ("bob-phone", "dana-phone"):
            status, body = self.revoke(device, grant)
            self.assertIn(status, (403, 404), (device, body))
        self.assertIsNone(self.grants()[0][4], "still live")
        status, body = self.revoke("alice-phone", grant, "Done with it")
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertIn("Steps already running keep reading it until they finish; the next step will not have it.", body["result"]["message"])
        row, = self.sql("SELECT revoked_at,revoked_by,revoke_reason FROM project_path_grants")
        self.assertEqual("Done with it", row[2])
        self.assertEqual(1, len(self.audit("DIRECTORY_REVOKED")))

    def test_a_revoke_happens_once_and_a_grant_of_another_project_reads_as_missing(self) -> None:
        grant = self.allow()
        self.assertEqual("SUCCEEDED", self.revoke("alice-phone", grant)[1]["outcome"])
        again = self.revoke("alice-phone", grant)[1]
        self.assertEqual("FAILED", again["outcome"])
        self.assertIn("already revoked", json.dumps(again))
        other = self.begin("alice-phone", "Another")["work_project_id"]
        live = self.allow(str(self.root / "other"))
        status, body = self.try_intent("alice-phone", "work_project.directory_revoke", other, {"grant_id": live})
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("not part of this project", json.dumps(body))
        self.assertIsNone(self.sql("SELECT revoked_at FROM project_path_grants WHERE grant_id=?", live)[0][0])

    def test_a_stale_digest_is_a_412_and_changes_nothing(self) -> None:
        decision = self.asked()
        stale = self.service.precondition_digest("decision.answer", decision, {"choice": "recommended"})
        other = self.asked(str(self.root / "other"))
        self.answer("alice-phone", other)      # (the live grants changed after the digest was taken)
        envelope = self.service.new_envelope("decision.answer", decision, {"choice": "recommended"}, idempotency_key="stale-1", precondition_digest=stale)
        status, _headers, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(412, status, body)
        self.assertEqual(1, len(self.grants()))
        grant = self.grants()[0][0]
        stale_revoke = self.service.precondition_digest("work_project.directory_revoke", self.project, {"grant_id": grant})
        self.revoke("alice-phone", grant)
        envelope = self.service.new_envelope("work_project.directory_revoke", self.project, {"grant_id": grant}, idempotency_key="stale-2", precondition_digest=stale_revoke)
        status, _headers, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(412, status, body)

    def test_the_roots_changing_makes_an_answer_stale(self) -> None:
        decision = self.asked()
        before = self.service.precondition_digest("decision.answer", decision, {"choice": "recommended"})
        with patch.object(self.service, "_grant_roots", return_value=(str(self.root), str(self.outside))):
            after = self.service.precondition_digest("decision.answer", decision, {"choice": "recommended"})
        self.assertNotEqual(before, after)

    def test_the_grant_and_the_answer_are_one_transaction(self) -> None:
        decision = self.asked()
        with patch("forgecommand.decisions.Decisions._event", side_effect=RuntimeError("the answer could not be written")):
            status, body = self.answer("alice-phone", decision)
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual([], self.grants(), "the grant row was rolled back with the answer")
        self.assertEqual("PENDING", self.decisions()[0]["state"])
        self.assertEqual("SUCCEEDED", self.answer("alice-phone", decision)[1]["outcome"], "and the question can still be answered")

    def test_the_path_is_checked_again_inside_the_answer(self) -> None:
        decision = self.asked()
        os.rename(self.data, str(self.root / "shared" / "moved"))
        os.symlink(str(self.root / "shared" / "moved"), self.data)      # (a link swapped in after the request)
        status, body = self.answer("alice-phone", decision)
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("symbolic link", json.dumps(body))
        self.assertEqual([], self.grants())
        self.assertEqual("PENDING", self.decisions()[0]["state"], "nothing was answered")

    def test_a_removed_root_stops_an_answer(self) -> None:
        decision = self.asked()
        with patch.object(self.service, "_grant_roots", return_value=()):
            status, body = self.answer("alice-phone", decision)
        self.assertEqual("FAILED", body["outcome"])
        self.assertIn("has not allowed any", json.dumps(body))
        self.assertEqual([], self.grants())

    def test_a_second_answer_changes_nothing(self) -> None:
        decision = self.asked()
        self.answer("alice-phone", decision)
        status, body = self.answer("alice-phone", decision)
        self.assertIn(body["outcome"], ("FAILED", "REFUSED"), body)
        self.assertEqual(1, len(self.grants()))

    def test_an_archived_project_takes_no_answer(self) -> None:
        decision = self.asked()
        with self.db.transaction() as connection:
            connection.execute("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", (self.project,))
        status, body = self.answer("alice-phone", decision)
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")))
        self.assertEqual([], self.grants())

    def test_a_blocked_account_and_automation_cannot_answer(self) -> None:
        decision = self.asked()
        token, automation = self.token_principal("robot", "automation", "work:submit", "read")
        envelope = self.service.new_envelope("decision.answer", decision, {"choice": "recommended"}, idempotency_key="auto-1")
        status, _headers, body = self.post(envelope, token)
        self.assertIn(status, (400, 403), body)
        self.assertEqual([], self.grants())


class ReadAndPurgeTests(GrantWorld):
    def test_members_read_live_and_revoked_grants_and_others_get_not_found(self) -> None:
        first = self.allow()
        second = self.allow(str(self.root / "other"))
        self.revoke("alice-phone", first, "done")
        status, body = self.read("bob-phone", f"/api/v1/work-projects/{self.project}/grants")
        self.assertEqual(200, status, body)
        self.assertEqual([second], [item["grant_id"] for item in body["live"]])
        self.assertEqual([(first, "revoked", "done")], [(item["grant_id"], item["state"], item["revoke_reason"]) for item in body["revoked"]])
        self.assertEqual((True, True, 8), (body["available"], body["read_only"], body["limit"]))
        self.assertEqual(("Alice", "Alice"), (body["live"][0]["granted_by"], body["revoked"][0]["revoked_by"]), "an account name, never a device or principal id")
        self.assertEqual(404, self.read("dana-phone", f"/api/v1/work-projects/{self.project}/grants")[0])
        self.assertEqual(400, self.read("alice-phone", f"/api/v1/work-projects/{self.project}/grants?x=1")[0])

    def test_the_capability_registry_says_no_when_nothing_is_configured_and_how_many_when_it_is(self) -> None:
        status, body = self.read("bob-phone", "/api/v1/capabilities/deployment")
        section = body["directory_grants"]
        self.assertEqual((True, 1, True, None), (section["available"], section["roots_configured"], section["read_only"], section["roots"]), "a member sees the count, never the folders")
        status, body = self.read("root-phone", "/api/v1/capabilities/deployment")
        self.assertEqual([str(self.root)], body["directory_grants"]["roots"])
        self.roots_patch.stop()
        with patch.object(self.service, "_grant_roots", return_value=()):
            status, body = self.read("root-phone", "/api/v1/capabilities/deployment")
        section = body["directory_grants"]
        self.assertEqual((False, 0), (section["available"], section["roots_configured"]))
        self.assertIn("has not allowed any folder", section["reason"])
        self.roots_patch.start()

    def test_the_purge_removes_the_grant_rows_and_a_delete_outside_a_purge_is_refused(self) -> None:
        from forgecommand import work_project_purge
        grant = self.allow()
        self.revoke("alice-phone", grant)
        self.assertIn(("project_path_grants", "work_project_id=?"), work_project_purge.TABLES)
        self.assertLess([table for table, _ in work_project_purge.TABLES].index("project_path_grants"), [table for table, _ in work_project_purge.TABLES].index("decisions"), "the grants go before the decisions they name")
        with closing(sqlite3.connect(self.db.path)) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM project_path_grants")
        counts = work_project_purge.row_counts(self.db.connect(), self.project)
        self.assertEqual(1, counts["project_path_grants"])


# ============================================================================================ the contract and the guides
class DocTests(GrantWorld):
    """The section of ``docs/contracts/work-projects-v1.md`` about directory grants is checked against the code."""

    DOC = (Path(__file__).resolve().parents[1] / "docs" / "contracts" / "work-projects-v1.md").read_text(encoding="utf-8")

    @staticmethod
    def shape(value):
        if isinstance(value, dict):
            return {name: DocTests.shape(item) for name, item in value.items()}
        return [DocTests.shape(value[0])] if isinstance(value, list) and value else [] if isinstance(value, list) else "scalar"

    def fill(self, value, ids):
        text = json.dumps(value)
        for placeholder, real in ids.items():
            text = text.replace(placeholder, real)
        return json.loads(text)

    def test_the_examples_run_and_have_the_documented_shape(self) -> None:
        examples = {name: json.loads(text) for name, text in re.findall(r"<!-- grants-example: (\S+) -->\n```json\n(.*?)\n```", self.DOC, re.S)}
        self.assertEqual({"work_project.directory_request", "work_project.directory_revoke"}, set(examples))
        request = self.fill(examples["work_project.directory_request"], {"pj-0123456789abcdef": self.project, "/srv/example/data": self.data})
        status, body = self.intent("bob-phone", "work_project.directory_request", self.project, **request["envelope"]["params"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(self.shape(request["result"]), self.shape(body["result"]))
        self.assertEqual(request["result"]["message"], body["result"]["message"])
        grant = self.allow(str(self.root / "other"))
        revoke = self.fill(examples["work_project.directory_revoke"], {"pj-0123456789abcdef": self.project, "dg-0123456789abcdef": grant})
        status, body = self.intent("alice-phone", "work_project.directory_revoke", self.project, **revoke["envelope"]["params"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(self.shape(revoke["result"]), self.shape(body["result"]))
        self.assertEqual(revoke["result"]["message"], body["result"]["message"])
        for name, example in examples.items():
            self.service.specs[name].validate(example["envelope"]["target"], example["envelope"]["params"])

    def test_the_read_example_has_the_shape_of_the_real_answer(self) -> None:
        match = re.search(r"<!-- grants-read: (\S+) -->\n.*?```json\n(.*?)\n```", self.DOC, re.S)
        self.assertEqual("/api/v1/work-projects/{id}/grants", match.group(1))
        example = json.loads(match.group(2))
        self.allow()
        status, real = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/grants")
        self.assertEqual(200, status)
        self.assertEqual(self.shape(example), self.shape(real))

    def test_the_roles_the_limits_and_the_wording_are_the_code(self) -> None:
        from forgecommand import request_authority
        self.assertEqual(("work_project", "edit"), request_authority.INTENT_ACCESS["work_project.directory_request"])
        self.assertEqual(("work_project", "approve"), request_authority.INTENT_ACCESS["work_project.directory_revoke"])
        self.assertEqual(8, grants.MAX_LIVE)
        self.assertIn("8 live at a time; a path of at most 400 bytes; a reason of at most 500 characters", self.DOC)
        self.assertEqual((400, 500), (grants.MAX_PATH_BYTES, grants.MAX_WHY))
        for sentence in ("Steps already running keep reading it until they finish; the next step will not have it.", "and everything under it, read-only. Agents of this project will be able to read these files.",
                         "Allow read-only access", "Do not allow", "`project_path_grants`"):
            self.assertIn(sentence, " ".join(self.DOC.split()))
        self.assertIn("`directory_access`", self.DOC)

    def test_the_guides_name_the_setting_and_the_new_reads(self) -> None:
        docs = Path(__file__).resolve().parents[1] / "docs"
        operations = (docs / "operations" / "README.md").read_text(encoding="utf-8")
        security = (docs / "security-model" / "README.md").read_text(encoding="utf-8")
        capabilities = (docs / "capabilities-deployment.md").read_text(encoding="utf-8")
        access = (docs / "contracts" / "work-projects-v1.md").read_text(encoding="utf-8")
        self.assertIn("forgecommand setup setting directory_grant_roots --add", operations)   # (the guided command; no file is edited by hand)
        for system in grants.SYSTEM_DIRECTORIES:
            self.assertIn(f"`{system}`", operations)
            self.assertIn(f"`{system}`", security)
        self.assertIn("Directory grants", security)
        self.assertIn("--ro-bind-fd", security)
        self.assertIn("directory_grants", capabilities)
        for name in ("work_project.directory_request", "work_project.directory_revoke"):
            self.assertIn(name, access)


# ============================================================================================ schema 95: the grant's name and the owner's consent to remote use
SCRIPT_95 = Path(database_module.__file__).parent / "migrations" / "095_grant_name_and_consent.sql"
CONSENT_COLUMNS = {"name", "remote_ok", "remote_ok_by", "remote_ok_at", "require_memory"}


class ConsentMigrationTests(unittest.TestCase):
    setUp, connect, decision, grant, tampered = MigrationTests.setUp, MigrationTests.connect, MigrationTests.decision, MigrationTests.grant, MigrationTests.tampered

    def consented(self, connection: sqlite3.Connection, identifier: str, decision: str, path: str = "/srv/example/data", **values: object) -> None:
        columns = ["grant_id", "work_project_id", "path", "root", "decision_id", "granted_by", "granted_at", *values]
        connection.execute(f"INSERT INTO project_path_grants({','.join(columns)}) VALUES({','.join('?' for _ in columns)})",
                           (identifier, WP, path, "/srv/example", decision, "alice", NOW, *values.values()))

    def test_schema_95_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99, database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT_95.read_bytes()).hexdigest(), MIGRATION_DIGESTS[95])
        self.assertTrue(MIGRATION_STEPS[95].atomic)
        self.assertEqual(("_verify_grant_consent_shape",), MIGRATION_STEPS[95].verifiers)
        self.assertTrue(SCRIPT_95.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 95;"))

    def test_a_fresh_grant_is_unnamed_and_not_for_remote_use(self) -> None:
        connection = self.connect()
        self.grant(connection, "dg-" + "1" * 16, self.decision(connection))
        self.assertEqual((None, 0, None, None, 0), connection.execute("SELECT name,remote_ok,remote_ok_by,remote_ok_at,require_memory FROM project_path_grants").fetchone())

    def test_the_consent_checks_hold(self) -> None:
        connection = self.connect()
        for number, bad in enumerate((dict(remote_ok=1), dict(remote_ok=0, remote_ok_by="alice", remote_ok_at=NOW), dict(remote_ok=1, remote_ok_by="alice"), dict(remote_ok=2, remote_ok_by="alice", remote_ok_at=NOW),
                                      dict(require_memory=1), dict(remote_ok=1, remote_ok_by="alice", remote_ok_at=NOW, require_memory=2), dict(name=""), dict(name="x" * 61),
                                      dict(remote_ok=1, remote_ok_by="", remote_ok_at=NOW), dict(remote_ok=1, remote_ok_by="alice", remote_ok_at="short"))):
            with self.subTest(bad=bad), self.assertRaises(sqlite3.IntegrityError):
                self.consented(connection, f"dg-{number:016x}", self.decision(connection, suffix=f"{number:x}"), **bad)
        self.consented(connection, "dg-" + "a" * 16, self.decision(connection, suffix="a"), name="Reference data", remote_ok=1, remote_ok_by="alice", remote_ok_at=NOW, require_memory=1)
        self.assertEqual(("Reference data", 1, "alice", NOW, 1), connection.execute("SELECT name,remote_ok,remote_ok_by,remote_ok_at,require_memory FROM project_path_grants").fetchone())

    def test_a_live_name_is_used_once_per_project_and_a_revoked_one_frees_it(self) -> None:
        connection = self.connect()
        self.consented(connection, "dg-" + "1" * 16, self.decision(connection, suffix="1"), name="data")
        with self.assertRaises(sqlite3.IntegrityError):
            self.consented(connection, "dg-" + "2" * 16, self.decision(connection, suffix="2"), path="/srv/example/more", name="data")
        connection.execute("UPDATE project_path_grants SET revoked_at=?,revoked_by='alice',revoke_reason='' WHERE grant_id=?", (NOW, "dg-" + "1" * 16))
        self.consented(connection, "dg-" + "3" * 16, self.decision(connection, suffix="3"), path="/srv/example/more", name="data")

    def test_the_name_and_the_consent_never_change_and_a_revoke_still_works_once(self) -> None:
        connection = self.connect()
        self.consented(connection, "dg-" + "1" * 16, self.decision(connection), name="data")
        for statement in ("UPDATE project_path_grants SET name='other'", "UPDATE project_path_grants SET remote_ok=1,remote_ok_by='alice',remote_ok_at='2026-10-29T00:00:00+00:00'",
                          f"UPDATE project_path_grants SET name='other',revoked_at='{NOW}',revoked_by='alice',revoke_reason=''"):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError):
                connection.execute(statement)
        connection.execute("UPDATE project_path_grants SET revoked_at=?,revoked_by='alice',revoke_reason='' WHERE grant_id=?", (NOW, "dg-" + "1" * 16))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM project_path_grants")

    def test_an_upgrade_from_94_keeps_every_grant_unnamed_and_local_and_matches_a_fresh_install(self) -> None:
        fresh_path = self.root / "fresh.sqlite3"
        Database(fresh_path).migrate()
        historical(self.path, 94)
        with closing(sqlite3.connect(self.path)) as connection:
            insert_project(connection, WP)
            self.grant(connection, "dg-" + "1" * 16, self.decision(connection))
            connection.commit()
            before = list(connection.execute("SELECT grant_id,work_project_id,path,root,decision_id,granted_by,granted_at FROM project_path_grants"))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection, closing(sqlite3.connect(fresh_path)) as fresh:
            self.assertEqual(99, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(before, list(connection.execute("SELECT grant_id,work_project_id,path,root,decision_id,granted_by,granted_at FROM project_path_grants")))
            self.assertEqual([(None, 0, None, None, 0)], list(connection.execute("SELECT name,remote_ok,remote_ok_by,remote_ok_at,require_memory FROM project_path_grants")))
            shape = "SELECT type,name,sql FROM sqlite_master WHERE tbl_name='project_path_grants' ORDER BY type,name"
            self.assertEqual(list(fresh.execute(shape)), list(connection.execute(shape)))
        Database(self.path).connect().close()      # (opening runs every shape verifier, schema 76 and schema 95 included)

    def test_the_shape_verifier_refuses_a_weakened_consent_check(self) -> None:
        for name, old, new in (("project_path_grants", "require_memory=0 OR remote_ok=1", "1"), ("project_path_grants_live_name_idx", "AND name IS NOT NULL", " "),
                               ("project_path_grants_revoke_once", "OR NEW.remote_ok IS NOT OLD.remote_ok", "")):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                Database(self.tampered(name, old, new)).connect()


class NameAndConsentTests(GrantWorld):
    def answer_with(self, decision: str, **params: object) -> tuple[int, dict]:
        return self.try_intent("alice-phone", "decision.answer", decision, {"choice": "recommended", **params})

    def consent(self) -> list[tuple]:
        return self.sql("SELECT name,remote_ok,remote_ok_by,remote_ok_at,require_memory FROM project_path_grants ORDER BY granted_at,grant_id")

    def test_allow_without_a_name_uses_the_folder_name_and_keeps_the_folder_local(self) -> None:
        self.allow()
        self.assertEqual([("data", 0, None, None, 0)], self.consent())
        (self.root / "more" / "data").mkdir(parents=True)
        self.allow(str(self.root / "more" / "data"))
        self.assertEqual(["data", "data-2"], [row[0] for row in self.consent()])

    def test_the_owner_names_the_folder_and_allows_remote_use_in_memory(self) -> None:
        status, body = self.answer_with(self.asked(), grant_name="  Reference data ", remote_ok=True, require_memory=True)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        (name, remote, by, at, memory), = self.consent()
        self.assertEqual(("Reference data", 1, 1), (name, remote, memory))
        self.assertTrue(by and at, "the person who agreed and when are recorded")
        details = json.loads(self.sql("SELECT details_json FROM audit_events WHERE event_type='DIRECTORY_GRANTED'")[0][0])
        self.assertEqual(("Reference data", True, True), (details["name"], details["remote_ok"], details["require_memory"]))
        live, = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/grants")[1]["live"]
        self.assertEqual(("Reference data", True, True), (live["name"], live["remote_ok"], live["require_memory"]))

    def test_memory_only_without_remote_use_is_refused_and_nothing_is_granted(self) -> None:
        decision = self.asked()
        status, body = self.answer_with(decision, require_memory=True)
        self.assertEqual("FAILED", body.get("outcome"), body)
        self.assertIn("Keeping the copy in memory only applies when managed machines may use a copy of this folder", json.dumps(body))
        self.assertEqual([], self.grants())
        self.assertEqual("PENDING", self.decisions()[0]["state"])

    def test_a_bad_or_taken_name_is_refused_and_nothing_is_granted(self) -> None:
        self.allow()
        (self.root / "more").mkdir()
        decision = self.asked(str(self.root / "more"))
        for bad, words in (("", "1 to 60 characters"), ("x" * 61, "1 to 60 characters"), ("a\x07b", "no control characters"), ("a‮b", "no control characters"), ("a b", "no control characters"),
                           ("DATA", "already named"), (7, "text")):
            with self.subTest(bad=bad):
                status, body = self.answer_with(decision, grant_name=bad)
                self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)      # (a wrong type is refused by validation, the rest when the answer runs)
                self.assertIn(words, json.dumps(body))
        self.assertEqual(1, len(self.grants()))

    def test_the_new_fields_go_only_with_allow_and_are_strictly_typed(self) -> None:
        decision = self.asked()
        for params in ({"choice": "alternative", "grant_name": "x"}, {"choice": "alternative", "remote_ok": True}, {"choice": "recommended", "remote_ok": "yes"},
                       {"choice": "recommended", "require_memory": 1}):
            with self.subTest(params=params):
                status, body = self.try_intent("alice-phone", "decision.answer", decision, params)
                self.assertEqual((400, "invalid_intent"), (status, body.get("error")), body)
        self.assertEqual("PENDING", self.decisions()[0]["state"])

    def test_the_page_reads_the_default_name_on_the_question(self) -> None:
        self.allow()
        (self.root / "more" / "data").mkdir(parents=True)
        decision = self.asked(str(self.root / "more" / "data"))
        status, found = self.read("alice-phone", f"/api/v1/decisions?work_project_id={self.project}&state=PENDING")
        self.assertEqual(200, status, found)
        item, = [item for item in found["decisions"] if item["decision_id"] == decision]
        self.assertEqual("data-2", item["default_name"])

    def test_only_a_person_names_or_shares_a_folder_the_agent_request_takes_no_such_field(self) -> None:
        import inspect
        self.assertNotIn("remote_ok", inspect.signature(grants.DirectoryGrants.request).parameters)
        self.assertNotIn("remote_ok", inspect.signature(grants.DirectoryGrants.prepare_agent_request).parameters)


class GrantWithoutNameReadTests(GrantWorld):
    """A grant made before schema 95 has a NULL name.  Every read that shows a grant must still work, and none may write (pre-audit row R4-1h)."""

    MACHINE = "example-machine"

    def setUp(self) -> None:
        super().setUp()
        self.grant = self.allow()
        with self.db.transaction() as connection:
            # (the name is fixed by a trigger; the trigger is dropped and put back exactly as it was, so this one row looks as it did before schema 95)
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='project_path_grants_revoke_once'").fetchone()[0]
            connection.execute("DROP TRIGGER project_path_grants_revoke_once")
            connection.execute("UPDATE project_path_grants SET name=NULL WHERE grant_id=?", (self.grant,))
            connection.execute(trigger)
        self.assertIsNone(self.sql("SELECT name FROM project_path_grants WHERE grant_id=?", self.grant)[0][0])
        digest = "d" * 64
        for event, state in ((folder_snapshot.COPY_SENT, "SENT"), (folder_snapshot.COPY_UNCONFIRMED, "UNCONFIRMED")):
            with self.db.transaction() as connection:
                self.db.audit(connection, actor="controller", event_type=event, reason="a copy of a shared folder may be on another machine", controller_version="test", policy_version=grants.POLICY,
                              details={"grant_id": self.grant, "job_id": "job-example", "machine_id": self.MACHINE, "manifest_digest": digest, "files": 2, "bytes": 11,
                                       "storage_expected": "memory", "storage": "memory", "state": state},
                              correlation={"machine_id": self.MACHINE, "dispatch_id": "job-example", "outcome_class": "PENDING"})

    def row(self) -> tuple:
        return tuple(self.sql("SELECT * FROM project_path_grants WHERE grant_id=?", self.grant)[0])

    def audit_count(self) -> int:
        return self.sql("SELECT COUNT(*) FROM audit_events")[0][0]

    def test_every_read_shows_the_unnamed_grant_and_falls_back_to_its_path_or_id(self) -> None:
        listed = self.service.directory_grants.list_for(self.project)
        live, = listed["live"]
        self.assertEqual((self.grant, self.data, None), (live["grant_id"], live["path"], live["name"]))
        found = self.service.directory_grants.get(self.grant)
        self.assertEqual((self.grant, self.data, None, "live"), (found["grant_id"], found["path"], found["name"], found["state"]))
        status, body = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/grants")
        self.assertEqual(200, status, body)
        shown, = body["live"]
        self.assertEqual((self.grant, self.data, None), (shown["grant_id"], shown["path"], shown["name"]))
        copy, = shown["copies"]
        self.assertEqual((self.MACHINE, "UNCONFIRMED"), (copy["machine"], copy["state"]))
        self.assertEqual(self.grant, folder_snapshot.folder_label(shown), "the folder label falls back to the grant id")
        self.assertEqual(self.grant, folder_snapshot.folder_label(found))
        with self.db.transaction(immediate=False) as connection:
            copies = folder_snapshot.copies_for(connection, grant_id=self.grant)
            card, = attention.folder_copy_items(connection)
        self.assertEqual(["UNCONFIRMED"], [item["state"] for item in copies])
        # The attention card names the folder by the last part of its path, since the grant has no name.
        self.assertEqual(f"A copy of data may still be on {self.MACHINE}", card.title)
        self.assertIn("A copy of the shared folder data (2 files, 11 bytes)", dict(card.facts)["What"])
        # The Admin machine card builds its name map inside a private method that needs an enrolled machine, so it is not driven here; it shows "a shared folder" for a grant with no name.

    def test_the_reads_write_nothing(self) -> None:
        row, audits = self.row(), self.audit_count()
        with closing(sqlite3.connect(self.db.path)) as watcher:
            version = watcher.execute("PRAGMA data_version").fetchone()[0]
            self.service.directory_grants.list_for(self.project)
            self.service.directory_grants.get(self.grant)
            self.assertEqual(200, self.read("alice-phone", f"/api/v1/work-projects/{self.project}/grants")[0])
            with self.db.transaction(immediate=False) as connection:
                folder_snapshot.copies_for(connection)
                attention.folder_copy_items(connection)
            self.assertEqual(version, watcher.execute("PRAGMA data_version").fetchone()[0], "no other connection committed anything")
        self.assertEqual(row, self.row())
        self.assertIsNone(self.row()[self.sql("SELECT name FROM pragma_table_info('project_path_grants')").index(("name",))])
        self.assertEqual(audits, self.audit_count())


class DefaultNameTests(unittest.TestCase):
    def test_the_default_is_the_last_component_made_valid_and_numbered_on_a_collision(self) -> None:
        self.assertEqual("data", grants.default_name("/srv/example/data", ()))
        self.assertEqual("data-2", grants.default_name("/srv/example/data", ("Data",)))
        self.assertEqual("data-3", grants.default_name("/srv/example/data", ("data", "data-2")))
        self.assertEqual("ab", grants.default_name("/srv/example/a\x07b", ()))
        long = grants.default_name("/srv/" + "y" * 80, ("y" * 60,))
        self.assertEqual(("y" * 58 + "-2", 60), (long, len(long)))

    def test_a_name_is_checked_strictly(self) -> None:
        self.assertEqual("Reference data", grants.check_name("  Reference data  ", ()))
        for bad in ("", "   ", "x" * 61, "a\nb", "a‏b", "a b", None, 3):
            with self.subTest(bad=bad), self.assertRaises(DirectoryGrantError):
                grants.check_name(bad, ())
        with self.assertRaisesRegex(DirectoryGrantError, "already named"):
            grants.check_name("Straße", ("STRASSE",))


class FrozenShapeTests(unittest.TestCase):
    GRANT = "dg-" + "1" * 16

    def test_the_frozen_form_carries_the_name_and_the_consent(self) -> None:
        frozen, = grants.mounts_for([{"grant_id": self.GRANT, "path": "/srv/example/data", "name": "Reference data", "remote_ok": 1, "require_memory": 0}])
        self.assertEqual({"grant_id": self.GRANT, "path": "/srv/example/data", "mount": "/grants/1", "name": "Reference data", "remote_ok": True, "require_memory": False}, frozen)
        self.assertEqual([frozen], grants.frozen_mounts({"directory_grants": [frozen]}))

    def test_an_old_three_key_packet_is_still_read(self) -> None:
        old = {"grant_id": self.GRANT, "path": "/srv/example/data", "mount": "/grants/1"}
        self.assertEqual([old], grants.frozen_mounts({"directory_grants": [old]}))

    def test_any_other_shape_is_refused(self) -> None:
        base = {"grant_id": self.GRANT, "path": "/srv/example/data", "mount": "/grants/1", "name": None, "remote_ok": False, "require_memory": False}
        for bad in ({**base, "remote_ok": 1}, {**base, "require_memory": "false"}, {**base, "name": 5}, {key: base[key] for key in ("grant_id", "path", "mount", "name")}, {**base, "extra": 1}):
            with self.subTest(bad=bad), self.assertRaises(grants.DirectoryGrantUnavailable):
                grants.frozen_mounts({"directory_grants": [bad]})

    def test_a_stop_names_the_folder_by_its_name_and_else_by_its_id(self) -> None:
        named = grants.mounts_for([{"grant_id": self.GRANT, "path": "/srv/example/data", "name": "Reference data", "remote_ok": 0, "require_memory": 0}])
        with self.assertRaises(grants.DirectoryGrantUnavailable) as caught:
            grants.refuse_unsupported({"directory_grants": named}, "on another machine", "builder")
        self.assertIn("the shared folder Reference data cannot be copied there", caught.exception.detail)
        self.assertNotIn(self.GRANT, caught.exception.detail)
        self.assertEqual(self.GRANT, caught.exception.capability_id)
        unnamed = grants.mounts_for([{"grant_id": self.GRANT, "path": "/srv/example/data"}])
        with self.assertRaises(grants.DirectoryGrantUnavailable) as caught:
            grants.refuse_unsupported({"directory_grants": unnamed}, "on another machine", "builder")
        self.assertIn(f"the shared folder {self.GRANT} cannot be copied there", caught.exception.detail)
