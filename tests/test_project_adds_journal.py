"""FC-M2P2-PX1h-2a: the add journal (migration 092) and the start-up recovery of an add stopped half way (F6r2 as refined by PX1h r3 and r4).

* Journal: every legal step, every refused step (in the module and in the database), done is one transaction, lost is one transaction, nothing is ever deleted from the journal.
* Recovery: an injected stop before and after each of name choice, mkdirat, identity commit, rename, moved commit, registry write and done; the exact journal, owner, audit and notice rows each leaves.
* Recovery makes no file-system call on a journaled path at all (open, status, unlink, rmdir, rmtree all patched to fail), leaves every leftover folder as it is and names it in an Admin notice.
* The controller runs the recovery when it starts.  Migration 092: fresh install, upgrade from 91, shape verifier.
Everything runs in a throwaway tree; no network, no port.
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
from types import SimpleNamespace

from forgecommand import database as database_module
from forgecommand import project_adds as pa
from forgecommand.controller import Controller
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.schema_downgrade import SCHEMA92_CHANGED_KEYS, drop_schema92_objects
from tests.test_schema_upgrade_equivalence import _snapshot
from tests.test_work_project_migration import historical

SCRIPT = Path(database_module.__file__).parent / "migrations" / "092_project_adds.sql"
ACCOUNT = "ac-" + "a" * 16
OTHER = "ac-" + "b" * 16
DIGEST = "d" * 64
NOW = "2026-11-20T12:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Stop(Exception):
    """An injected stop (the process dying at that point)."""


def insert_accounts(connection: sqlite3.Connection) -> None:
    for identifier, name in ((ACCOUNT, "Ana"), (OTHER, "Bo")):
        connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES(?,?,'admin','active',?,'t',?,'t')", (identifier, name, NOW, NOW))


class World(unittest.TestCase):
    def setUp(self) -> None:
        pa.FAULT = None
        self.addCleanup(lambda: setattr(pa, "FAULT", None))
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.parent = self.base / "managed"
        self.parent.mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        (self.outside / "keep.txt").write_text("keep")
        self.db = Database(self.base / "controller.sqlite3")
        self.db.migrate()
        with self.db.transaction() as connection:
            insert_accounts(connection)
        self.registry = SimpleNamespace(repositories={})

    # ---- helpers
    def row(self, add_id: str) -> dict:
        return pa.get(self.db, add_id)

    def events(self) -> list[str]:
        return [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'PROJECT_ADD%' ORDER BY audit_id")]

    def owners(self) -> list[tuple]:
        return [tuple(row) for row in self.db.query("SELECT project_id,account_id,assigned_by FROM project_owners ORDER BY project_id")]

    def list_in_registry(self, repository_id: str, path: Path) -> None:
        self.registry.repositories[repository_id] = SimpleNamespace(local_checkout=path)

    def begin(self, kind: str = "url", repository_id: str = "example/alpha", **more) -> str:
        if kind == "folder":
            return pa.start(self.db, account_id=ACCOUNT, plan_digest=DIGEST, source_kind="folder", repository_id=repository_id, path=str(self.base / "alpha"), **more)
        return pa.start(self.db, account_id=ACCOUNT, plan_digest=DIGEST, source_kind=kind, repository_id=repository_id, path=str(self.parent / "alpha"), parent_path=str(self.parent),
                        temp_name=".alpha.tmp-1", final_name="alpha", **more)

    def recover(self) -> list[dict]:
        return pa.recover(None, self.db, self.registry, policy_version="p1")

    def make_dir(self, name: str) -> tuple[int, int]:
        fd = os.open(self.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.mkdir(name, 0o700, dir_fd=fd)
            status = os.stat(name, dir_fd=fd, follow_symlinks=False)
        finally:
            os.close(fd)
        return status.st_dev, status.st_ino

    def full_walk(self, add_id: str) -> None:
        """The whole creation sequence, committed step by step."""
        dev, ino = self.make_dir(".alpha.tmp-1")
        pa.created(self.db, add_id, dev=dev, ino=ino)
        os.rename(self.parent / ".alpha.tmp-1", self.parent / "alpha")
        status = os.stat(self.parent / "alpha")
        pa.moved(self.db, add_id, dev=status.st_dev, ino=status.st_ino)


class JournalTests(World):
    def test_every_step_commits_by_itself_and_a_walk_ends_done_with_owner_and_audit_in_one_transaction(self) -> None:
        add_id = self.begin()
        self.assertEqual(("started", "url", "example/alpha"), tuple(self.row(add_id)[k] for k in ("state", "source_kind", "repository_id")))
        dev, ino = self.make_dir(".alpha.tmp-1")
        pa.created(self.db, add_id, dev=dev, ino=ino)
        self.assertEqual(("created", dev, ino), tuple(self.row(add_id)[k] for k in ("state", "created_dev", "created_ino")))
        pa.moved(self.db, add_id, dev=dev, ino=ino)
        self.assertEqual("moved", self.row(add_id)["state"])
        self.assertEqual(([], []), (self.owners(), self.events()))
        pa.done(self.db, add_id, controller_version="v", policy_version="p")
        self.assertEqual("done", self.row(add_id)["state"])
        self.assertEqual([("example/alpha", ACCOUNT, "added")], self.owners())
        self.assertEqual(["PROJECT_ADDED"], self.events())
        details = json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='PROJECT_ADDED'")[0]["details_json"])
        self.assertEqual({"add_id": add_id, "repository_id": "example/alpha", "source_kind": "url", "account_id": ACCOUNT, "plan_digest": DIGEST, "path": str(self.parent / "alpha")}, details)

    def test_a_folder_add_goes_started_to_done_and_has_no_entry_to_record(self) -> None:
        add_id = self.begin("folder")
        with self.assertRaises(pa.ProjectAddError):
            pa.created(self.db, add_id, dev=1, ino=2)
        pa.done(self.db, add_id)
        self.assertEqual(("done", [("example/alpha", ACCOUNT, "added")]), (self.row(add_id)["state"], self.owners()))

    def test_illegal_steps_are_refused_and_change_nothing(self) -> None:
        url = self.begin()
        for step in (lambda: pa.moved(self.db, url, dev=1, ino=2), lambda: pa.done(self.db, url), lambda: pa.lost(self.db, url, notice="x")):
            with self.assertRaises(pa.ProjectAddError):
                step()
        self.assertEqual("started", self.row(url)["state"])
        pa.created(self.db, url, dev=1, ino=2)
        for step in (lambda: pa.created(self.db, url, dev=1, ino=2), lambda: pa.done(self.db, url)):
            with self.assertRaises(pa.ProjectAddError):
                step()
        pa.moved(self.db, url, dev=1, ino=2)
        pa.done(self.db, url)
        for step in (lambda: pa.done(self.db, url), lambda: pa.abandoned(self.db, url, reason="x"), lambda: pa.created(self.db, url, dev=1, ino=2), lambda: pa.moved(self.db, url, dev=1, ino=2)):
            with self.assertRaises(pa.ProjectAddError):
                step()
        self.assertEqual((["PROJECT_ADDED"], 1), (self.events(), len(self.owners())))
        pa.lost(self.db, url, notice="gone")
        for step in (lambda: pa.lost(self.db, url, notice="x"), lambda: pa.done(self.db, url), lambda: pa.abandoned(self.db, url, reason="x")):
            with self.assertRaises(pa.ProjectAddError):
                step()
        ended = self.begin(repository_id="example/beta")
        pa.abandoned(self.db, ended, reason="stopped")
        for step in (lambda: pa.created(self.db, ended, dev=1, ino=2), lambda: pa.done(self.db, ended), lambda: pa.abandoned(self.db, ended, reason="again")):
            with self.assertRaises(pa.ProjectAddError):
                step()

    def test_the_database_itself_refuses_illegal_updates_deletes_and_changed_facts(self) -> None:
        add_id = self.begin()
        for statement in ("UPDATE project_adds SET state='moved', moved_dev=1, moved_ino=2, created_dev=1, created_ino=2", "UPDATE project_adds SET state='done'", "DELETE FROM project_adds",
                          "UPDATE project_adds SET path='/elsewhere'", "UPDATE project_adds SET repository_id='example/other'", "UPDATE project_adds SET plan_digest='x'", "UPDATE project_adds SET temp_name='y'"):
            with self.assertRaises(sqlite3.IntegrityError, msg=statement), self.db.transaction() as connection:
                connection.execute(statement)
        dev, ino = self.make_dir(".alpha.tmp-1")
        pa.created(self.db, add_id, dev=dev, ino=ino)
        with self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:      # an identity, once recorded, never changes
            connection.execute("UPDATE project_adds SET created_ino=?", (ino + 1,))
        self.assertEqual("created", self.row(add_id)["state"])

    def test_one_add_per_repository_in_flight_and_a_finished_one_does_not_block_the_next(self) -> None:
        first = self.begin()
        with self.assertRaises(pa.ProjectAddError):
            self.begin()
        pa.abandoned(self.db, first, reason="stopped")
        self.begin()

    def test_bad_inputs_are_refused_and_nothing_is_journaled(self) -> None:
        for kwargs in ({"source_kind": "ssh"}, {"source_kind": "url", "path": "relative", "parent_path": "/p", "temp_name": "t", "final_name": "f"},
                       {"source_kind": "url", "path": "/p/x", "parent_path": "/p", "temp_name": "a/b", "final_name": "f"}, {"source_kind": "url", "path": "/p/x", "parent_path": "/p", "temp_name": "..", "final_name": "f"},
                       {"source_kind": "url", "path": "/p/x"}, {"source_kind": "folder", "path": "/p/x", "temp_name": "t"}):
            with self.assertRaises(pa.ProjectAddError, msg=kwargs):
                pa.start(self.db, account_id=ACCOUNT, plan_digest=DIGEST, repository_id="example/alpha", **{"path": "/p/x", **kwargs})
        for dev, ino in ((-1, 1), (1, "2"), (True, 1), (2**63, 1)):
            add_id = self.begin(repository_id=f"example/r{dev}{ino}")
            with self.assertRaises(pa.ProjectAddError):
                pa.created(self.db, add_id, dev=dev, ino=ino)
        self.assertEqual(4, self.db.query("SELECT COUNT(*) FROM project_adds")[0][0])

    def test_done_is_one_transaction_a_failure_between_owner_and_audit_leaves_the_add_moved(self) -> None:
        add_id = self.begin()
        self.full_walk(add_id)
        for point in ("after_owner", "after_audit"):
            pa.FAULT = lambda name, point=point: (_ for _ in ()).throw(Stop()) if name == point else None
            with self.assertRaises(Stop):
                pa.done(self.db, add_id)
            self.assertEqual(("moved", [], []), (self.row(add_id)["state"], self.owners(), self.events()), point)
        pa.FAULT = None
        pa.done(self.db, add_id)
        self.assertEqual(("done", 1, ["PROJECT_ADDED"]), (self.row(add_id)["state"], len(self.owners()), self.events()))

    def test_a_different_existing_owner_refuses_done_and_changes_nothing(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES('example/alpha',?,?,'first-request')", (OTHER, NOW))
        add_id = self.begin("folder")
        with self.assertRaises(pa.ProjectAddError):
            pa.done(self.db, add_id)
        self.assertEqual(("started", [], ), (self.row(add_id)["state"], self.events()))

    def test_lost_is_one_transaction_and_the_owner_row_is_deletable_only_through_it(self) -> None:
        add_id = self.begin("folder")
        pa.done(self.db, add_id)
        for statement in ("DELETE FROM project_owners", "UPDATE project_owners SET project_id='x'"):
            with self.assertRaises(sqlite3.IntegrityError, msg=statement), self.db.transaction() as connection:
                connection.execute(statement)
        pa.FAULT = lambda name: (_ for _ in ()).throw(Stop()) if name == "after_owner_removed" else None
        with self.assertRaises(Stop):
            pa.lost(self.db, add_id, notice="gone")
        self.assertEqual(("done", 1, ["PROJECT_ADDED"]), (self.row(add_id)["state"], len(self.owners()), self.events()))
        pa.FAULT = None
        pa.lost(self.db, add_id, notice="gone")
        self.assertEqual(("lost", [], ["PROJECT_ADDED", "PROJECT_ADD_LOST"]), (self.row(add_id)["state"], self.owners(), self.events()))

    def test_another_owner_row_survives_a_lost_add(self) -> None:
        add_id = self.begin("folder")
        pa.done(self.db, add_id)
        with self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:      # (the add's own lost state does not open every owner row: a foreign row stays)
            connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES('example/zzz',?,?,'first-request')", (OTHER, NOW))
            connection.execute("DELETE FROM project_owners WHERE project_id='example/zzz'")

    def test_the_notice_waits_until_acknowledged_once_and_shows_on_the_status_rows(self) -> None:
        add_id = self.begin("folder")
        pa.abandoned(self.db, add_id, reason="stopped", notice="Look at /x.", seen=(1, 2))
        self.assertIn("(left: device 1, inode 2)", self.row(add_id)["reason"])
        with closing(self.db.connect()) as connection:
            self.assertEqual([add_id], [item["add_id"] for item in pa.unacknowledged_notices(connection)])
        self.assertTrue(pa.acknowledge_notice(self.db, add_id, actor="admin"))
        self.assertFalse(pa.acknowledge_notice(self.db, add_id, actor="admin"))
        with closing(self.db.connect()) as connection:
            self.assertEqual([], pa.unacknowledged_notices(connection))
        with self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:
            connection.execute("UPDATE project_adds SET notice='changed'")

    def test_the_journal_holds_no_url_credential_or_file_content_columns(self) -> None:
        with closing(self.db.connect()) as connection:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(project_adds)")}
        self.assertFalse(columns & {"url", "remote_url", "token", "credential", "content", "body", "secret"})


class StopPointTests(World):
    """The creation sequence stopped at each boundary, then the recovery.  ``at(point)`` raises ``Stop`` at the named point."""

    POINTS = ("before_name", "after_name", "before_mkdirat", "after_mkdirat", "before_created", "after_created", "before_rename", "after_rename", "before_moved", "after_moved", "before_registry",
              "after_registry", "before_done", "after_done")

    def walk(self, stop: str) -> str | None:
        def at(point: str) -> None:
            if point == stop:
                raise Stop(point)
        add_id = None
        try:
            at("before_name")
            add_id = self.begin()
            at("after_name")
            at("before_mkdirat")
            dev, ino = self.make_dir(".alpha.tmp-1")
            at("after_mkdirat")
            at("before_created")
            pa.created(self.db, add_id, dev=dev, ino=ino)
            at("after_created")
            at("before_rename")
            os.rename(self.parent / ".alpha.tmp-1", self.parent / "alpha")
            at("after_rename")
            at("before_moved")
            pa.moved(self.db, add_id, dev=dev, ino=ino)
            at("after_moved")
            at("before_registry")
            self.list_in_registry("example/alpha", self.parent / "alpha")
            at("after_registry")
            at("before_done")
            pa.done(self.db, add_id, policy_version="p1")
            at("after_done")
        except Stop:
            pass
        return add_id

    def entries(self) -> list[str]:
        return sorted(os.listdir(self.parent))

    def fresh(self) -> None:
        """A new database and an empty managed folder for the next stop point (the journal and the audit are append-only)."""
        for name in os.listdir(self.parent):
            (self.parent / name).rmdir()
        self.registry.repositories.clear()
        self.db = Database(self.base / f"controller-{len(os.listdir(self.base))}.sqlite3")
        self.db.migrate()
        with self.db.transaction() as connection:
            insert_accounts(connection)

    def test_the_exact_rows_each_stop_leaves_and_each_recovery_settles(self) -> None:
        temp, final = str(self.parent / ".alpha.tmp-1"), str(self.parent / "alpha")
        owner = [("example/alpha", ACCOUNT, "added")]
        left = "ForgeCommand left a folder here while adding the project example/alpha: "
        check = ". Check it and remove it if it is not yours."
        expected = {
            # point: (journal state after recovery, entries in the folder, audit events, owner rows, the notice)
            "before_name": (None, [], [], [], None),
            "after_name": ("abandoned", [], ["PROJECT_ADD_ABANDONED"], [], left + temp + check),
            "before_mkdirat": ("abandoned", [], ["PROJECT_ADD_ABANDONED"], [], left + temp + check),
            "after_mkdirat": ("abandoned", [".alpha.tmp-1"], ["PROJECT_ADD_ABANDONED"], [], left + temp + check),
            "before_created": ("abandoned", [".alpha.tmp-1"], ["PROJECT_ADD_ABANDONED"], [], left + temp + check),
            "after_created": ("abandoned", [".alpha.tmp-1"], ["PROJECT_ADD_ABANDONED"], [], "IDENTITY-CREATED"),
            "before_rename": ("abandoned", [".alpha.tmp-1"], ["PROJECT_ADD_ABANDONED"], [], "IDENTITY-CREATED"),
            "after_rename": ("abandoned", ["alpha"], ["PROJECT_ADD_ABANDONED"], [], "IDENTITY-CREATED"),
            "before_moved": ("abandoned", ["alpha"], ["PROJECT_ADD_ABANDONED"], [], "IDENTITY-CREATED"),
            "after_moved": ("abandoned", ["alpha"], ["PROJECT_ADD_ABANDONED"], [], "IDENTITY-MOVED"),
            "before_registry": ("abandoned", ["alpha"], ["PROJECT_ADD_ABANDONED"], [], "IDENTITY-MOVED"),
            "after_registry": ("done", ["alpha"], ["PROJECT_ADDED"], owner, None),
            "before_done": ("done", ["alpha"], ["PROJECT_ADDED"], owner, None),
            "after_done": ("done", ["alpha"], ["PROJECT_ADDED"], owner, None),
        }
        self.assertEqual(set(self.POINTS), set(expected))
        for point in self.POINTS:
            with self.subTest(point=point):
                self.fresh()
                add_id = self.walk(point)
                before_done = point == "before_done" or point == "after_registry"
                results = self.recover()
                state, entries, events, owners, notice = expected[point]
                self.assertEqual(state, None if add_id is None else self.row(add_id)["state"])
                self.assertEqual(entries, self.entries(), "recovery removed nothing and made nothing")
                self.assertEqual(events, self.events())
                self.assertEqual(owners, self.owners())
                self.assertEqual("keep", (self.outside / "keep.txt").read_text())
                if add_id is None:
                    self.assertEqual([], results)
                    continue
                row = self.row(add_id)
                if state == "abandoned":
                    if notice.startswith("IDENTITY"):
                        recorded = f" Recorded when it was made: device {row['created_dev']}, inode {row['created_ino']}."
                        if notice.endswith("MOVED"):
                            recorded += f" Recorded when it was moved: device {row['moved_dev']}, inode {row['moved_ino']}."
                        notice = left + f"{temp} or {final}" + check + recorded
                    self.assertEqual(notice, row["notice"])
                    self.assertEqual("the add was stopped before the project was listed; nothing was removed", row["reason"])
                    self.assertEqual([{"add_id": add_id, "from": "started" if point in ("after_name", "before_mkdirat", "after_mkdirat", "before_created") else
                                       ("created" if point in ("after_created", "before_rename", "after_rename", "before_moved") else "moved"), "to": "abandoned", "note": "left for a person to check"}], results)
                    self.assertEqual([("example/alpha", None)], [(item["project"], None) for item in self.notices()])
                    self.assertEqual(json.dumps({"add_id": add_id, "repository_id": "example/alpha", "from_state": results[0]["from"], "notice": True, "source_kind": "url"}, sort_keys=True),
                                     self.db.query("SELECT details_json FROM audit_events WHERE event_type='PROJECT_ADD_ABANDONED'")[0]["details_json"])
                else:
                    self.assertIsNone(row["notice"])
                    if before_done:      # recovery finished it
                        self.assertEqual([{"add_id": add_id, "from": "moved", "to": "done", "note": "the registry already lists the project"}], results)
                        details = json.loads(self.db.query("SELECT details_json,actor FROM audit_events WHERE event_type='PROJECT_ADDED'")[0]["details_json"])
                        self.assertTrue(details["recovered_at_start"])
                        self.assertEqual("controller", self.db.query("SELECT actor FROM audit_events WHERE event_type='PROJECT_ADDED'")[0]["actor"])
                    else:
                        self.assertEqual([], results)      # (already done by the add itself: the audit actor is the person)
                        self.assertEqual(ACCOUNT, self.db.query("SELECT actor FROM audit_events WHERE event_type='PROJECT_ADDED'")[0]["actor"])
                    self.assertEqual([], self.notices())
                # settled once: a second recovery changes nothing
                self.assertEqual([], self.recover())
                self.assertEqual((events, owners), (self.events(), self.owners()))

    def notices(self) -> list[dict]:
        with closing(self.db.connect()) as connection:
            return [{"project": item["repository_id"], "state": item["state"]} for item in pa.unacknowledged_notices(connection)]

    def test_recovery_makes_no_file_system_call_on_any_journaled_path(self) -> None:
        """PX1h r4: open, status, listing, unlink, rmdir, rename and rmtree on a path under the journaled folders all fail the test; recovery still settles every state."""
        for point in ("after_mkdirat", "after_created", "after_rename", "after_moved", "after_registry", "after_done"):
            self.fresh()
            self.walk(point)
        journaled = {str(self.parent), str(self.base / "alpha")}
        calls: list[str] = []

        def watched(name):
            real = getattr(os, name)

            def guard(path, *args, **kwargs):
                text = os.fspath(path) if isinstance(path, (str, bytes, os.PathLike)) else ""
                text = text.decode() if isinstance(text, bytes) else text
                if any(text == item or text.startswith(item + "/") for item in journaled) or kwargs.get("dir_fd") is not None:
                    calls.append(f"{name}({text})")
                    raise AssertionError(f"recovery touched {name} {text}")
                return real(path, *args, **kwargs)
            return guard
        names = ("open", "stat", "lstat", "unlink", "rmdir", "rename", "replace", "listdir", "scandir", "mkdir", "remove", "readlink")
        import shutil
        from unittest import mock
        patches = [mock.patch.object(os, name, watched(name)) for name in names] + [mock.patch.object(shutil, "rmtree", side_effect=AssertionError("rmtree"))]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        # one add per state, in one database (each add has its own repository id and the folders were made above)
        self.db = Database(self.base / "all-states.sqlite3")
        self.db.migrate()
        with self.db.transaction() as connection:
            insert_accounts(connection)
        for index, state in enumerate(("started", "created", "moved")):
            add_id = pa.start(self.db, account_id=ACCOUNT, plan_digest=DIGEST, source_kind="url", repository_id=f"example/r{index}", path=str(self.parent / f"p{index}"), parent_path=str(self.parent),
                              temp_name=f".t{index}", final_name=f"p{index}")
            if state != "started":
                pa.created(self.db, add_id, dev=7, ino=100 + index)
            if state == "moved":
                pa.moved(self.db, add_id, dev=7, ino=100 + index)
        listed = pa.start(self.db, account_id=ACCOUNT, plan_digest=DIGEST, source_kind="url", repository_id="example/listed", path=str(self.parent / "listed"), parent_path=str(self.parent), temp_name=".tl", final_name="listed")
        pa.created(self.db, listed, dev=7, ino=1)
        pa.moved(self.db, listed, dev=7, ino=1)
        self.list_in_registry("example/listed", self.parent / "listed")
        folder = pa.start(self.db, account_id=ACCOUNT, plan_digest=DIGEST, source_kind="folder", repository_id="example/folder", path=str(self.base / "alpha"))
        pa.done(self.db, folder)
        results = self.recover()
        self.assertEqual([], calls)
        self.assertEqual(["abandoned", "abandoned", "abandoned", "done", "lost"], sorted(item["to"] for item in results))

    def test_a_done_row_whose_registry_entry_was_removed_by_hand_is_lost(self) -> None:
        add_id = self.walk("after_done")
        self.assertEqual("done", self.row(add_id)["state"])
        self.registry.repositories.clear()      # (stands in for a registry replacement lost to power loss)
        results = self.recover()
        row = self.row(add_id)
        self.assertEqual([{"add_id": add_id, "from": "done", "to": "lost", "note": "the registry no longer lists the project"}], results)
        self.assertEqual(("lost", "The project example/alpha was added but the controller's list of projects lost it; add it again."), (row["state"], row["notice"]))
        self.assertEqual(([], ["PROJECT_ADDED", "PROJECT_ADD_LOST"]), (self.owners(), self.events()))
        self.assertEqual(["alpha"], self.entries(), "the folder is not touched: only the controller's own records changed")
        self.assertEqual({}, self.registry.repositories, "recovery never writes the registry")
        self.assertEqual([], self.recover(), "settled once")

    def test_a_registry_entry_for_the_same_id_at_another_path_is_not_this_adds_project(self) -> None:
        add_id = self.walk("after_done")
        self.list_in_registry("example/alpha", self.base / "elsewhere")
        # F6r15: a done add whose id the registry lists for another folder is lost like one whose id is gone: this add's own owner row goes, the other entry is untouched
        self.assertEqual([{"add_id": add_id, "from": "done", "to": "lost", "note": "the registry lists the id for another folder"}], self.recover())
        self.assertEqual(("lost", []), (self.row(add_id)["state"], self.owners()))
        self.assertEqual(self.base / "elsewhere", self.registry.repositories["example/alpha"].local_checkout)

    def test_a_moved_add_whose_id_is_listed_at_another_path_is_abandoned_and_nothing_is_removed(self) -> None:
        add_id = self.walk("after_moved")
        self.list_in_registry("example/alpha", self.base / "elsewhere")
        self.recover()
        row = self.row(add_id)
        self.assertEqual(("abandoned", ["alpha"]), (row["state"], self.entries()))
        self.assertIsNotNone(row["notice"])

    def test_a_folder_add_stopped_before_or_after_the_registry_write(self) -> None:
        stopped = self.begin("folder")
        self.assertEqual([{"add_id": stopped, "from": "started", "to": "abandoned", "note": "folder add stopped"}], self.recover())
        self.assertEqual(("The add of example/alpha was stopped before the project was listed. Nothing was made. Add it again if you still want it.", ["PROJECT_ADD_ABANDONED"]), (self.row(stopped)["notice"], self.events()))
        listed = self.begin("folder")
        self.list_in_registry("example/alpha", (self.base / "alpha"))
        self.assertEqual("done", self.recover()[0]["to"])
        self.assertEqual(("done", [("example/alpha", ACCOUNT, "added")]), (self.row(listed)["state"], self.owners()))


class ControllerStartTests(unittest.TestCase):
    def test_the_controller_settles_the_journal_before_it_serves_and_reads_but_never_writes_the_registry(self) -> None:
        import shutil
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "controller"
            source = Path(__file__).resolve().parents[1]
            fast_fixtures.copy_config(source / "config", root / "config")
            repo = Path(temp) / "repo"
            fast_fixtures.make_repository(repo)
            registry_path = root / "config" / "repositories.json"
            body = json.loads(registry_path.read_text())
            first_id = next(iter(body["repositories"]))
            body["repositories"][first_id]["local_checkout"] = str(repo)
            registry_path.write_text(json.dumps(body))
            controller = Controller.from_root(root)
            db = controller.db
            with db.transaction() as connection:
                insert_accounts(connection)
            managed = Path(temp) / "managed"
            managed.mkdir()
            # a done add whose project the registry does not list, and a moved add whose entry is on disk but not listed
            lost_id = pa.start(db, account_id=ACCOUNT, plan_digest=DIGEST, source_kind="folder", repository_id="example/lost", path=str(Path(temp) / "lost"))
            pa.done(db, lost_id)
            moved_id = pa.start(db, account_id=ACCOUNT, plan_digest=DIGEST, source_kind="init", repository_id="example/moved", path=str(managed / "p"), parent_path=str(managed), temp_name=".git.tmp", final_name=".git")
            (managed / ".git.tmp").mkdir()
            status = os.stat(managed / ".git.tmp")
            pa.created(db, moved_id, dev=status.st_dev, ino=status.st_ino)
            os.rename(managed / ".git.tmp", managed / ".git")
            pa.moved(db, moved_id, dev=status.st_dev, ino=status.st_ino)
            registry_before = hashlib.sha256(registry_path.read_bytes()).hexdigest()
            restarted = Controller.from_root(root)
            self.assertEqual("lost", pa.get(restarted.db, lost_id)["state"])
            self.assertEqual("abandoned", pa.get(restarted.db, moved_id)["state"])
            self.assertTrue((managed / ".git").is_dir(), "recovery leaves the folder where it is")
            self.assertEqual(registry_before, hashlib.sha256(registry_path.read_bytes()).hexdigest())
            self.assertEqual({"PROJECT_ADD_LOST", "PROJECT_ADD_ABANDONED"} | {"PROJECT_ADDED"}, {row["event_type"] for row in restarted.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'PROJECT_ADD%'")})
            with closing(restarted.db.connect()) as connection:
                self.assertEqual({lost_id, moved_id}, {item["add_id"] for item in pa.unacknowledged_notices(connection)})
            self.assertEqual(0, len(restarted.db.query("SELECT 1 FROM project_owners WHERE project_id='example/lost'")))
            from forgecommand.operator_state import status_summary
            def status_rows() -> dict:
                with restarted.db.transaction(immediate=False) as connection:
                    summary = status_summary(connection, restarted.settings, host={}, servers=[], listener=None, controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"})
                return {row["area"]: row for row in summary["rows"]}
            row = status_rows()["project_adds"]
            self.assertEqual("Needs you", row["state_word"])
            self.assertIn("The project example/lost was added but the controller's list of projects lost it; add it again.", row["sentence"])
            self.assertIn("ForgeCommand left a folder here while adding the project example/moved", row["sentence"])
            for identifier in (lost_id, moved_id):
                self.assertTrue(pa.acknowledge_notice(restarted.db, identifier, actor="admin"))
            self.assertNotIn("project_adds", status_rows())
            again = Controller.from_root(root)
            self.assertEqual("lost", pa.get(again.db, lost_id)["state"])
            self.assertEqual(1, len(again.db.query("SELECT 1 FROM audit_events WHERE event_type='PROJECT_ADD_LOST'")))
            shutil.rmtree(temp, ignore_errors=True)

    def test_a_read_only_controller_settles_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "controller"
            fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            controller = Controller.from_root(root)
            with controller.db.transaction() as connection:
                insert_accounts(connection)
            add_id = pa.start(controller.db, account_id=ACCOUNT, plan_digest=DIGEST, source_kind="folder", repository_id="example/x", path=str(Path(temp) / "x"))
            pa.done(controller.db, add_id)
            Controller.from_root(root, read_only=True)
            self.assertEqual("done", pa.get(controller.db, add_id)["state"])


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "controller.sqlite3"

    def test_the_step_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[92])
        self.assertTrue(MIGRATION_STEPS[92].atomic)
        self.assertEqual(("_verify_project_adds_shape",), MIGRATION_STEPS[92].verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version=92;"))

    def test_a_fresh_install_has_the_journal_and_the_changed_owner_trigger(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            names ={name for (name,) in connection.execute("SELECT name FROM sqlite_master")}
            self.assertTrue({"project_adds", "project_adds_in_flight_idx", "project_adds_state_idx", "project_adds_immutable_fields", "project_adds_legal_steps", "project_adds_no_delete"} <= names)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_the_upgrade_from_91_with_owner_rows_keeps_every_row_and_equals_a_fresh_install(self) -> None:
        historical(self.path, 91)
        with closing(sqlite3.connect(self.path)) as connection:
            insert_accounts(connection)
            connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES('example/old',?,?,'first-request')", (ACCOUNT, NOW))
            connection.commit()
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("SELECT * FROM project_adds")
            before = list(connection.execute("SELECT * FROM project_owners"))
            accounts = list(connection.execute("SELECT * FROM accounts ORDER BY account_id"))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual(before, list(connection.execute("SELECT * FROM project_owners")))
            self.assertEqual(accounts, list(connection.execute("SELECT * FROM accounts ORDER BY account_id")))
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM project_adds").fetchone()[0])
            with self.assertRaises(sqlite3.IntegrityError):      # (a person-assigned owner row is still undeletable)
                connection.execute("DELETE FROM project_owners")
        backup, = self.root.glob("controller.sqlite3.pre-v91-*.sqlite")
        with closing(sqlite3.connect(backup)) as old:
            self.assertEqual(before, list(old.execute("SELECT * FROM project_owners")))
        fresh_path = self.root / "fresh.sqlite3"
        Database(fresh_path).migrate()
        self.assertEqual(_snapshot(fresh_path), _snapshot(self.path))

    def test_the_downgrade_helper_removes_exactly_what_92_added_and_the_upgrade_restores_it(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema92_objects(connection)
            connection.execute("PRAGMA user_version=91")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual(SCHEMA92_CHANGED_KEYS, {key for key in fresh if fresh[key] != gone.get(key)} | {key for key in gone if key not in fresh})
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

    def test_the_verifier_refuses_a_missing_trigger_index_or_weakened_check(self) -> None:
        Database(self.path).migrate()
        for statement in ("DROP TRIGGER project_adds_no_delete", "DROP TRIGGER project_adds_legal_steps", "DROP TRIGGER project_adds_immutable_fields", "DROP INDEX project_adds_in_flight_idx",
                          "DROP TRIGGER project_owners_immutable_delete",
                          "DROP TRIGGER project_owners_immutable_delete; CREATE TRIGGER project_owners_immutable_delete BEFORE DELETE ON project_owners BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END"):
            path = self.root / (hashlib.sha256(statement.encode()).hexdigest()[:12] + ".sqlite3")
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                connection.executescript(statement)
                connection.commit()
            with self.assertRaises(ConfigurationError, msg=statement):
                Database(path).connect()
        weak = self.root / "weak.sqlite3"
        Database(weak).migrate()
        with closing(sqlite3.connect(weak)) as connection:
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute("UPDATE sqlite_master SET sql=replace(sql, '''started'',''created'',''moved'',''done'',''abandoned'',''lost''', '''started''') WHERE name='project_adds'")
            connection.commit()
        with self.assertRaises(ConfigurationError):
            Database(weak).connect()


if __name__ == "__main__":
    unittest.main()
