"""FC-32.2 adversarial probes (tester pass).  Each test tries to break one of the contract's guarantees.

A test whose name starts with ``DEFECT`` is expected to FAIL while the defect it demonstrates is present; it documents a real gap found in
review (see the tester report).  Everything else is a probe that held.  Nothing here starts a real agent, a real model or a live controller:
the sandbox is bubblewrap only inside throwaway temporary trees, and the controller is the test world used by the existing grant tests.
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import unicodedata
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import directory_grants as grants
from forgecommand.database import Database
from forgecommand.directory_grants import DirectoryGrantError, DirectoryGrantUnavailable, GrantMount, OpenedGrants, check_path, load_roots
from tests import fast_fixtures
from tests.test_directory_grants import NOW, OTHER, WP, GrantWorld, SCRIPT, Tree
from tests.test_work_project_migration import historical, project as insert_project


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _mount(path: str, number: int = 1) -> GrantMount:
    dev, ino = grants.inspect_directory(path)
    return GrantMount(f"dg-{number:016x}", path, f"/grants/{number}", dev, ino)


# ============================================================================================ 1. path validation
class PathProbes(Tree):
    def test_a_lone_surrogate_in_the_path_is_refused_in_plain_words(self) -> None:
        bad = str(self.root / "shared") + "/\udcff"
        with self.assertRaises(DirectoryGrantError) as caught:
            check_path(bad, (str(self.root),))
        self.assertIn("not valid text", str(caught.exception))

    def test_a_nul_hidden_in_the_last_component_is_refused(self) -> None:
        with self.assertRaises(DirectoryGrantError):
            check_path(self.data + "\x00/x", (str(self.root),))

    def test_trailing_space_or_dot_is_not_trimmed_into_another_directory(self) -> None:
        for suffix in (" ", ".", "/ ", "/."):
            with self.subTest(suffix=suffix), self.assertRaises(DirectoryGrantError):
                check_path(self.data + suffix, (str(self.root),))

    def test_a_case_variant_of_a_granted_directory_is_a_different_path_and_is_refused(self) -> None:
        variant = str(self.root / "Shared" / "data")
        if os.path.exists(variant):
            self.skipTest("the temporary filesystem is case-insensitive")
        with self.assertRaises(DirectoryGrantError):
            check_path(variant, (str(self.root),))

    def test_a_decomposed_unicode_name_is_not_silently_matched_to_its_composed_twin(self) -> None:
        composed = unicodedata.normalize("NFC", "café")
        decomposed = unicodedata.normalize("NFD", "café")
        if composed == decomposed:
            self.skipTest("no decomposed form")
        (self.root / composed).mkdir()
        self.assertEqual(str(self.root / composed), check_path(str(self.root / composed), (str(self.root),)).path)
        if (self.root / decomposed).exists():
            self.skipTest("the filesystem folds normalisation")
        with self.assertRaises(DirectoryGrantError):
            check_path(str(self.root / decomposed), (str(self.root),))

    def test_a_path_one_byte_over_the_limit_is_refused_and_counts_bytes_not_characters(self) -> None:
        base = str(self.root) + "/" + "é" * 120          # 240 bytes of name: 120 characters but twice the bytes
        with self.assertRaises(DirectoryGrantError) as caught:
            check_path(base + "x" * 200, (str(self.root),))
        self.assertIn("longer than", str(caught.exception))

    def test_a_root_given_with_a_doubled_or_trailing_slash_is_refused_at_load(self) -> None:
        for value in (str(self.root) + "/", "/" + str(self.root).lstrip("/") .replace("/", "//", 1)):
            with self.subTest(value=value), self.assertRaises(DirectoryGrantError):
                load_roots([value], protected=())

    def test_the_path_equal_to_a_root_is_granted_only_as_the_root_itself(self) -> None:
        self.assertEqual(str(self.root), check_path(str(self.root), (str(self.root),)).path)
        with self.assertRaises(DirectoryGrantError):
            check_path(str(self.base), (str(self.root),))      # the parent of the root is outside every root


# ============================================================================================ 4. argument vectors and the config loader
class SandboxArgvProbes(Tree):
    def setUp(self) -> None:
        super().setUp()
        (self.root / "other").mkdir(exist_ok=True)
        self.mounts = [_mount(self.data, 1), _mount(str(self.root / "other"), 2)]
        self.good = list(grants.bind_arguments(self.mounts))
        self.good = ["bwrap", "--ro-bind", "/usr", "/usr", *self.good, "--", "/usr/bin/true"]

    def _before_program(self, *extra: str) -> list[str]:
        dash = self.good.index("--")
        return [*self.good[:dash], *extra, *self.good[dash:]]

    def test_the_good_vector_is_accepted(self) -> None:
        self.assertTrue(grants.argv_is_safe(self.good, self.mounts))

    def test_a_grant_mounted_at_a_fixed_mount_by_path_is_refused_in_each_position(self) -> None:
        for extra in (("--ro-bind", self.data, "/grants/1"), ("--bind", self.data, "/x"), ("--tmpfs", "/grants/1")):
            with self.subTest(extra=extra):
                self.assertFalse(grants.argv_is_safe(self._before_program(*extra), self.mounts))

    def test_a_placeholder_for_a_descriptor_that_was_never_opened_is_refused(self) -> None:
        for placeholder in ("@grant-fd:-1", "@grant-fd:01", "@grant-fd:9", "@grant-fd:", "@grant-fd:1 "):
            with self.subTest(placeholder=placeholder):
                tampered = [placeholder if item == "@grant-fd:1" else item for item in self.good]
                self.assertFalse(grants.argv_is_safe(tampered, self.mounts))
                with self.assertRaises(DirectoryGrantError):
                    OpenedGrants({}).substitute(tuple(tampered))

    def test_mount_shapes_that_are_not_the_fixed_form_are_refused_in_the_argv(self) -> None:
        for mount in ("/grants/1/", "/grants//1", "/grants/01", "/grants/9", "/grants/0", "/grants/1/../x", "/grants/１"):
            with self.subTest(mount=mount):
                tampered = [mount if item == "/grants/1" else item for item in self.good]
                self.assertFalse(grants.argv_is_safe(tampered, self.mounts))

    def test_defect_a_second_double_dash_hides_a_smuggled_bind_from_the_safety_check(self) -> None:
        """Probe: argv_is_safe cuts the options at the FIRST '--'.  bubblewrap reads '--' as the value of ``--chdir``/``--setenv`` and keeps parsing options,
        so a bind placed after such a '--' is a real sandbox option that the check never inspects."""
        smuggled = self._before_program("--setenv", "X", "--", "--ro-bind", str(self.root / "other"), "/grants/1")
        self.assertFalse(grants.argv_is_safe(smuggled, self.mounts), "a bind hidden behind a value '--' must be refused")

    def test_defect_a_bind_of_an_ancestor_of_a_grant_is_not_refused(self) -> None:
        """Probe: contract item 5 says the argv never contains a path-based bind for a grant.  A bind of the root (an ancestor) exposes the granted
        directory at another path; a writable one would make the granted directory writable.  argv_is_safe checks only exact path equality."""
        for extra in (("--ro-bind", str(self.root), "/mnt/x"), ("--bind", str(self.root), "/mnt/y")):
            with self.subTest(extra=extra):
                self.assertFalse(grants.argv_is_safe(self._before_program(*extra), self.mounts), f"{extra[0]} of an ancestor of a grant was accepted")

    def test_the_fd_flag_is_refused_when_it_is_a_writable_bind_or_names_a_fixed_mount_twice(self) -> None:
        twice = self._before_program("--ro-bind-fd", "@grant-fd:1", "/grants/1")
        self.assertFalse(grants.argv_is_safe(twice, self.mounts))


class ConfigLoaderProbes(Tree):
    def setUp(self) -> None:
        super().setUp()
        dev, ino = grants.inspect_directory(self.data)
        self.entry = {"grant_id": "dg-" + "a" * 16, "path": self.data, "mount": "/grants/1", "dev": dev, "ino": ino}

    def _load(self, *items: object) -> object:
        return grants.mounts_from_config(list(items))

    def test_a_well_formed_entry_loads(self) -> None:
        self.assertEqual(self.data, self._load(self.entry)[0].path)

    def test_tampered_entries_are_refused(self) -> None:
        cases = {
            "extra key": {**self.entry, "mode": "rw"},
            "missing key": {k: v for k, v in self.entry.items() if k != "ino"},
            "boolean identity": {**self.entry, "dev": True},
            "zero identity": {**self.entry, "ino": 0},
            "negative identity": {**self.entry, "ino": -1},
            "float identity": {**self.entry, "dev": 1.5},
            "relative path": {**self.entry, "path": "shared/data"},
            "dotdot path": {**self.entry, "path": self.data + "/../data"},
            "mount 0": {**self.entry, "mount": "/grants/0"},
            "mount 9": {**self.entry, "mount": "/grants/9"},
            "mount trailing newline": {**self.entry, "mount": "/grants/1\n"},
            "grant id with a newline": {**self.entry, "grant_id": "dg-" + "a" * 16 + "\n"},
            "not a dict": [self.entry],
        }
        for label, item in cases.items():
            with self.subTest(label=label), self.assertRaises(DirectoryGrantError):
                self._load(item)

    def test_too_many_or_unnumbered_mounts_are_refused(self) -> None:
        with self.assertRaises(DirectoryGrantError):
            grants.mounts_from_config([])
        with self.assertRaises(DirectoryGrantError):
            self._load(*[{**self.entry, "grant_id": "dg-" + f"{n:016x}", "mount": f"/grants/{n}"} for n in range(1, 10)])
        with self.assertRaises(DirectoryGrantError):
            self._load({**self.entry, "mount": "/grants/2"})

    def test_defect_the_config_loader_accepts_the_filesystem_root_and_a_system_directory_as_a_grant(self) -> None:
        """Probe: a tampered supervisor.json whose entry names ``/`` or ``/etc`` is accepted by the strict loader (it checks only that the path is plain).
        The ledger's CHECK and dispatch refuse these, so the reachable risk needs a tampered supervisor.json; the loader is the last gate before the open."""
        for path in ("/", "/etc"):
            with self.subTest(path=path):
                dev, ino = grants.inspect_directory(path)
                with self.assertRaises(DirectoryGrantError):
                    self._load({**self.entry, "path": path, "dev": dev, "ino": ino})


# ============================================================================================ 2 and 4. the ACP read callback
class ReaderProbes(Tree):
    def setUp(self) -> None:
        super().setUp()
        self.mounts = [_mount(self.data, 1)]
        self.reader = grants.GrantReader(self.mounts)

    def test_every_write_shaped_or_odd_path_under_grants_is_routed_to_the_refusal(self) -> None:
        for raw in ("/grants", "/grants/", "/grants/1", "/grants/1/../x", "/grants/10", "/grants//1", "/grants/1/./a.txt", "/grants/01/a"):
            with self.subTest(raw=raw):
                self.assertTrue(grants.GrantReader.handles(raw), "must be handled by the grant path, never by the workspace")
                with self.assertRaises(DirectoryGrantError):
                    self.reader.read_text(raw)
                with self.assertRaises(DirectoryGrantError):
                    grants.GrantReader.refuse_write(raw)

    def test_reads_of_links_and_non_regular_entries_inside_a_grant_are_refused(self) -> None:
        (self.root / "shared" / "data" / "link.txt").symlink_to(self.root / "file.txt")
        (self.root / "shared" / "data" / "dirlink").symlink_to(self.root / "shared")
        for raw in ("/grants/1/link.txt", "/grants/1/dirlink/data/a.txt", "/grants/1/deep", "/grants/1/a.txt/x"):
            with self.subTest(raw=raw), self.assertRaises(DirectoryGrantError):
                self.reader.read_text(raw)

    def test_a_missing_file_and_a_directory_are_refused_without_leaking_the_host_path(self) -> None:
        for raw in ("/grants/1/missing.txt", "/grants/1/deep"):
            with self.subTest(raw=raw), self.assertRaises(DirectoryGrantError) as caught:
                self.reader.read_text(raw)
            self.assertNotIn(str(self.base), str(caught.exception))

    def test_a_path_under_a_mount_that_was_not_granted_is_refused(self) -> None:
        with self.assertRaises(DirectoryGrantError):
            self.reader.read_text("/grants/2/a.txt")

    def test_defect_a_named_pipe_inside_a_grant_does_not_block_the_read_callback(self) -> None:
        """Probe: GrantReader.read_text opens the leaf with O_RDONLY before it checks S_ISREG.  Opening a FIFO for reading blocks until a writer
        appears, so one FIFO in a granted directory would park the controller's file-read callback (a denial of service by anyone who can create
        a FIFO there).  The check should come from O_NONBLOCK or an fstat before the open."""
        fifo = self.root / "shared" / "data" / "pipe"
        os.mkfifo(fifo)
        outcome: dict[str, object] = {}

        def read() -> None:
            try:
                self.reader.read_text("/grants/1/pipe")
                outcome["result"] = "read"
            except DirectoryGrantError as exc:
                outcome["result"] = "refused"
                outcome["message"] = str(exc)
            except BaseException as exc:  # noqa: BLE001
                outcome["result"] = repr(exc)

        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        thread.join(timeout=3)
        blocked = thread.is_alive()
        if blocked:
            # release the reader thread so nothing is left running: a writer opens the FIFO and closes it
            fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)
            thread.join(timeout=5)
        self.assertFalse(blocked, "read_text on a FIFO inside a grant blocked for 3 seconds (open before the type check)")
        self.assertEqual("refused", outcome.get("result"), outcome)


# ============================================================================================ 2. approvals after the world changed (controller)
class ApprovalProbes(GrantWorld):
    def test_a_directory_swapped_for_a_link_before_approval_is_refused_and_nothing_is_written(self) -> None:
        decision = self.asked()
        data = Path(self.data)
        data.rename(self.base / "data-moved")
        data.symlink_to(self.outside)
        status, body = self.answer("alice-phone", decision)
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.grants(), "the grant row must not exist")
        self.assertEqual("PENDING", self.decisions()[-1]["state"], "the decision must still be pending")

    def test_a_directory_moved_away_before_approval_is_refused(self) -> None:
        decision = self.asked()
        Path(self.data).rename(self.base / "moved-away")
        status, body = self.answer("alice-phone", decision)
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.grants())

    def test_a_link_in_a_parent_component_swapped_in_before_approval_is_refused(self) -> None:
        decision = self.asked()
        shared = Path(self.root) / "shared"
        shared.rename(self.base / "shared-moved")
        shared.symlink_to(self.base / "shared-moved")
        status, body = self.answer("alice-phone", decision)
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.grants())

    def test_the_same_envelope_replayed_with_its_idempotency_key_applies_once(self) -> None:
        decision = self.asked()
        digest = self.service.precondition_digest("decision.answer", decision, {"choice": "recommended"})
        envelope = self.service.new_envelope("decision.answer", decision, {"choice": "recommended"}, idempotency_key="probe-replay-1", precondition_digest=digest)
        first = self.post(envelope, self.people["alice-phone"])
        second = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(1, len(self.grants()), (first, second))

    def test_an_answer_after_the_project_was_deleted_is_refused_and_writes_no_grant(self) -> None:
        decision = self.asked()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='DELETED' WHERE work_project_id=?", (self.project,))
            connection.commit()
        status, body = self.answer("alice-phone", decision)
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.grants())

    def test_a_collaborator_cannot_answer_even_with_the_owners_digest(self) -> None:
        decision = self.asked()
        digest = self.service.precondition_digest("decision.answer", decision, {"choice": "recommended"})
        envelope = self.service.new_envelope("decision.answer", decision, {"choice": "recommended"}, idempotency_key="probe-bob-1", precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people["bob-phone"])
        self.assertNotEqual(200, status, body)
        self.assertEqual([], self.grants())


# ============================================================================================ 3. ledger, beyond the existing checks
class LedgerProbes(GrantWorld):
    def test_defect_a_grant_row_cannot_reference_a_decision_that_was_declined(self) -> None:
        """Probe (defence in depth): the ledger trigger checks that the decision is a directory_access decision of the same project, but not that
        it was ALLOWED.  A declined question's id could be written as a grant directly.  Reachable only by a direct database write, so low severity."""
        decision = self.asked()
        self.answer("alice-phone", decision, choice="alternative")
        self.assertEqual("APPLIED", self.sql("SELECT state FROM decision_events WHERE decision_id=? ORDER BY event_id DESC LIMIT 1", decision)[0][0])
        with closing(sqlite3.connect(self.db.path)) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at) VALUES(?,?,?,?,?,?,?)",
                                   ("dg-" + "c" * 16, self.project, self.data, str(self.root), decision, "alice", NOW))
                connection.commit()

    def test_a_revoke_of_a_grant_of_an_archived_project_is_recorded_once(self) -> None:
        grant = self.allow()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='ARCHIVED' WHERE work_project_id=?", (self.project,))
            connection.commit()
        first = self.revoke("alice-phone", grant, "archived")
        second = self.revoke("alice-phone", grant, "again")
        self.assertEqual(1, sum(1 for row in self.grants() if row[4]), "exactly one revoke recorded")
        self.assertNotEqual(200, second[0], second)
        self.assertIsNotNone(first)

    def test_an_insert_with_revoked_columns_already_set_is_refused(self) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            decision = self.asked()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at,revoked_at,revoked_by,revoke_reason) "
                                   "VALUES(?,?,?,?,?,?,?,?,?,?)", ("dg-" + "d" * 16, self.project, self.data, str(self.root), decision, "alice", NOW, NOW, "alice", ""))


# ============================================================================================ 5. migration 076 with real data in every state
class MigrationProbes(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def test_an_upgrade_keeps_every_decision_state_and_the_purge_ledger_and_its_guards(self) -> None:
        historical(self.path, 75)
        with closing(sqlite3.connect(self.path)) as connection:
            insert_project(connection, WP)
            insert_project(connection, OTHER)
            insert_project(connection, "pj-1111111111111111")
            insert_project(connection, "pj-2222222222222222")
            connection.execute("UPDATE work_projects SET state='DELETED', deleted_at=?, retention_days=10 WHERE work_project_id=?", ("2026-01-01T00:00:00+00:00", "pj-2222222222222222"))
            states = ("PENDING", "ANSWERED", "APPLIED", "SUPERSEDED", "EXPIRED")
            for number, state in enumerate(states):
                decision = f"dc-{number:016x}"
                project = (WP, OTHER, "pj-2222222222222222")[number % 3]
                connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                   (decision, project, "plan_confirmation", f"ref-{number}", '["T1"]', f"prompt {number}", '{"label":"a","action":"b"}', None, 0, NOW))
                connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)",
                                   (decision, "PENDING", None, "controller", NOW))
                if state != "PENDING":
                    connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)",
                                       (decision, state if state in ("ANSWERED", "APPLIED") else state, "recommended" if state in ("ANSWERED", "APPLIED") else None, "controller", NOW))
            connection.execute("UPDATE work_projects SET state='DELETED', deleted_at=?, retention_days=10 WHERE work_project_id=?", ("2026-01-01T00:00:00+00:00", "pj-1111111111111111"))
            connection.execute("INSERT INTO work_project_purges(purge_id,work_project_id,due_at,planned_digest,actor,started_at) VALUES(?,?,?,?,?,?)",
                               ("pg-" + "1" * 16, "pj-1111111111111111", "2026-01-11T00:00:00+00:00", "0" * 64, "controller", NOW))
            connection.execute("UPDATE work_project_purges SET finished_at=?, counts_json=? WHERE purge_id=?", (NOW, '{"decisions":0}', "pg-" + "1" * 16))
            connection.execute("INSERT INTO work_project_purges(purge_id,work_project_id,due_at,planned_digest,actor,started_at) VALUES(?,?,?,?,?,?)",
                               ("pg-" + "2" * 16, "pj-2222222222222222", "2026-01-11T00:00:00+00:00", "1" * 64, "controller", NOW))
            connection.commit()
            before = {
                "decisions": list(connection.execute("SELECT * FROM decisions ORDER BY rowid")),
                "events": list(connection.execute("SELECT * FROM decision_events ORDER BY event_id")),
                "purges": list(connection.execute("SELECT * FROM work_project_purges ORDER BY purge_id")),
            }
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(before["decisions"], list(connection.execute("SELECT * FROM decisions ORDER BY rowid")))
            self.assertEqual(before["events"], list(connection.execute("SELECT * FROM decision_events ORDER BY event_id")))
            self.assertEqual(before["purges"], list(connection.execute("SELECT * FROM work_project_purges ORDER BY purge_id")))
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            connection.execute("PRAGMA foreign_keys=ON")
            # an unfinished purge is the only door: decisions of pj-2222 may be removed, decisions of WP may not
            connection.execute("DELETE FROM decision_events WHERE decision_id IN (SELECT decision_id FROM decisions WHERE work_project_id='pj-2222222222222222')")
            connection.execute("DELETE FROM decisions WHERE work_project_id='pj-2222222222222222'")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM decisions WHERE work_project_id=?", (WP,))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM work_project_purges")
            connection.rollback()

    def test_the_upgraded_schema_has_the_same_triggers_as_a_fresh_install(self) -> None:
        fresh = Path(self.temp.name) / "fresh.sqlite3"
        Database(fresh).migrate()
        historical(self.path, 75)
        Database(self.path).migrate()

        def triggers(path: Path) -> set[tuple[str, str]]:
            with closing(sqlite3.connect(path)) as connection:
                return set(connection.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'").fetchall())

        self.assertEqual(triggers(fresh), triggers(self.path))

    def test_defect_the_migration_script_names_no_trigger_missing_from_fresh_install(self) -> None:
        """Probe: every trigger the migration script creates must exist after a fresh install (schema-equivalence is checked on the upgrade path; this
        checks that the script itself names the same guards as the purge pattern)."""
        script = SCRIPT.read_text(encoding="utf-8")
        for name in ("decisions_no_update", "decisions_no_delete", "decision_events_no_delete", "project_path_grants_no_delete", "project_path_grants_revoke_once",
                     "project_path_grants_open_project", "project_path_grants_decision_matches", "project_path_grants_limit"):
            with self.subTest(name=name):
                self.assertIn(f"CREATE TRIGGER {name} ", script)
        self.assertIn("work_project_purges", script)


if __name__ == "__main__":
    unittest.main()
