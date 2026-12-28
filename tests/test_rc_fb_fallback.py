"""RC-FB: a step that may use a callable tool connection or a shared folder is kept for this machine, as a skill step is, and a final check runs when the step is claimed.

Selection drops the remote capability with one of three reasons, each with its own words.  Steering is not authority (R54 S8): the claim judges the frozen packet again on the current state,
inside the claiming transaction.  When a capability here can still take the step it waits for it; otherwise it stops with words that name the machine and the item.  On every refusal
nothing is claimed, nothing is staged and nothing is sent.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import directory_grants
from forgecommand.directory_grants import MOUNT_ROOT, DirectoryGrantUnavailable
from forgecommand.dispatch import (CONNECTION_NEEDS_THIS_MACHINE, FOLDER_NEEDS_THIS_MACHINE, SKILL_NEEDS_THIS_MACHINE, WAIT_WORDS, wait_words)
from forgecommand.errors import ConductorError
from forgecommand.skill_loading import CapabilityUnavailable
from tests import fast_fixtures
from tests.test_p12_01b_prefer_local import PreferLocalWorld
from tests.test_skill_loading import MCP_CONNECTIONS, OWNER

GRANT = "dg-0123456789abcdef"
FOLDER = {"grant_id": GRANT, "path": "/srv/shared/notes", "mount": f"{MOUNT_ROOT}/1", "name": "shared-notes", "remote_ok": False, "require_memory": False}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class _Adapter:
    """A machine adapter that records whatever would stage or send the step."""

    def __init__(self, receives: bool = True) -> None:
        self.receives = receives
        self.staged: list[str] = []
        self.launched: list[str] = []

    def receives_skills(self, machine_id: str, job_id: str | None = None) -> bool:     # noqa: ARG002
        return self.receives

    def receives_documents(self, machine_id: str) -> bool:     # noqa: ARG002
        return self.receives

    def prepare_inputs(self, machine_id: str, **_: object) -> None:
        self.staged.append(machine_id)

    def launch(self, machine_id: str, **_: object) -> dict:
        self.launched.append(machine_id)
        return {}


class FallbackWorld(PreferLocalWorld):
    def setUp(self) -> None:
        super().setUp()
        self.adapter = _Adapter()
        self.controller.machine_adapter = self.adapter

    def connect_tools(self, url: str = "https://tools.example.test/mcp") -> None:
        entry = {"id": "tools-one", "name": "Notes tools", "owner": OWNER, "scope": "deployment", "kind": "external-http", "command": None, "url": url, "auth_key": None,
                 "declared_tools": ["lookup"], "read_only_tools": ["lookup"], "health": None, "status": "enabled"}
        kept = [item for item in self.settings_store.current().mcp_connections if item.get("id") != "tools-one"]
        self.change({MCP_CONNECTIONS: [*kept, entry]})
        self.assign("mcp:tools-one", "deployment")

    def busy_local(self):
        return replace(self.local, slot_count=0)

    def prepared_remote(self) -> str:
        """An attempt made while only the remote capability was offered, so it is assigned there (selection is over)."""
        self.offer(self.remote)
        return str(self.controller.create_attempt(self.task_id)["attempt_id"])

    def freeze_folder(self, attempt_id: str, *folders: dict) -> None:
        packet = self.packet_of(attempt_id)
        packet["directory_grants"] = [dict(item, mount=f"{MOUNT_ROOT}/{number}") for number, item in enumerate(folders, start=1)]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (json.dumps(packet), attempt_id))

    def status_of(self, attempt_id: str) -> str:
        return str(self.controller.db.query("SELECT status FROM attempts WHERE attempt_id=?", (attempt_id,))[0]["status"])

    def assert_nothing_claimed(self, attempt_id: str) -> None:
        db = self.controller.db
        self.assertIn(self.status_of(attempt_id), {"CREATED", "CANCELED"})
        self.assertEqual(0, db.query("SELECT COUNT(*) FROM capability_claims WHERE task_id=? AND state='ACTIVE'", (self.task_id,))[0][0])
        self.assertEqual(0, db.query("SELECT COUNT(*) FROM worktrees WHERE task_id=?", (self.task_id,))[0][0])
        self.assertEqual(0, db.query("SELECT COUNT(*) FROM leases WHERE task_id=?", (self.task_id,))[0][0])
        self.assertEqual([], self.adapter.staged)
        self.assertEqual([], self.adapter.launched)
        self.assertEqual("READY", self.state_of(self.task_id))

    def assert_waits(self, attempt_id: str, code: str) -> None:
        with self.assertRaises(ConductorError) as caught:
            self.controller._claim_attempt_for_dispatch(attempt_id)  # noqa: SLF001 - RC-FB: the test drives the claim directly
        self.assertNotIsInstance(caught.exception, (CapabilityUnavailable, DirectoryGrantUnavailable))
        self.assertIn("waits for this machine", str(caught.exception))
        self.assertIn(code, str(caught.exception))
        self.assertEqual("CANCELED", self.status_of(attempt_id))
        self.assert_nothing_claimed(attempt_id)

    def assert_stops(self, attempt_id: str, kind: type, *words: str) -> None:
        with self.assertRaises(kind) as caught:
            self.controller._claim_attempt_for_dispatch(attempt_id)  # noqa: SLF001 - RC-FB: the test drives the claim directly
        for text in ("The step would run on", *words):
            self.assertIn(text, caught.exception.detail)
        self.assertEqual("CREATED", self.status_of(attempt_id))
        self.assert_nothing_claimed(attempt_id)


class SelectionTests(FallbackWorld):
    """A busy capability here and a free remote one: each step waits, and none is sent."""

    def wait_for(self, code: str) -> None:
        self.offer(self.busy_local(), self.remote)
        with self.assertRaises(ConductorError) as caught:
            self.select()
        self.assertIn(f"remote-cap: {code}", str(caught.exception))
        details = self.controller._capacity_refusal_details(str(caught.exception))  # noqa: SLF001 - RC-FB: the test reads the recorded words
        self.assertEqual(WAIT_WORDS[code], details["note"])
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM attempts WHERE task_id=?", (self.task_id,))[0][0])
        self.assertEqual([], self.adapter.launched)

    def test_a_skill_step_waits(self) -> None:
        self.adapter.receives = False
        self.wait_for(SKILL_NEEDS_THIS_MACHINE)

    def test_a_connection_step_waits_whatever_the_machine_reports(self) -> None:
        self.unassign("skill:needed", "deployment")
        self.connect_tools()
        self.wait_for(CONNECTION_NEEDS_THIS_MACHINE)

    def test_a_folder_step_waits_whatever_the_machine_reports(self) -> None:
        self.unassign("skill:needed", "deployment")
        with patch.object(directory_grants, "has_live", return_value=True):
            self.wait_for(FOLDER_NEEDS_THIS_MACHINE)

    def test_a_connection_without_callable_tools_does_not_hold_the_step(self) -> None:
        self.unassign("skill:needed", "deployment")
        self.register_tools()
        self.assign("mcp:tools-one", "deployment")
        self.offer(self.local, self.remote)
        self.assertEqual("remote-cap", self.select().capability_id)

    def test_a_deferral_says_the_words(self) -> None:
        self.controller._record_dispatch_deferral(self.task_id, f"dispatch of task t waits for this machine: remote-cap: {FOLDER_NEEDS_THIS_MACHINE}")  # noqa: SLF001 - RC-FB: the test reads the recorded words
        self.assertIn(WAIT_WORDS[FOLDER_NEEDS_THIS_MACHINE], self.events("DISPATCH_DEFERRED")[-1]["reason"])


class _CopyAdapter(_Adapter):
    """RC-F3b: an adapter whose machine reports whether it takes folder copies and where it keeps them."""

    def __init__(self, folders: bool, storage: str | None) -> None:
        super().__init__()
        self.folders = folders
        self.storage = storage

    def receives_folders(self, machine_id: str, job_id: str | None = None) -> bool:     # noqa: ARG002
        return self.folders

    def snapshot_storage(self, machine_id: str) -> str | None:     # noqa: ARG002
        return self.storage


class RemoteCopySelectionTests(FallbackWorld):
    """RC-F3b: a step whose folders are all approved for remote use is not given a machine that cannot take the copy while a capability here can take it later."""

    wait_for = SelectionTests.wait_for

    def use(self, *, folders: bool, storage: str | None = None, require_memory: bool = False):
        self.adapter = _CopyAdapter(folders, storage)
        self.controller.machine_adapter = self.adapter
        self.unassign("skill:needed", "deployment")
        return patch.object(directory_grants, "freeze", return_value=[dict(FOLDER, remote_ok=True, require_memory=require_memory)])

    def chosen(self) -> str:
        self.offer(self.busy_local(), self.remote)
        return self.select().capability_id

    def test_a_machine_that_does_not_report_folders_is_not_given_the_step(self) -> None:
        with self.use(folders=False, storage="memory"):
            self.wait_for(FOLDER_NEEDS_THIS_MACHINE)

    def test_a_machine_that_reports_folders_gets_the_step(self) -> None:
        with self.use(folders=True, storage="disk"):
            self.assertEqual("remote-cap", self.chosen())

    def test_a_memory_folder_is_not_given_a_machine_that_keeps_copies_on_disk(self) -> None:
        for storage in ("disk", None):
            with self.subTest(storage=storage), self.use(folders=True, storage=storage, require_memory=True):
                self.wait_for(FOLDER_NEEDS_THIS_MACHINE)

    def test_a_memory_folder_goes_to_a_machine_that_keeps_copies_in_memory(self) -> None:
        with self.use(folders=True, storage="memory", require_memory=True):
            self.assertEqual("remote-cap", self.chosen())

    def test_without_a_capability_here_the_pick_is_unchanged(self) -> None:
        # (the steering runs only while a capability here can take the step; otherwise the claim's copy step stops it with words naming the machine)
        with self.use(folders=False):
            self.offer(self.remote)
            self.assertEqual("remote-cap", self.select().capability_id)


class CopyStepStopTests(FallbackWorld):
    """A stop at the copy step comes after the claim: the attempt is DISPATCHING when ``folder_snapshot.prepare_remote`` judges the machine, and the stop then cancels the attempt and blocks the step.
    No lease, worktree, capacity claim or staged input exists, and nothing is sent."""

    def test_a_machine_that_reports_no_folders_stops_the_step_after_the_claim(self) -> None:
        from forgecommand import folder_snapshot
        self.adapter = _CopyAdapter(False, None)
        self.controller.machine_adapter = self.adapter
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.freeze_folder(attempt, dict(FOLDER, remote_ok=True))
        seen: list[str] = []
        real = folder_snapshot.prepare_remote

        def watch(*args: object, **kwargs: object) -> object:
            seen.append(self.status_of(attempt))
            return real(*args, **kwargs)

        with patch.object(folder_snapshot, "prepare_remote", watch), self.assertRaises(DirectoryGrantUnavailable):
            self.controller.dispatch_task(self.task_id)
        self.assertEqual(["DISPATCHING"], seen)
        self.assertEqual("CANCELED", self.status_of(attempt))
        self.assertEqual("BLOCKED", self.state_of(self.task_id))
        db = self.controller.db
        for table in ("leases", "worktrees"):
            self.assertEqual(0, db.query(f"SELECT COUNT(*) FROM {table} WHERE task_id=?", (self.task_id,))[0][0])
        self.assertEqual(0, db.query("SELECT COUNT(*) FROM capability_claims WHERE task_id=? AND state='ACTIVE'", (self.task_id,))[0][0])
        self.assertEqual([], self.adapter.staged)
        self.assertEqual([], self.adapter.launched)


class PreClaimTests(FallbackWorld):
    """The check at the claim.  Each test changes something after selection and asserts that nothing was claimed, staged or sent."""

    def test_no_local_capability_stops_with_words_never_sent(self) -> None:
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.connect_tools()        # (consent given after selection)
        self.assert_stops(attempt, CapabilityUnavailable, "Notes tools")

    def test_a_local_capability_that_became_ineligible_stops_not_waits(self) -> None:
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.connect_tools()
        self.offer(replace(self.local, model_roles=("no-such-role",)), self.remote)
        self.assert_stops(attempt, CapabilityUnavailable, "Notes tools")

    def test_consent_added_after_selection_waits_for_a_busy_local_capability(self) -> None:
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.connect_tools()
        self.offer(self.busy_local(), self.remote)
        self.assert_waits(attempt, CONNECTION_NEEDS_THIS_MACHINE)

    def test_connection_consent_revoked_after_selection(self) -> None:
        self.unassign("skill:needed", "deployment")
        self.connect_tools()
        attempt = self.prepared_remote()
        self.assertTrue(any("tools" in entry for entry in self.packet_of(attempt)["capabilities"]["connections"]))
        self.unassign("mcp:tools-one", "deployment")
        self.assert_stops(attempt, CapabilityUnavailable, "Notes tools")

    def test_a_connection_change_between_selection_and_dispatch(self) -> None:
        self.unassign("skill:needed", "deployment")
        self.connect_tools()
        attempt = self.prepared_remote()
        self.connect_tools(url="https://other-tools.example.test/mcp")
        self.offer(self.busy_local(), self.remote)
        self.assert_waits(attempt, CONNECTION_NEEDS_THIS_MACHINE)

    def test_a_grant_revoked_after_selection(self) -> None:
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.freeze_folder(attempt, FOLDER)     # (the packet froze it; the ledger no longer has it)
        self.assert_stops(attempt, DirectoryGrantUnavailable, "shared-notes")

    def test_a_grant_added_after_selection(self) -> None:
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        with patch.object(directory_grants, "local_only_rows", return_value=[dict(FOLDER, remote_ok=0, require_memory=0)]):
            self.assert_stops(attempt, DirectoryGrantUnavailable, "shared-notes")

    def test_mixed_remote_ok_grants_keep_the_step_here(self) -> None:
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.freeze_folder(attempt, dict(FOLDER, remote_ok=True, name="public-notes", grant_id="dg-00000000000000aa"), FOLDER)
        self.offer(self.busy_local(), self.remote)
        self.assert_waits(attempt, FOLDER_NEEDS_THIS_MACHINE)

    def test_a_folder_approved_for_remote_use_does_not_hold_the_step(self) -> None:
        """RC-F3: a frozen folder a person approved for remote use goes as a copy, so the check at the claim lets the step go on (the copy step after the claim judges the machine)."""
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.freeze_folder(attempt, dict(FOLDER, remote_ok=True))
        self.offer(self.busy_local(), self.remote)
        with self.controller.db.transaction() as connection:
            self.assertIsNone(self.controller._pre_claim_refusal(connection, self.task_id, attempt))  # noqa: SLF001 - RC-F3: the test reads the check at the claim directly

    def test_a_folder_not_approved_for_remote_use_still_holds_the_step(self) -> None:
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.freeze_folder(attempt, FOLDER)
        self.offer(self.busy_local(), self.remote)
        self.assert_waits(attempt, FOLDER_NEEDS_THIS_MACHINE)

    def test_a_feature_report_that_changes_waits(self) -> None:
        attempt = self.prepared_remote()
        self.assertTrue(self.packet_of(attempt)["capabilities"]["skills"])
        self.adapter.receives = False         # (the machine no longer reports the skills feature)
        self.offer(self.busy_local(), self.remote)
        self.assert_waits(attempt, SKILL_NEEDS_THIS_MACHINE)

    def test_a_feature_report_that_changes_stops_without_a_local_capability(self) -> None:
        attempt = self.prepared_remote()
        self.adapter.receives = False
        self.assert_stops(attempt, CapabilityUnavailable)

    def test_a_step_that_needs_nothing_here_is_claimed(self) -> None:
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.assertTrue(self.controller._claim_attempt_for_dispatch(attempt))  # noqa: SLF001 - RC-FB: the test drives the claim directly

    def test_the_hard_stops_stay(self) -> None:
        import inspect

        from forgecommand import dispatch, folder_snapshot
        source = inspect.getsource(dispatch)
        self.assertIn("folder_snapshot.prepare_remote(", source)
        self.assertIn('directory_grants.refuse_unsupported(packet, "on another machine", machine_name)', inspect.getsource(folder_snapshot))
        self.assertIn('skill_loading.refuse_unloadable_tools(capabilities, "on another machine", machine_name)', source)


class HasLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        for statement in ("CREATE TABLE plan_nodes(task_id TEXT, plan_id TEXT)", "CREATE TABLE request_plan_links(objective_plan_id TEXT, request_id TEXT)",
                          "CREATE TABLE work_project_requests(work_project_id TEXT, request_id TEXT, linked_at TEXT)",
                          "CREATE TABLE project_path_grants(grant_id TEXT, work_project_id TEXT, path TEXT, name TEXT, remote_ok INTEGER, require_memory INTEGER, revoked_at TEXT, granted_at TEXT)",
                          "INSERT INTO plan_nodes VALUES('task-1','plan-1')", "INSERT INTO request_plan_links VALUES('plan-1','req-1')",
                          "INSERT INTO work_project_requests VALUES('wp-1','req-1','2026-01-01')"):
            self.connection.execute(statement)
        self.addCleanup(self.connection.close)

    def grant(self, grant_id: str, *, remote_ok: bool, revoked: bool = False) -> None:
        self.connection.execute("INSERT INTO project_path_grants VALUES(?,?,?,?,?,0,?,?)", (grant_id, "wp-1", f"/srv/{grant_id}", grant_id, int(remote_ok), "2026-02-01" if revoked else None, grant_id))

    def test_none(self) -> None:
        self.assertFalse(directory_grants.has_live(self.connection, "task-1"))
        self.assertFalse(directory_grants.has_live(self.connection, "task-outside"))

    def test_only_remote_ok_grants_do_not_count(self) -> None:
        self.grant("a", remote_ok=True)
        self.assertFalse(directory_grants.has_live(self.connection, "task-1"))

    def test_mixed_grants_keep_the_step_here(self) -> None:
        self.grant("a", remote_ok=True)
        self.grant("b", remote_ok=False)
        self.assertTrue(directory_grants.has_live(self.connection, "task-1"))

    def test_a_revoked_grant_does_not_count(self) -> None:
        self.grant("b", remote_ok=False, revoked=True)
        self.assertFalse(directory_grants.has_live(self.connection, "task-1"))


class CopyNeedTests(unittest.TestCase):
    """RC-F3b: what a remote machine must offer for the step's folders, read like the freeze."""

    def setUp(self) -> None:
        HasLiveTests.setUp(self)      # type: ignore[arg-type]
        self.connection.execute("CREATE TABLE work_projects(work_project_id TEXT, state TEXT)")
        self.connection.execute("INSERT INTO work_projects VALUES('wp-1','ACTIVE')")

    def grant(self, grant_id: str, *, remote_ok: bool, require_memory: bool = False) -> None:
        self.connection.execute("INSERT INTO project_path_grants VALUES(?,?,?,?,?,?,NULL,?)", (grant_id, "wp-1", f"/srv/{grant_id}", grant_id, int(remote_ok), int(require_memory), grant_id))

    def test_no_folder_needs_nothing(self) -> None:
        self.assertIsNone(directory_grants.copy_need(self.connection, "task-1"))
        self.assertIsNone(directory_grants.copy_need(self.connection, "task-outside"))

    def test_a_folder_kept_here_is_left_to_has_live(self) -> None:
        self.grant("a", remote_ok=True)
        self.grant("b", remote_ok=False)
        self.assertIsNone(directory_grants.copy_need(self.connection, "task-1"))

    def test_remote_approved_folders_need_a_copy(self) -> None:
        self.grant("a", remote_ok=True)
        self.assertEqual(directory_grants.COPY_ANYWHERE, directory_grants.copy_need(self.connection, "task-1"))
        self.grant("b", remote_ok=True, require_memory=True)
        self.assertEqual(directory_grants.COPY_IN_MEMORY, directory_grants.copy_need(self.connection, "task-1"))

    def test_an_archived_project_freezes_no_folder(self) -> None:
        self.grant("a", remote_ok=True)
        self.connection.execute("UPDATE work_projects SET state='ARCHIVED'")
        self.assertIsNone(directory_grants.copy_need(self.connection, "task-1"))


class WordsTests(unittest.TestCase):
    def test_every_reason_code_has_words(self) -> None:
        self.assertEqual({SKILL_NEEDS_THIS_MACHINE, CONNECTION_NEEDS_THIS_MACHINE, FOLDER_NEEDS_THIS_MACHINE}, set(WAIT_WORDS))
        for code, words in WAIT_WORDS.items():
            self.assertTrue(words.endswith("instead of going to another machine."), code)
            self.assertEqual(words, wait_words(f"remote-cap: {code}"))
        self.assertEqual("", wait_words("remote-cap: stale"))

    def test_the_omission_sentence(self) -> None:
        self.assertEqual("The shared folder shared-notes has 2 links, which can't be copied to another machine, so this step waits for this machine.",
                         directory_grants.omission_words("shared-notes", {"links": 2}))
        self.assertEqual("The shared folder shared-notes has 1 link and 3 special files, which can't be copied to another machine, so this step waits for this machine.",
                         directory_grants.omission_words("shared-notes", {"links": 1, "special files": 3, "mount points": 0}))


if __name__ == "__main__":
    unittest.main()
