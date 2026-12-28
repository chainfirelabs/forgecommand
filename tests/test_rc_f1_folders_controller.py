"""RC-F1 (controller half): the read-only folder snapshot, the remote hand-over decision, the folders input staging and the copy audit rows.

Scratch folders only, no network, no controller port and no worker code.  The grant transaction is driven against a small database file with the columns the copy
record reads, so a kill is an injected exception and the restart is a fresh connection to the same file.
"""
from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator
from unittest import mock

from forgecommand import directory_grants, dispatch, folder_manifest, folder_snapshot, worker_protocol
from forgecommand.database import Database
from forgecommand.decisions import DecisionError
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentService
from forgecommand.pod_tokens import TokenRefused
from forgecommand.project_cache import ACCESS_RELEASE_PREFIX
from forgecommand.pull_adapter import PullAdapter
from forgecommand.remote_packet import remote_ordinary_packet
from tests.pod_world import CLUSTER, PodListenerWorld
from tests.test_work_project_migration import project as insert_project
from tests.worker_world import ListenerWorld

GRANT = "dg-00000000000000a1"
MACHINE = "worker-1"
LOCAL_WORDS = "cannot be copied there"


def frozen(path: Path, **extra: Any) -> dict[str, Any]:
    return {"grant_id": GRANT, "path": str(path), "mount": "/grants/1", "name": "reference-data", "remote_ok": True, "require_memory": False, **extra}


class Tree(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.folder = self.base / "reference-data"
        (self.folder / "notes").mkdir(parents=True)
        (self.folder / "a.txt").write_bytes(b"alpha\n")
        (self.folder / "notes" / "b.md").write_bytes(b"# b\n")
        (self.folder / "notes-x").mkdir()
        (self.folder / "notes-x" / "c.txt").write_bytes(b"c")
        self.target = self.base / "runtime" / "folder-staging" / "d-1.folders"

    def cut(self, **extra: Any) -> list[folder_snapshot.Snapshot]:
        return folder_snapshot.cut([frozen(self.folder, **extra)], self.target)


class SnapshotTests(Tree):
    def test_frame_decodes_with_the_codec_and_matches_the_digest(self) -> None:
        snapshot = self.cut()[0]
        data = self.target.read_bytes()
        frame = folder_manifest.decode_frame(data, expected_digest=snapshot.manifest_digest)
        self.assertEqual([entry.path for entry, _ in frame.files], ["a.txt", "notes-x/c.txt", "notes/b.md"])      # (UTF-8 byte order of the whole path: "-" sorts before "/")
        self.assertEqual({entry.path: content for entry, content in frame.files}["notes/b.md"], b"# b\n")
        self.assertEqual((snapshot.files, snapshot.bytes), (3, 11))
        self.assertIsNone(folder_snapshot.refusal_words(snapshot))
        self.assertEqual(os.stat(self.target).st_mode & 0o777, 0o600)

    def test_two_grants_join_self_delimiting_frames_in_order(self) -> None:
        other = self.base / "second"
        other.mkdir()
        (other / "z").write_bytes(b"zz")
        snapshots = folder_snapshot.cut([frozen(self.folder), {**frozen(other), "grant_id": "dg-00000000000000a2", "mount": "/grants/2"}], self.target)
        folder_snapshot.check_staged(self.target, [item.packet_entry() for item in snapshots])
        data = self.target.read_bytes()
        first = folder_manifest.read_manifest_length(data) + 8 + snapshots[0].bytes
        self.assertEqual(folder_manifest.decode_frame(data[first:], expected_digest=snapshots[1].manifest_digest).files[0][1], b"zz")

    def test_link_keeps_the_step_local_with_counted_words(self) -> None:
        os.symlink("a.txt", self.folder / "shortcut")
        snapshot = self.cut()[0]
        self.assertEqual(snapshot.omitted["link"], 1)
        self.assertEqual(folder_snapshot.refusal_words(snapshot),
                         "The shared folder reference-data has 1 link, which can't be copied to another machine, so this step waits for this machine.")

    def test_fifo_is_omitted_and_never_opened(self) -> None:
        os.mkfifo(self.folder / "pipe")
        snapshot = self.cut()[0]
        self.assertEqual(snapshot.omitted["fifo"], 1)
        self.assertIn("1 named pipe", folder_snapshot.refusal_words(snapshot) or "")

    def test_bad_name_is_counted_and_shown_escaped(self) -> None:
        (self.folder / "bad name").write_bytes(b"x")
        snapshot = self.cut()[0]
        self.assertEqual(snapshot.omitted["name"], 1)
        words = folder_snapshot.refusal_words(snapshot) or ""
        self.assertIn("bad\\xe2\\x80\\xa8name", words)
        self.assertNotIn(" ", words)

    def test_over_limit_file_and_total_stop_with_size_words(self) -> None:
        with mock.patch.object(folder_snapshot, "MAX_FILE_BYTES", 4):
            snapshot = self.cut()[0]
        self.assertEqual(snapshot.over_limit, "file")
        self.assertFalse(self.target.exists())
        with mock.patch.object(folder_snapshot, "MAX_TOTAL_BYTES", 8):
            self.assertEqual(self.cut()[0].over_limit, "bytes")
        with mock.patch.object(folder_snapshot, "MAX_ENTRIES", 2):
            self.assertEqual(self.cut()[0].over_limit, "entries")
        self.assertIn("reference-data holds a file larger than", folder_snapshot.refusal_words(snapshot) or "")

    def test_a_folder_that_is_now_another_one_is_refused(self) -> None:
        with self.assertRaises(folder_snapshot.FolderSnapshotError):
            folder_snapshot.cut([frozen(self.folder)], self.target, {GRANT: (1, 1)})
        self.assertFalse(self.target.exists())

    def test_limits_and_the_wire_cap_agree(self) -> None:
        self.assertEqual(worker_protocol.MAX_FOLDER_BYTES, folder_snapshot.MAX_FOLDERS_INPUT_BYTES)
        self.assertEqual((folder_snapshot.MAX_TOTAL_BYTES, folder_snapshot.MAX_ENTRIES, folder_snapshot.MAX_FILE_BYTES), (64 * 1024 * 1024, 5000, 8 * 1024 * 1024))


class PrepareRemoteTests(Tree):
    def prepare(self, item: dict[str, Any], *, receives: Any = lambda _m: True, storage: Any = lambda _m: "disk") -> list[dict[str, Any]]:
        mounts = [directory_grants.GrantMount(GRANT, item["path"], item["mount"], *directory_grants.inspect_directory(item["path"]))]
        return folder_snapshot.prepare_remote({"directory_grants": [item]}, machine_id=MACHINE, machine_name="worker-1", receives_folders=receives, storage_of=storage,
                                              recheck=lambda: mounts, target=self.target)

    def assert_sends_nothing(self, item: dict[str, Any], words: str, **kw: Any) -> None:
        with self.assertRaises(directory_grants.DirectoryGrantUnavailable) as caught:
            self.prepare(item, **kw)
        self.assertIn(words, caught.exception.detail)
        self.assertFalse(self.target.exists())

    def test_sends_snapshot_entries_without_a_path(self) -> None:
        entries = self.prepare(frozen(self.folder))
        self.assertEqual(sorted(entries[0]), sorted(folder_snapshot.SNAPSHOT_KEYS))
        self.assertFalse(entries[0]["partial_ok"])
        self.assertNotIn(str(self.base), json.dumps(entries))
        self.assertTrue(self.target.exists())

    def test_no_remote_ok_unmanaged_and_no_feature_send_nothing(self) -> None:
        self.assert_sends_nothing(frozen(self.folder, remote_ok=False), LOCAL_WORDS)
        self.assert_sends_nothing(frozen(self.folder), LOCAL_WORDS, receives=lambda _m: False)
        self.assert_sends_nothing(frozen(self.folder), LOCAL_WORDS, receives=None)
        old = {key: value for key, value in frozen(self.folder).items() if key in ("grant_id", "path", "mount")}
        self.assert_sends_nothing(old, LOCAL_WORDS)

    def test_memory_grant_needs_a_memory_machine(self) -> None:
        self.assert_sends_nothing(frozen(self.folder, require_memory=True), "may only be copied into memory")
        self.assertEqual(self.prepare(frozen(self.folder, require_memory=True), storage=lambda _m: "memory")[0]["require_memory"], True)

    def test_omissions_and_over_limit_stop(self) -> None:
        os.symlink("a.txt", self.folder / "shortcut")
        self.assert_sends_nothing(frozen(self.folder), "has 1 link")
        os.unlink(self.folder / "shortcut")
        with mock.patch.object(folder_snapshot, "MAX_TOTAL_BYTES", 2):
            self.assert_sends_nothing(frozen(self.folder), "reference-data holds more than")

    def test_remote_packet_carries_snapshots_only_to_a_managed_machine(self) -> None:
        packet = {"directory_snapshots": self.prepare(frozen(self.folder)), "directory_grants": [frozen(self.folder)]}
        managed = remote_ordinary_packet(packet, managed=True)
        self.assertNotIn("directory_grants", managed)
        self.assertEqual(managed["directory_snapshots"], packet["directory_snapshots"])
        self.assertNotIn("directory_snapshots", remote_ordinary_packet(packet, managed=False))


class StagingTests(Tree):
    def adapter(self, features: set[str], zone: str = "managed") -> PullAdapter:
        return PullAdapter(SimpleNamespace(query=lambda *_a, **_k: [{"state": "APPROVED", "approval_json": json.dumps({"trust_zone": zone}), "facts_json": '{"snapshot_storage":"memory"}'}]),
                           self.base / "runtime", features=lambda _m, _j=None: frozenset(features))

    @staticmethod
    def stage(adapter: PullAdapter, snapshots: list, target: Path) -> dict | None:
        return adapter._stage_folders(MACHINE, "d-1", {"directory_snapshots": snapshots}, target)

    def test_stages_for_a_machine_that_receives_folders(self) -> None:
        snapshots = [item.packet_entry() for item in self.cut()]
        target = self.base / "folders"
        staged = self.stage(self.adapter({"folders"}), snapshots, target)
        self.assertEqual((staged or {})["bytes"], target.stat().st_size)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.adapter({"folders"}).snapshot_storage(MACHINE), "memory")

    def test_refuses_without_the_feature_or_managed_approval(self) -> None:
        snapshots = [item.packet_entry() for item in self.cut()]
        for adapter in (self.adapter({"skills"}), self.adapter({"folders"}, zone="ordinary")):
            with self.assertRaises(Exception):
                self.stage(adapter, snapshots, self.base / "folders")
            self.assertTrue(self.target.exists())

    def test_a_tampered_staging_file_is_refused(self) -> None:
        snapshots = [item.packet_entry() for item in self.cut()]
        with open(self.target, "ab") as staged:
            staged.write(b"!")
        with self.assertRaises(Exception):
            self.stage(self.adapter({"folders"}), snapshots, self.base / "folders")


class StagingDropTests(Tree):
    """The staging file lives outside the job directory, so a step that is not handed over must delete it itself."""

    def hand_over_step(self) -> Any:
        """The method that follows the claim, which runs on a stand-in ``self`` that has only what the remote branch reads."""
        return getattr(dispatch.DispatchMixin, "_dispatch_claimed_attempt")

    def dispatcher(self, handed_over: list[str], *, fail: Exception | None = None) -> SimpleNamespace:
        def remote(_task: str, packet: dict[str, Any], _row: Any, **_kw: Any) -> dict[str, Any]:
            handed_over.append(str(self.target.exists()))
            if fail is not None:
                raise fail
            return {"machine_id": MACHINE}

        @contextlib.contextmanager
        def transaction() -> Iterator[Any]:
            yield SimpleNamespace(execute=lambda *_a, **_k: None)
        settings = SimpleNamespace(runtime_dir=self.base / "runtime", omp_execution_transport="acp", omp_execution_network="isolated", directory_grant_roots=())
        adapter = SimpleNamespace(receives_documents=lambda _m: False, receives_folders=lambda _m: True, snapshot_storage=lambda _m: "disk")
        return SimpleNamespace(db=SimpleNamespace(query=lambda *_a, **_k: [{"machine_id": MACHINE}], transaction=transaction), settings=settings, machine_adapter=adapter,
                               _machine_display_name=lambda _m: "worker-1", _without_reference_files=lambda packet: packet, _dispatch_remote=remote)

    def packet(self) -> dict[str, Any]:
        return {"dispatch_id": "d-1", "attempt_id": "at-1", "assigned_capability_id": "cap-1", "directory_grants": [frozen(self.folder)], "result_template": {}}

    def cut_for_the_packet(self, *_a: Any, **kw: Any) -> list[dict[str, Any]]:
        return [item.packet_entry() for item in folder_snapshot.cut([frozen(self.folder)], kw["target"])]

    def run_step(self, service: SimpleNamespace) -> Any:
        with mock.patch.object(folder_snapshot, "prepare_remote", self.cut_for_the_packet):
            return self.hand_over_step()(service, "task-1", self.packet(), None, local_runtime_checked=True, lease_seconds=60)

    def test_a_failure_between_the_cut_and_the_hand_over_drops_the_file(self) -> None:
        handed_over: list[str] = []
        with mock.patch.object(dispatch, "remote_ordinary_packet", side_effect=ConductorError("a key no table classifies")), self.assertRaises(ConductorError):
            self.run_step(self.dispatcher(handed_over))
        self.assertEqual(handed_over, [])
        self.assertFalse(self.target.exists())

    def test_a_refused_hand_over_drops_the_file(self) -> None:
        handed_over: list[str] = []
        with self.assertRaises(ConductorError):
            self.run_step(self.dispatcher(handed_over, fail=ConductorError("the machine is not approved")))
        self.assertEqual(handed_over, ["True"])
        self.assertFalse(self.target.exists())

    def test_a_hand_over_that_works_keeps_the_file_for_the_adapter(self) -> None:
        handed_over: list[str] = []
        self.assertEqual(self.run_step(self.dispatcher(handed_over)), {"machine_id": MACHINE})
        self.assertEqual((handed_over, self.target.exists()), (["True"], True))

    def test_a_failure_while_the_inputs_are_staged_drops_the_file(self) -> None:
        folder_snapshot.cut([frozen(self.folder)], self.target)
        row = {"state": "APPROVED", "approval_json": json.dumps({"trust_zone": "managed"}), "facts_json": "{}"}
        adapter = PullAdapter(SimpleNamespace(query=lambda *_a, **_k: [row]), self.base / "runtime", registry=SimpleNamespace(get=self.no_such_repository))
        with self.assertRaises(ConductorError):
            adapter.prepare_inputs(MACHINE, packet={"dispatch_id": "d-1", "repository_id": "repo-1", "base_sha": "a" * 40}, capability={})
        self.assertFalse(self.target.exists())
        self.assertFalse((self.base / "runtime" / "jobs" / "d-1").exists())

    @staticmethod
    def no_such_repository(_repository_id: str) -> Any:
        raise ConductorError("the repository is not registered")


PROJECT = "pj-0123456789abcdef"
DECISION = "dc-aaaaaaaaaaaaaaaa"
JOB = "job-folder-1"
TASK, ATTEMPT, LEASE = "task-folder-1", "attempt-folder-1", "lease-folder-1"
STAMP = "2026-12-10T00:00:00+00:00"
DIGEST = "a" * 64


class _Killed(Exception):
    pass


def killed_after_the_copy_rows() -> Any:
    """A kill inside the grant transaction: the real copy rows are written, then the process dies before the commit."""
    real = folder_snapshot.record_copy_sent

    def write_then_die(*args: Any, **kwargs: Any) -> bool:
        real(*args, **kwargs)
        raise _Killed()
    return mock.patch.object(folder_snapshot, "record_copy_sent", write_then_die)


class _FolderCopyChecks:
    """The R2-S1 crash points, the rollback and the releases, on a database opened through the normal upgrade path.  A concrete class names the grant site
    (``offer_step`` creates the step's job and ``grant`` runs the site's real code); the checks are the same at both sites."""

    machine_id = ""
    storage: str | None = None
    released_state = "STOPPED"

    # ---- supplied by the world and the site
    db: Any
    state: Path
    temp: Any
    service: Any

    def offer_step(self) -> None:
        raise NotImplementedError

    def grant(self, kill: str | None = None) -> bool:
        raise NotImplementedError

    def assert_unspent(self) -> None:
        """Hook for a site that has a one-use credential: it is still unspent."""

    def assert_release_words(self) -> None:
        """Hook for a site that tells its caller why the job was released."""

    # ---- seeding
    def prepare(self, *, remote_ok: bool = True, roots: bool = True) -> None:
        """A live grant, a task with an attempt whose packet carries one snapshot of it, and the step's job offered to the machine."""
        shared = Path(self.temp.name) / "shared"
        self.set_roots((str(shared),) if roots else None)
        snapshot = {"grant_id": GRANT, "name": "reference-data", "mount": "/grants/1", "manifest_digest": DIGEST, "files": 3, "bytes": 11,
                    "omitted": {}, "partial_ok": False, "require_memory": False}
        with self.db.transaction() as connection:
            insert_project(connection, PROJECT)
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,?,?, '[]', 'p', 0, ?)",
                               (DECISION, PROJECT, "directory_access", f"{PROJECT}:a", STAMP))
            for event in ("PENDING", "ANSWERED", "APPLIED"):
                connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)",
                                   (DECISION, event, "recommended" if event != "PENDING" else None, "alice", STAMP))
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at,name,remote_ok,remote_ok_by,remote_ok_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (GRANT, PROJECT, f"{shared}/reference-data", str(shared), DECISION, "alice", STAMP, "reference-data",
                                                                 int(remote_ok), "alice" if remote_ok else None, STAMP if remote_ok else None))
            connection.execute("INSERT INTO policy_profiles VALUES('p','1','p1','{}','now')")
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                               "network_requirement,credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               ("repo-folder-1", "1", "github", "o", "none", "none", str(shared), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,current_attempt,"
                               "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (TASK, "repo-folder-1", "RUNNING", "o", "LOW", "none", '["src/**"]', "[]", 1, "now", "now"))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,"
                               "task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                               (ATTEMPT, TASK, 1, JOB, "a" * 40, str(shared / "result.json"), json.dumps({"directory_snapshots": [snapshot]}), "v", "p1", "1.0", "RUNNING"))
        self.offer_step()

    def set_roots(self, roots: tuple[str, ...] | None) -> None:
        self.service.settings = None if roots is None else SimpleNamespace(directory_grant_roots=roots)

    def revoke(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE project_path_grants SET revoked_at=?,revoked_by='alice',revoke_reason='no longer needed' WHERE grant_id=?", (STAMP, GRANT))

    def reopened(self) -> tuple[str, list[dict[str, Any]], list[str]]:
        """What a restarted controller reads: a fresh database object on the same file, upgraded again."""
        fresh = Database(self.state / "controller.sqlite3")
        fresh.migrate()
        state = fresh.query("SELECT state FROM worker_jobs WHERE job_id=?", (JOB,))[0]["state"]
        rows = [json.loads(row["details_json"]) for row in fresh.query("SELECT details_json FROM audit_events WHERE event_type=?", (folder_snapshot.COPY_SENT,))]
        served = [row["event_type"] for row in fresh.query("SELECT event_type FROM audit_events WHERE event_type=?", (folder_snapshot.BYTES_SERVED,))]
        return state, rows, served

    def retry_record(self) -> None:
        with self.db.transaction() as connection:
            job = connection.execute("SELECT * FROM worker_jobs WHERE job_id=?", (JOB,)).fetchone()
            self.service.record_folder_copy(connection, job, self.machine_id, STAMP, "GRANTED", storage_expected=self.storage)

    # ---- the crash points
    def test_1_killed_before_the_transaction(self) -> None:
        self.prepare()
        with self.assertRaises(_Killed):
            self.grant("before")
        self.assertEqual(self.reopened()[:2], ("OFFERED", []))
        self.assert_unspent()
        self.assertTrue(self.grant())
        self.assertEqual(len(self.reopened()[1]), 1)

    def test_2_killed_after_commit_before_any_byte(self) -> None:
        self.prepare()
        self.assertTrue(self.grant())
        state, rows, served = self.reopened()
        self.assertEqual((state, len(rows), served), ("GRANTED", 1, []))
        self.assertEqual({key: rows[0][key] for key in ("grant_id", "job_id", "machine_id", "manifest_digest", "files", "bytes", "storage_expected", "state")},
                         {"grant_id": GRANT, "job_id": JOB, "machine_id": self.machine_id, "manifest_digest": DIGEST, "files": 3, "bytes": 11, "storage_expected": self.storage, "state": "SENT"})
        self.retry_record()      # (a retried grant of the same job: the row is found, nothing new is written)
        self.assertEqual(len(self.reopened()[1]), 1)

    def test_3_after_the_first_byte_recorded_once(self) -> None:
        self.prepare()
        self.grant()
        self.assertEqual(folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id), 1)
        self.assertEqual(folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id), 0)
        state, rows, served = self.reopened()
        self.assertEqual((state, len(rows), served), ("GRANTED", 1, [folder_snapshot.BYTES_SERVED]))

    def test_4_restart_after_placement_changes_nothing(self) -> None:
        self.prepare()
        self.grant()
        folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id)
        before = self.reopened()
        self.assertEqual(self.reopened(), before)
        self.retry_record()
        self.assertEqual(self.reopened(), before)
        self.assertEqual(len(before[1]), 1)

    def test_rollback_leaves_offered_and_no_row(self) -> None:
        self.prepare()
        with self.assertRaises(_Killed):
            self.grant("after-rows")
        self.assertEqual(self.reopened()[:2], ("OFFERED", []))
        self.assert_unspent()
        self.assertTrue(self.grant())      # (the same job is granted afterwards, with one row)
        self.assertEqual(len(self.reopened()[1]), 1)

    # ---- the second recheck
    def assert_released(self) -> None:
        state, rows, _served = self.reopened()
        self.assertEqual((state, rows), (self.released_state, []))
        job = self.db.query("SELECT stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (JOB,))[0]
        self.assertEqual(job["stop_kind"], "never-accepted")
        self.assertTrue(job["stop_proof"].startswith(ACCESS_RELEASE_PREFIX))
        self.assert_release_words()

    def test_revoke_before_the_grant_releases_the_job(self) -> None:
        self.prepare()
        self.revoke()
        self.assertFalse(self.grant())
        self.assert_released()

    def test_remote_ok_withdrawn_releases_the_job(self) -> None:
        self.prepare(remote_ok=False)
        self.assertFalse(self.grant())
        self.assert_released()

    def test_a_root_that_is_gone_releases_the_job(self) -> None:
        self.prepare()
        self.set_roots((str(Path(self.temp.name) / "elsewhere"),))
        self.assertFalse(self.grant())
        self.assert_released()

    def test_unknown_roots_fail_closed(self) -> None:
        self.prepare(roots=False)
        self.assertFalse(self.grant())
        self.assert_released()


class OfferCopyTests(_FolderCopyChecks, ListenerWorld):
    """The grant site of the machine listener: WorkerService.offer, which runs _offer."""

    machine_id = "example-machine"
    storage = "disk"
    released_state = "STOPPED"

    def setUp(self) -> None:
        super().setUp()
        self.enroll(self.machine_id)
        self.approve_directly(self.machine_id)
        self.machine = {"machine_id": self.machine_id, "state": "APPROVED", "concurrency": 2}

    def offer_step(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps({"snapshot_storage": self.storage}), self.machine_id))
        self.offer_job(self.machine_id, JOB, kind="STEP", task_id=TASK, attempt_id=ATTEMPT, lease_id=LEASE)

    def grant(self, kill: str | None = None) -> bool:
        if kill == "before":
            with mock.patch.object(self.service, "stamp", side_effect=_Killed):      # (the offer reads the clock before it opens its transaction)
                return self.service.offer(self.machine, {"free_slots": 1})["job"] is not None
        if kill == "after-rows":
            with killed_after_the_copy_rows():
                return self.service.offer(self.machine, {"free_slots": 1})["job"] is not None
        return self.service.offer(self.machine, {"free_slots": 1})["job"] is not None


class RedeemCopyTests(_FolderCopyChecks, PodListenerWorld):
    """The grant site of a pod: PodTokens.redeem, wired to the service's copy record."""

    machine_id = CLUSTER
    storage = "memory"
    released_state = "WITHDRAWN"

    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()
        self.refused: TokenRefused | None = None
        self.seen_at_release: list[str] = []

    def offer_step(self) -> None:
        self.token = self.offer_pod_job(JOB, kind="STEP", task_id=TASK, attempt_id=ATTEMPT, lease_id=LEASE)
        self.request = self.pod_identity().make_request()

    def redeem_once(self) -> bool:
        real = folder_snapshot.release_job

        def watch(connection: sqlite3.Connection, job_id: str, stamp: str, state: str) -> None:
            self.seen_at_release.append(connection.execute("SELECT state FROM worker_jobs WHERE job_id=?", (job_id,)).fetchone()[0])
            real(connection, job_id, stamp, state)
        pod_name, pod_uid = self.pod_names[JOB]
        try:
            with mock.patch.object(folder_snapshot, "release_job", watch):
                self.service.pod_tokens.redeem(self.token, self.request, pod_name=pod_name, pod_uid=pod_uid, source="127.0.0.1", verify_pod=self.service.pod_verifier)
        except TokenRefused as caught:
            self.refused = caught
            return False
        return True

    def grant(self, kill: str | None = None) -> bool:
        if kill == "before":
            with mock.patch.object(self.service, "pod_verifier", side_effect=_Killed):      # (the pod is checked with the cluster before the transaction opens)
                return self.redeem_once()
        if kill == "after-rows":
            with killed_after_the_copy_rows():
                return self.redeem_once()
        return self.redeem_once()

    def assert_unspent(self) -> None:
        self.assertEqual(self.token_row(JOB)["state"], "ISSUED")
        self.assertEqual(self.db.query("SELECT COUNT(*) n FROM machine_certificates WHERE job_id=?", (JOB,))[0]["n"], 0)

    def assert_release_words(self) -> None:
        self.assertEqual(self.seen_at_release, ["GRANTED", "OFFERED"])      # (released once inside the grant, which then rolled back, and again on the job that is back to OFFERED)
        self.assertEqual((self.refused.status, self.refused.code) if self.refused else None, (409, "access_removed"))
        self.assert_unspent()


class CodecTests(unittest.TestCase):
    def test_line_and_paragraph_separators_are_refused(self) -> None:
        for name in ("a b", "a b"):
            with self.assertRaises(folder_manifest.FolderManifestError) as caught:
                folder_manifest.check_name(name)
            self.assertEqual(caught.exception.code, folder_manifest.NAME_LINE_SEPARATOR)

    def test_other_format_characters_stay_allowed_and_are_escaped(self) -> None:
        name = "family\U0001F468‍\U0001F469"
        self.assertEqual(folder_manifest.check_name(name), name)
        self.assertNotIn("‍", folder_manifest.escape_name(name))


class DecisionTests(unittest.TestCase):
    """ECO-D-432 item 4: grant_name, remote_ok or require_memory on a decision that is not a directory request is refused."""

    def test_folder_fields_on_another_decision_are_refused(self) -> None:
        fake = SimpleNamespace(_decision_refusal=lambda *_a: None, decisions=SimpleNamespace(get=lambda _t: {"source": "instruction_refused", "state": "PENDING", "work_project_id": "wp-1"}),
                               db=SimpleNamespace(query=lambda *_a: []))
        for extra in ({"grant_name": "reference-data"}, {"remote_ok": True}, {"require_memory": True}):
            with self.assertRaises(DecisionError):
                IntentService._x_decision_answer(fake, SimpleNamespace(principal_id="person-1"), "decision-1", {"choice": "recommended", **extra})


if __name__ == "__main__":
    unittest.main()
