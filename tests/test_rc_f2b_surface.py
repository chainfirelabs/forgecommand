"""RC-F2b W2 (R2-S4, contract items 5, 6, 8, 9 and 10): the pod_deleted proof, the machine report's carrier for the start-up sweep's tombstones, the attention item for a copy that may still
be on a machine, and the write-off.  Neutral names only.  The carrier test runs the real worker code (``worker/snapshots.py``, the sweep) against the real ``WorkerService``.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from forgecommand import attention, folder_snapshot
from forgecommand.errors import ConductorError
from forgecommand.kube_api import KubeError
from forgecommand.worker import snapshots as worker_snapshots
from forgecommand.worker.snapshots import SnapshotRoot
from tests.pod_world import CLUSTER, FakeClusterApi, PodListenerWorld
from tests.test_rc_f1_folders_controller import ATTEMPT, DIGEST, GRANT, JOB, LEASE, TASK
from tests.test_rc_f1_folders_controller import _FolderCopyChecks as Seeds
from tests.test_rc_f2b_retention import RetentionChecks
from tests.worker_world import ListenerWorld, good_report

MACHINE = "example-machine"


class Helpers:
    """The few helpers of ``RetentionChecks`` these tests need, without its tests."""

    machine_id = ""
    storage = "memory"
    db: Any
    now: Any
    prepare = Seeds.prepare
    set_roots = Seeds.set_roots
    key = RetentionChecks.key
    events = RetentionChecks.events
    copy_status = RetentionChecks.copy_status
    copies = RetentionChecks.copies
    end_job = RetentionChecks.end_job
    serve_first_byte = RetentionChecks.serve_first_byte
    sweep = RetentionChecks.sweep
    tombstone = RetentionChecks.tombstone

    def require_memory(self) -> None:
        with self.db.transaction() as connection:
            # (the ledger row is immutable; this scratch database only needs the grant to have asked for memory, so the trigger is put back exactly as it was)
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='project_path_grants_revoke_once'").fetchone()[0]
            connection.execute("DROP TRIGGER project_path_grants_revoke_once")
            connection.execute("UPDATE project_path_grants SET require_memory=1 WHERE grant_id=?", (GRANT,))
            connection.execute(trigger)

    def proof(self) -> str | None:
        rows = self.db.query("SELECT details_json FROM audit_events WHERE event_type IN (?,?) ORDER BY audit_id DESC",
                             (folder_snapshot.COPY_REMOVED, folder_snapshot.COPY_REMOVED_LATE))
        return None if not rows else json.loads(rows[0]["details_json"]).get("proof")


class ListedPods(FakeClusterApi):
    """A cluster whose Job is gone but whose pod is still listed."""

    def request(self, method: str, path: str, body: Any = None, expect: tuple[int, ...] = ()) -> tuple[int, Any]:
        if method == "GET" and "/pods" in path:
            return 200, {"items": [{"metadata": {"name": "pod-example"}}]}
        return super().request(method, path, body, expect)


class BrokenCluster(FakeClusterApi):
    def request(self, *_args: Any, **_kwargs: Any) -> tuple[int, Any]:
        raise KubeError("the cluster did not answer", status=503)


class PodDeletedTests(Helpers, PodListenerWorld):
    """Item 3: a pod job that ended with no notice closes as removed, proof pod_deleted, only when the cluster shows the pod gone."""

    machine_id = CLUSTER

    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()

    def offer_step(self) -> None:
        self.token = self.offer_pod_job(JOB, kind="STEP", task_id=TASK, attempt_id=ATTEMPT, lease_id=LEASE)

    def grant(self) -> None:
        answer, identity = self.redeem(self.token, JOB, identity=self.pod_identity())
        self.assertEqual(answer.status, 200, answer.body)
        self.serve_first_byte()

    def reaped(self, state: str, api: FakeClusterApi | None = None) -> list[str]:
        self.prepare()
        self.grant()
        self.end_job(state)
        adapter = self.cluster_adapter(self.authority)
        if api is not None:
            self.cluster_api = api
        return adapter.reap()

    def test_a_pod_the_cluster_shows_gone_closes_the_row_as_removed_with_the_proof(self) -> None:
        self.assertEqual(self.reaped("STOPPED"), [JOB])
        self.assertEqual(self.copy_status(), "REMOVED")
        self.assertEqual(self.proof(), "pod_deleted")
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED])

    def test_a_pod_still_listed_leaves_the_row_open_and_the_sweep_marks_it_unconfirmed(self) -> None:
        self.assertEqual(self.reaped("STOPPED", ListedPods()), [])
        self.assertEqual(self.copy_status(), "SENT")
        self.assertEqual(self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS * 2), [self.key()])
        self.assertEqual(self.copy_status(), "UNCONFIRMED")

    def test_a_cluster_error_leaves_the_row_open_and_the_sweep_marks_it_unconfirmed(self) -> None:
        self.assertEqual(self.reaped("STOPPED", BrokenCluster()), [])
        self.assertEqual(self.copy_status(), "SENT")
        self.assertEqual(self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS * 2), [self.key()])
        self.assertEqual(self.copy_status(), "UNCONFIRMED")
        self.assertIsNone(self.proof())

    def test_a_silent_pod_found_gone_after_the_lease_loss_is_removed_late(self) -> None:
        self.prepare()
        self.grant()
        self.end_job("SILENT")
        self.assertEqual(self.sweep(), [self.key()])      # (the lease is lost: unconfirmed at once)
        self.assertEqual(self.cluster_adapter(self.authority).reap(), [JOB])
        self.assertEqual(self.copy_status(), "REMOVED_LATE")
        self.assertEqual(self.proof(), "pod_deleted")

    def test_a_pod_that_sent_its_own_notice_is_not_closed_twice(self) -> None:
        self.prepare()
        self.grant()
        with self.db.transaction() as connection:
            folder_snapshot.record_tombstone(self.db, connection, CLUSTER, JOB, self.tombstone())
        self.end_job("STOPPED")
        self.cluster_adapter(self.authority).reap()
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED])
        self.assertIsNone(self.proof())


class _Answer:
    def __init__(self, body: dict[str, Any]) -> None:
        self.body = body

    def json(self) -> dict[str, Any]:
        return self.body


class MachineSite(Helpers, ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.machine_id = MACHINE
        self.enroll(MACHINE)
        self.approve_directly(MACHINE)
        self.machine = {"machine_id": MACHINE, "state": "APPROVED", "concurrency": 2}
        self.temp_root = Path(tempfile.mkdtemp(prefix="f2b-surface-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.temp_root, ignore_errors=True))

    def offer_step(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps({"snapshot_storage": self.storage}), MACHINE))
        self.offer_job(MACHINE, JOB, kind="STEP", task_id=TASK, attempt_id=ATTEMPT, lease_id=LEASE)

    def grant(self) -> None:
        self.assertIsNotNone(self.service.offer(self.machine, {"free_slots": 1})["job"])
        self.serve_first_byte()


class CarrierTests(MachineSite):
    """Item 4: the sweep's tombstone for a job that is not resumed rides on the machine report, and the worker deletes it only when the answer lists it."""

    def worker(self) -> tuple[SnapshotRoot, Any]:
        root = SnapshotRoot(self.temp_root / "snapshots", storage=self.storage)
        root.ensure()
        return root, SimpleNamespace(snapshot_roots=[root])

    def test_a_lost_answer_is_resent_and_acked_once_and_the_file_goes_only_then(self) -> None:
        self.prepare()
        self.grant()
        root, runner = self.worker()
        root.record_placed(JOB, GRANT, DIGEST, 11)
        self.assertEqual(root.sweep(lambda _job: worker_snapshots.GONE), {JOB: "removed"})      # (the job is not resumed: no heartbeat or notice will carry the tombstone)
        self.assertEqual(len(root.list_tombstones()), 1)
        report = worker_snapshots.attach_removed(runner, good_report())
        self.assertEqual([(item["job_id"], item["grant_id"], item["manifest_digest"], item["outcome"]) for item in report["snapshot_removed"]], [(JOB, GRANT, DIGEST, "removed")])
        self.service.report(self.machine, report)      # the answer is lost
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED])
        self.assertEqual(len(root.list_tombstones()), 1)
        again = worker_snapshots.attach_removed(runner, good_report())
        self.assertEqual(again["snapshot_removed"], report["snapshot_removed"])
        answer = self.service.report(self.machine, again)
        self.assertEqual(answer["snapshot_acked"], [{"job_id": JOB, "grant_id": GRANT, "manifest_digest": DIGEST}])
        self.assertEqual(worker_snapshots.take_report_acks(runner, _Answer(answer)), 1)
        self.assertEqual(root.list_tombstones(), [])
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED], "recorded once")
        self.assertEqual(self.copy_status(), "REMOVED")
        self.assertNotIn("snapshot_removed", worker_snapshots.attach_removed(runner, good_report()))

    def test_an_answer_without_the_member_deletes_nothing(self) -> None:
        root, runner = self.worker()
        root.record_placed(JOB, GRANT, DIGEST, 11)
        root.sweep(lambda _job: worker_snapshots.GONE)
        self.assertEqual(worker_snapshots.take_report_acks(runner, _Answer({"recorded": True})), 0)
        self.assertEqual(len(root.list_tombstones()), 1)

    def test_a_tombstone_for_another_job_or_digest_is_not_deleted_by_a_wrong_ack(self) -> None:
        root, runner = self.worker()
        root.record_placed(JOB, GRANT, DIGEST, 11)
        root.sweep(lambda _job: worker_snapshots.GONE)
        wrong = {"snapshot_acked": [{"job_id": JOB, "grant_id": GRANT, "manifest_digest": "d" * 64}, {"job_id": "other-job", "grant_id": GRANT, "manifest_digest": DIGEST}]}
        self.assertEqual(worker_snapshots.take_report_acks(runner, _Answer(wrong)), 0)
        self.assertEqual(len(root.list_tombstones()), 1)

    def test_at_most_eight_go_on_one_report(self) -> None:
        root, runner = self.worker()
        for number in range(10):
            root.record_placed(f"job-{number}", GRANT, DIGEST, 1)
        root.sweep(lambda _job: worker_snapshots.GONE)
        self.assertEqual(len(worker_snapshots.attach_removed(runner, good_report())["snapshot_removed"]), 8)

    def test_a_report_without_the_member_gets_no_member_back(self) -> None:
        self.prepare()
        self.grant()
        self.assertNotIn("snapshot_acked", self.service.report(self.machine, good_report()))


class AttentionTests(MachineSite):
    """Item 5: the attention item, who sees it, and the write-off."""

    def unconfirmed(self) -> None:
        self.prepare()
        self.grant()
        self.end_job("SILENT")
        self.assertEqual(self.sweep(), [self.key()])      # (lease loss: unconfirmed at once)

    def items(self) -> list[Any]:
        with self.db.transaction(immediate=False) as connection:
            return attention.folder_copy_items(connection)

    def test_lease_loss_opens_one_item_with_the_contract_words_for_a_memory_copy(self) -> None:
        self.assertEqual(self.items(), [])
        self.unconfirmed()
        [item] = self.items()
        self.assertEqual(item.kind, attention.FOLDER_COPY_UNCONFIRMED)
        self.assertIn(attention.FOLDER_COPY_UNCONFIRMED, attention.KINDS)
        self.assertIn(attention.FOLDER_COPY_UNCONFIRMED, attention.URGENCY)
        words = dict(item.facts)["What"]
        self.assertIn("A copy of the shared folder reference-data (3 files, 11 bytes) may still be on example-machine.", words)
        self.assertIn("can't remove it or confirm it is gone while that machine can't be reached", words)
        self.assertIn("remove its enrollment and write the copy off", words)
        self.assertIn("erased if the machine lost power", words)

    def test_a_disk_copy_does_not_say_it_is_erased_on_power_loss(self) -> None:
        self.storage = "disk"
        self.unconfirmed()
        [item] = self.items()
        self.assertNotIn("lost power", dict(item.facts)["What"])
        self.assertIn("on disk", dict(item.facts)["What"])

    def test_a_late_removal_closes_the_item(self) -> None:
        self.unconfirmed()
        with self.db.transaction() as connection:
            folder_snapshot.record_tombstone(self.db, connection, MACHINE, JOB, self.tombstone())
        self.assertEqual(self.copy_status(), "REMOVED_LATE")
        self.assertEqual(self.items(), [])

    def test_storage_differs_opens_an_item_only_when_the_grant_required_memory(self) -> None:
        copy = {"state": "SENT", "storage_differs": True, "storage": "disk", "storage_expected": "memory"}
        self.assertTrue(attention.folder_copy_wanted(copy, True))
        self.assertFalse(attention.folder_copy_wanted(copy, False))
        self.assertFalse(attention.folder_copy_wanted({**copy, "storage_differs": False}, True))
        self.assertFalse(attention.folder_copy_wanted({**copy, "state": "REMOVED"}, True))
        self.assertTrue(attention.folder_copy_wanted({**copy, "state": "UNCONFIRMED", "storage_differs": False}, False))
        self.assertFalse(attention.folder_copy_wanted({**copy, "state": "WRITTEN_OFF"}, True))

    def test_a_copy_that_needed_memory_says_so_in_the_item(self) -> None:
        self.prepare()
        self.require_memory()
        self.grant()
        self.end_job("SILENT")
        self.sweep()
        [item] = self.items()
        self.assertEqual(item.kind, attention.FOLDER_COPY_UNCONFIRMED)

    # ---- who sees it
    def test_the_owner_and_an_administrator_see_it_and_nobody_else(self) -> None:
        self.unconfirmed()
        [item] = self.items()
        with self.db.transaction(immediate=False) as connection:
            see = lambda **who: attention.folder_copy_visible(connection, item.subject, **who)      # noqa: E731
            self.assertTrue(see(principal_id="alice", is_admin=False))
            self.assertTrue(see(principal_id="carol", is_admin=True))
            self.assertFalse(see(principal_id="bob", is_admin=False))
            self.assertFalse(attention.folder_copy_visible(connection, "folder-copy|nothing", principal_id="alice", is_admin=True))

    # ---- write-off
    def test_the_owner_writes_it_off_with_a_reason_audited_and_the_item_closes(self) -> None:
        self.unconfirmed()
        self.assertTrue(folder_snapshot.write_off_copy(self.db, self.key(), actor="alice", is_admin=False, reason="the machine is retired"))
        self.assertEqual(self.copy_status(), "WRITTEN_OFF")
        self.assertEqual(self.items(), [])
        row = self.db.query("SELECT actor,reason FROM audit_events WHERE event_type=?", (folder_snapshot.COPY_WRITTEN_OFF,))
        self.assertEqual([(item["actor"], item["reason"]) for item in row], [("alice", "the machine is retired")])
        self.assertFalse(folder_snapshot.write_off_copy(self.db, self.key(), actor="alice", is_admin=False, reason="again"), "written off once")

    def test_an_administrator_may_write_it_off(self) -> None:
        self.unconfirmed()
        self.assertTrue(folder_snapshot.write_off_copy(self.db, self.key(), actor="carol", is_admin=True, reason="lost in transit"))
        self.assertEqual(self.copy_status(), "WRITTEN_OFF")

    def test_anyone_else_is_refused_and_nothing_is_written(self) -> None:
        self.unconfirmed()
        with self.assertRaises(ConductorError):
            folder_snapshot.write_off_copy(self.db, self.key(), actor="bob", is_admin=False, reason="not mine")
        self.assertEqual(self.copy_status(), "UNCONFIRMED")
        self.assertEqual(self.events().count(folder_snapshot.COPY_WRITTEN_OFF), 0)

    def test_a_reason_is_required(self) -> None:
        self.unconfirmed()
        for reason in ("", "   "):
            with self.assertRaises(ConductorError):
                folder_snapshot.write_off_copy(self.db, self.key(), actor="alice", is_admin=False, reason=reason)
        self.assertEqual(self.copy_status(), "UNCONFIRMED")

    def test_a_removed_copy_cannot_be_written_off(self) -> None:
        self.prepare()
        self.grant()
        with self.db.transaction() as connection:
            folder_snapshot.record_tombstone(self.db, connection, MACHINE, JOB, self.tombstone())
        self.assertFalse(folder_snapshot.write_off_copy(self.db, self.key(), actor="alice", is_admin=False, reason="too late"))
        self.assertEqual(self.copy_status(), "REMOVED")


if __name__ == "__main__":
    unittest.main()
