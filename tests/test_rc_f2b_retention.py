"""RC-F2b (R2-S3, R2-S4, contract items 7 and 8): what the controller keeps about a shared-folder copy once the machine has dropped it.

A fake worker holds its tombstones and resends them until an answer lists them.  Both kinds of worker are driven through the real routes: a pod over the client, an ordinary
machine through the service.  Examples use neutral names only.
"""

from __future__ import annotations

import json
import unittest
from datetime import timedelta
from typing import Any
from unittest import mock

from forgecommand import folder_snapshot, worker_protocol
from forgecommand.pull_adapter import PullAdapter, job_directory
from forgecommand.result_transfer import ResultManifest, normalize_result_manifest
from tests.pod_world import CLUSTER, PodListenerWorld
from tests.test_rc_f1_folders_controller import ATTEMPT, DIGEST, GRANT, JOB, LEASE, TASK
from tests.test_rc_f1_folders_controller import _FolderCopyChecks as Seeds
from tests.worker_world import ListenerWorld

FINISH_BODY = {"dispatch_id": JOB, "source_runner_id": "runner-x", "source_worktree_id": "w", "packet_sha256": "a" * 64, "packet_bytes": 1, "base_sha": "a" * 40,
               "object_format": "sha1", "bundle_sha256": None, "bundle_bytes": None, "candidate_sha": None, "tree_sha": None}


class _Killed(Exception):
    pass


class FakeWorker:
    """Keeps tombstones until an answer lists them, as the worker does."""

    def __init__(self, entries: list[dict[str, Any]]) -> None:
        self.pending = list(entries)

    def body(self, base: dict[str, Any]) -> dict[str, Any]:
        return {**base, "snapshot_tombstones": list(self.pending)} if self.pending else dict(base)

    def take(self, answer: dict[str, Any]) -> None:
        acked = {(item["grant_id"], item["manifest_digest"]) for item in answer.get("snapshot_acked") or []}
        self.pending = [item for item in self.pending if (item["grant_id"], item["manifest_digest"]) not in acked]


class RetentionChecks:
    """The checks both kinds of worker share.  A concrete class supplies ``setUp``, ``post`` and ``storage``."""

    storage = ""
    machine_id = ""
    db: Any
    service: Any
    now: Any
    prepare = Seeds.prepare
    set_roots = Seeds.set_roots

    def post(self, route: str, body: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def grant(self) -> None:
        raise NotImplementedError

    def tombstone(self, **changes: Any) -> dict[str, Any]:
        entry = {"grant_id": GRANT, "manifest_digest": DIGEST, "outcome": "removed", "storage": self.storage, "at": 1}
        entry.update(changes)
        return entry

    def key(self) -> dict[str, str]:
        return {"grant_id": GRANT, "job_id": JOB, "machine_id": self.machine_id, "manifest_digest": DIGEST}

    def events(self) -> list[str]:
        rows = self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'FOLDER_COPY_%' AND event_type<>? ORDER BY audit_id", (folder_snapshot.BYTES_SERVED,))
        return [row["event_type"] for row in rows]

    def copy_status(self) -> str | None:
        with self.db.transaction() as connection:
            found = folder_snapshot.copy_state(connection, self.key())
        return None if found is None else found["state"]

    def copies(self, **kwargs: str) -> list[dict[str, Any]]:
        with self.db.transaction() as connection:
            return folder_snapshot.copies_for(connection, **kwargs)

    def end_job(self, state: str = "FINISHED") -> None:
        stamp = self.now.isoformat(timespec="seconds")
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='ACCEPTED' WHERE job_id=? AND state='GRANTED'", (JOB,))      # (a job is finished only after it is accepted)
            connection.execute("UPDATE worker_jobs SET state=?,finished_at=?,stopped_at=?,silent_at=?,manifest_digest=?,manifest_json='{}' WHERE job_id=?",
                               (state, stamp if state == "FINISHED" else None, stamp if state == "STOPPED" else None, stamp if state == "SILENT" else None,
                                folder_manifest_digest(), JOB))

    def serve_first_byte(self) -> None:
        """The first byte of the folders input went out (RC-F1d: a copy never served closes as NOT_SENT instead of becoming unconfirmed)."""
        folder_snapshot.record_bytes_served(self.db, JOB, self.machine_id)

    def sweep(self, after: int = 0) -> list[dict[str, str]]:
        return folder_snapshot.mark_unconfirmed(self.db, self.now + timedelta(seconds=after))

    # ---- the contract's pod test, and the same for an ordinary worker
    def test_a_lost_answer_is_resent_on_heartbeat_and_finish_until_acked_and_recorded_once(self) -> None:
        self.prepare()
        self.grant()
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT])
        worker = FakeWorker([self.tombstone()])
        self.post("heartbeat", worker.body({"state": "running"}))      # the answer is lost: the worker keeps the tombstone
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED])
        self.post("heartbeat", worker.body({"state": "running"}))      # lost again
        self.end_job()
        self.post("finish", worker.body(FINISH_BODY))                  # lost again, on the finish this time
        worker.take(self.post("finish", worker.body(FINISH_BODY)))     # this answer arrives
        self.assertEqual(worker.pending, [])
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED])
        self.assertEqual(self.copy_status(), "REMOVED")

    def test_a_stopped_notice_carries_the_tombstone_too(self) -> None:
        self.prepare()
        self.grant()
        answer = self.post("stopped", {"proof": "the agent stopped", "kind": "failed", "snapshot_tombstones": [self.tombstone()]})
        self.assertEqual(answer["snapshot_acked"], [{"grant_id": GRANT, "manifest_digest": DIGEST}])
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED])

    def test_never_placed_closes_the_row_without_a_copy(self) -> None:
        self.prepare()
        self.grant()
        answer = self.post("heartbeat", {"state": "running", "snapshot_tombstones": [self.tombstone(outcome="never_placed")]})
        self.assertEqual(len(answer["snapshot_acked"]), 1)
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT, folder_snapshot.COPY_CLOSED])
        self.assertEqual(self.copy_status(), "CLOSED")
        self.post("heartbeat", {"state": "running", "snapshot_tombstones": [self.tombstone(outcome="never_placed")]})
        self.assertEqual(len(self.events()), 2)

    def test_a_tombstone_for_a_copy_never_sent_writes_nothing_and_is_acked(self) -> None:
        self.prepare()
        self.grant()
        answer = self.post("heartbeat", {"state": "running", "snapshot_tombstones": [self.tombstone(grant_id="other-grant")]})
        self.assertEqual(len(answer["snapshot_acked"]), 1)
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT])

    # ---- the unconfirmed path
    def test_a_notice_after_unconfirmed_gives_removed_late(self) -> None:
        self.prepare()
        self.grant()
        self.serve_first_byte()
        self.end_job()
        self.assertEqual(self.sweep(worker_protocol.LEASE_SECONDS), [])      # (still inside the window)
        self.assertEqual(self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS), [self.key()])
        self.assertEqual(self.copy_status(), "UNCONFIRMED")
        self.assertEqual(self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS + 60), [])      # (marked once)
        self.post("finish", {**FINISH_BODY, "snapshot_tombstones": [self.tombstone()]})      # (a finished pod may send only its finish again)
        self.assertEqual(self.copy_status(), "REMOVED_LATE")
        self.assertEqual(self.events(),[folder_snapshot.COPY_SENT, folder_snapshot.COPY_UNCONFIRMED, folder_snapshot.COPY_REMOVED_LATE])

    def test_a_notice_after_a_write_off_gives_removed_late_and_a_removed_copy_cannot_be_written_off(self) -> None:
        self.prepare()
        self.grant()
        self.serve_first_byte()
        self.end_job()
        self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS)
        with self.db.transaction() as connection:
            self.assertTrue(folder_snapshot.write_off(self.db, connection, self.key(), "alice", "the machine is gone"))
        self.assertEqual(self.copy_status(), "WRITTEN_OFF")
        row = self.db.query("SELECT actor,reason FROM audit_events WHERE event_type=?", (folder_snapshot.COPY_WRITTEN_OFF,))[0]
        self.assertEqual((row["actor"], row["reason"]), ("alice", "the machine is gone"))
        self.post("finish", {**FINISH_BODY, "snapshot_tombstones": [self.tombstone()]})
        self.assertEqual(self.copy_status(), "REMOVED_LATE")
        with self.db.transaction() as connection:
            self.assertFalse(folder_snapshot.write_off(self.db, connection, self.key(), "alice", "again"))
        self.assertEqual(self.events().count(folder_snapshot.COPY_WRITTEN_OFF), 1)

    def test_a_removed_copy_is_not_marked_unconfirmed(self) -> None:
        self.prepare()
        self.grant()
        self.post("heartbeat", {"state": "running", "snapshot_tombstones": [self.tombstone()]})
        self.end_job()
        self.assertEqual(self.sweep(folder_snapshot.CONFIRMATION_WINDOW_SECONDS * 10), [])
        with self.db.transaction() as connection:
            self.assertFalse(folder_snapshot.write_off(self.db, connection, self.key(), "alice", "no need"))

    def test_lease_loss_gives_unconfirmed_at_once(self) -> None:
        self.prepare()
        self.grant()
        self.assertEqual(self.sweep(10 * 3600), [])      # (a job still running is never unconfirmed by time alone)
        self.serve_first_byte()
        self.end_job("SILENT")
        self.assertEqual(self.sweep(), [self.key()])
        self.assertEqual(self.copy_status(), "UNCONFIRMED")

    # ---- storage
    def test_a_copy_on_other_storage_than_expected_carries_both(self) -> None:
        self.prepare()
        self.grant()
        other = "disk" if self.storage == "memory" else "memory"
        self.post("heartbeat", {"state": "running", "snapshot_tombstones": [self.tombstone(storage=other)]})
        copy = self.copies(machine_id=self.machine_id)[0]
        self.assertEqual((copy["storage_expected"], copy["storage"], copy["storage_differs"]), (self.storage, other, True))

    def test_a_copy_on_the_expected_storage_has_no_flag(self) -> None:
        self.prepare()
        self.grant()
        self.post("heartbeat", {"state": "running", "snapshot_tombstones": [self.tombstone()]})
        copy = self.copies(grant_id=GRANT)[0]
        self.assertEqual((copy["state"], copy["storage_expected"], copy["storage"], copy["storage_differs"], copy["files"], copy["bytes"]), ("REMOVED", self.storage, self.storage, False, 3, 11))
        self.assertEqual(self.copies(machine_id="another-machine"), [])
        self.assertEqual(self.copies(grant_id="another-grant"), [])

    def test_a_copy_still_held_lists_its_expected_storage_and_no_storage(self) -> None:
        self.prepare()
        self.grant()
        copy = self.copies()[0]
        self.assertEqual((copy["state"], copy["storage_expected"], copy["storage"], copy["storage_differs"]), ("SENT", self.storage, None, False))

    # ---- the transaction
    def test_a_rollback_after_the_record_leaves_no_row_and_no_ack(self) -> None:
        self.prepare()
        self.grant()
        real = folder_snapshot.record_tombstone

        def write_then_die(*args: Any, **kwargs: Any) -> None:
            real(*args, **kwargs)
            raise _Killed()
        with mock.patch.object(folder_snapshot, "record_tombstone", write_then_die):
            self.post_killed("heartbeat", {"state": "running", "snapshot_tombstones": [self.tombstone()]})
        self.assertEqual(self.events(), [folder_snapshot.COPY_SENT])
        self.assertEqual(self.copy_status(), "SENT")
        answer = self.post("heartbeat", {"state": "running", "snapshot_tombstones": [self.tombstone()]})      # (the resend after the crash is acked)
        self.assertEqual(len(answer["snapshot_acked"]), 1)
        self.assertEqual(self.copy_status(), "REMOVED")


def folder_manifest_digest() -> str:
    manifest = normalize_result_manifest(ResultManifest(**FINISH_BODY))
    assert manifest is not None
    return manifest.digest


class MachineRetentionTests(RetentionChecks, ListenerWorld):
    machine_id = "example-machine"
    storage = "disk"

    def setUp(self) -> None:
        super().setUp()
        self.enroll(self.machine_id)
        self.approve_directly(self.machine_id)
        self.machine = {"machine_id": self.machine_id, "state": "APPROVED", "concurrency": 2}

    def post_killed(self, route: str, body: dict[str, Any]) -> None:
        with self.assertRaises(_Killed):
            self.post(route, body)

    def offer_step(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps({"snapshot_storage": self.storage}), self.machine_id))
        self.offer_job(self.machine_id, JOB, kind="STEP", task_id=TASK, attempt_id=ATTEMPT, lease_id=LEASE)

    def grant(self) -> None:
        self.assertIsNotNone(self.service.offer(self.machine, {"free_slots": 1})["job"])

    def post(self, route: str, body: dict[str, Any]) -> dict[str, Any]:
        return getattr(self.service, route)(self.machine, JOB, body)


class PodRetentionTests(RetentionChecks, PodListenerWorld):
    machine_id = CLUSTER
    storage = "memory"

    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()
        self.client_: Any = None

    def offer_step(self) -> None:
        self.token = self.offer_pod_job(JOB, kind="STEP", task_id=TASK, attempt_id=ATTEMPT, lease_id=LEASE)

    def grant(self) -> None:
        answer, identity = self.redeem(self.token, JOB, identity=self.pod_identity())
        self.assertEqual(answer.status, 200, answer.body)
        identity.store_certificate(answer.json()["certificate_pem"])
        self.client_ = self.client(identity)

    def post(self, route: str, body: dict[str, Any]) -> dict[str, Any]:
        answer = self.client_.post_json(f"/worker/v1/jobs/{JOB}/{route}", body)
        self.assertEqual(answer.status, 200, answer.body)
        return answer.json()

    def post_killed(self, route: str, body: dict[str, Any]) -> None:
        """Over the listener the crash is an error answer: no ack, and the transaction was rolled back."""
        answer = self.client_.post_json(f"/worker/v1/jobs/{JOB}/{route}", body)
        self.assertNotEqual(answer.status, 200)
        self.assertNotIn("snapshot_acked", answer.json() if answer.body else {})


class RestageKeepsArtifactsTests(ListenerWorld):
    """Item 0: a restage of the same job id removes only inputs/ and a half-written inputs.json."""

    def test_artifacts_survive_a_restage_of_the_same_job_id(self) -> None:
        self.enroll("example-machine")
        self.approve_directly("example-machine")
        adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)
        directory = job_directory(self.runtime, "restage-1")
        (directory / "inputs").mkdir(parents=True, mode=0o700)
        (directory / "artifacts").mkdir(mode=0o700)
        (directory / "artifacts" / "partial").write_bytes(b"kept evidence")
        (directory / "inputs" / "packet").write_bytes(b"old")
        packet = {"dispatch_id": "restage-1", "repository_id": "repo-1", "base_sha": "a" * 40}
        with mock.patch.object(adapter, "_bundle", return_value=("b" * 64, 3)), mock.patch.object(adapter, "_stage_skills", return_value=None), \
                mock.patch.object(adapter, "_stage_folders", return_value=None), mock.patch.object(adapter, "registry", create=True) as registry:
            registry.get.return_value = object()
            adapter.project_cache = None
            adapter.prepare_inputs("example-machine", packet=packet, capability={})
        self.assertEqual((directory / "artifacts" / "partial").read_bytes(), b"kept evidence")
        self.assertEqual((directory / "inputs" / "packet").read_bytes(), json.dumps(packet, sort_keys=True).encode("utf-8"))
        self.assertTrue((directory / "inputs.json").is_file())


if __name__ == "__main__":
    unittest.main()
