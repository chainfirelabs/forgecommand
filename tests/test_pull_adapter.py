"""Stage 18a: the built-in pull adapter answers the controller's questions about a machine only from the controller's own job records, and fails closed when it does not know."""
from __future__ import annotations

import io
import json
import unittest
from datetime import timedelta

from forgecommand.errors import ConductorError
from forgecommand.machines import InspectState
from forgecommand.pull_adapter import PullAdapter, staging_root
from forgecommand.worker_protocol import ACCEPT_WINDOW_SECONDS
from tests.worker_world import ListenerWorld


class AdapterWorld(ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.enroll()
        self.approve_directly(trust_zone="restricted")
        self.adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)

    def inspect(self, job_id: str = "mt-job-1", machine: str = "example-machine"):
        return self.adapter.inspect(machine, runner_id=f"runner-{job_id}", dispatch_id=job_id)

    def finish(self, job_id: str = "mt-job-1") -> None:
        self.set_job(job_id, state="FINISHED", manifest_json=json.dumps(MANIFEST), manifest_digest="a" * 64, finished_at=self.now.isoformat(timespec="seconds"))

    def set_job(self, job_id: str, **columns: object) -> None:
        names = ", ".join(f"{name}=?" for name in columns)
        with self.db.transaction() as connection:
            connection.execute(f"UPDATE worker_jobs SET {names} WHERE job_id=?", (*columns.values(), job_id))   # noqa: S608 - names are the test's own


MANIFEST = {"kind": "ResultManifest", "dispatch_id": "mt-job-1", "source_runner_id": "runner-mt-job-1", "source_worktree_id": "wt-1", "packet_sha256": "b" * 64, "packet_bytes": 2,
            "base_sha": "a" * 40, "object_format": "sha1", "schema_version": "1.0"}


class InspectTests(AdapterWorld):
    def test_a_job_the_controller_does_not_know_is_unknown_never_absent(self) -> None:
        self.assertEqual(InspectState.UNKNOWN, self.inspect("no-such-job").state)
        self.offer_job()
        self.assertEqual(InspectState.UNKNOWN, self.inspect(machine="other-machine").state, "another machine's question about this job is not answered")
        self.assertEqual(InspectState.UNKNOWN, self.adapter.inspect("example-machine", runner_id="runner-forged", dispatch_id="mt-job-1").state, "a runner id that does not match is not this job")

    def test_an_offered_job_is_waiting_not_lost_until_the_window_passes_and_then_provably_never_ran(self) -> None:
        self.offer_job()
        self.assertEqual(InspectState.RUNNING, self.inspect().state)
        self.advance(seconds=ACCEPT_WINDOW_SECONDS + 5)
        result = self.inspect()
        self.assertEqual(InspectState.ABSENT, result.state)
        self.assertIn("never ran", result.proof)
        row = self.db.query("SELECT state,stop_kind FROM worker_jobs")[0]
        self.assertEqual(("WITHDRAWN", "never-accepted"), (row["state"], row["stop_kind"]))
        self.assertEqual(InspectState.ABSENT, self.inspect().state, "and it stays so")

    def test_a_granted_job_is_running_only_while_its_lease_is_in_force(self) -> None:
        self.offer_job(state="ACCEPTED")
        self.set_job("mt-job-1", lease_expires_at=(self.now + timedelta(seconds=60)).isoformat(timespec="seconds"))
        self.assertEqual(InspectState.RUNNING, self.inspect().state)
        self.advance(seconds=61)
        self.assertEqual(InspectState.UNKNOWN, self.inspect().state, "once the lease lapses the controller does not claim to know")

    def test_a_finished_job_is_exited_only_with_a_described_result_and_a_stopped_one_only_with_a_proof(self) -> None:
        self.offer_job(job_id="mt-job-2", state="ACCEPTED")
        self.assertEqual(InspectState.UNKNOWN, self.inspect("mt-job-2").state, "a job with no lease in force is not claimed to be anything")
        self.finish("mt-job-2")
        result = self.inspect("mt-job-2")
        self.assertEqual((InspectState.EXITED, "a" * 64), (result.state, result.evidence_digest))
        self.offer_job(job_id="mt-job-3", state="STOPPED")
        self.assertEqual(InspectState.UNKNOWN, self.inspect("mt-job-3").state, "stopped without the machine's proof is not absent")
        self.set_job("mt-job-3", stop_proof="the agent process is gone and the sandbox is empty")
        result = self.inspect("mt-job-3")
        self.assertEqual(InspectState.ABSENT, result.state)
        self.assertEqual("the agent process is gone and the sandbox is empty", result.proof)


class StopTests(AdapterWorld):
    def stop(self, kind: str = "cancel", job_id: str = "mt-job-1") -> bool:
        return self.adapter.request_stop("example-machine", runner_id=f"runner-{job_id}", dispatch_id=job_id, kind=kind)

    def test_a_job_nobody_took_is_withdrawn_at_once_with_nothing_to_wait_for(self) -> None:
        self.offer_job()
        self.assertTrue(self.stop())
        self.assertEqual(InspectState.ABSENT, self.inspect().state)
        self.assertEqual([], self.db.query("SELECT * FROM worker_job_commands"))

    def test_a_job_the_machine_holds_gets_one_command_delivered_with_its_next_heartbeat(self) -> None:
        self.offer_job(state="ACCEPTED")
        self.assertTrue(self.stop("interrupt"))
        self.assertTrue(self.stop("interrupt"), "asking twice is the same request")
        rows = self.db.query("SELECT command,issued_by FROM worker_job_commands")
        self.assertEqual([("interrupt", "controller")], [(row["command"], row["issued_by"]) for row in rows])
        self.assertTrue(self.adapter.pending_command("mt-job-1", "interrupt"))
        self.assertFalse(self.adapter.pending_command("mt-job-1", "cancel"))
        self.assertEqual("ACCEPTED", self.db.query("SELECT state FROM worker_jobs")[0][0], "the job is stopped by the machine's proof, never by the controller's say-so")

    def test_unknown_jobs_and_unknown_kinds_are_refused(self) -> None:
        self.assertFalse(self.stop(job_id="no-such-job"))
        self.offer_job()
        with self.assertRaises(ConductorError):
            self.stop("destroy")

    def test_a_finished_job_needs_no_stop(self) -> None:
        self.offer_job(state="ACCEPTED")
        self.finish()
        self.assertTrue(self.stop())
        self.assertEqual([], self.db.query("SELECT * FROM worker_job_commands"))


class ResultTests(AdapterWorld):
    def test_a_result_is_described_and_read_only_when_the_job_finished_with_one(self) -> None:
        self.offer_job(state="ACCEPTED")
        self.assertIsNone(self.adapter.describe_result("example-machine", runner_id="runner-mt-job-1", dispatch_id="mt-job-1"))
        self.finish()
        described = self.adapter.describe_result("example-machine", runner_id="runner-mt-job-1", dispatch_id="mt-job-1")
        self.assertIsNotNone(described)
        self.assertFalse(described.has_bundle)

    def test_an_artifact_that_was_never_uploaded_cannot_be_fetched(self) -> None:
        self.offer_job(state="ACCEPTED")
        self.finish()
        from forgecommand.machines import MachineContactError
        with self.assertRaises(MachineContactError):
            self.adapter.fetch_result_artifact("example-machine", runner_id="runner-mt-job-1", dispatch_id="mt-job-1", artifact="bundle", sink=io.BytesIO(), max_bytes=10)
        with self.assertRaises(MachineContactError):
            self.adapter.fetch_result_artifact("example-machine", runner_id="runner-mt-job-1", dispatch_id="mt-job-1", artifact="../../etc/passwd", sink=io.BytesIO(), max_bytes=10)


class PolicyTests(AdapterWorld):
    def test_documents_go_only_to_a_machine_an_administrator_marked_managed(self) -> None:
        self.assertFalse(self.adapter.receives_documents("example-machine"))
        self.assertFalse(self.adapter.receives_documents("no-such-machine"))
        self.approve_directly(trust_zone="managed")
        self.assertTrue(self.adapter.receives_documents("example-machine"))
        self.assertEqual("managed", self.adapter.machine_trust_zone("example-machine"))

    def test_staging_lives_under_the_controllers_runtime_directory_and_is_private(self) -> None:
        root = staging_root(self.runtime)
        self.assertEqual(self.runtime, root.parent)
        self.assertEqual(0o700, root.stat().st_mode & 0o777)


if __name__ == "__main__":
    unittest.main()
