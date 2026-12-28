"""G13-4 evidence: a freshly approved machine's own test job was refused as "access removed" (fixed by G13-4-FIX).

The controller makes the machine's test job with the real ``MachineTest.begin`` (the real packet, the real staged bundle).  The packet names ``repository_id: machine-test/<machine>``.  ``serve``
wires the worker service with the controller's ``ProjectCache``, whose ``repository_of`` reads that packet, so ``check_pair`` is asked about a repository the machine's approval can never list, and a
machine that is QUARANTINED with a pending approval (the intended state during its test) is refused.  The other end-to-end worlds build the worker service without a cache (the repository is then
None, the one case ``check_pair`` lets a pending machine through) or stage a job whose packet names no repository, so none of them sees it.

The two evidence tests failed at 3b2326da for the stated reason; they now pass: ``WorkerService.job_repository`` answers None for a job whose controller row says ``MACHINE_TEST``.  Three
further cases pin the edges: the retest of an already APPROVED machine is served, a QUARANTINED machine without a recorded approval is still refused, and a STEP job for a repository outside
the machine's approval is still refused (the fence itself is unchanged).
"""
from __future__ import annotations

import json
import sqlite3
import unittest

from forgecommand.access_fence import AccessRemoved
from forgecommand.machine_test import MachineTest  # noqa: F401  (the docstring names the real MachineTest.begin this test drives)
from forgecommand.project_cache import ProjectCache
from forgecommand.pull_adapter import PullAdapter, job_directory, write_private
from forgecommand.worker_routes import Route, WorkerRoutes
from forgecommand.worker_service import WorkerRefusal, WorkerService
from tests.test_fc48d2b_machine_test_tool import NEEDS, TRIPLE
from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401  (the module's scratch databases)


class Sink:
    """One worker's end of an input stream: it takes every chunk."""

    def __init__(self) -> None:
        self.started = False
        self.size = 0
        self.received = 0

    def begin(self, size: int, digest: str) -> None:
        self.started = True
        self.size = size

    def write(self, chunk: bytes, deadline: float) -> None:
        self.received += len(chunk)


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class MachineTestAccessEvidence(E2EWorld):
    def setUp(self) -> None:
        super().setUp()
        self.enroll_worker()
        facts = json.loads(self.machine_row()["facts_json"])
        facts["agent_tool"] = dict(TRIPLE)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps(facts), MACHINE))
        # the service as ``serve`` builds it: with the controller's own ProjectCache (it names a job's repository from the packet)
        runtime = self.controller.settings.runtime_dir
        cache = ProjectCache(self.controller.db, runtime, authority_fingerprint=self.controller.enrollment.authority.fingerprint)
        self.cached_service = WorkerService(self.controller.db, self.controller.enrollment, runtime, project_cache=cache)
        self.routes = WorkerRoutes(self.cached_service)

    def pending_test_job(self) -> str:
        """The real approval: the machine is QUARANTINED with its approval recorded, and its test job was made and offered by the controller."""
        self.approve()
        self.assertEqual("QUARANTINED", self.machine_row()["state"])
        self.assertTrue(self.machine_row()["approval_json"])
        rows = self.controller.db.query("SELECT job_id,kind,state FROM worker_jobs WHERE machine_id=?", (MACHINE,))
        self.assertEqual(["MACHINE_TEST"], [row["kind"] for row in rows])
        job_id = str(rows[0]["job_id"])
        with self.controller.db.transaction() as connection:      # (the worker has been offered the job and asked for it)
            connection.execute("UPDATE worker_jobs SET state='GRANTED',lease_expires_at='2999-01-01T00:00:00+00:00' WHERE job_id=?", (job_id,))
        return job_id

    def download(self, job_id: str, name: str = "bundle") -> Sink:
        sink = Sink()
        route = Route("input", "GET", f"/worker/v1/jobs/{job_id}/inputs/{name}", job_id, name)
        self.routes.emit_input(self.machine_row(), route, sink)
        return sink

    def test_a_pending_machines_test_job_is_not_refused_by_the_fence(self) -> None:
        """(a) The repository the controller reads from the real packet, asked of ``check_pair`` for the machine whose test this is, is refused with access removed."""
        job_id = self.pending_test_job()
        packet = json.loads((job_directory(self.controller.settings.runtime_dir, job_id) / "inputs" / "packet").read_text(encoding="utf-8"))
        repository = self.cached_service.job_repository(job_id)
        refused = None
        try:
            self.controller.enrollment.access.check_pair(MACHINE, repository)
        except AccessRemoved as exc:
            refused = exc
        print(f"EVIDENCE state=QUARANTINED packet.repository_id={packet['repository_id']!r} job_repository={repository!r} check_pair={'AccessRemoved: ' + str(refused) if refused else 'allowed'}")
        self.assertIsNone(refused, "the machine's own test job is refused as access removed")

    def test_the_test_jobs_inputs_are_served_to_the_machine_whose_test_it_is(self) -> None:
        """(b) The intended behaviour: the bundle of the machine's own test job is served (emit_input, the only code that sends a machine's input bytes)."""
        job_id = self.pending_test_job()
        outcome = "served"
        sink = Sink()
        try:
            sink = self.download(job_id)
        except AccessRemoved as exc:
            outcome = f"AccessRemoved: {exc}"
        print(f"EVIDENCE emit_input bundle of {job_id}: {outcome} (bytes sent {sink.received})")
        self.assertEqual("served", outcome)
        self.assertGreater(sink.received, 0)

    def outcome(self, job_id: str) -> tuple[str, Sink]:
        sink = Sink()
        try:
            sink = self.download(job_id)
        except AccessRemoved as exc:
            return f"AccessRemoved: {exc}", sink
        return "served", sink

    def test_the_retest_of_an_approved_machine_is_served(self) -> None:
        """(c) The retest: the machine is APPROVED and ``machine-test/<machine>`` is not among its approved repositories; its own test job's bundle is still served."""
        job_id = self.pending_test_job()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET state='APPROVED',qualification='PASSED' WHERE machine_id=?", (MACHINE,))
        approved = self.controller.enrollment.access.approved_repositories(MACHINE) or set()
        self.assertNotIn(f"machine-test/{MACHINE}", approved)
        outcome, sink = self.outcome(job_id)
        print(f"EVIDENCE retest state=APPROVED approved={sorted(approved)!r} emit_input: {outcome} (bytes sent {sink.received})")
        self.assertEqual("served", outcome)
        self.assertGreater(sink.received, 0)

    def test_a_quarantined_machine_without_an_approval_is_refused(self) -> None:
        """(d) A QUARANTINED machine with no recorded approval (never approved; a recorded approval cannot be unset) is refused its MACHINE_TEST job's bundle (nothing is sent)."""
        self.assertEqual("QUARANTINED", self.machine_row()["state"])
        self.assertFalse(self.machine_row()["approval_json"])
        job_id = self.staged_job("mt-g13-4-unapproved", f"machine-test/{MACHINE}", kind="MACHINE_TEST")
        self.assertIsNone(self.cached_service.job_repository(job_id))
        outcome, sink = self.outcome(job_id)
        print(f"EVIDENCE state=QUARANTINED approval_json={self.machine_row()['approval_json']!r} MACHINE_TEST emit_input: {outcome} (bytes sent {sink.received})")
        self.assertTrue(outcome.startswith("AccessRemoved"), outcome)
        self.assertEqual(0, sink.received)

    def staged_job(self, job_id: str, repository: str, *, kind: str = "STEP", machine_id: str = MACHINE) -> str:
        """A GRANTED job of ``kind`` for this machine whose packet names ``repository`` (rows written with foreign keys off, as tests/test_project_cache_fence.py ``big_job`` does)."""
        runtime = self.controller.settings.runtime_dir
        directory = job_directory(runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        packet_digest, packet_size = write_private(directory / "inputs" / "packet", json.dumps({"repository_id": repository}).encode())
        bundle_digest, bundle_size = write_private(directory / "inputs" / "bundle", b"x" * 4096)
        adapter = PullAdapter(self.controller.db, runtime)
        raw = sqlite3.connect(self.controller.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")
        try:
            adapter.create_job(raw, job_id=job_id, kind=kind, machine_id=machine_id, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model", base_sha="a" * 40,
                               packet_sha256=packet_digest, inputs=[{"name": "packet", "sha256": packet_digest, "bytes": packet_size}, {"name": "bundle", "sha256": bundle_digest, "bytes": bundle_size}],
                               documents_delivered=False, task_id=f"task-{job_id}" if kind == "STEP" else None,
                               attempt_id=f"attempt-{job_id}" if kind == "STEP" else None, lease_id=f"lease-{job_id}" if kind == "STEP" else None)
            raw.execute("UPDATE worker_jobs SET state='GRANTED',lease_expires_at='2999-01-01T00:00:00+00:00' WHERE job_id=?", (job_id,))
            raw.commit()
        finally:
            raw.close()
        return job_id

    def test_a_step_job_outside_the_approval_is_still_refused(self) -> None:
        """(e) The fence is unchanged for a STEP job: an APPROVED machine is refused the bundle of a job whose packet names a repository outside its approval."""
        self.pending_test_job()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET state='APPROVED',qualification='PASSED' WHERE machine_id=?", (MACHINE,))
        job_id = self.staged_job("job-g13-4-outside", "other/outside")
        repository = self.cached_service.job_repository(job_id)
        self.assertEqual("other/outside", repository)
        self.assertNotIn(repository, self.controller.enrollment.access.approved_repositories(MACHINE) or set())
        outcome, sink = self.outcome(job_id)
        print(f"EVIDENCE STEP job repository={repository!r} outside the approval, emit_input: {outcome} (bytes sent {sink.received})")
        self.assertTrue(outcome.startswith("AccessRemoved"), outcome)
        self.assertEqual(0, sink.received)

    def test_another_machines_test_job_is_not_served(self) -> None:
        """(f) Ownership (Sol G13-4 S1): the bundle of a granted MACHINE_TEST job that belongs to a second machine is requested as this machine; it is unknown (nothing is sent)."""
        self.pending_test_job()
        other = "other-machine"
        job_id = self.staged_job("mt-g13-4-other-machine", f"machine-test/{other}", kind="MACHINE_TEST", machine_id=other)
        self.assertEqual("other-machine", self.controller.db.query("SELECT machine_id FROM worker_jobs WHERE job_id=?", (job_id,))[0]["machine_id"])
        sink = Sink()
        code = None
        try:
            sink = self.download(job_id)
        except WorkerRefusal as exc:
            code = exc.code
        print(f"EVIDENCE another machine's MACHINE_TEST job requested as {MACHINE}: refusal={code!r} (bytes sent {sink.received})")
        self.assertEqual("unknown_job", code)
        self.assertEqual(0, sink.received)
        self.assertFalse(sink.started)

    def test_control_the_same_download_is_served_when_the_job_names_no_repository(self) -> None:
        """Control (passes): with the repository None, as the cacheless worlds see it, the same job is served, which is why the other suites stayed green."""
        job_id = self.pending_test_job()
        with_cache = self.cached_service.job_repository(job_id)
        access = self.controller.enrollment.access
        access.job_repository = None      # (the world without a cache: the cached service in setUp had installed its hook on the shared fence)
        service = WorkerService(self.controller.db, self.controller.enrollment, self.controller.settings.runtime_dir)
        self.assertIsNone(service.job_repository(job_id))
        access.check_pair(MACHINE, None)
        print(f"EVIDENCE control without a cache: job_repository=None, check_pair allowed; with the cache: {with_cache!r}")


if __name__ == "__main__":
    unittest.main()
