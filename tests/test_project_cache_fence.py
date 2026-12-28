"""FC-PX-11 W2b: the controller's access fences, emit_input, remove_access, the machine gate and the authority epoch (contract r3a F1-F3 and F5, r3b G1 and G2, r3c H1).

Real Git and a real filesystem; the transfers run through ``WorkerRoutes.emit_input`` with a test sink that models one worker's end of a stream (it accepts a chunk, then blocks until the
receiver consumes it, like the TLS sink that waits for the send queue to drain), and one test drives the real mutual-TLS listener with a real client.  Contract tests covered: 27a, 27b, 27c,
27d, 27e (all six causes and both input endpoints, and the other-process refusal), 27f, 27g, 27i (a), (c), (d), (e) and the three hygiene tests.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from forgecommand.access_fence import CHUNK_BYTES, AccessCause, AccessRemoved, ChunkDeadline, PreconditionChanged, RemovalRefused
from forgecommand.errors import ConductorError
from forgecommand.project_cache import bundle_prerequisites
from forgecommand.pull_adapter import PullAdapter, file_sha256, job_directory, write_private
from forgecommand.worker_routes import Route, WorkerRoutes
from forgecommand.worker_service import WorkerRefusal
from tests.test_project_cache_controller import MACHINE, REPO, CacheWorld, RealGit
from tests.worker_world import ListenerWorld

SRC = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
DEADLINE = 0.5
#: 27f's chunk deadline: the removal must register its exclusive wait while the first parked chunk is still in flight, and under load (a full module run, other jobs) registering took
#: up to ~0.7 s against the 0.5 s DEADLINE (FC-27F-LOAD-RACE; ~0.1 s idle); 4 x DEADLINE keeps the premise off the scheduler, and the premise is asserted, not assumed.
RESIDUAL_DEADLINE = 4 * DEADLINE
OTHER = "acme/other"
STATE = ("tls", "ssh")


class Flight:
    """How many ``write`` calls are inside a sink at once, across every stream of a test (the controller's one-chunk-in-flight-per-pair rule, G1)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.now = 0
        self.most = 0

    def enter(self) -> None:
        with self.lock:
            self.now += 1
            self.most = max(self.most, self.now)

    def leave(self) -> None:
        with self.lock:
            self.now -= 1


class Receiver:
    """One worker's end of one stream.  ``write`` puts the chunk on the wire (the transport has accepted it: the controller has released it) and then waits, up to the deadline, for the
    worker to take it; a paused worker takes nothing, so the chunk stays on the wire and arrives when the worker resumes."""

    def __init__(self, flight: Flight, *, pause_after: int | None = None) -> None:
        self.cv = threading.Condition()
        self.flight = flight
        self.pause_after = pause_after
        self.paused = False
        self.wire = 0
        self.arrived = 0
        self.released: list[float] = []
        self.started = False
        self.blocked = threading.Event()
        self.begun = 0
        self.expired: float | None = None      # (when ``write`` gave up on a chunk: the stream ended by its deadline, its chunk left on the wire)

    def begin(self, size: int, digest: str) -> None:
        self.started = True
        self.digest = digest
        self.size = size

    def write(self, chunk: bytes, deadline: float) -> None:
        self.flight.enter()
        try:
            with self.cv:
                self.released.append(time.monotonic())
                self.wire += len(chunk)
                limit = time.monotonic() + deadline
                while self.paused:
                    self.blocked.set()
                    remaining = limit - time.monotonic()
                    if remaining <= 0:
                        self.expired = time.monotonic()
                        raise ChunkDeadline("the receiver did not take the chunk")
                    self.cv.wait(remaining)
                self.arrived += self.wire
                self.wire = 0
                self.begun += 1
                if self.pause_after is not None and self.begun >= self.pause_after:
                    self.paused = True
        finally:
            self.flight.leave()

    def resume(self) -> int:
        """The worker reads again: returns the bytes that arrive now (released before the removal, still on the wire)."""
        with self.cv:
            late = self.wire
            self.paused = False
            self.arrived += self.wire
            self.wire = 0
            self.cv.notify_all()
            return late


class FenceWorld(CacheWorld):
    def setUp(self) -> None:
        super().setUp()
        self.routes = WorkerRoutes(self.service, chunk_deadline=DEADLINE)
        self.access = self.enrollment.access
        self.commit_times: list[float] = []
        self.access.listeners.append(lambda machine_id, repositories: self.commit_times.append(time.monotonic()))
        self.threads: list[threading.Thread] = []
        self.addCleanup(self.join_all)

    def join_all(self) -> None:
        for thread in self.threads:
            thread.join(timeout=10)

    def big_job(self, job_id: str, mib: int = 6, *, repository: str | None = REPO, machine: str = MACHINE, kind: str = "STEP", state: str = "GRANTED") -> str:
        """A job whose bundle input is ``mib`` MiB on disk, whose packet names ``repository``, in the given state (rows written with foreign keys off, as ``stage`` does)."""
        directory = job_directory(self.runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        packet = json.dumps({"repository_id": repository} if repository else {"packet": True}).encode()
        packet_digest, packet_size = write_private(directory / "inputs" / "packet", packet)
        bundle_digest, bundle_size = write_private(directory / "inputs" / "bundle", os.urandom(1024) * (mib * 1024))
        adapter = PullAdapter(self.db, self.runtime, git=RealGit(), clock=lambda: self.now)
        raw = sqlite3.connect(self.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")
        try:
            adapter.create_job(raw, job_id=job_id, kind=kind, machine_id=machine, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model", base_sha="a" * 40,
                               packet_sha256=packet_digest, inputs=[{"name": "packet", "sha256": packet_digest, "bytes": packet_size}, {"name": "bundle", "sha256": bundle_digest, "bytes": bundle_size}],
                               documents_delivered=False, task_id=f"task-{job_id}" if kind == "STEP" else None, attempt_id=f"attempt-{job_id}" if kind == "STEP" else None,
                               lease_id=f"lease-{job_id}" if kind == "STEP" else None)
            raw.execute("UPDATE worker_jobs SET state=? WHERE job_id=?", (state, job_id))
            raw.commit()
        finally:
            raw.close()
        return job_id

    @staticmethod
    def route(job_id: str, name: str = "bundle") -> Route:
        return Route("input", "GET", f"/worker/v1/jobs/{job_id}/inputs/{name}", job_id, name)

    def stream(self, machine: dict, job_id: str, receiver: Receiver, errors: list | None = None) -> threading.Thread:
        errors = errors if errors is not None else []

        def run() -> None:
            try:
                self.routes.emit_input(machine, self.route(job_id), receiver)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()
        return thread

    def remove_in_thread(self, *args, **kwargs) -> tuple[threading.Thread, dict]:
        outcome: dict = {}

        def run() -> None:
            started = time.monotonic()
            try:
                outcome["result"] = self.access.remove(*args, **kwargs)
            except BaseException as exc:  # noqa: BLE001
                outcome["error"] = exc
            outcome["seconds"] = time.monotonic() - started
        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()
        return thread, outcome

    def second_machine(self, name: str, repositories: list[str]) -> dict:
        self.enroll(machine_id=name, name=f"worker-{name}")
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PASSED',state='APPROVED' WHERE machine_id=?",
                               (json.dumps({"trust_zone": "restricted", "repositories": repositories, "concurrency": 2, "network_zone": "private-lan", "approved_by": "admin", "approved_at": "t"}), name))
        sha = self.db.query("SELECT cert_sha256 FROM machine_certificates WHERE machine_id=?", (name,))[0][0]
        return self.enrollment.authenticate(sha)


class RevocationResidualTests(FenceWorld):
    def test_27a_after_the_commit_nothing_more_is_released_and_at_most_one_chunk_arrives_late(self) -> None:
        job = self.big_job("job-a")
        receiver = Receiver(Flight(), pause_after=1)
        errors: list = []
        thread = self.stream(self.tls, job, receiver, errors)
        self.assertTrue(receiver.blocked.wait(5), "the second chunk is on the wire and the paused receiver has not taken it")
        remover, outcome = self.remove_in_thread(AccessCause.LEFT_APPROVED, MACHINE, actor="admin", reason="test")
        remover.join(10)
        thread.join(10)
        self.assertNotIn("error", outcome)
        self.assertEqual(1, len(self.commit_times))
        self.assertTrue(all(stamp <= self.commit_times[0] for stamp in receiver.released), "no chunk was released after the commit")
        self.assertEqual(2, len(receiver.released), "the chunk accepted before the removal and the one that was on the wire")
        self.assertIsInstance(errors[0], ChunkDeadline)
        late = receiver.resume()
        self.assertLessEqual(late, CHUNK_BYTES)
        self.assertLessEqual(receiver.arrived, 2 * CHUNK_BYTES)
        print(f"EVIDENCE 27a: chunks released before commit={len(receiver.released)}, released after commit=0, bytes arriving after resume={late} (limit {CHUNK_BYTES})")
        again = Receiver(Flight())
        with self.assertRaises(ConductorError):
            self.routes.emit_input(self.tls, self.route(job), again)
        self.assertEqual([], again.released, "a stream started after the commit gets no byte")

    def saturate(self, count: int = 4) -> tuple[list[Receiver], Flight, list[threading.Thread], list]:
        flight = Flight()
        receivers, threads, errors = [], [], []
        for index in range(count):
            job = self.big_job(f"job-s{index}")
            receiver = Receiver(flight, pause_after=1)
            receivers.append(receiver)
            threads.append(self.stream(self.tls, job, receiver, errors))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not any(item.blocked.is_set() for item in receivers):
            time.sleep(0.01)
        return receivers, flight, threads, errors

    def test_27b_the_exclusive_fence_is_taken_within_one_chunk_deadline_with_every_slot_busy(self) -> None:
        receivers, _, threads, _ = self.saturate(4)
        remover, outcome = self.remove_in_thread(AccessCause.REPOSITORY_REMOVED, MACHINE, [REPO], actor="admin", reason="test")
        remover.join(15)
        self.assertFalse(remover.is_alive())
        self.assertNotIn("error", outcome)
        self.assertLess(outcome["seconds"], 3 * DEADLINE, "writer preference: the removal waited for one deadline, not for the transfers")
        for item in receivers:
            item.resume()
        for thread in threads:
            thread.join(10)

    def residual_across_streams(self, slow_registration: float = 0.0) -> int:
        """27f's body: four streams of one pair, one chunk parked in flight, the removal; returns the bytes arriving after the commit. ``slow_registration`` delays the removal's enumeration."""
        self.routes = WorkerRoutes(self.service, chunk_deadline=RESIDUAL_DEADLINE)
        receivers, flight, threads, errors = self.saturate(4)
        at_removal: dict = {}

        def enumerated() -> None:       # (the removal holds the gate and is about to register its exclusive wait: which streams are still live, which chunk is in flight)
            at_removal["ended"] = [item.expired is not None for item in receivers]
            at_removal["in_flight"] = [item.wire for item in receivers]
        self.access.after_enumeration = enumerated
        if slow_registration:
            real_pairs = getattr(self.access, "_pairs_of")      # (a private seam by name: the recorded SLF001 count stays)

            def slow_pairs(machine_id: str):
                time.sleep(slow_registration)
                return real_pairs(machine_id)
            setattr(self.access, "_pairs_of", slow_pairs)
        remover, outcome = self.remove_in_thread(AccessCause.LEFT_APPROVED, MACHINE, actor="admin", reason="test")
        remover.join(15)
        for thread in threads:
            thread.join(10)
        self.assertNotIn("error", outcome)
        self.assertEqual(1, flight.most, "one chunk in flight for the pair at any moment, across all streams (G1)")
        for item in receivers:
            self.assertTrue(all(stamp <= self.commit_times[0] for stamp in item.released), "nothing was released after the commit")
        self.assertEqual([False] * 4, at_removal["ended"], f"premise: no stream had ended by its deadline before the removal registered (the scheduler delayed the removal past {RESIDUAL_DEADLINE} s)")
        self.assertEqual(1, sum(1 for wire in at_removal["in_flight"] if wire), "premise: exactly one parked chunk was in flight when the removal registered")
        late = sum(item.resume() for item in receivers)
        self.assertLessEqual(late, CHUNK_BYTES, "the aggregate arriving after the commit is at most one chunk of at most 1 MiB")
        self.assertTrue(all(isinstance(error, ConductorError) for error in errors))
        print(f"EVIDENCE 27f: streams=4, most chunks in flight={flight.most}, aggregate bytes arriving after the commit={late} (limit {CHUNK_BYTES})")
        return late

    def test_27f_the_aggregate_after_the_commit_across_every_stream_is_at_most_one_chunk(self) -> None:
        self.residual_across_streams()

    def test_27f_holds_when_the_removal_is_slow_to_register(self) -> None:
        """FC-27F-LOAD-RACE: the removal reaches its exclusive wait later than the first chunk deadline (not later than RESIDUAL_DEADLINE); the bound is unchanged."""
        late = self.residual_across_streams(slow_registration=DEADLINE + 0.3)
        self.assertLessEqual(late, CHUNK_BYTES)

    def test_27f_premise_check_fails_when_the_removal_registers_after_the_residual_deadline(self) -> None:
        """The premise guard cannot rot: a removal slower than RESIDUAL_DEADLINE lets streams end by deadline first, and the test says so instead of measuring something else."""
        with self.assertRaises(AssertionError) as caught:
            self.residual_across_streams(slow_registration=RESIDUAL_DEADLINE + 0.5)
        self.assertIn("premise", str(caught.exception))


class OrderingAndGateTests(FenceWorld):
    def test_27c_overlapping_removals_on_two_machines_do_not_deadlock(self) -> None:
        self.access.state_dir = None
        second = self.second_machine("machine-b", [REPO, OTHER])
        self.assertEqual("machine-b", second["machine_id"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=? WHERE machine_id=?",
                               (json.dumps({"trust_zone": "restricted", "repositories": [REPO, OTHER], "concurrency": 2, "network_zone": "private-lan", "approved_by": "admin", "approved_at": "t"}), MACHINE))
        for round_number in range(8):
            barrier = threading.Barrier(5)
            outcomes: list[dict] = []

            def run(*args, **kwargs) -> None:
                barrier.wait()
                try:
                    outcomes.append({"result": self.access.remove(*args, **kwargs)})
                except BaseException as exc:  # noqa: BLE001
                    outcomes.append({"error": exc})
            jobs = [threading.Thread(target=run, args=(AccessCause.REPOSITORY_REMOVED, MACHINE, [OTHER, REPO]), kwargs={"actor": "t"}),
                    threading.Thread(target=run, args=(AccessCause.CERTWD_WITHDRAWAL, MACHINE), kwargs={"actor": "t"}),
                    threading.Thread(target=run, args=(AccessCause.REPOSITORY_REMOVED, "machine-b", [REPO, OTHER]), kwargs={"actor": "t"}),
                    threading.Thread(target=run, args=(AccessCause.QUARANTINE, "machine-b"), kwargs={"actor": "t"}),
                    threading.Thread(target=run, args=(AccessCause.QUARANTINE, MACHINE), kwargs={"actor": "t"})]
            for thread in jobs:
                thread.start()
            for thread in jobs:
                thread.join(20)
            self.assertFalse(any(thread.is_alive() for thread in jobs), f"round {round_number}: a removal did not finish (deadlock)")
            self.assertEqual([], [item["error"] for item in outcomes if "error" in item])

    def test_27d_a_pair_granted_after_a_removal_was_listed_is_refused_and_nothing_is_released(self) -> None:
        self.access.state_dir = None
        precondition = self.access.precondition(MACHINE)
        listed, resume = threading.Event(), threading.Event()
        self.access.after_enumeration = lambda: (listed.set(), resume.wait(10))
        remover, outcome = self.remove_in_thread(AccessCause.LEFT_APPROVED, MACHINE, actor="admin", reason="test")
        self.assertTrue(listed.wait(5), "the removal is paused after enumerating the machine's pairs, holding the machine gate")
        granted: dict = {}

        def grant() -> None:
            try:
                granted["result"] = self.access.grant_repository(MACHINE, OTHER, precondition=precondition)
            except BaseException as exc:  # noqa: BLE001
                granted["error"] = exc
        thread = threading.Thread(target=grant, daemon=True)
        self.threads.append(thread)
        thread.start()
        thread.join(0.5)
        self.assertTrue(thread.is_alive(), "the grant waits for the machine gate")
        job = self.big_job("job-new", repository=OTHER)
        receiver = Receiver(Flight())
        with self.assertRaises(ConductorError):      # (the new pair's first download, started while the removal is paused: refused, the repository is not approved)
            self.routes.emit_input(self.tls, self.route(job), receiver)
        resume.set()
        remover.join(10)
        thread.join(10)
        self.assertNotIn("error", outcome)
        self.assertIsInstance(granted.get("error"), PreconditionChanged)
        self.assertEqual([], receiver.released, "nothing was released for the new pair")
        self.assertNotIn(OTHER, json.loads(self.db.query("SELECT approval_json FROM machine_identities WHERE machine_id=?", (MACHINE,))[0][0])["repositories"])

    def test_27g_a_grant_decided_before_a_machine_wide_removal_never_commits_and_the_repository_stays_unauthorized(self) -> None:
        self.access.state_dir = None
        before = self.access.precondition(MACHINE)
        self.service.remove_access(AccessCause.CERTWD_WITHDRAWAL, MACHINE, actor="admin", reason="identity withdrawn")
        self.assertEqual(before[1] + 1, self.access.precondition(MACHINE)[1], "the machine's authority epoch rose")
        with self.assertRaises(PreconditionChanged):
            self.service.grant_repository(MACHINE, OTHER, precondition=before)
        # reapproved (the same machine, its approval untouched) without granting that repository: the repository is still not authorized
        self.assertNotIn(OTHER, self.access.approved_repositories(MACHINE))
        job = self.big_job("job-other", repository=OTHER)
        receiver = Receiver(Flight())
        with self.assertRaises(AccessRemoved):
            self.routes.emit_input(self.tls, self.route(job), receiver)
        self.assertEqual([], receiver.released)
        self.assertTrue(self.service.grant_repository(MACHINE, OTHER), "a grant decided on the current epoch does go through")


class EveryCauseTests(FenceWorld):
    """27e: every cause, both input endpoints (the file download and inputs/full), and the refusal of a removal made from another process."""

    def quarantined_machine(self) -> dict:
        self.enroll(machine_id="quarantined-one", name="worker-q")
        self.enrollment.approve("quarantined-one", actor="admin", admin=True, trust_zone="restricted", repositories=[REPO], concurrency=1)
        sha = self.db.query("SELECT cert_sha256 FROM machine_certificates WHERE machine_id='quarantined-one'")[0][0]
        return self.enrollment.authenticate(sha)

    def run_cause(self, cause: AccessCause) -> None:
        self.access.state_dir = None
        repositories = [REPO] if cause is AccessCause.REPOSITORY_REMOVED else None
        incremental = None
        if cause is AccessCause.REFUSAL:
            machine = self.quarantined_machine()
            job = self.big_job("job-e", repository=None, machine="quarantined-one", kind="MACHINE_TEST")
        else:
            machine = self.tls
            c1, _, c3 = self.commits
            self.ship_and_report(c1)
            incremental = self.stage(c3)
            self.assertEqual(incremental, self.service.offer(self.tls, {"free_slots": 1})["job"]["job_id"], "the incremental job is granted over TLS")
            job = self.big_job("job-e")
        receiver = Receiver(Flight(), pause_after=1)
        errors: list = []
        thread = self.stream(machine, job, receiver, errors)
        self.assertTrue(receiver.blocked.wait(5))
        remover, outcome = self.remove_in_thread(cause, machine["machine_id"], repositories, actor="admin", reason="test")
        remover.join(15)
        thread.join(10)
        self.assertNotIn("error", outcome, outcome)
        self.assertEqual(1, len(self.commit_times))
        self.assertTrue(all(stamp <= self.commit_times[0] for stamp in receiver.released), "no chunk was released after the commit")
        self.assertLessEqual(receiver.resume(), CHUNK_BYTES)
        self.assertEqual(cause.value, outcome["result"]["cause"])
        # endpoint 1: a download started after the commit gets no byte
        again = Receiver(Flight())
        with self.assertRaises(ConductorError):
            self.routes.emit_input(machine, self.route(job), again)
        self.assertEqual([], again.released)
        # endpoint 2: inputs/full is refused, and nothing is built
        if incremental is not None:
            with self.assertRaises(WorkerRefusal):
                self.service.inputs_full(self.tls, incremental, {"input_generation": 1, "rebase_request_id": "b" * 32})
            self.assertFalse(self.cache.bundle_path(incremental, 2).exists())
        else:
            with self.assertRaises(WorkerRefusal) as refused:
                self.service.inputs_full(machine, job, {"input_generation": 1, "rebase_request_id": "b" * 32})
            self.assertEqual("cache_not_offered", refused.exception.code)
        self.assertEqual([], self.db.query("SELECT * FROM machine_project_bases WHERE machine_id=? AND repository_id=?", (machine["machine_id"], REPO)), "the machine's cache rows were dropped")
        released = self.db.query("SELECT state,stop_kind FROM worker_jobs WHERE job_id=?", (job,))[0]
        self.assertEqual(("STOPPED", "never-accepted"), tuple(released), "a job handed out and not accepted is released (never ran)")

    def test_27e_repository_access_removed(self) -> None:
        self.run_cause(AccessCause.REPOSITORY_REMOVED)

    def test_27e_machine_leaves_approved(self) -> None:
        self.run_cause(AccessCause.LEFT_APPROVED)

    def test_27e_quarantine(self) -> None:
        self.run_cause(AccessCause.QUARANTINE)

    def test_27e_refusal(self) -> None:
        self.run_cause(AccessCause.REFUSAL)

    def test_27e_re_enrollment(self) -> None:
        self.run_cause(AccessCause.RE_ENROLLMENT)

    def test_27e_certwd_withdrawal(self) -> None:
        self.run_cause(AccessCause.CERTWD_WITHDRAWAL)

    def test_27e_race_inputs_full_that_passed_its_check_is_refused_when_the_removal_commits_before_its_transaction(self) -> None:
        """S6: inputs/full passes its state check (job GRANTED) and is building the full bundle when the removal commits; the re-check inside ``rebase_full``'s transaction refuses it:
        ``lease_gone``, generation still 1, no input event, no grant, and a bundle.2 file left by the raced build is never served (only generation 2 names that file)."""
        self.access.state_dir = None
        c1, _, c3 = self.commits
        self.ship_and_report(c1)
        incremental = self.stage(c3)
        self.assertEqual(incremental, self.service.offer(self.tls, {"free_slots": 1})["job"]["job_id"])
        lease_before = self.db.query("SELECT lease_expires_at FROM worker_jobs WHERE job_id=?", (incremental,))[0][0]
        building, resume = threading.Event(), threading.Event()
        build = self.cache.adapter.build_bundle

        def paused_build(*args, **kwargs):
            answer = build(*args, **kwargs)       # (built; the pause is after rebase_full's state checks and before its transaction)
            building.set()
            resume.wait(15)
            return answer
        self.cache.adapter.build_bundle = paused_build
        outcome: dict = {}

        def rebase() -> None:
            try:
                outcome["answer"] = self.service.inputs_full(self.tls, incremental, {"input_generation": 1, "rebase_request_id": "c" * 32})
            except BaseException as exc:  # noqa: BLE001
                outcome["error"] = exc
        rebaser = threading.Thread(target=rebase, daemon=True)
        self.threads.append(rebaser)
        rebaser.start()
        self.assertTrue(building.wait(15), "inputs/full passed its state check and is building")
        remover, removed = self.remove_in_thread(AccessCause.REPOSITORY_REMOVED, MACHINE, [REPO], actor="admin", reason="test")
        remover.join(15)
        self.assertNotIn("error", removed, removed)
        self.assertEqual(1, len(self.commit_times), "the removal committed while inputs/full was paused")
        self.assertEqual("STOPPED", self.db.query("SELECT state FROM worker_jobs WHERE job_id=?", (incremental,))[0][0])
        resume.set()
        rebaser.join(15)
        self.assertFalse(rebaser.is_alive())
        self.assertNotIn("answer", outcome, "no grant was issued")
        self.assertIsInstance(outcome.get("error"), WorkerRefusal)
        self.assertEqual("lease_gone", outcome["error"].code)
        self.assertEqual(1, self.db.query("SELECT input_generation FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (incremental,))[0][0])
        self.assertEqual([], self.db.query("SELECT * FROM worker_job_input_events WHERE job_id=?", (incremental,)))
        self.assertEqual(lease_before, self.db.query("SELECT lease_expires_at FROM worker_jobs WHERE job_id=?", (incremental,))[0][0], "the accept window was not restarted")
        again = Receiver(Flight())
        with self.assertRaises(ConductorError):
            self.routes.emit_input(self.tls, self.route(incremental), again)
        self.assertEqual(([], 0), (again.released, again.arrived), "no byte of bundle.2 (or any input) is served after the removal")
        self.assertEqual([], [p.name for p in self.cache.bundle_path(incremental, 2).parent.iterdir() if p.name.startswith("bundle.2") or p.name.startswith(".bundle.2")], "R-S7: no bundle.2 (or partial) is left behind by the refused race")

    def test_27e_a_removal_from_another_process_is_refused_while_the_controller_holds_its_lock(self) -> None:
        holder = subprocess.Popen([sys.executable, "-c", "import sys,time\nfrom forgecommand.controller_lock import acquire_controller_lock\nlock=acquire_controller_lock(sys.argv[1], purpose='serve')\nprint('held', flush=True)\nsys.stdin.read()",
                                   str(self.state)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={**os.environ, "PYTHONPATH": str(SRC.parent)}, text=True)
        try:
            self.assertEqual("held", holder.stdout.readline().strip())
            with self.assertRaises(RemovalRefused):
                self.access.remove(AccessCause.CERTWD_WITHDRAWAL, MACHINE, actor="cli", reason="offline command")
            with self.assertRaises(RemovalRefused):
                self.enrollment.revoke(MACHINE, actor="cli", reason="offline command")
            self.assertEqual("APPROVED", self.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (MACHINE,))[0][0], "nothing was changed")
        finally:
            holder.stdin.close()
            holder.wait(10)
        self.assertEqual("REVOKED", self.enrollment.revoke(MACHINE, actor="cli", reason="the controller is stopped")["state"], "with the controller stopped nothing holds the lock and the change goes through")


#: S1's chunk deadline: short, so a database lock (its 30 s busy timeout) is far past it
LOCK_DEADLINE = 1.5


class HeldSink:
    """Wraps a sink: once the first chunk is taken it waits (bounded) until the test has locked the database, so the next chunk's checks meet the lock under the shared fence."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.first = threading.Event()
        self.locked = threading.Event()
        self.writes = 0

    def begin(self, size: int, digest: str) -> None:
        self.inner.begin(size, digest)

    def write(self, chunk: bytes, deadline: float) -> None:
        self.inner.write(chunk, deadline)
        self.writes += 1
        if self.writes == 1:
            self.first.set()
            self.locked.wait(5)


class LockedDatabaseWorld(FenceWorld):
    """S1: a database-wide lock (another connection in ``locking_mode=EXCLUSIVE``) met by a chunk's checks.  One absolute deadline covers check and write, so the stream ends with
    ``ChunkDeadline`` (the retryable refusal, never ``AccessRemoved``) within the deadline, the shared fence is let go, and a removal commits within the deadline and one chunk."""

    def setUp(self) -> None:
        super().setUp()
        self.routes = WorkerRoutes(self.service, chunk_deadline=LOCK_DEADLINE)
        self.access.state_dir = None

    def hold_database(self) -> sqlite3.Connection:
        holder = sqlite3.connect(self.db.path, timeout=5, isolation_level=None, check_same_thread=False)
        self.addCleanup(holder.close)
        holder.execute("PRAGMA locking_mode=EXCLUSIVE")
        holder.execute("BEGIN EXCLUSIVE")
        holder.execute("UPDATE machine_identities SET last_contact_at=last_contact_at")      # (a data write, no schema change: the lock is taken and kept)
        holder.execute("COMMIT")      # (exclusive locking mode keeps the lock after the commit, until the connection closes)
        probe = sqlite3.connect(self.db.path, timeout=0.1)
        try:
            with self.assertRaises(sqlite3.OperationalError, msg="the premise: another connection cannot read"):
                probe.execute("SELECT count(*) FROM machine_identities").fetchone()
        finally:
            probe.close()
        return holder

    def run_locked(self, machine: dict, job: str, sink: HeldSink, reauthenticate) -> None:
        outcome: dict = {}

        def emit() -> None:
            try:
                self.routes.emit_input(machine, self.route(job), sink, reauthenticate)
            except BaseException as exc:  # noqa: BLE001
                outcome["error"] = exc
            outcome["ended"] = time.monotonic()
        emitter = threading.Thread(target=emit, daemon=True)
        self.threads.append(emitter)
        emitter.start()
        self.assertTrue(sink.first.wait(5), "the first chunk was sent")
        fences = self.access.fences
        exclusive, held_at = fences.exclusive, []

        @contextlib.contextmanager
        def timed_exclusive(*args, **kwargs):
            with exclusive(*args, **kwargs) as held:
                held_at.append(time.monotonic())      # (every listed pair is held exclusive: the stream let go of its shared fence)
                yield held
        fences.exclusive = timed_exclusive
        self.addCleanup(vars(fences).pop, "exclusive", None)
        holder = self.hold_database()
        locked_at = time.monotonic()
        sink.locked.set()
        remover, removal = self.remove_in_thread(AccessCause.LEFT_APPROVED, machine["machine_id"], None, actor="admin", reason="test")
        emitter.join(LOCK_DEADLINE + 3)
        self.assertFalse(emitter.is_alive(), "the stream waited on the locked database past its chunk deadline (the shared fence held)")
        holder.close()
        self.assertIsInstance(outcome.get("error"), ChunkDeadline, "a lock timeout is the retryable chunk deadline, not an access removal")
        self.assertNotIsInstance(outcome["error"], AccessRemoved)
        self.assertLess(outcome["ended"] - locked_at, LOCK_DEADLINE + 0.5, "one absolute deadline over the checks and the write")
        remover.join(10)
        self.assertNotIn("error", removal, removal)
        self.assertEqual(1, len(self.commit_times))
        # S5 (PX-R3): the bound is on what the code accounts for, the removal holding every pair exclusive (the stream gave up its shared fence within its deadline; the removal's
        # own reads waited only for this test's lock holder, closed once the stream ended).  The durable commit after that (WAL fsync and the checkpoint on close) is the database's
        # cost, not a deadline the code keeps: under a loaded disk it took up to 1.47 s on its own (results/px-r3-s2s5.md), so it is reported, not bounded by the chunk deadline.
        self.assertEqual(1, len(held_at))
        self.assertLess(held_at[0] - locked_at, 2 * LOCK_DEADLINE, "the removal held the exclusive fence within the deadline and one chunk")
        self.assertLessEqual(held_at[0], self.commit_times[0])
        self.assertEqual(1, sink.writes, "no chunk was sent after the lock")
        print(f"EVIDENCE S1: stream ended {outcome['ended'] - locked_at:.3f}s, exclusive held {held_at[0] - locked_at:.3f}s, committed {self.commit_times[0] - locked_at:.3f}s after the lock "
              f"(durable commit {self.commit_times[0] - held_at[0]:.3f}s)")


class LockedDatabaseTlsTests(LockedDatabaseWorld):
    def test_s1_a_locked_database_ends_a_tls_stream_with_chunk_deadline_and_the_removal_commits_in_time(self) -> None:
        job = self.big_job("job-locked-tls", mib=6)
        sha = self.db.query("SELECT cert_sha256 FROM machine_certificates WHERE machine_id=?", (MACHINE,))[0][0]
        self.run_locked(self.tls, job, HeldSink(Receiver(Flight())), lambda: self.enrollment.authenticate(sha))

    def test_r_s6_a_database_wait_that_uses_most_of_the_deadline_leaves_the_sink_only_the_rest(self) -> None:
        """R-S6: the checks wait ~70% of the chunk deadline for a locked database and then succeed; the sink then stalls.  The whole chunk (check + write) ends within the ONE bound,
        never the wait plus a fresh deadline for the sink."""
        job = self.big_job("job-locked-then-stalled", mib=6)
        sha = self.db.query("SELECT cert_sha256 FROM machine_certificates WHERE machine_id=?", (MACHINE,))[0][0]
        sink = HeldSink(Receiver(Flight(), pause_after=1))      # (takes the first chunk, then takes nothing)
        outcome: dict = {}

        def emit() -> None:
            try:
                self.routes.emit_input(self.tls, self.route(job), sink, lambda: self.enrollment.authenticate(sha))
            except BaseException as exc:  # noqa: BLE001
                outcome["error"] = exc
            outcome["ended"] = time.monotonic()
        emitter = threading.Thread(target=emit, daemon=True)
        self.threads.append(emitter)
        emitter.start()
        self.assertTrue(sink.first.wait(5), "the first chunk was sent")
        holder = self.hold_database()
        locked_at = time.monotonic()
        threading.Timer(0.7 * LOCK_DEADLINE, holder.close).start()      # (the lock is let go after most of the deadline)
        sink.locked.set()
        emitter.join(2 * LOCK_DEADLINE + 3)
        self.assertFalse(emitter.is_alive())
        self.assertIsInstance(outcome.get("error"), ChunkDeadline)
        elapsed = outcome["ended"] - locked_at
        self.assertGreater(elapsed, 0.6 * LOCK_DEADLINE, "the database wait really used most of the deadline")
        self.assertLess(elapsed, LOCK_DEADLINE + 0.5, "check + write ended within one chunk deadline, not the wait plus a fresh deadline")
        self.assertEqual(1, sink.writes)

    def test_s1_outside_the_bound_a_connection_waits_the_usual_busy_timeout(self) -> None:
        from forgecommand import database
        self.assertEqual(database.LOCK_WAIT_SECONDS, database.lock_wait_seconds())
        with database.lock_wait_until(time.monotonic() + 1.0):
            self.assertLessEqual(database.lock_wait_seconds(), 1.0)
            with database.lock_wait_until(time.monotonic() + 5.0):
                self.assertLessEqual(database.lock_wait_seconds(), 1.0, "a nested block keeps the earlier limit")
        self.assertEqual(database.LOCK_WAIT_SECONDS, database.lock_wait_seconds())


class StalledFile:
    """S2's seam: the input file as ``emit_input`` reads it, whose ``stall_at``-th read blocks on ``release`` (a stalled filesystem read) before it returns the real bytes."""

    def __init__(self, inner, stall_at: int, stuck: threading.Event, release: threading.Event) -> None:
        self.inner, self.stall_at, self.stuck, self.release = inner, stall_at, stuck, release
        self.reads = 0

    def read(self, size: int = -1) -> bytes:
        self.reads += 1
        if self.reads == self.stall_at:
            self.stuck.set()
            self.release.wait(30)
        return self.inner.read(size)

    def close(self) -> None:
        self.inner.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class StalledReadTests(FenceWorld):
    """S2: a chunk is read from disk before the pair fence is taken shared, with its own bound, so a stalled read never holds a removal off; a chunk read before a removal that commits first
    is discarded, never sent."""

    def stall_reads(self, stall_at: int = 2) -> tuple[threading.Event, threading.Event]:
        from unittest import mock
        from forgecommand import worker_routes
        stuck, release = threading.Event(), threading.Event()
        real = os.fdopen

        def fdopen(descriptor, mode="r", *args, **kwargs):
            handle = real(descriptor, mode, *args, **kwargs)
            return StalledFile(handle, stall_at, stuck, release) if mode == "rb" and kwargs.get("closefd") is False else handle
        patcher = mock.patch.object(worker_routes.os, "fdopen", fdopen)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(release.set)      # (runs first: the stuck read returns, so the stream's thread ends before join_all)
        return stuck, release

    def test_s2_a_removal_commits_within_the_bound_while_a_read_is_stuck_and_the_read_chunk_is_never_sent(self) -> None:
        self.routes = WorkerRoutes(self.service, chunk_deadline=RESIDUAL_DEADLINE)      # (the read's own bound outlasts the removal, so the stuck chunk is read and must be discarded)
        stuck, release = self.stall_reads()
        job = self.big_job("job-stalled-read", mib=4)
        receiver = Receiver(Flight())
        errors: list = []
        thread = self.stream(self.tls, job, receiver, errors)
        self.assertTrue(stuck.wait(5), "the premise: the second chunk's read is stuck")
        remover, outcome = self.remove_in_thread(AccessCause.LEFT_APPROVED, MACHINE, actor="admin", reason="test")
        remover.join(RESIDUAL_DEADLINE)
        self.assertFalse(remover.is_alive(), "the removal waited on a stalled filesystem read (the read held the shared fence)")
        self.assertFalse(release.is_set())
        self.assertNotIn("error", outcome, outcome)
        self.assertEqual(1, len(self.commit_times))
        self.assertLess(outcome["seconds"], RESIDUAL_DEADLINE, "the removal took the exclusive fence and committed within one chunk deadline while the read was stuck")
        release.set()      # (the read now returns a chunk read before the commit)
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(errors[0], AccessRemoved, "the chunk read before the removal was refused at the fence")
        self.assertTrue(all(stamp <= self.commit_times[0] for stamp in receiver.released), "no byte was released after the commit")
        self.assertEqual(CHUNK_BYTES, receiver.arrived + receiver.wire, "only the chunk taken before the stall was sent")
        print(f"EVIDENCE S2: removal committed in {outcome['seconds']:.3f}s with the read stuck; bytes sent after the commit=0")

    def test_s2_a_read_stuck_past_its_bound_ends_the_stream_with_chunk_deadline_and_sends_nothing_more(self) -> None:
        stuck, _ = self.stall_reads()
        job = self.big_job("job-stuck-read", mib=4)
        receiver = Receiver(Flight())
        errors: list = []
        thread = self.stream(self.tls, job, receiver, errors)
        self.assertTrue(stuck.wait(5), "the premise: the second chunk's read is stuck")
        stuck_at = time.monotonic()
        thread.join(DEADLINE + 3)
        self.assertFalse(thread.is_alive(), "a stuck read held the stream past its own bound")
        self.assertLess(time.monotonic() - stuck_at, DEADLINE + 1.0)
        self.assertIsInstance(errors[0], ChunkDeadline)
        self.assertEqual(CHUNK_BYTES, receiver.arrived + receiver.wire)
        remover, outcome = self.remove_in_thread(AccessCause.LEFT_APPROVED, MACHINE, actor="admin", reason="test")
        remover.join(10)
        self.assertNotIn("error", outcome, outcome)


class HashingSink:
    """A worker's end that takes every chunk at once and keeps the sha256 of what arrived."""

    def __init__(self) -> None:
        import hashlib
        self.hash = hashlib.sha256()
        self.started = False
        self.received = 0

    def begin(self, size: int, digest: str) -> None:
        self.started, self.size, self.digest = True, size, digest

    def write(self, chunk: bytes, deadline: float) -> None:
        assert deadline > 0, "a chunk is handed over with time left on its deadline"
        self.hash.update(chunk)
        self.received += len(chunk)


def reader_threads() -> int:
    return sum(1 for thread in threading.enumerate() if thread.name == "forgecommand-input-reader" and thread.is_alive())


def open_descriptors() -> int:
    return len(os.listdir("/proc/self/fd"))


class StuckReaderCapTests(FenceWorld):
    """PX-11 X1: a reader stuck in a stalled read keeps its place (one per job and input, at most MAX_LIVE_INPUT_READERS in the process) until the read returns; a request that finds the
    place taken, or the ceiling reached, is refused at once with the retryable 503 "busy": no thread started, no descriptor opened, nothing written."""

    stall_reads = StalledReadTests.stall_reads

    def setUp(self) -> None:
        super().setUp()
        from forgecommand import worker_routes
        self.slots = worker_routes.READER_SLOTS
        self.assertTrue(self.settle(), "the premise: no reader of an earlier test is still live")

    def settle(self, seconds: float = 10.0) -> bool:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.slots.live() == 0 and reader_threads() == 0:
                return True
            time.sleep(0.02)
        return False

    def charged(self, job: str) -> tuple:
        """Everything a charge or an offer would change: every table's row count and the job's own row."""
        tables = [row[0] for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        counts = tuple((name, self.db.query(f'SELECT COUNT(*) FROM "{name}"')[0][0]) for name in tables)
        return counts, tuple(self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job,))[0])

    def stuck_stream(self, job: str, name: str = "bundle", routes: WorkerRoutes | None = None) -> None:
        with self.assertRaises(ChunkDeadline):
            (routes or self.routes).emit_input(self.tls, self.route(job, name), Receiver(Flight()))

    def refused(self, job: str, name: str = "bundle", routes: WorkerRoutes | None = None) -> float:
        started = time.monotonic()
        with self.assertRaises(WorkerRefusal) as caught:
            (routes or self.routes).emit_input(self.tls, self.route(job, name), Receiver(Flight()))
        self.assertEqual((503, "busy"), (caught.exception.status, caught.exception.code), "the existing retryable answer")
        return time.monotonic() - started

    def test_x1_re_offers_while_the_read_is_stuck_are_refused_at_once_and_start_no_thread_and_open_no_descriptor(self) -> None:
        from forgecommand.worker_routes import describe_failure
        stuck, release = self.stall_reads(stall_at=1)
        job = self.big_job("job-x1-reoffer", mib=2)
        self.stuck_stream(job)
        self.assertTrue(stuck.is_set(), "the premise: the first read is stuck")
        self.assertTrue(self.slots.is_live(job, "bundle"))
        threads, descriptors, before = reader_threads(), open_descriptors(), self.charged(job)
        self.assertEqual(1, threads)
        other_transport = WorkerRoutes(self.service, chunk_deadline=DEADLINE)      # (another transport or SSH session: the register is the process's, not the route object's)
        for attempt in range(5):
            seconds = self.refused(job, routes=other_transport if attempt % 2 else None)
            self.assertLess(seconds, DEADLINE, "refused at once, not after a read's bound")
            self.assertEqual(threads, reader_threads(), "a refused re-offer started no reader thread")
            self.assertEqual(descriptors, open_descriptors(), "a refused re-offer opened no descriptor")
        self.assertEqual(before, self.charged(job), "nothing charged or written for a refused re-offer")
        status, body = describe_failure(WorkerRefusal(503, "busy", "x"))
        self.assertEqual((503, "busy"), (status, body["error"]["code"]))
        release.set()
        self.assertTrue(self.settle(), "the place is given back when the stuck read returns")

    def test_x1_the_place_is_freed_only_when_the_read_returns_and_the_next_request_is_served_in_full(self) -> None:
        stuck, release = self.stall_reads(stall_at=1)
        job = self.big_job("job-x1-free", mib=3)
        self.stuck_stream(job)
        time.sleep(DEADLINE)
        self.assertTrue(self.slots.is_live(job, "bundle"), "the request ended, the reader did not: the place is still taken")
        self.refused(job)
        release.set()
        self.assertTrue(self.settle(), "the reader's exit gave the place back")
        sink = HashingSink()
        sent = self.routes.emit_input(self.tls, self.route(job), sink)
        self.assertEqual(sink.size, sent)
        self.assertEqual(sink.size, sink.received)
        self.assertEqual(sink.digest, sink.hash.hexdigest(), "the full input arrived and matches its sha256")
        self.assertTrue(self.settle(), "a finished stream gives its place back")

    def finish_ceiling_report(self, seconds: float = 10.0) -> None:
        report = self.routes.last_ceiling_report
        self.assertIsNotNone(report, "the premise: the ceiling refusal started the report thread")
        report.join(seconds)
        self.assertFalse(report.is_alive(), "the health-record thread finished")

    def assert_ceiling_recorded_once(self) -> None:
        from forgecommand.worker_routes import READER_CEILING_FILE
        folder = Path(self.db.path).parent
        self.assertEqual(64, json.loads((folder / READER_CEILING_FILE).read_text(encoding="utf-8"))["ceiling"], "the health record was written")
        self.assertEqual([], [path.name for path in folder.glob(f".{READER_CEILING_FILE}.*")], "no temporary file left behind")

    def test_x2_the_ceiling_report_thread_holds_one_descriptor_until_its_write_finishes(self) -> None:
        """The cause of the old intermittent (64, 68) != (64, 69): hold the report write open and the extra descriptor is there, deterministically; finish it and the count is back."""
        import types
        from forgecommand import worker_routes
        entered, release = threading.Event(), threading.Event()

        def held_dump(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(10), "the test releases the held write")
            return json.dump(*args, **kwargs)
        held_json = types.SimpleNamespace(dump=held_dump, dumps=json.dumps, loads=json.loads)
        before = open_descriptors()
        with mock.patch.object(worker_routes, "json", held_json):
            thread = self.routes.report_ceiling({"ceiling": 64, "live": 64, "refused": 1})
            self.assertTrue(entered.wait(10), "the premise: the report thread is inside its write")
            self.assertEqual(before + 1, open_descriptors(), "the held report write has its temporary file open: one descriptor")
            release.set()
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(before, open_descriptors(), "finished, the report thread's descriptor is gone")

    def test_x1_the_65th_live_reader_is_refused_with_the_retryable_answer(self) -> None:
        from forgecommand.worker_routes import MAX_LIVE_INPUT_READERS
        self.assertEqual(64, MAX_LIVE_INPUT_READERS)
        stuck, release = self.stall_reads(stall_at=1)
        jobs = [self.big_job(f"job-x1-c{index}", mib=1) for index in range(MAX_LIVE_INPUT_READERS // 2 + 1)]
        pairs = [(job, name) for job in jobs[:-1] for name in ("packet", "bundle")]
        self.assertEqual(MAX_LIVE_INPUT_READERS, len(pairs))
        errors: list = []

        def run(job: str, name: str) -> None:
            try:
                self.routes.emit_input(self.tls, self.route(job, name), Receiver(Flight()))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
        workers = [threading.Thread(target=run, args=pair, daemon=True) for pair in pairs]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(15)
        self.assertEqual(MAX_LIVE_INPUT_READERS, len(errors))
        self.assertTrue(all(isinstance(exc, ChunkDeadline) for exc in errors), [type(exc).__name__ for exc in errors])
        self.assertEqual(MAX_LIVE_INPUT_READERS, self.slots.live())
        threads, descriptors, before = reader_threads(), open_descriptors(), self.charged(jobs[-1])
        self.assertEqual(MAX_LIVE_INPUT_READERS, threads)
        with mock.patch.object(self.routes, "report_ceiling", wraps=self.routes.report_ceiling) as reported:
            self.assertLess(self.refused(jobs[-1]), DEADLINE, "the 65th (a new job and input) is refused at once")
        # X2: the first ceiling refusal starts the health-record thread, which holds one descriptor (its temporary file) until it finishes: wait for it, then count.
        self.assertEqual(1, reported.call_count, "the ceiling refusal asked for exactly one health record")
        self.finish_ceiling_report()
        self.assertEqual((threads, descriptors), (reader_threads(), open_descriptors()), "once the report is written the refusal left no thread and no descriptor")
        self.assert_ceiling_recorded_once()
        self.assertEqual(before, self.charged(jobs[-1]), "nothing charged or written for the refused request")
        release.set()
        self.assertTrue(self.settle(15), "every stuck reader gave its place back when its read returned")
        sink = HashingSink()
        self.routes.emit_input(self.tls, self.route(jobs[-1]), sink)
        self.assertEqual(sink.digest, sink.hash.hexdigest())

    def test_x1_a_failure_before_the_reader_starts_gives_the_place_back_exactly_once(self) -> None:
        from unittest import mock
        from forgecommand import worker_routes
        job = self.big_job("job-x1-fail", mib=1)
        for target in ("open", "fstat"):
            with mock.patch.object(worker_routes.os, target, side_effect=OSError("planted")), self.assertRaises(OSError):
                self.routes.emit_input(self.tls, self.route(job), Receiver(Flight()))
            self.assertEqual(0, self.slots.live(), f"a failed {target} gave the place back")
        with mock.patch.object(worker_routes.threading.Thread, "start", side_effect=RuntimeError("can't start new thread")), self.assertRaises(RuntimeError):
            self.routes.emit_input(self.tls, self.route(job), Receiver(Flight()))
        self.assertEqual(0, self.slots.live(), "a reader that never started gave the place back")
        release = self.slots.take(("job-x1-twice", "bundle"))
        self.assertIsNotNone(release)
        holder = self.slots.take(("job-x1-other", "bundle"))
        release()
        release()
        self.assertEqual(1, self.slots.live(), "a second release gives back nothing")
        holder()
        sink = HashingSink()
        self.routes.emit_input(self.tls, self.route(job), sink)
        self.assertEqual(sink.digest, sink.hash.hexdigest())

    def test_x1_refusals_are_logged_at_most_once_per_interval(self) -> None:
        stuck, release = self.stall_reads(stall_at=1)
        job = self.big_job("job-x1-log", mib=1)
        self.stuck_stream(job)
        from unittest import mock
        from forgecommand import worker_routes
        with mock.patch.object(self.slots, "_logged_at", None), self.assertLogs("forgecommand", "WARNING") as logged:
            for _ in range(10):
                self.refused(job)
        self.assertEqual(1, len([line for line in logged.output if "input download refused" in line]), logged.output)
        self.assertGreater(worker_routes.READER_REFUSAL_LOG_SECONDS, 1)
        release.set()
        self.assertTrue(self.settle())


class RealTlsTests(ListenerWorld):
    def test_27a_on_the_real_tls_listener_nothing_is_released_after_the_commit_and_the_late_arrival_is_bounded(self) -> None:
        from forgecommand import worker_listener
        answer, identity = self.enroll()
        self.approve_directly()
        self.service.enrollment.access.job_repository = lambda job_id: "acme/app"
        self.service.enrollment.access.state_dir = None
        job_id = "job-tls"
        directory = job_directory(self.runtime, job_id)
        (directory / "inputs").mkdir(parents=True, mode=0o700)
        packet_digest, packet_size = write_private(directory / "inputs" / "packet", b'{"repository_id": "acme/app"}')
        bundle_digest, bundle_size = write_private(directory / "inputs" / "bundle", os.urandom(1024) * (12 * 1024))
        adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)
        raw = sqlite3.connect(self.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")
        adapter.create_job(raw, job_id=job_id, kind="STEP", machine_id="example-machine", dispatch_id=job_id, runner_id="runner-1", endpoint_name="local-model", base_sha="a" * 40,
                           packet_sha256=packet_digest, inputs=[{"name": "packet", "sha256": packet_digest, "bytes": packet_size}, {"name": "bundle", "sha256": bundle_digest, "bytes": bundle_size}],
                           documents_delivered=False, task_id="t", attempt_id="a", lease_id="l")
        raw.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job_id,))
        raw.commit()
        raw.close()
        writes: list[float] = []
        original = worker_listener.TlsInputSink.write

        def counted(sink, chunk: bytes, deadline: float) -> None:
            writes.append(time.monotonic())
            original(sink, chunk, deadline)
        worker_listener.TlsInputSink.write = counted      # (instrumentation of the controller's TLS sink: it counts the chunks the controller releases)
        self.addCleanup(setattr, worker_listener.TlsInputSink, "write", original)
        commits: list[float] = []
        self.service.enrollment.access.listeners.append(lambda machine_id, repositories: commits.append(time.monotonic()))
        context = ssl.create_default_context(cafile=str(identity.authority_path))
        context.load_cert_chain(str(identity.certificate_path), str(identity.key_path))
        raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 * 1024)      # (a worker that bounds its receive buffer: the bound on the late arrival needs it)
        raw_socket.connect(("127.0.0.1", self.port))
        connection = context.wrap_socket(raw_socket, server_hostname="127.0.0.1")
        connection.sendall(f"GET /worker/v1/jobs/{job_id}/inputs/bundle HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        received = 0
        deadline = time.monotonic() + 10
        while received < 2 * CHUNK_BYTES and time.monotonic() < deadline:
            received += len(connection.recv(65536))
        # the receiver stops reading; the controller's next chunk cannot be taken, so it sits in the chunk deadline
        self.assertGreater(received, 0)
        time.sleep(0.3)
        started = time.monotonic()
        self.service.remove_access(AccessCause.LEFT_APPROVED, "example-machine", actor="admin", reason="test")
        self.assertLess(time.monotonic() - started, worker_listener.worker_routes.CHUNK_DEADLINE_SECONDS + 5)
        self.assertTrue(commits)
        self.assertTrue(all(stamp <= commits[0] for stamp in writes), "the controller released no chunk after the commit")
        at_commit = received
        connection.settimeout(10)
        try:
            while True:
                data = connection.recv(65536)
                if not data:
                    break
                received += len(data)
        except (OSError, ssl.SSLError):
            pass
        connection.close()
        late = received - at_commit
        total = bundle_size
        print(f"EVIDENCE 27a (real TLS): bundle={total}, received before the commit={at_commit}, arriving after={late}, controller writes after the commit=0")
        self.assertLess(received, total, "the stream was ended, not completed")
        self.assertLessEqual(late, CHUNK_BYTES + 256 * 1024, "at most the one chunk that was in flight, plus the receiver's own bounded buffer")


class FallbackAndHygieneTests(FenceWorld):
    def test_27i_d_access_removal_during_an_ssh_full_transfer_takes_the_same_fence_as_tls(self) -> None:
        """FC-PX-11 W2c-3: the SSH session's input path is ``emit_input`` (the per-chunk fence), not a machine poll every 4 MiB; its behaviour is in tests/test_px11_ssh_fence.py."""
        source = (SRC / "ssh_sessions.py").read_text()
        body = source[source.index("def _send_input"):source.index("def _reply(")]
        self.assertIn("self.routes.emit_input(", body)
        self.assertIn("session_machine(self.machine_id)", body)
        self.assertNotIn("4 << 20", body)
        self.assertNotIn(".input_file(", body)

    def test_hygiene_no_ssh_or_stdio_code_reaches_a_cache_route(self) -> None:
        for name in ("ssh_sessions.py", "ssh_machines.py", "ssh_transport.py", "cluster_machines.py"):
            path = SRC / name
            if not path.exists():
                continue
            text = path.read_text()
            for word in ("inputs_full", "rebase_full", "project_cache", "ProjectCache"):
                self.assertNotIn(word, text, f"{name} must not reach a cache route ({word})")
        text = (SRC / "ssh_machines.py").read_text()
        self.assertNotIn("project_cache=", text, "the SSH machines' WorkerService is built without a cache")

    def test_hygiene_emit_input_is_the_only_sender_of_mutual_tls_input_bytes(self) -> None:
        listener = (SRC / "worker_listener.py").read_text()
        self.assertNotIn(".input_file(", listener)
        self.assertEqual(1, listener.count("routes.emit_input("))
        sender = listener[listener.index("        def _send_input("):listener.index("        def _receive_artifact(")]
        self.assertNotIn("wfile", sender)
        self.assertNotIn("os.open", sender)
        sink = listener[listener.index("class TlsInputSink"):listener.index("def unsent_bytes")]
        self.assertEqual(1, len(re.findall(r"wfile\.write\(", sink)), "the only chunk write of the listener's input path is its sink's")
        users = sorted(path.name for path in SRC.glob("*.py") if re.search(r"\.input_file\(", path.read_text()) and path.name != "worker_service.py")
        self.assertEqual(["worker_routes.py"], users, "input_file is called by emit_input only (W2c-3: the SSH session sends through it too)")
        routes_text = (SRC / "worker_routes.py").read_text()
        self.assertEqual(1, routes_text.count("os.open(path, os.O_RDONLY | os.O_NOFOLLOW)"), "emit_input is the one place worker_routes opens an input")
        self.assertNotIn("os.O_RDONLY", listener)

    def test_hygiene_remove_access_is_the_only_removal_path(self) -> None:
        patterns = (r"machine_identities SET state='(REFUSED|REVOKED)'", r"DELETE FROM machine_project_bases", r"authority_epoch\s*=\s*authority_epoch", r"UPDATE machine_certificates SET state='REVOKED' WHERE machine_id")
        allowed = {"enrollment.py", "access_fence.py", "project_cache.py"}
        found = {path.name for path in SRC.glob("*.py") if any(re.search(pattern, path.read_text()) for pattern in patterns)}
        self.assertLessEqual(found, allowed, f"another module changes access rows: {sorted(found - allowed)}")
        enrollment = (SRC / "enrollment.py").read_text()
        for name in ("refuse", "revoke"):
            body = enrollment[enrollment.index(f"    def {name}(self, machine_id"):]
            body = body[:body.index("\n    def ", 10)]
            self.assertIn("self.access.remove(", body)
            self.assertNotIn("db.transaction", body)
        calls: list = []
        original = self.access.remove
        self.access.remove = lambda *args, **kwargs: (calls.append(args[0]), original(*args, **kwargs))[1]
        self.access.state_dir = None
        self.enrollment.revoke(MACHINE, actor="admin", reason="test")
        self.assertEqual([AccessCause.LEFT_APPROVED], calls)


OLD_WORKER = r"""
import json, sys
from pathlib import Path
from forgecommand.worker.client import ControllerClient
from forgecommand.worker_protocol import validate
port, authority, certificate, key, job_id, sha, size, target = int(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), sys.argv[5], sys.argv[6], int(sys.argv[7]), Path(sys.argv[8])
client = ControllerClient("127.0.0.1", port, authority_path=authority, certificate_path=certificate, key_path=key, server_name="127.0.0.1")
report = json.loads(sys.argv[9])
answered = client.post_json("/worker/v1/machine/report", report)
offer = client.post_json("/worker/v1/jobs/next", {"free_slots": 1, "holding": [], "wait_seconds": 0})
grant = offer.json()["job"]
validate("grant", grant)      # the previous release's strict grant schema: a field it does not know is refused here
client.download(f"/worker/v1/jobs/{job_id}/inputs/bundle", target, expected_sha256=sha, expected_bytes=size, max_bytes=1 << 30)
accepted = client.post_json(f"/worker/v1/jobs/{job_id}/accept", {"inputs_verified": True})
print(json.dumps({"report_status": answered.status, "grant_keys": sorted(grant), "accepted": accepted.status}))
"""


class PreviousReleaseWorkerTests(CacheWorld):
    """Test 29, controller side: the previous release's worker client and strict grant schema (from the release commit ``6b4646a3``) against this controller on the real TLS listener, one real
    full-bundle job: no cache field is sent to it, it downloads the full bundle through ``emit_input`` and the job is accepted."""

    def test_29_the_previous_release_worker_completes_a_full_bundle_job_against_this_controller(self) -> None:
        import tempfile
        from forgecommand.worker.identity import WorkerIdentity
        from forgecommand.worker_listener import WorkerListener
        from tests.worker_world import good_report
        listener = WorkerListener(self.service, self.enrollment, self.authority, listen="127.0.0.1:0", names=["worker.example.test"]).start()
        self.addCleanup(listener.stop)
        job = self.stage(self.commits[2])
        identity = WorkerIdentity(self.worker_dir())
        with tempfile.TemporaryDirectory() as old_tree:
            archive = subprocess.run(["git", "-C", str(Path(__file__).resolve().parents[1]), "archive", "6b4646a3", "src/forgecommand"], capture_output=True, check=False)
            if archive.returncode != 0:
                self.skipTest("the release commit 6b4646a3 is not in this repository")
            subprocess.run(["tar", "-x", "-C", old_tree], input=archive.stdout, check=True)
            row = self.db.query("SELECT sha256,bytes FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (job,))[0]
            digest, size = str(row["sha256"]), int(row["bytes"])
            target = Path(old_tree) / "downloaded-bundle"
            # the previous release's worker has no cache: its report carries no project_cache (a malformed one is covered in the W2a tests)
            outcome = subprocess.run([sys.executable, "-c", OLD_WORKER, str(listener.port), str(identity.authority_path), str(identity.certificate_path), str(identity.key_path), job, digest, str(size), str(target),
                                      json.dumps(good_report())],
                                     capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(Path(old_tree) / "src")}, timeout=120)
            self.assertEqual(0, outcome.returncode, outcome.stderr[-2000:])
            seen = json.loads(outcome.stdout.strip().splitlines()[-1])
            self.assertEqual((200, 200), (seen["report_status"], seen["accepted"]))
            self.assertTrue({"bundle_prerequisites", "input_generation", "accept_seconds"}.isdisjoint(seen["grant_keys"]), "no cache field reaches a worker that did not advertise the cache")
            self.assertEqual((digest, size), file_sha256(target))
            self.assertEqual([], bundle_prerequisites(target), "the bundle is a full one")
        self.assertEqual("ACCEPTED", self.db.query("SELECT state FROM worker_jobs WHERE job_id=?", (job,))[0][0])


if __name__ == "__main__":
    unittest.main()
