"""FC-PX-11 W2c-1: (a) a prerequisite that fails after accept is released without charging the attempt, (b) cap_bytes 0 (recorded decision), (c) the test-only G1 seam and the chunks-in-flight counter.

Real Git and a real filesystem through the W2a and W2b harnesses; the scheduler half of (a) uses the fake machine adapter of the machine-dispatch tests.
"""
from __future__ import annotations

import ast
import json
import re
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import remote_dispatch
from forgecommand.access_fence import AccessCause
from forgecommand.project_cache import ACCESS_RELEASE_PREFIX, UNCHARGED_ATTEMPT_STATUS, UNCHARGED_PREFIX, bundle_prerequisites
from forgecommand.states import TaskState
from forgecommand.worker_protocol import ProtocolError, validate
from forgecommand.worker_routes import WorkerRoutes
from tests.test_machine_dispatch import MachineFixture, RemoteLifecycleTests, setUpModule  # noqa: F401  (the module-level scratch-database setup)
import sqlite3
from tests.test_project_cache_controller import MACHINE, REPO, CacheWorld
from tests.test_project_cache_fence import DEADLINE, FenceWorld, Flight, Receiver

SRC = Path(__file__).resolve().parents[1] / "src" / "forgecommand"


def attempts_spent(fixture: MachineFixture, task_id: str) -> int:
    """The attempts that count against attempt_limit, by the rule of ``Controller._attempts_used`` (a canceled never-started attempt and a released one are not spent)."""
    return int(fixture.one("SELECT COUNT(*) c FROM attempts WHERE task_id=? AND NOT (status='CANCELED' AND started_at IS NULL) AND status<>?", (task_id, UNCHARGED_ATTEMPT_STATUS))["c"])


class StoppedAfterAcceptTests(CacheWorld):
    def accepted(self) -> str:
        self.ship_and_report(self.commits[0])
        job_id = self.stage(self.commits[2])  # cut against the machine's cache: an incremental bundle, so the job has prerequisites
        self.report(self.tls, self.inventory([self.commits[0]]))
        self.service.offer(self.tls, {"free_slots": 1})
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        return job_id

    def row(self, job_id: str):
        return self.db.query("SELECT state,stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (job_id,))[0]

    def test_the_schema_takes_the_optional_cause_and_nothing_else(self) -> None:
        validate("stoppedRequest", {"proof": "x", "kind": "failed", "cause": "prerequisite"})
        validate("stoppedRequest", {"proof": "x", "kind": "failed"})
        with self.assertRaises(ProtocolError):
            validate("stoppedRequest", {"proof": "x", "kind": "failed", "cause": "anything-else"})

    def test_a_failed_prerequisite_after_accept_is_marked_by_the_controller(self) -> None:
        job_id = self.accepted()
        self.service.stopped(self.tls, job_id, {"proof": "the plain copy could not be made", "kind": "failed", "cause": "prerequisite"})
        row = self.row(job_id)
        self.assertEqual(("STOPPED", "failed"), (row["state"], row["stop_kind"]))
        self.assertTrue(row["stop_proof"].startswith(UNCHARGED_PREFIX))
        self.assertIn("the plain copy could not be made", row["stop_proof"])

    def test_no_marker_without_the_cause_before_accept_on_another_kind_or_on_ssh(self) -> None:
        job_id = self.accepted()
        self.service.stopped(self.tls, job_id, {"proof": "the agent crashed", "kind": "failed"})
        self.assertFalse(self.row(job_id)["stop_proof"].startswith(UNCHARGED_PREFIX), "an ordinary failure is charged as before")
        self.report(self.tls, self.inventory([]))
        granted = self.stage(self.commits[1])
        self.service.offer(self.tls, {"free_slots": 1})
        self.assertEqual("GRANTED", self.row(granted)["state"])
        self.service.stopped(self.tls, granted, {"proof": "refused before accept", "kind": "failed", "cause": "prerequisite"})
        self.assertFalse(self.row(granted)["stop_proof"].startswith(UNCHARGED_PREFIX), "a job not yet accepted keeps today's rule (open operator decision)")
        self.report(self.tls, self.inventory([]))
        third = self.stage(self.commits[2])
        self.service.offer(self.tls, {"free_slots": 1})
        self.service.accept(self.tls, third, {"inputs_verified": True})
        self.service.stopped(self.ssh, third, {"proof": "ssh session", "kind": "failed", "cause": "prerequisite"})
        self.assertFalse(self.row(third)["stop_proof"].startswith(UNCHARGED_PREFIX), "only a mutual-TLS session can have the cache")

    def test_the_marker_is_what_the_scheduler_reads_and_it_is_bounded(self) -> None:
        job_id = self.accepted()
        self.service.stopped(self.tls, job_id, {"proof": "no copy", "kind": "failed", "cause": "prerequisite"})
        fake = SimpleNamespace(db=self.db)
        row = {"dispatch_id": job_id, "task_id": "task-none"}
        self.assertTrue(remote_dispatch.RemoteDispatchMixin.prerequisite_failed_uncharged(fake, row))
        with patch.object(remote_dispatch, "UNCHARGED_LIMIT", 0):
            self.assertFalse(remote_dispatch.RemoteDispatchMixin.prerequisite_failed_uncharged(fake, row), "a machine that fails every time is charged like any other failure")
        self.assertFalse(remote_dispatch.RemoteDispatchMixin.prerequisite_failed_uncharged(fake, {"dispatch_id": "unknown-job", "task_id": "t"}))


class UnchargedStallTests(MachineFixture):
    """The scheduler half: a proven-absent runner whose stop record is the marker is released without a charge; any other is charged (MISSING_RESULT) as today."""

    suspended = RemoteLifecycleTests.suspended

    def absent(self) -> None:
        task_id, receipt = self.suspended()
        self.adapter.reconnect("remote-one")
        runner = self.one("SELECT runner_id FROM runtime_runs")["runner_id"]
        self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        self.task_id = task_id

    def used(self) -> int:
        return attempts_spent(self, self.task_id)

    def test_a_failed_prerequisite_releases_the_step_without_charging_the_attempt(self) -> None:
        self.absent()
        with patch.object(remote_dispatch.RemoteDispatchMixin, "prerequisite_failed_uncharged", return_value=True):
            outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["stalled"]))
        self.assertEqual(UNCHARGED_ATTEMPT_STATUS, self.one("SELECT status FROM attempts")["status"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])
        decision = self.one("SELECT action,retry_count,status,failure_class FROM retry_decisions")
        self.assertEqual(("RETRY", 0, "PENDING", "MISSING_RESULT"), (decision["action"], decision["retry_count"], decision["status"], decision["failure_class"]), "an immediate retry that does not raise the count")
        self.assertEqual(0, self.used(), "the attempt does not count toward attempt_limit")

    def test_any_other_stop_is_still_charged(self) -> None:
        self.absent()
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["stalled"]))
        self.assertEqual("MISSING_RESULT", self.one("SELECT status FROM attempts")["status"])
        self.assertEqual(1, self.one("SELECT retry_count FROM retry_decisions")["retry_count"])
        self.assertEqual(1, self.used())

    def test_the_released_step_is_retried_and_stays_within_the_limit(self) -> None:
        self.absent()
        with patch.object(remote_dispatch.RemoteDispatchMixin, "prerequisite_failed_uncharged", return_value=True):
            self.controller.reconcile_runtime()
        applied = self.controller.apply_due_retries()
        self.assertEqual(1, len(applied))
        self.assertNotEqual(TaskState.STALLED, self.one("SELECT state FROM tasks")["state"], "the step is queued again")
        self.assertEqual("APPLIED", self.one("SELECT status FROM retry_decisions")["status"])


class CapBytesZeroTests(CacheWorld):
    """(b) A cap of 0 is OFFERED (contract, Eviction and cap: the controller sends the cap in every report answer, 0 = off), so the worker's eviction runs and the operator's disk is reclaimed
    after the cache is turned off.  Offering 0 hands out no cache bytes and creates no new store: grants and staging behave exactly as for a machine that is not offered the cache."""

    def test_the_shared_schema_takes_a_cap_of_zero_and_nothing_below_it(self) -> None:
        capabilities = self.report(self.tls, None)["capabilities"]
        validate("reportCapabilities", capabilities)
        validate("reportCapabilities", {"project_cache": {**capabilities["project_cache"], "cap_bytes": 0}})
        for bad in (-1, 1.5, "0", None):
            with self.assertRaises(ProtocolError):
                validate("reportCapabilities", {"project_cache": {**capabilities["project_cache"], "cap_bytes": bad}})

    def test_a_cap_of_zero_is_offered_in_every_report_answer_on_a_tls_session_only(self) -> None:
        self.cache.cap_bytes = 0
        for _ in range(2):
            answer = self.report(self.tls, None)
            self.assertEqual({"versions": [1, 2], "cache_epoch": self.epoch(), "cap_bytes": 0}, answer["capabilities"]["project_cache"])
            validate("reportCapabilities", answer["capabilities"])
        self.assertNotIn("capabilities", self.report(self.ssh, None), "an SSH session is still never offered it")
        self.cache.cap_bytes = -1
        self.assertNotIn("capabilities", self.report(self.tls, None), "a negative cap is not a cap")

    def test_a_cap_zero_machine_gets_no_cache_bytes_and_no_new_store(self) -> None:
        self.ship_and_report(self.commits[0])
        self.assertIsNotNone(self.cache.fresh_inventory(MACHINE))
        self.cache.cap_bytes = 0
        answer = self.report(self.tls, self.inventory([self.commits[0]]))
        self.assertEqual(0, answer["capabilities"]["project_cache"]["cap_bytes"])
        self.assertFalse(self.cache.grant_ready(self.tls), "no grant carries the cache fields at cap 0")
        self.assertFalse(self.cache.stageable(MACHINE), "nothing is staged against the cache at cap 0")
        job_id = self.stage(self.commits[2])
        self.assertEqual([], self.prerequisites(job_id), "the bundle is a full bundle: no prerequisite shipped from a cache the operator turned off")
        self.assertEqual([], bundle_prerequisites(self.cache.bundle_path(job_id, 1)))
        stores = self.db.query("SELECT COUNT(*) FROM machine_project_bases")[0][0]
        self.report(self.tls, self.inventory([self.commits[0]]))
        self.assertEqual(stores, self.db.query("SELECT COUNT(*) FROM machine_project_bases")[0][0], "reporting under cap 0 records no new store")


class AccessReleaseMarkerTests(FenceWorld):
    """ECO-D-114, the fence half: every removal cause (access_fence.remove) releases an OFFERED job (WITHDRAWN) and a GRANTED job (STOPPED) of the machine with the controller's marker, which is what
    keeps the attempt uncharged; an ACCEPTED job is not touched by the removal (its rule is the one it always had)."""

    def make_jobs(self, machine: str, kind: str) -> dict[str, str]:
        repository = REPO if kind == "STEP" else None
        jobs = {"offered": self.big_job("job-off", 1, repository=repository, machine=machine, kind=kind, state="OFFERED"),
                "granted": self.big_job("job-grt", 1, repository=repository, machine=machine, kind=kind, state="GRANTED")}
        accepted = self.big_job("job-acc", 1, repository=repository, machine=machine, kind=kind, state="GRANTED")
        raw = sqlite3.connect(self.db.path)
        try:
            raw.execute("UPDATE worker_jobs SET state='ACCEPTED',accepted_at=? WHERE job_id=?", (self.stamp_now(), accepted))
            raw.commit()
        finally:
            raw.close()
        jobs["accepted"] = accepted
        return jobs

    def stamp_now(self) -> str:
        return self.now.isoformat(timespec="seconds") if hasattr(self.now, "isoformat") else str(self.now)

    def job_state(self, job_id: str):
        return self.db.query("SELECT state,stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (job_id,))[0]

    def check(self, cause: AccessCause, machine: str = MACHINE, kind: str = "STEP") -> dict[str, str]:
        self.access.state_dir = None
        jobs = self.make_jobs(machine, kind)
        self.access.remove(cause, machine, [REPO] if cause is AccessCause.REPOSITORY_REMOVED else None, actor="admin", reason="test")
        offered, granted, accepted = self.job_state(jobs["offered"]), self.job_state(jobs["granted"]), self.job_state(jobs["accepted"])
        self.assertEqual(("WITHDRAWN", "never-accepted"), (offered["state"], offered["stop_kind"]), cause.value)
        self.assertEqual(("STOPPED", "never-accepted"), (granted["state"], granted["stop_kind"]), cause.value)
        self.assertTrue(offered["stop_proof"].startswith(ACCESS_RELEASE_PREFIX), offered["stop_proof"])
        self.assertTrue(granted["stop_proof"].startswith(ACCESS_RELEASE_PREFIX), granted["stop_proof"])
        self.assertEqual(("ACCEPTED", None, None), tuple(accepted), "an accepted job is not released by the removal: its rule is unchanged")
        return jobs

    def test_repository_access_removed(self) -> None:
        self.check(AccessCause.REPOSITORY_REMOVED)

    def test_machine_leaves_approved(self) -> None:
        self.check(AccessCause.LEFT_APPROVED)

    def test_quarantine(self) -> None:
        self.check(AccessCause.QUARANTINE)

    def test_re_enrollment(self) -> None:
        self.check(AccessCause.RE_ENROLLMENT)

    def test_certwd_withdrawal(self) -> None:
        self.check(AccessCause.CERTWD_WITHDRAWAL)

    def test_refusal(self) -> None:
        self.enroll(machine_id="quarantined-one", name="worker-q")
        self.check(AccessCause.REFUSAL, machine="quarantined-one", kind="MACHINE_TEST")

    def test_a_job_released_twice_keeps_its_first_record(self) -> None:
        jobs = self.check(AccessCause.CERTWD_WITHDRAWAL)
        first = tuple(self.job_state(jobs["granted"]))
        self.access.remove(AccessCause.CERTWD_WITHDRAWAL, MACHINE, actor="admin", reason="again")
        self.assertEqual(first, tuple(self.job_state(jobs["granted"])), "a second removal releases nothing more and rewrites nothing")
        self.assertEqual(("ACCEPTED", None, None), tuple(self.job_state(jobs["accepted"])))


class UnchargedReleaseTests(MachineFixture):
    """ECO-D-114, the scheduler half: a step whose job an access removal released before it was accepted never ran, so the attempt is not charged (also when it happens twice); any other stop,
    and an accepted job's, is charged as before.  The fence half proves each removal cause writes exactly this marker."""

    suspended = RemoteLifecycleTests.suspended

    def used(self, task_id: str) -> int:
        return attempts_spent(self, task_id)

    def job_row(self, state: str, kind: str | None, proof: str) -> None:
        attempt = self.one("SELECT * FROM attempts ORDER BY rowid DESC LIMIT 1")
        raw = sqlite3.connect(self.controller.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")
        try:
            raw.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,task_id,attempt_id,dispatch_id,runner_id,lease_id,state,endpoint_name,base_sha,packet_sha256,offered_at,stopped_at,stop_proof,stop_kind) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (attempt["dispatch_id"], "STEP", "remote-one", attempt["task_id"], attempt["attempt_id"], attempt["dispatch_id"], "runner-" + attempt["attempt_id"], "lease-" + attempt["attempt_id"],
                         state, "local-model", "a" * 40, "b" * 64, "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:01+00:00", proof, kind))
            raw.commit()
        finally:
            raw.close()

    def absent(self) -> str:
        task_id, _receipt = self.suspended()
        self.adapter.reconnect("remote-one")
        runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
        self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        return task_id

    def test_a_released_offered_or_granted_job_keeps_the_attempt(self) -> None:
        task_id = self.absent()
        self.job_row("STOPPED", "never-accepted", ACCESS_RELEASE_PREFIX + "the machine's access was removed before it accepted the job")      # (a GRANTED job; the WITHDRAWN form is the twice test)
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["stalled"]))
        self.assertEqual(UNCHARGED_ATTEMPT_STATUS, self.one("SELECT status FROM attempts")["status"])
        self.assertEqual(0, self.used(task_id), "the attempt does not count toward attempt_limit")
        self.assertEqual(("RETRY", 0), tuple(self.one("SELECT action,retry_count FROM retry_decisions")))

    def test_released_twice_still_keeps_every_attempt(self) -> None:
        task_id = self.absent()
        self.job_row("WITHDRAWN", "never-accepted", ACCESS_RELEASE_PREFIX + "first removal")
        self.controller.reconcile_runtime()
        self.assertEqual(0, self.used(task_id))
        self.assertEqual(1, len(self.controller.apply_due_retries()))
        self.controller.refresh_ready()
        self.controller.dispatch_task(task_id)
        runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
        self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        self.job_row("STOPPED", "never-accepted", ACCESS_RELEASE_PREFIX + "second removal")
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["stalled"]))
        self.assertEqual(2, self.one("SELECT COUNT(*) c FROM attempts WHERE status=?", (UNCHARGED_ATTEMPT_STATUS,))["c"])
        self.assertEqual(0, self.used(task_id), "two releases, no attempt spent")

    def test_the_rule_for_other_stops_and_for_accepted_jobs_is_unchanged(self) -> None:
        task_id = self.absent()
        self.job_row("STOPPED", "never-accepted", "no machine took the job in time, so it never ran")
        self.controller.reconcile_runtime()
        self.assertEqual("MISSING_RESULT", self.one("SELECT status FROM attempts")["status"])
        self.assertEqual(1, self.used(task_id), "an offer that lapsed is charged as before")

    def test_a_stop_after_accept_is_charged_even_with_the_text_of_the_marker(self) -> None:
        task_id = self.absent()
        self.job_row("STOPPED", "failed", ACCESS_RELEASE_PREFIX + "forged by an accepted job's stop text")
        self.controller.reconcile_runtime()
        self.assertEqual("MISSING_RESULT", self.one("SELECT status FROM attempts")["status"])
        self.assertEqual(1, self.used(task_id))



class SeamTests(FenceWorld):
    def watch(self, pair_lock, count: int = 3, mib: int = 3, need_overlap: bool = False):
        routes = WorkerRoutes(self.service, chunk_deadline=DEADLINE, pair_lock=pair_lock)
        self.routes = routes
        overlapped = threading.Event()

        class Sink(Receiver):
            def write(inner, chunk: bytes, deadline: float) -> None:      # noqa: N805
                if need_overlap and routes.chunks_in_flight(MACHINE, REPO) >= 2:
                    overlapped.set()
                if need_overlap:
                    overlapped.wait(0.5)      # (hold the chunk so a second one can arrive, when nothing stops it)
                else:
                    time.sleep(0.02)
                Receiver.write(inner, chunk, deadline)

        flight, errors = Flight(), []
        threads = []
        for index in range(count):
            job = self.big_job(f"job-w{index}", mib)
            threads.append(self.stream(self.tls, job, Sink(flight), errors))
        for thread in threads:
            thread.join(30)
        self.assertEqual([], errors)
        return routes, flight

    def test_with_g1_on_a_pair_never_has_more_than_one_chunk_in_flight(self) -> None:
        routes, flight = self.watch(None)
        self.assertEqual(1, flight.most)
        self.assertEqual(1, routes.peak_chunks_in_flight(MACHINE, REPO))
        self.assertEqual(0, routes.chunks_in_flight(MACHINE, REPO), "the counter returns to zero")

    def test_the_default_emission_holds_the_pairs_own_mutex_while_a_chunk_is_written(self) -> None:
        held: list[bool] = []

        class Sink(Receiver):
            def write(inner, chunk: bytes, deadline: float) -> None:      # noqa: N805
                held.append(self.access.fences.emission_lock(MACHINE, REPO).locked())
                Receiver.write(inner, chunk, deadline)

        routes = WorkerRoutes(self.service, chunk_deadline=DEADLINE)
        routes.emit_input(self.tls, self.route(self.big_job("job-h", 2)), Sink(Flight()))
        self.assertTrue(held and all(held))

    def test_the_test_only_seam_replaces_the_mutex_so_a_benchmark_can_see_g1_off(self) -> None:
        class NoLock:
            def __enter__(self) -> None:
                return None

            def __exit__(self, *exc) -> bool:
                return False
        routes, flight = self.watch(lambda machine_id, repository: NoLock(), need_overlap=True)
        self.assertGreaterEqual(routes.peak_chunks_in_flight(MACHINE, REPO), 2, "without G1 chunks of one pair overlap")
        self.assertEqual(0, routes.chunks_in_flight(MACHINE, REPO))


class HygieneTests(unittest.TestCase):
    def test_no_shipped_code_can_turn_g1_off(self) -> None:
        """``pair_lock`` exists only as the WorkerRoutes constructor argument (and the matching ``mutex`` argument of ``AccessFences.emission``): no shipped call site passes either, and no setting,
        environment variable or command-line flag names it."""
        mentions = {path.name for path in SRC.rglob("*.py") if re.search(r"pair_lock", path.read_text(encoding="utf-8"))}
        self.assertEqual({"worker_routes.py"}, mentions, "the seam is named in one module only")
        for path in SRC.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                    keywords = {keyword.arg for keyword in node.keywords}
                    if name == "WorkerRoutes":
                        self.assertNotIn("pair_lock", keywords, f"{path.name} passes the test-only seam")
                    if name == "emission" and path.name != "worker_routes.py":
                        self.assertNotIn("mutex", keywords | set(), f"{path.name} passes a mutex to the emission")
        for path in SRC.rglob("*.py"):
            if path.name == "worker_routes.py":
                continue
            text = path.read_text(encoding="utf-8")
            for pattern in (r"environ[^\n]*(EMISSION|G1|PAIR_LOCK|SINGLE_FLIGHT)", r"--(no-)?(g1|emission|pair-lock|single-flight)"):
                self.assertIsNone(re.search(pattern, text, re.I), f"{path.name}: {pattern}")
        shipped = json.loads((SRC / "schemas" / "worker-protocol-v1.schema.json").read_text(encoding="utf-8"))
        self.assertNotIn("pair_lock", json.dumps(shipped))

    def test_the_two_shipped_construction_sites_pass_no_seam(self) -> None:
        for name in ("worker_listener.py", "ssh_sessions.py"):
            text = (SRC / name).read_text(encoding="utf-8")
            call = re.search(r"WorkerRoutes\([^\n]*\)", text)
            self.assertIsNotNone(call, name)
            self.assertNotIn("pair_lock", call.group(0))


if __name__ == "__main__":
    unittest.main()
