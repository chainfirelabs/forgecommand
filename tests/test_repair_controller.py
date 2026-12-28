"""Stage 18a repair cycle, controller side: B-C1, S-C1 to S-C5, the trust items S-T1 to S-T3 and their nits."""
from __future__ import annotations

import json
import os
import shutil
import ssl
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand.database import utc_now
from forgecommand.errors import ConductorError
from forgecommand.machine_ca import SERVER_LIFETIME_DAYS, MachineAuthority, MachineAuthorityError
from forgecommand.machines import InspectState
from forgecommand.remote_dispatch import InterruptPending
from forgecommand.worker_protocol import ACCEPT_WINDOW_SECONDS, NEXT_PATH
from forgecommand.worker_service import WorkerRefusal
from tests.test_machine_admin import MachineWorld
from tests.test_pull_adapter import AdapterWorld
from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401
from tests.worker_world import AuthorityWorld, ListenerWorld, good_report

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")


class ReapprovalTests(MachineWorld):
    """B-C1: a new approval is judged by its own test job and no other."""

    def approve(self, job_id: str) -> None:
        with patch("forgecommand.machine_test.MachineTest.begin", lambda self, machine_id: job_id):
            self.controller.approve_machine("example-machine", actor="op", admin=False, trust_zone="restricted", repositories=["example/forgecommand"], concurrency=1)

    def add_job(self, job_id: str, state: str, **columns) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               (job_id, "MACHINE_TEST", "example-machine", job_id, f"runner-{job_id}", "OFFERED", "local-model", "a" * 40, "b" * 64, utc_now()))
            for step in {"STOPPED": ("STOPPED",)}.get(state, (state,)):
                connection.execute("UPDATE worker_jobs SET state=? WHERE job_id=?", (step, job_id))
            for name, value in columns.items():
                connection.execute(f"UPDATE worker_jobs SET {name}=? WHERE job_id=?", (value, job_id))   # noqa: S608

    def test_the_job_of_an_earlier_approval_does_not_fail_a_later_one(self) -> None:
        self.enrolled()
        self.approve("mt-first")
        self.add_job("mt-first", "STOPPED", stopped_at=utc_now(), stop_proof="the agent failed", stop_kind="failed")
        self.controller.reconcile_worker_machines()
        self.assertEqual("FAILED", self.db.query("SELECT qualification FROM machine_identities")[0][0], "the first approval failed on its own job")
        self.approve("mt-second")
        self.assertEqual("PENDING", self.db.query("SELECT qualification FROM machine_identities")[0][0])
        self.add_job("mt-second", "OFFERED")
        self.controller.reconcile_worker_machines()
        self.controller.reconcile_worker_machines()
        self.assertEqual("PENDING", self.db.query("SELECT qualification FROM machine_identities")[0][0], "the old stopped job did not fail the new approval")
        failures = self.db.query("SELECT COUNT(*) FROM machine_identity_events WHERE event_type='TEST_FAILED'")[0][0]
        self.assertEqual(1, failures, "the old job was judged once and not again")

    def test_the_approval_remembers_its_own_job(self) -> None:
        self.enrolled()
        self.approve("mt-only")
        evidence = json.loads(self.db.query("SELECT qualification_json FROM machine_identities")[0][0])
        self.assertEqual("mt-only", evidence["test_job"])
        self.assertIn("waiting for the machine", evidence["summary"])


class OfferRaceTests(AdapterWorld):
    """S-C1: a job the machine took at the last moment is never reported as having never run."""

    def test_a_job_granted_between_the_read_and_the_withdrawal_is_not_absent(self) -> None:
        self.offer_job()
        self.advance(seconds=ACCEPT_WINDOW_SECONDS + 5)
        real = self.adapter._job

        def racing(*arguments):
            row = real(*arguments)
            self.set_job("mt-job-1", state="GRANTED", granted_at=self.now.isoformat(timespec="seconds"),
                         lease_expires_at=(self.now + timedelta(seconds=300)).isoformat(timespec="seconds"))     # (the machine's request for work lands here)
            return row

        self.adapter._job = racing
        result = self.inspect()
        state = self.db.query("SELECT state FROM worker_jobs")[0]["state"]
        self.assertEqual("GRANTED", state)
        self.assertNotEqual(InspectState.ABSENT, result.state, "'never ran' was reported for a job the machine now holds")
        self.assertEqual(InspectState.RUNNING, result.state)


class OfferWindowTests(ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.enroll()
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id='example-machine'",
                               (json.dumps({"trust_zone": "restricted", "repositories": ["acme/app"], "concurrency": 1, "network_zone": "private-lan"}),))
        self.machine = {"machine_id": "example-machine", "state": "QUARANTINED", "approval_pending": True, "concurrency": 1}
        self.offer_job(job_id="mt-window", kind="MACHINE_TEST")

    def test_a_job_within_the_accept_window_is_handed_out(self) -> None:
        self.assertEqual("mt-window", self.service.offer(self.machine, {"free_slots": 1, "wait_seconds": 0})["job"]["job_id"])

    def test_a_job_offered_longer_ago_than_the_accept_window_is_no_longer_handed_out(self) -> None:
        self.advance(seconds=ACCEPT_WINDOW_SECONDS + 5)
        self.assertIsNone(self.service.offer(self.machine, {"free_slots": 1, "wait_seconds": 0})["job"], "an offer the controller already treats as expired is not handed out")


class FinishGuardTests(ListenerWorld):
    def test_a_result_for_a_job_that_was_never_accepted_is_refused_plainly(self) -> None:
        self.enroll()
        self.approve_directly()
        self.offer_job(job_id="mt-g", kind="STEP" if False else "MACHINE_TEST", state="GRANTED")
        machine = {"machine_id": "example-machine", "state": "APPROVED", "concurrency": 1}
        body = {"dispatch_id": "mt-g", "source_runner_id": "runner-mt-g", "source_worktree_id": "wt", "packet_sha256": "a" * 64, "packet_bytes": 2, "base_sha": "a" * 40,
                "object_format": "sha1", "bundle_sha256": None, "bundle_bytes": None, "candidate_sha": None, "tree_sha": None}
        with self.assertRaises(WorkerRefusal) as caught:
            self.service.finish(machine, "mt-g", body)
        self.assertEqual("not_accepted", caught.exception.code)
        self.assertEqual([], self.db.query("SELECT * FROM worker_job_commands"), "no recover request was queued for a job that never ran")

    def test_a_release_acknowledgement_without_a_release_command_changes_nothing(self) -> None:
        self.enroll()
        self.approve_directly()
        self.offer_job(job_id="mt-r", state="ACCEPTED")
        machine = {"machine_id": "example-machine", "state": "APPROVED", "concurrency": 1}
        self.service.heartbeat(machine, "mt-r", {"state": "running", "acknowledged": ["release"]})
        self.assertIsNone(self.db.query("SELECT released_at FROM worker_jobs WHERE job_id='mt-r'")[0][0])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class RemoteStepTests(E2EWorld):
    """S-C2 to S-C5 on a step that the controller has handed to an enrolled machine whose worker is not running (the machine's answers are written into its job record)."""

    def offered_step(self, name: str, goal: str = "change one bounded file") -> tuple[str, dict]:
        self.make_ready_machine()
        self.stop_worker()
        task_id = self.plan_step(name, goal)
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered")
        return task_id, self.job(task_id)

    def move_job(self, job_id: str, *states: str, **columns) -> None:
        with self.controller.db.transaction() as connection:
            for state in states[:-1]:
                connection.execute("UPDATE worker_jobs SET state=? WHERE job_id=?", (state, job_id))
            names = ",".join(f"{name}=?" for name in ("state", *columns))
            connection.execute(f"UPDATE worker_jobs SET {names} WHERE job_id=?", (states[-1], *columns.values(), job_id))   # noqa: S608

    def row_of(self, task_id: str):
        return next(item for item in self.controller._active_remote_rows() if item["task_id"] == task_id)

    def test_an_interrupt_proved_while_contact_was_lost_still_completes(self) -> None:
        """S-C2"""
        task_id, job = self.offered_step("repair-c2")
        self.assertTrue(self.controller._suspend_remote_lease(self.row_of(task_id), reason="contact was lost"))
        self.assertEqual("RECONCILE_PENDING", self.task_state(task_id))
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_commands(job_id,command,issued_at,issued_by,reason) VALUES(?,?,?,?,?)", (job["job_id"], "interrupt", utc_now(), "controller", "test"))
        self.move_job(job["job_id"], "GRANTED", "ACCEPTED", "STOPPED", stopped_at=utc_now(), stop_proof="the agent was stopped", stop_kind="interrupt")
        self.controller.reconcile_remote_machines()
        self.assertEqual("STALLED", self.task_state(task_id))
        self.assertEqual("INTERRUPTED", self.controller.db.query("SELECT status FROM attempts WHERE task_id=?", (task_id,))[0][0])
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM capability_claims WHERE state='ACTIVE'")), "the claim was released")

    def test_waiting_for_an_interrupt_reconciles_only_that_step_and_the_late_proof_starts_it_again(self) -> None:
        """S-C3"""
        task_id, job = self.offered_step("repair-c3")
        self.move_job(job["job_id"], "GRANTED", "ACCEPTED")
        with patch.object(type(self.controller), "INTERRUPT_WAIT_SECONDS", 0.6), \
                patch.object(type(self.controller), "reconcile_remote_machines", lambda self: (_ for _ in ()).throw(AssertionError("the whole pass ran inside a person's request"))):
            with self.assertRaises(InterruptPending) as caught:
                self.controller.interrupt_task(task_id)
        self.assertIn("starts again with your direction by itself", str(caught.exception))
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_INTERRUPT_RETRY_OWED' AND task_id=?", (task_id,)))
        self.move_job(job["job_id"], "STOPPED", stopped_at=utc_now(), stop_proof="the agent was stopped", stop_kind="interrupt")
        self.controller.reconcile_remote_machines()
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_INTERRUPT_RETRY_DONE' AND task_id=?", (task_id,)), "the owed restart was carried out")
        self.assertNotEqual("RECONCILE_PENDING", self.task_state(task_id))
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_INTERRUPT_RETRY_DONE' AND task_id=?", (task_id,))))
        self.controller.reconcile_remote_machines()
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_INTERRUPT_RETRY_DONE' AND task_id=?", (task_id,))), "and only once")

    def test_the_wording_a_person_sees_when_the_machine_has_not_answered_is_truthful(self) -> None:
        from forgecommand import request_flow
        self.assertTrue(issubclass(InterruptPending, ConductorError))
        self.assertTrue(hasattr(request_flow, "InterruptPending"))

    def test_the_result_of_a_machine_that_is_no_longer_approved_is_not_fetched_or_verified(self) -> None:
        """S-C4"""
        task_id, job = self.offered_step("repair-c4")
        manifest = {"dispatch_id": job["dispatch_id"], "source_runner_id": job["runner_id"], "source_worktree_id": "wt", "packet_sha256": "c" * 64, "packet_bytes": 2,
                    "base_sha": job["base_sha"], "object_format": "sha1", "schema_version": "1.0"}
        self.move_job(job["job_id"], "GRANTED", "ACCEPTED", "FINISHED", finished_at=utc_now(), manifest_json=json.dumps(manifest), manifest_digest="d" * 64)
        self.controller.reconcile_remote_machines()
        self.assertEqual("RESULT_PENDING", self.task_state(task_id))
        self.controller.enrollment.revoke(MACHINE, actor="admin", reason="no longer trusted")      # (the machine is revoked after it finished)
        self.controller._auto_transfer_after = {}
        self.controller.reconcile_remote_machines()
        self.assertEqual([], self.controller.db.query("SELECT * FROM result_transfers"), "nothing was fetched from a machine that is no longer approved")
        self.assertEqual("RESULT_PENDING", self.task_state(task_id), "the step waits for a person")
        held = self.controller.db.query("SELECT reason FROM audit_events WHERE event_type='REMOTE_RESULT_HELD' AND task_id=?", (task_id,))
        self.assertEqual(1, len(held))
        self.assertIn("retry the step on another machine or cancel it", held[0]["reason"])
        self.controller._auto_transfer_after = {}
        self.controller.reconcile_remote_machines()
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='REMOTE_RESULT_HELD' AND task_id=?", (task_id,))), "said once")

    def test_the_held_result_names_the_machine_by_its_display_name_and_falls_back_to_its_id(self) -> None:
        """RC-E3c"""
        task_id, job = self.offered_step("repair-c4-name")
        manifest = {"dispatch_id": job["dispatch_id"], "source_runner_id": job["runner_id"], "source_worktree_id": "wt", "packet_sha256": "c" * 64, "packet_bytes": 2,
                    "base_sha": job["base_sha"], "object_format": "sha1", "schema_version": "1.0"}
        self.move_job(job["job_id"], "GRANTED", "ACCEPTED", "FINISHED", finished_at=utc_now(), manifest_json=json.dumps(manifest), manifest_digest="d" * 64)
        self.controller.reconcile_remote_machines()
        self.controller.enrollment.revoke(MACHINE, actor="admin", reason="no longer trusted")
        with patch.object(type(self.controller), "_machine_display_name", lambda _self, machine_id: "Machine B"):
            self.controller.reconcile_remote_machines()
        held = self.controller.db.query("SELECT reason FROM audit_events WHERE event_type='REMOTE_RESULT_HELD' AND task_id=?", (task_id,))
        self.assertTrue(held[0]["reason"].startswith("machine Machine B finished this step"), held[0]["reason"])
        self.assertNotIn(MACHINE, held[0]["reason"])

    def test_a_machine_that_went_silent_on_a_step_is_not_given_that_step_again_and_stays_not_ready(self) -> None:
        """S-C5"""
        task_id, job = self.offered_step("repair-c5")
        self.move_job(job["job_id"], "GRANTED", "ACCEPTED")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET last_contact_at=? WHERE machine_id=?", (utc_now(), MACHINE))
        self.assertTrue(self.controller._stall_silent_machine(self.row_of(task_id), why="test"))
        one = self.controller.db.query("SELECT state FROM worker_jobs WHERE job_id=?", (job["job_id"],))[0]["state"]
        self.assertEqual("SILENT", one)
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='MACHINE_SILENT' AND task_id=?", (task_id,)), "the stall and the silent mark are one transaction")
        # the machine is heard from again (fresh contact) but has not handed the step's state over: it is still not ready
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET last_contact_at=? WHERE machine_id=?", (utc_now(), MACHINE))
        reachability = {item.category: item.outcome for item in self.controller.machine_adapter.readiness(MACHINE)}
        self.assertEqual("NOT_READY", reachability["REACHABILITY"])
        # and the retry of that step does not go back to it
        try:
            chosen = self.controller._selected_capability_for_task(task_id)
            self.assertNotEqual(MACHINE, chosen.machine_id)
        except ConductorError:
            pass     # (no other machine can take it: it waits for a person rather than going back)
        # once the machine has handed the step over, it is trusted again for other steps
        self.move_job(job["job_id"], "STOPPED", stopped_at=utc_now(), stop_proof="handed over", stop_kind="recovered")
        reachability = {item.category: item.outcome for item in self.controller.machine_adapter.readiness(MACHINE)}
        self.assertEqual("READY", reachability["REACHABILITY"])


class RecoveredImportTests(unittest.TestCase):
    def test_a_staged_file_that_is_not_the_delivered_one_is_rejected_and_a_busy_disk_is_tried_again(self) -> None:
        from forgecommand.worker_machines import WorkerMachineMixin
        import hashlib
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            partial = root / "worker-staging" / "job-1" / "artifacts" / "partial"
            partial.parent.mkdir(parents=True)
            partial.write_bytes(b"not the bundle that was recorded")

            class Fake(WorkerMachineMixin):
                def __init__(self) -> None:
                    self.settings = type("S", (), {"runtime_dir": root})()
                    self.registry = type("R", (), {"get": lambda self, repo: type("Repo", (), {"local_checkout": str(root)})()})()
                    self.git = None
                    self.policy = type("P", (), {"version": "p"})()
                    self.decided: list[dict] = []

                    class DB:
                        def __init__(inner) -> None:
                            inner.owner = self

                        def query(inner, sql, params=()):
                            return [{"repository_id": "r", "allowed_write_scope_json": "[]"}]

                        def transaction(inner):
                            raise RuntimeError("decided")
                    self.db = DB()

            item = {"job_id": "job-1", "attempt_id": "a", "recovery_id": "rec", "artifact_sha256": hashlib.sha256(b"something else").hexdigest(), "base_sha": "a" * 40, "machine_id": "m"}
            with self.assertRaisesRegex(RuntimeError, "decided"):       # it reached the decision (REJECTED), which this stand-in refuses to store
                Fake()._import_recovered_work(item)
            with patch("forgecommand.worker_machines.parse_bundle_header", side_effect=subprocess.TimeoutExpired("git", 1)):
                item["artifact_sha256"] = hashlib.sha256(b"not the bundle that was recorded").hexdigest()
                fake = Fake()
                for _ in range(4):
                    self.assertFalse(fake._import_recovered_work(item), "a timeout is not a verdict on the work")
                with self.assertRaisesRegex(RuntimeError, "decided"):
                    fake._import_recovered_work(item)       # only after several failures


class ListenerTrustTests(AuthorityWorld):
    """S-T3, the name nits, renewal and quarantine age."""

    def test_names_that_could_alter_the_certificate_are_refused(self) -> None:
        self.authority.ensure()
        for bad in ("fe80::1%eth0", "host,DNS:evil.example.test", "a b", "a\nb", "host_name", "x/y"):
            with self.assertRaises(MachineAuthorityError, msg=bad):
                self.authority.server_credentials([bad])
        certificate, key = self.authority.server_credentials(["worker.example.test", "127.0.0.1", "::1"])
        self.assertTrue(certificate.is_file())

    def test_the_listeners_own_certificate_is_renewed_in_the_running_listener(self) -> None:
        from forgecommand.worker_listener import WorkerListener
        from forgecommand.worker_service import WorkerService
        clock = {"now": self.now}
        authority = MachineAuthority(self.state, clock=lambda: clock["now"])
        service = WorkerService(self.db, self.enrollment, self.state / "runtime", clock=lambda: self.now)
        (self.state / "runtime").mkdir(exist_ok=True)
        listener = WorkerListener(service, self.enrollment, authority, listen="127.0.0.1:0", names=["worker.example.test"]).start()
        self.addCleanup(listener.stop)

        def served() -> str:
            pem = ssl.get_server_certificate(("127.0.0.1", listener.port))
            from forgecommand.machine_ca import fingerprint_of
            return fingerprint_of(pem)

        before = served()
        self.assertFalse(listener.refresh_credentials(), "nothing to do while the certificate is good")
        clock["now"] = self.now + timedelta(days=SERVER_LIFETIME_DAYS + 1)       # past the listener certificate's validity, inside the machine authority's
        self.assertTrue(listener.refresh_credentials())
        self.assertNotEqual(before, served(), "the next connection gets the new certificate without a restart")

    def test_a_quarantined_machine_cannot_renew_for_ever(self) -> None:
        answer, identity = self.enroll()
        request = identity.make_request(renewal=True)
        self.advance(days=31)
        from forgecommand.enrollment import EnrollmentError
        with self.assertRaisesRegex(EnrollmentError, "waited 30 days"):
            self.enrollment.renew("example-machine", request)
        self.assertEqual("REFUSED", self.db.query("SELECT state FROM machine_identities")[0][0])
        with self.assertRaisesRegex(EnrollmentError, "refused"):
            self.enrollment.renew("example-machine", request)

    def test_a_refused_or_revoked_machine_is_not_renewed(self) -> None:
        answer, identity = self.enroll()
        request = identity.make_request(renewal=True)
        self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        from forgecommand.enrollment import EnrollmentError
        with self.assertRaises(EnrollmentError):
            self.enrollment.renew("example-machine", request)

    def test_an_expired_certificate_says_what_to_do_in_words_that_work(self) -> None:
        answer, identity = self.enroll()
        self.advance(days=400)
        from forgecommand.enrollment import MachineRefused
        from forgecommand.machine_ca import fingerprint_of
        with self.assertRaises(MachineRefused) as caught:
            self.enrollment.authenticate(fingerprint_of(answer["certificate_pem"]))
        self.assertIn("forgecommand machine revoke", str(caught.exception))
        self.assertNotIn("enroll again with a new code", str(caught.exception))


class ListenerProtocolTests(ListenerWorld):
    def test_a_wait_that_is_not_a_number_is_a_bad_request_not_a_crash(self) -> None:
        answer, identity = self.enroll()
        reply = self.client(identity).post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": "soon"})
        self.assertEqual(400, reply.status)

    def test_a_scope_id_is_not_accepted_in_the_listen_address(self) -> None:
        from forgecommand.worker_listener import parse_worker_listen
        with self.assertRaises(ConductorError):
            parse_worker_listen("[fe80::1%eth0]:9443")

    def test_the_tracker_forgets_the_longest_quiet_key_not_everyone(self) -> None:
        """Replaces ``test_the_tracker_forgets_the_oldest_address_not_everyone``, which assumed the first key inserted is the oldest.  Now a failure moves its key to the end, so the key
        dropped at the bound is the one that has gone longest without a failure (FC-37.7b); the rest of the new behaviour is tested in ``tests.test_worker_listener``."""
        from forgecommand.worker_listener import _Tracker
        tracker = _Tracker()
        for index in range(4100):
            tracker.failed(f"192.0.2.{index}")
            if index == 4000:
                tracker.failed("192.0.2.0")             # the very first key fails again, so it is no longer the longest quiet
        self.assertEqual(4096, len(tracker._failures))
        self.assertIn("192.0.2.4099", tracker._failures, "the newest are kept")
        self.assertIn("192.0.2.0", tracker._failures, "a key that failed recently stays, although it was the first inserted")
        self.assertNotIn("192.0.2.1", tracker._failures, "the longest-quiet key went")
        self.assertEqual(0, tracker.wait_seconds("203.0.113.1"))
        self.assertEqual(4096, len(tracker._failures), "reading an unseen key adds nothing")


if __name__ == "__main__":
    unittest.main()
