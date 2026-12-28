"""P6-02 part 4: an intent waits a bounded time for the execution lock and then says plainly that the controller is busy.

(a) and (b) use a real IntentService on a throwaway root and a lock held by another thread; (c) runs the real serve loop on a scratch loopback port with a real
background required check (a real ``sleep`` through the sandbox-free argv seam) and proves Pause, Cancel and the loopback dashboard stay responsive while it runs.
Nothing here reaches a live controller or any fixed port.
"""
from __future__ import annotations

import os
import socket
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock
from unittest.mock import patch

from forgecommand import intents as intents_module
from forgecommand import service, verification
from forgecommand.check_runs import CheckRunService
from forgecommand.intents import BusyNote, IntentBusy, IntentService, LOOPBACK_RECORD, local_principal
from tests import fast_fixtures
from tests.intent_world import IntentWorld
import tests.test_controller as controller_tests


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class BusyAnswerTests(IntentWorld):
    """The lock is held by another thread: the intent waits its bound, then answers busy, with nothing recorded."""

    def setUp(self) -> None:
        super().setUp()
        self.lock = threading.RLock()
        self.note = BusyNote()
        self.service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock,
                                     execution_lock=self.lock, busy_note_provider=self.note.get)
        wait = patch.object(intents_module, "EXECUTION_WAIT_SECONDS", 0.2)
        wait.start()
        self.addCleanup(wait.stop)

    def hold(self) -> tuple[threading.Event, threading.Thread]:
        held, release = threading.Event(), threading.Event()

        def holder() -> None:
            with self.lock:
                held.set()
                release.wait(10)
        thread = threading.Thread(target=holder, daemon=True)
        thread.start()
        self.assertTrue(held.wait(5))
        self.addCleanup(release.set)
        self.addCleanup(thread.join, 5)
        return release, thread

    def test_a_busy_controller_answers_plainly_with_a_retry_time_and_records_nothing(self) -> None:
        release, _ = self.hold()
        before = (len(self.intent_rows()), len(self.db.query("SELECT 1 FROM audit_events")))
        with self.note.doing("verifying task T1"):
            started = time.monotonic()
            with self.assertRaises(IntentBusy) as caught:
                self.service.submit(self.local, self.envelope("controller.pause", "controller"))
        self.assertLess(time.monotonic() - started, 3.0, "the wait is bounded")
        busy = caught.exception
        self.assertEqual((503, "controller_busy", 5), (busy.status, busy.code, busy.retry_after))
        self.assertEqual("The controller is busy with verifying task T1; nothing was done. Try again in a moment.", str(busy))
        self.assertNotIn("queue", str(busy).lower())
        self.assertEqual(before, (len(self.intent_rows()), len(self.db.query("SELECT 1 FROM audit_events"))), "no intent row and no audit row")
        self.assertFalse(self.flag("paused"), "nothing was done")
        release.set()

    def test_without_a_note_the_words_are_other_work(self) -> None:
        self.hold()
        with self.assertRaises(IntentBusy) as caught:
            self.service.submit(self.local, self.envelope("controller.pause", "controller"))
        self.assertIn("busy with other work; nothing was done", str(caught.exception))

    def test_a_request_whose_outward_prepare_already_ran_waits_for_the_lock_and_completes(self) -> None:
        import dataclasses
        sent: list[str] = []
        spec = self.service.specs["controller.pause"]
        self.service.specs["controller.pause"] = dataclasses.replace(spec, prepare=lambda principal, target, params: sent.append(target))
        self.addCleanup(self.service.specs.__setitem__, "controller.pause", spec)
        release, _ = self.hold()
        threading.Timer(0.8, release.set).start()          # well past EXECUTION_WAIT_SECONDS (0.2)
        with patch.object(intents_module, "NETWORK_PREPARE_INTENTS", intents_module.NETWORK_PREPARE_INTENTS | {"controller.pause"}):
            result = self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="sent-key"))
        self.assertEqual(["controller"], sent, "the outward act happened")
        self.assertEqual("SUCCEEDED", result["outcome"], "so the request was not refused as busy")
        self.assertTrue(self.flag("paused"))

    def test_a_request_with_no_outward_prepare_is_still_refused_busy(self) -> None:
        release, _ = self.hold()
        with self.assertRaises(IntentBusy):
            self.service.submit(self.local, self.envelope("controller.pause", "controller", idempotency_key="plain-key"))
        release.set()

    def test_the_same_request_works_once_the_lock_is_free(self) -> None:
        release, thread = self.hold()
        envelope = self.envelope("controller.pause", "controller", idempotency_key="busy-key")
        with self.assertRaises(IntentBusy):
            self.service.submit(self.local, envelope)
        release.set()
        thread.join(5)
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, envelope)["outcome"])
        self.assertTrue(self.flag("paused"))

    def test_the_busy_answer_carries_retry_after_on_the_wire(self) -> None:
        from forgecommand.service import make_handler
        busy = IntentBusy("The controller is busy with other work; nothing was done. Try again in a moment.")
        sent: list[tuple[str, str]] = []

        class Probe:
            headers: dict = {}
            _head_only = True

            def send_response(self, status: int) -> None: sent.append(("status", str(status)))
            def send_header(self, name: str, value: str) -> None: sent.append((name, value))
            def end_headers(self) -> None: pass
            def _security_headers(self) -> dict: return {}
        handler = make_handler(str(self.db.path), safe_settings={}, host="127.0.0.1", port=1, settings_provider=None, intents=self.service, emergency_admin=False)
        handler._intent_error(Probe(), busy)      # the real transport path, on a stand-in request
        self.assertIn(("Retry-After", "5"), sent)
        self.assertIn(("status", "503"), sent)

    def test_the_holding_thread_is_never_refused(self) -> None:
        with self.lock:      # (reentrant: the maintenance tick calls an intent's execution again while it holds the lock)
            outcome = self.service.submit(self.local, self.envelope("controller.pause", "controller"))
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        with self.lock, self.service._execution():
            with self.service._execution():
                pass

    def test_a_reserved_request_is_finished_when_the_lock_is_busy(self) -> None:
        """A request that reserved its row before the lock (network-prepared intents) is not left PENDING, so a resend is not told it is already running."""
        release, _ = self.hold()
        releases: list[str] = []
        with self.assertRaises(IntentBusy):
            with self.service._execution(on_busy=lambda busy: releases.append(str(busy))):
                self.fail("the lock was held elsewhere")
        self.assertEqual(1, len(releases))
        release.set()


class ResponsiveDuringCheckTests(unittest.TestCase):
    """A required check runs 30 s in the background; Pause, Cancel and the dashboard answer at once, and the Pause and the Cancel take effect."""

    def setUp(self) -> None:
        self.base = controller_tests.ControllerTests("test_configuration_sync_is_idempotent_but_persists_real_changes")
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.controller = self.base.controller
        self.db = self.controller.db
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        health.start()
        self.addCleanup(health.stop)
        self.receipt = self.base._changed_candidate("busy-task", required_checks=["sleep 30"])
        self.attempt = self.receipt["attempt_id"]
        self.state_dir = Path(self.controller.settings.database).parent

    def state(self) -> str:
        return self.db.query("SELECT state FROM tasks WHERE task_id='busy-task'")[0]["state"]

    def test_pause_cancel_and_the_dashboard_answer_within_two_seconds_during_a_long_check(self) -> None:
        marker = Path(self.base.temp.name) / "check.pid"
        self.controller._check_runs = CheckRunService(lambda: self.controller)      # real daemon threads
        argv = lambda command, worktree: ["/bin/sh", "-c", f"echo $$ > {marker}; exec sleep 30"]   # noqa: E731
        sweeps: list[float] = []
        made: list[IntentService] = []
        handlers: dict[int, object] = {}

        def capture(*args: object, **kwargs: object) -> IntentService:
            made.append(IntentService(*args, **kwargs))     # type: ignore[arg-type]
            return made[-1]

        def cycle(controller: object) -> None:       # the real phase wrapper and the real sweep that collects check jobs; the other phases need no part in this
            service._maintenance_phase(controller, "advance_verifications", lambda: (sweeps.append(time.monotonic()), controller.advance_verifications())[1])  # type: ignore[attr-defined]

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        def target() -> None:
            with mock.patch("forgecommand.service.IntentService", side_effect=capture), mock.patch("forgecommand.service.run_maintenance_cycle", side_effect=cycle), \
                    mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
                service.serve(self.controller, "127.0.0.1", port, maintenance_interval_seconds=0.05)

        with patch.object(verification, "check_argv_factory", argv), patch.object(verification, "_job_backend", return_value=None):
            self.assertEqual("CHECKING", self.controller.verify_attempt(self.attempt, checks="job")["outcome"])
            thread = threading.Thread(target=target, name="test-serve", daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline and not (marker.exists() and (self.state_dir / LOOPBACK_RECORD).exists() and len(sweeps) >= 3 and made):
                    time.sleep(0.05)
                self.assertTrue(marker.exists(), "the 30 s check is running")
                self.assertGreaterEqual(len(sweeps), 3, "the maintenance tick keeps running while the check runs")
                pid = int(marker.read_text().strip())
                intents = made[0]
                local = local_principal(self.state_dir)

                started = time.monotonic()
                self.assertEqual("SUCCEEDED", intents.submit(local, intents.new_envelope("controller.pause", "controller"))["outcome"])
                self.assertLess(time.monotonic() - started, 2.0, "Pause answered at once")

                started = time.monotonic()
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as response:
                    self.assertEqual(200, response.status)
                self.assertLess(time.monotonic() - started, 2.0, "the loopback dashboard answered at once")

                started = time.monotonic()
                outcome = intents.submit(local, intents.new_envelope("task.cancel", "busy-task", {"reason": "test: cancel while checking"}))
                self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
                self.assertLess(time.monotonic() - started, 2.0, "Cancel answered at once")
            finally:
                handlers[15](15, None)
                thread.join(15)
        self.assertFalse(thread.is_alive())
        paused = self.db.query("SELECT value FROM controller_metadata WHERE key='paused'")
        self.assertTrue(paused and paused[0][0] == "true", "the Pause is in effect")
        self.assertEqual("CANCELED", self.state())
        with self.assertRaises(ProcessLookupError):
            for _ in range(40):
                os.kill(pid, 0)
                time.sleep(0.05)
            os.kill(pid, 0)
        history = " ".join(str(dict(row)) for row in self.db.query("SELECT * FROM audit_events"))
        self.assertNotIn("CODE_VALID", history, "the cancelled task never reached CODE_VALID")


if __name__ == "__main__":
    unittest.main()
