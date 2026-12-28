"""Stage 18c repair (S-S1..S-S5 and the session nits): the upload bound is shared by every session, the long-request cap holds from the request's head, a dropped session stops offering work, a
request is dropped by exactly one thread, a stop signal cannot deadlock the worker, and two machine records cannot share one worker folder."""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.errors import ConductorError
from forgecommand.ssh_machines import SshMachineError
from forgecommand.worker import main as worker_main
from forgecommand.worker.stdio import DATA, REQUEST
from forgecommand.worker_protocol import MAX_LONG_PER_MACHINE_BASE
from forgecommand.worker_routes import ArtifactReceiver
from tests.ssh_e2e import MACHINE, SshWorld, setUpModule  # noqa: F401
from tests.test_worker_stdio import SessionWorld


class Harness(SessionWorld):
    """A session over pipes in this process, with the answers it gives recorded."""

    def recorded(self) -> list[tuple[int, int]]:
        replies: list[tuple[int, int]] = []
        original = self.connection._reply

        def record(stream, status, value, headers=None):
            replies.append((stream, status))
            return original(stream, status, value, headers)
        self.connection._reply = record
        return replies

    def head(self, stream: int, length: int, **headers) -> None:
        self.worker_channel.send_json(REQUEST, stream, {"method": "PUT", "path": "/worker/v1/jobs/job-up/artifacts/bundle", "headers": {"x-content-sha256": "0" * 64, **headers}, "body_bytes": length})


class LongCapTests(Harness):
    def setUp(self) -> None:
        super().setUp()
        self.fabricated_job("job-up", "MACHINE_TEST", "ACCEPTED")

    def cap(self) -> int:
        return MAX_LONG_PER_MACHINE_BASE + 2 * max(1, int(self.controller.enrollment.session_machine(MACHINE).get("concurrency") or 1))

    def wait_until(self, condition, seconds: float = 10.0) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and not condition():
            time.sleep(0.05)
        self.assertTrue(condition())

    def test_the_cap_on_long_requests_holds_from_the_head_so_a_flood_of_uploads_is_never_opened(self) -> None:
        cap = self.cap()
        replies = self.recorded()
        for number in range(cap):
            self.head(101 + 2 * number, 1_000_000)
        self.wait_until(lambda: self.connection._long == cap and len(self.connection._pending) == cap)   # (the slot is taken before the upload is registered)
        self.assertEqual(cap, len(self.connection._pending), "each upload is open and waiting for its body")
        self.head(901, 1_000_000)                  # one more than the machine may hold
        self.wait_until(lambda: (901, 503) in replies)
        self.assertEqual(cap, self.connection._long)
        self.assertNotIn(901, self.connection._pending, "no file was opened for it")

    def test_an_upload_that_is_dropped_gives_back_its_place_and_its_upload_slot(self) -> None:
        replies = self.recorded()
        self.head(101, 1_000_000)
        self.wait_until(lambda: self.connection._long == 1)
        with self.connection._lock:
            self.connection._pending[101]["deadline"] = time.monotonic() - 1
        self.wait_until(lambda: (101, 408) in replies, seconds=15)
        self.assertEqual(0, self.connection._long)
        self.assertEqual([(101, 408)], [item for item in replies if item[0] == 101], "answered once, by the thread that dropped it")
        self.worker_channel.send(DATA, 101, b"late bytes")           # (a body for a request that was dropped is ignored)
        time.sleep(0.5)
        self.assertEqual([(101, 408)], [item for item in replies if item[0] == 101])

    def test_a_digest_header_that_is_not_text_is_a_bad_request_not_a_fault(self) -> None:
        replies = self.recorded()
        self.head(103, 10, **{"x-content-sha256": 5})
        self.wait_until(lambda: any(stream == 103 for stream, _ in replies))
        self.assertEqual([(103, 400)], [item for item in replies if item[0] == 103])
        self.assertEqual(0, self.connection._long, "and its place is given back")


class SharedUploadBoundTests(SshWorld):
    def test_every_session_takes_its_upload_places_from_one_bound(self) -> None:
        self.add_machine()
        manager = self.start_sessions()
        self.wait_connected()
        connection = manager.threads[MACHINE].connection
        self.assertIs(manager.uploads, connection.routes.uploads)
        self.assertEqual(8, manager.uploads._initial_value)


class DroppedSessionTests(Harness):
    def test_a_wait_for_work_in_flight_stops_offering_as_soon_as_the_session_ends(self) -> None:
        calls: list[float] = []
        original = self.service.offer

        def counted(machine, body):
            calls.append(time.monotonic())
            return original(machine, body)
        outcome: list[object] = []
        with patch.object(self.service, "offer", counted):
            def wait_for_work() -> None:
                try:
                    outcome.append(self.client.post_json("/worker/v1/jobs/next", {"free_slots": 1, "wait_seconds": 25}, timeout=40))
                except ConductorError:
                    outcome.append("ended")                   # (the session is over: the worker's request is told so)
            thread = threading.Thread(target=wait_for_work, daemon=True)
            thread.start()
            time.sleep(1.5)
            self.assertGreaterEqual(len(calls), 2, "it is polling")
            self.connection.end("the connection dropped")
            time.sleep(1.5)
            seen = len(calls)
            time.sleep(2.0)
            self.assertEqual(seen, len(calls), "no further offers once the session is over")


class AbortAtomicityTests(unittest.TestCase):
    def test_an_upload_aborted_by_two_threads_gives_back_its_place_exactly_once(self) -> None:
        for _ in range(200):
            with tempfile.TemporaryDirectory() as directory:
                released: list[int] = []
                receiver = ArtifactReceiver(None, {}, "job-x", "bundle", Path(directory), 10, "0" * 64, lambda: (time.sleep(0.0005), released.append(1)))
                barrier = threading.Barrier(2)

                def abort() -> None:
                    barrier.wait()
                    receiver.abort()
                threads = [threading.Thread(target=abort) for _ in range(2)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                self.assertEqual([1], released)


class StopSignalTests(unittest.TestCase):
    def test_the_handler_only_asks_and_a_thread_of_its_own_does_the_ending(self) -> None:
        handlers = {}
        stuck = threading.Event()
        ended_on: list[str] = []
        release = threading.Event()

        def end(reason: str) -> None:
            ended_on.append(threading.current_thread().name)
            stuck.set()
            release.wait(10)                          # (an ending that needs a lock somebody else holds)
        with patch("signal.signal", lambda number, handler: handlers.setdefault(number, handler)):
            worker_main.install_stop_signals(end)
        import signal
        self.assertEqual({signal.SIGTERM, signal.SIGINT, signal.SIGHUP}, set(handlers))
        started = time.monotonic()
        handlers[signal.SIGTERM](signal.SIGTERM, None)
        self.assertLess(time.monotonic() - started, 1.0, "the handler returned at once, whatever the ending needs")
        self.assertTrue(stuck.wait(5), "the ending was run")
        self.assertEqual(["worker-stop"], ended_on)
        release.set()

    def test_a_forked_child_that_inherits_the_stop_handler_never_tells_the_worker_to_stop(self) -> None:
        """An endpoint probe is a forked child its parent ends with SIGTERM: the handler it inherited (and the pipe it writes to) must not wake the worker's stop thread."""
        import signal
        asked: list[str] = []
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        handler = worker_main.this_process_only(lambda: (asked.append("here"), os.write(write_fd, b"x")))
        pid = os.fork()
        if pid == 0:                         # (the child: the inherited handler runs, as it would when the parent terminates a probe)
            try:
                signal.signal(signal.SIGTERM, handler)
                handler(signal.SIGTERM, None)
            finally:
                os._exit(97)                 # (only reached when the handler did not end the child)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status), "the child ended as the signal would have ended it")
        self.assertEqual(signal.SIGTERM, os.WTERMSIG(status))
        os.set_blocking(read_fd, False)
        with self.assertRaises(BlockingIOError):
            os.read(read_fd, 1)              # (nothing was written to the parent's pipe)
        handler(signal.SIGTERM, None)        # (in the process that installed it, the handler still asks for the ending)
        self.assertEqual(["here"], asked)


class OneWorkerFolderOneMachineTests(Harness):
    def test_the_controllers_hello_names_the_machine(self) -> None:
        self.assertEqual(MACHINE, self.client.hello["machine_id"])

    def test_a_worker_folder_remembers_the_machine_it_serves_and_refuses_another(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            worker_main.pin_machine(root, "example-machine")
            worker_main.pin_machine(root, "example-machine")
            self.assertEqual("example-machine\n", (root / "machine").read_text())
            self.assertEqual(0o600, (root / "machine").stat().st_mode & 0o777)
            with self.assertRaises(ConductorError) as caught:
                worker_main.pin_machine(root, "example-two")
            self.assertIn("already serves the machine example-machine", str(caught.exception))
            worker_main.pin_machine(root, None)             # (a controller that names no machine pins nothing)
            self.assertEqual("example-machine\n", (root / "machine").read_text())


class DuplicateMachineTests(SshWorld):
    def test_a_second_record_for_the_same_account_and_address_is_refused_until_the_first_is_revoked(self) -> None:
        self.add_machine()
        with self.assertRaises(SshMachineError) as caught:
            self.add_machine("example-two")
        self.assertIn(f"The SSH machine {MACHINE} already reaches", str(caught.exception))
        self.assertIn("forgecommand machine revoke", str(caught.exception))
        self.controller.revoke_machine(MACHINE, actor="admin", reason="replaced")
        self.add_machine("example-two")

    def test_a_change_that_would_make_two_records_reach_one_account_is_refused(self) -> None:
        self.add_machine()
        self.add_machine("example-two", port=self.sshd.port + 1)
        with self.assertRaises(SshMachineError):
            self.controller.ssh_change("example-two", host=None, port=self.sshd.port, user=None, key_name=None, host_key=None, host_key_fingerprint=None, actor="admin", reason="same place")


class SmallRepairsTests(SshWorld):
    def test_a_from_pattern_that_lets_every_address_in_is_not_printed_as_a_restriction(self) -> None:
        from forgecommand.ssh_machines import authorized_key_line
        for pattern in ("*", "10.0.0.5,*", "!10.0.0.9", "!10.0.0.9,!10.0.0.8"):
            with self.assertRaises(SshMachineError, msg=pattern):
                authorized_key_line("ssh-ed25519 AAAA", worker_root="/srv/example-worker", controller=pattern)
        self.assertIn('from="10.0.0.5,!10.0.0.9"', authorized_key_line("ssh-ed25519 AAAA", worker_root="/srv/example-worker", controller="10.0.0.5,!10.0.0.9")["line"])
        self.assertIn("<CONTROLLER-ADDRESS>", authorized_key_line("ssh-ed25519 AAAA", worker_root="/srv/example-worker", controller=None)["line"])

    def test_a_test_job_belongs_to_the_version_of_the_session_it_was_offered_over_even_when_a_newer_version_was_made_in_the_same_second(self) -> None:
        from datetime import datetime
        from forgecommand.ssh_sessions import SshSessionManager
        self.add_machine()
        job_id = self.fabricated_job("job-test-one", "MACHINE_TEST", "ACCEPTED")
        offered = datetime.fromisoformat(self.controller.db.query("SELECT offered_at FROM worker_jobs WHERE job_id=?", (job_id,))[0][0])
        # The session is opened in the very second of the offer by construction (the manager's clock is the offer's own stamp), so no stored row has to be changed afterwards.
        manager = SshSessionManager(self.controller.db, self.controller.enrollment, self.service, self.controller.ssh_machines, self.controller.ssh_connector(), clock=lambda: offered)
        manager.record_start(MACHINE, 1, "s-test0001", "0.1.0")
        self.controller.ssh_change(MACHINE, host=None, port=self.sshd.port + 1, user=None, key_name=None, host_key=None, host_key_fingerprint=None, actor="admin", reason="moved")      # (a newer version is made, in the same second or later)
        self.assertEqual(1, self.controller._ssh_test_version(job_id))


if __name__ == "__main__":
    unittest.main()
