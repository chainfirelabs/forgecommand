"""F-078: a finished worker supervisor is not running, even before Python collects it.

The controller proves that a worker's supervisor has stopped before it verifies the result.  A child process that has exited stays a zombie
until its parent collects it, and Python collects finished children only through their own handle or when it next starts a child.  The pane
runtime used to start a helper program on every pass, which hid this; with it off every finished worker looked alive and no result could be
verified.
"""
from __future__ import annotations

import os
import subprocess
import warnings
import time
import unittest
from pathlib import Path

from forgecommand.acp_runtime_controller import AcpRuntimeMixin
from forgecommand.runtime.acp import _proc_stat_fields, process_absent, process_identity, process_matches


def zombie() -> int:
    """A child that has exited and is not collected: its Popen handle is dropped while it is still running, exactly as the controller drops a
    supervisor's handle after a successful launch, and it exits afterwards."""
    process = subprocess.Popen(["/bin/sleep", "0.3"], stdin=subprocess.DEVNULL, start_new_session=True)
    pid = process.pid
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", ResourceWarning)   # dropping a running child's handle is the point of this fixture
        del process
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        fields = _proc_stat_fields(pid)
        if fields and fields[0] == "Z":
            return pid
        time.sleep(0.02)
    raise AssertionError("the child did not become a zombie")


class LivenessTests(unittest.TestCase):
    def test_a_zombie_has_exited_it_has_no_identity_and_counts_as_absent(self) -> None:
        pid = zombie()
        self.assertTrue(Path(f"/proc/{pid}").exists())   # the kernel still lists it ...
        self.assertIsNone(process_identity(pid))          # ... but it runs nothing
        self.assertTrue(process_absent(pid))
        self.assertFalse(process_matches(pid, "any", "any"))

    def test_a_running_process_keeps_its_identity_and_is_not_absent(self) -> None:
        process = subprocess.Popen(["/bin/sleep", "5"], stdin=subprocess.DEVNULL)
        try:
            identity = process_identity(process.pid)
            self.assertIsNotNone(identity)
            self.assertFalse(process_absent(process.pid))
            self.assertTrue(process_matches(process.pid, identity.boot_id, identity.start_ticks))
        finally:
            process.kill()
            process.wait()

    def test_the_start_time_is_read_after_the_command_name(self) -> None:
        own = Path(f"/proc/{os.getpid()}/stat").read_text()
        expected = own[own.rfind(")") + 1:].split()[19]
        self.assertEqual(expected, process_identity(os.getpid()).start_ticks)

    def test_a_missing_or_invalid_pid_is_handled(self) -> None:
        self.assertIsNone(process_identity(0))
        self.assertFalse(process_absent(0))
        self.assertTrue(process_absent(2 ** 22 + 12345) or process_identity(2 ** 22 + 12345) is not None)


class ReapTests(unittest.TestCase):
    def test_the_controller_collects_the_supervisors_it_started_once_they_exit(self) -> None:
        owner = AcpRuntimeMixin.__new__(AcpRuntimeMixin)
        finished = subprocess.Popen(["/bin/true"], stdin=subprocess.DEVNULL)
        running = subprocess.Popen(["/bin/sleep", "5"], stdin=subprocess.DEVNULL)
        try:
            owner._keep_launched_supervisor(finished)
            owner._keep_launched_supervisor(running)
            finished_pid = finished.pid
            deadline = time.monotonic() + 5
            while Path(f"/proc/{finished_pid}").exists() and (_proc_stat_fields(finished_pid) or ["?"])[0] != "Z" and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(1, owner.reap_launched_supervisors())
            self.assertFalse(Path(f"/proc/{finished_pid}").exists())   # collected: gone from the kernel's table
            self.assertEqual([running], owner.__dict__["_acp_launched_supervisors"])
        finally:
            running.kill()
            running.wait()


if __name__ == "__main__":
    unittest.main()
