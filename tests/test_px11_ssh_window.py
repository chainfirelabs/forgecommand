"""FC-PX-11 W2c-2 (e): the controller's SSH/stdio sender honours the per-download window the worker advertises in its hello (ECO-D-105's bound, the controller's half).

Real frames over real pipes through the real ``SessionConnection`` (``_send_input``), with the controller's own stand-in worker client; the worker's own enforcement is tested on its branch and in the joint 27f.
"""
from __future__ import annotations

import os
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.ssh_sessions import SessionConnection
from forgecommand.worker.stdio import ACK_EVERY_BYTES, UNADVERTISED_STEP_BYTES, UNADVERTISED_WINDOW_BYTES, WINDOW_BYTES
from tests.ssh_e2e import MACHINE, setUpModule  # noqa: F401  (the module-level scratch setup)
from tests.test_worker_stdio import SessionWorld


class SshDownloadWindowTests(SessionWorld):
    """(e) The controller's ``_send_input`` honours the per-download window the worker advertises in its hello and echoes it; without one (W2c-6) it sends under UNADVERTISED_WINDOW_BYTES (256 KiB), not the 4 MiB bulk window, and does not echo it."""

    OPENED_HELLO = {"protocol": "1.0", "role": "worker", "download_window_bytes": 131072}
    SIZE = 2 * 1024 * 1024

    def park(self, job: str) -> tuple[int, int]:
        """Start an input download with the worker client's public ``download`` and park its file write after the first chunk (the receiver is paused: nothing more is consumed or acknowledged);
        returns (the credit the controller's window has left once the sender has run into it, the credit it opened the stream with)."""
        self.approve_for_input()
        job = self.fabricated_job(job, "MACHINE_TEST", "GRANTED")
        data = os.urandom(self.SIZE)
        digest, size = self.staged_input(job, "bundle", data)
        opened: list[int] = []
        windows: list = []
        real = self.connection.channel.open_window

        def spy(stream: int, credit: int = WINDOW_BYTES):
            opened.append(credit)
            windows.append(real(stream, credit))
            return windows[-1]
        self.connection.channel.open_window = spy       # type: ignore[method-assign]
        release = threading.Event()
        real_fdopen = os.fdopen

        class Gated:
            def __init__(self, handle) -> None:
                self.handle, self.own = handle, 0

            def write(self, chunk: bytes) -> int:
                if self.own and not release.is_set():
                    release.wait(30)
                self.own += len(chunk)
                return self.handle.write(chunk)

            def __getattr__(self, name: str):
                return getattr(self.handle, name)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return self.handle.__exit__(*exc)

        def gated_fdopen(descriptor, mode="r", *args, **kwargs):
            handle = real_fdopen(descriptor, mode, *args, **kwargs)
            return Gated(handle) if "w" in mode else handle
        target = Path(self.temp.name) / f"parked-{job}"
        self.addCleanup(release.set)
        with patch("forgecommand.worker.stdio.os.fdopen", gated_fdopen):
            thread = threading.Thread(target=lambda: self.client.download(f"/worker/v1/jobs/{job}/inputs/bundle", target, expected_sha256=digest, expected_bytes=size, max_bytes=size + 1), daemon=True)
            thread.start()
            deadline, last, quiet = time.monotonic() + 30, -1, 0
            while quiet < 8 and time.monotonic() < deadline:
                time.sleep(0.05)
                credit = windows[-1].credit if windows else -1
                quiet = quiet + 1 if credit == last and windows else 0
                last = credit
            self.assertTrue(windows)
            left = windows[-1].credit
            release.set()
            thread.join(30)
        return left, opened[0]

    def staged_input(self, job_id: str, name: str, data: bytes) -> tuple[str, int]:
        from forgecommand.pull_adapter import job_directory, write_private
        digest, size = write_private(job_directory(self.controller.settings.runtime_dir, job_id) / "inputs" / name, data)
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes) VALUES(?,?,?,?)", (job_id, name, digest, size))
        return digest, size

    def test_the_controller_reads_the_advertised_window_and_echoes_it_in_its_hello(self) -> None:
        self.assertEqual(131072, self.connection.download_window)
        self.assertEqual(131072, self.client.hello.get("download_window_bytes"))

    def test_a_parked_receiver_leaves_at_most_the_advertised_window_ahead(self) -> None:
        credit_left, opened = self.park("job-win")
        self.assertEqual(131072, opened)
        ahead = opened - credit_left
        self.assertGreater(ahead, 0)
        self.assertLessEqual(ahead, 131072, "the sender stopped at the worker's window, not at the 4 MiB bulk window")
        self.assertGreaterEqual(opened - ahead, 0)

    def test_the_window_is_the_smaller_of_the_advertised_and_the_bulk_window_and_never_a_bad_value(self) -> None:
        unadvertised = UNADVERTISED_WINDOW_BYTES
        for advertised, expected in ((10 * WINDOW_BYTES, WINDOW_BYTES), (1000, 1000), (0, unadvertised), (-5, unadvertised), (True, unadvertised), ("131072", unadvertised), (1.5, unadvertised),
                                     (None, unadvertised)):
            opened = SimpleNamespace(channel=self.controller_channel, process=self.process, key_file=None, hello={"download_window_bytes": advertised})
            connection = SessionConnection(opened, MACHINE, self.controller.enrollment, self.service, stopping=self.stopping)
            self.assertEqual(expected, connection.download_window, advertised)
            self.assertEqual(expected != unadvertised, connection.download_window_advertised, advertised)
            self.assertEqual(min(60_000, expected) if expected != unadvertised else UNADVERTISED_STEP_BYTES, connection.download_step, advertised)

    def test_a_tiny_window_still_moves_the_input_in_frames_that_fit_it(self) -> None:
        self.connection.download_window = self.connection.download_step = 40000      # (below one 60000-byte frame, above the stand-in client's acknowledgement step)
        data = os.urandom(5000)
        self.approve_for_input()
        job = self.fabricated_job("job-tiny", "MACHINE_TEST", "GRANTED")
        digest, size = self.staged_input(job, "bundle", data)
        target = Path(self.temp.name) / "tiny"
        with patch("forgecommand.worker.stdio.ACK_EVERY_BYTES", 8192):      # (the stand-in client acknowledges every 256 KiB, more than this window; the real worker acks by its window)
            self.client.download(f"/worker/v1/jobs/{job}/inputs/bundle", target, expected_sha256=digest, expected_bytes=size, max_bytes=size + 1)
        self.assertEqual(data, target.read_bytes())


class SshNoAdvertisedWindowTests(SshDownloadWindowTests):
    OPENED_HELLO = {"protocol": "1.0", "role": "worker"}
    SIZE = 6 * 1024 * 1024      # (more than any window, so the sender is still waiting when the receiver is parked)

    def test_the_controller_reads_the_advertised_window_and_echoes_it_in_its_hello(self) -> None:
        """W2c-6: no advertisement, the bounded default window (not None, not the bulk window); not echoed, so the handshake of such a peer is unchanged."""
        self.assertEqual(UNADVERTISED_WINDOW_BYTES, self.connection.download_window)
        self.assertLess(UNADVERTISED_WINDOW_BYTES, WINDOW_BYTES)
        self.assertLessEqual(4 * UNADVERTISED_WINDOW_BYTES, 1 << 20, "four streams of one pair fit ECO-D-114's 1 MiB")
        self.assertNotIn("download_window_bytes", self.client.hello)

    def test_a_parked_receiver_leaves_at_most_the_advertised_window_ahead(self) -> None:
        credit_left, opened = self.park("job-nowin")
        self.assertEqual(UNADVERTISED_WINDOW_BYTES, opened, "W2c-6: the bounded default window, not the 4 MiB bulk window")
        ahead = opened - credit_left
        self.assertGreater(ahead, 0, "data still runs ahead of a parked receiver")
        self.assertLessEqual(ahead, UNADVERTISED_WINDOW_BYTES, "by at most the default window")

    def test_a_peer_that_acknowledges_every_256_kib_still_gets_a_large_input(self) -> None:
        """The default window is driven by a peer that predates the advertisement (it acknowledges only every ACK_EVERY_BYTES consumed): the window equals that step and the frames fill it
        exactly, so the acknowledgement always comes (a smaller window, e.g. the worker's own 196608, would stall every input above it)."""
        self.assertEqual(ACK_EVERY_BYTES, UNADVERTISED_WINDOW_BYTES)
        self.assertEqual(0, UNADVERTISED_WINDOW_BYTES % UNADVERTISED_STEP_BYTES)
        data = os.urandom(3 * UNADVERTISED_WINDOW_BYTES + 777)
        self.approve_for_input()
        job = self.fabricated_job("job-oldpeer", "MACHINE_TEST", "GRANTED")
        digest, size = self.staged_input(job, "bundle", data)
        target = Path(self.temp.name) / "oldpeer"
        self.client.download(f"/worker/v1/jobs/{job}/inputs/bundle", target, expected_sha256=digest, expected_bytes=size, max_bytes=size + 1)
        self.assertEqual(data, target.read_bytes())



if __name__ == "__main__":
    unittest.main()
