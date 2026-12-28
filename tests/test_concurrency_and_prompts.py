"""F-042 / F-043: one qualification run per endpoint at a time, and prompts that never read input typed before the question appeared.

Deterministic and source-only: the model server is the loopback fake of test_qualification_run, telemetry and the worker are fakes, the
"other run" is a real child process holding the real kernel lock, and the terminal is either a mock or a throwaway pseudo-terminal.
"""
from __future__ import annotations

import io
import json
import os
import pty
import signal
import stat
import subprocess
import sys
import textwrap
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import attention, model_change, qualification_run as run
from forgecommand.config import Settings
from tests.test_qualification_run import ENDPOINT, RunWorld, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

HOLDER = textwrap.dedent(
    """
    import sys, time
    from pathlib import Path
    from forgecommand import qualification_run as run
    from forgecommand.config import Settings
    settings = Settings.from_root(Path(sys.argv[1]))
    with run.endpoint_run_lock(settings, sys.argv[2]):
        print("held", flush=True)
        time.sleep(60)
    """
)


class OtherRun:
    """A separate process that holds the endpoint lock the way a running ``qualification run`` does."""

    def __init__(self, root: Path, endpoint: str) -> None:
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
        self.process = subprocess.Popen([sys.executable, "-c", HOLDER, str(root), endpoint], stdout=subprocess.PIPE, text=True, env=env)
        assert self.process.stdout is not None
        if self.process.stdout.readline().strip() != "held":
            self.stop()
            raise AssertionError("the holder process did not take the lock")

    def stop(self, sig: int = signal.SIGKILL) -> None:
        if self.process.poll() is None:
            self.process.send_signal(sig)
        self.process.wait(timeout=10)
        if self.process.stdout:
            self.process.stdout.close()


class ConcurrencyTests(RunWorld):
    def setUp(self) -> None:
        super().setUp()
        self.import_fleet()

    def lock_file(self) -> Path:
        return run.run_directory_root(Settings.from_root(self.root)) / f"{ENDPOINT}.lock"

    def holder(self) -> OtherRun:
        other = OtherRun(self.root, ENDPOINT)
        self.addCleanup(other.stop)
        return other

    def test_second_run_is_refused_plainly_naming_the_other_run_and_runs_no_case(self) -> None:
        other = self.holder()
        worker_calls: list[object] = []
        with self.assertRaises(run.QualificationRefusal) as caught:
            self.run_quick(worker_seam=lambda *args: worker_calls.append(args))
        refusal = caught.exception
        self.assertEqual("QUALIFICATION_ALREADY_RUNNING", refusal.code)
        text = str(refusal)
        self.assertIn(f"process {other.process.pid}", text)
        self.assertIn("started 20", text)  # the start time the holder wrote
        self.assertIn(f"kill {other.process.pid}", text)
        self.assertIn("wait for it", text)
        self.assertIn("records nothing until it finishes", text)
        self.assertEqual([], worker_calls)
        runs = [item for item in run.run_directory_root(Settings.from_root(self.root)).iterdir() if item.is_dir()]
        self.assertEqual([], runs, "no run directory, case, record or plan may exist for a refused run")
        self.assertEqual(1, self.telemetry.reads, "only the read-only baseline was taken; no case ran and no closing reading exists")

    def test_lock_file_is_private_and_names_the_holder(self) -> None:
        other = self.holder()
        path = self.lock_file()
        self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(path.parent.stat().st_mode))
        info = json.loads(path.read_text())
        self.assertEqual(other.process.pid, info["pid"])
        self.assertEqual(ENDPOINT, info["endpoint_id"])

    def test_a_stale_lock_from_a_dead_process_does_not_block(self) -> None:
        other = self.holder()
        other.stop(signal.SIGKILL)  # killed, so it never cleaned up its file
        self.assertTrue(self.lock_file().exists())
        self.assertIn(str(other.process.pid), self.lock_file().read_text())
        status, summary = self.run_quick()
        self.assertEqual(0, status, summary)
        self.assertEqual("PASS", summary["result"])

    def test_a_leftover_file_naming_a_dead_pid_does_not_block(self) -> None:
        path = self.lock_file()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(json.dumps({"pid": 2 ** 22 + 12345, "started_at": "2026-01-01T00:00:00Z", "endpoint_id": ENDPOINT}))
        status, summary = self.run_quick()
        self.assertEqual(0, status, summary)

    def test_the_lock_is_released_after_a_run_and_after_a_failure(self) -> None:
        self.assertEqual(0, self.run_quick()[0])
        self.assertEqual(0, self.run_quick()[0], "a finished run must leave the endpoint free")
        settings = Settings.from_root(self.root)
        with self.assertRaises(RuntimeError):
            with run.endpoint_run_lock(settings, ENDPOINT):
                raise RuntimeError("boom")
        with run.endpoint_run_lock(settings, ENDPOINT):
            pass  # not blocked by the failed holder

    def test_lock_is_released_when_the_process_is_signaled(self) -> None:
        other = self.holder()
        other.stop(signal.SIGTERM)
        with run.endpoint_run_lock(Settings.from_root(self.root), ENDPOINT):
            pass

    def test_a_second_holder_in_the_same_process_and_another_thread_is_refused(self) -> None:
        settings = Settings.from_root(self.root)
        seen: list[str] = []
        with run.endpoint_run_lock(settings, ENDPOINT):
            with run.endpoint_run_lock(settings, ENDPOINT):  # same thread nests (the CLI holds it across execute and the question)
                pass

            def other_thread() -> None:
                try:
                    with run.endpoint_run_lock(settings, ENDPOINT):
                        seen.append("acquired")
                except run.QualificationRefusal as exc:
                    seen.append(exc.code)

            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join(5)
        self.assertEqual(["QUALIFICATION_ALREADY_RUNNING"], seen)

    def test_another_endpoint_is_not_blocked(self) -> None:
        settings = Settings.from_root(self.root)
        with run.endpoint_run_lock(settings, "some-other-endpoint"):
            with run.endpoint_run_lock(settings, ENDPOINT):
                pass

    def test_the_activation_question_is_not_offered_while_another_run_owns_the_endpoint(self) -> None:
        summary, request = {"result": "PASS"}, self.request()
        self.holder()
        asked: list[str] = []
        result = run.offer_activation(request, summary, self.seams(), ask=lambda q: asked.append(q) or "y", say=lambda line: None)
        self.assertEqual("NOT_OFFERED", result["status"])
        self.assertIn("already active", result["reason"])
        self.assertEqual([], asked)

    def test_the_cli_holds_the_lock_and_refuses_with_the_code(self) -> None:
        self.holder()
        out, err = io.StringIO(), io.StringIO()
        from forgecommand import cli
        argv = ["--root", str(self.root), "qualification", "run", "--endpoint", ENDPOINT, "--fleet-id", "fleet-quick", "--actor", "operator-one",
                "--reason", "again", "--service-unit", "model-server.service"]
        with patch.object(sys, "stderr", err), patch.object(sys, "stdout", out):
            status = cli.main(argv)
        self.assertEqual(cli.EXIT_REFUSED, status)
        self.assertIn("QUALIFICATION_ALREADY_RUNNING", out.getvalue() + err.getvalue())

    def test_model_change_and_rollback_requalification_go_through_the_locked_execute(self) -> None:
        import inspect
        source = inspect.getsource(model_change)
        self.assertEqual(2, source.count("qrun.execute("), "model change and model rollback must both requalify through execute, which holds the lock")
        self.assertNotIn("run_worker_case", source)
        self.holder()
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.execute(self.request(), self.seams())
        self.assertEqual("QUALIFICATION_ALREADY_RUNNING", caught.exception.code)


class FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return 77


class PromptTests(unittest.TestCase):
    def test_on_a_terminal_pending_input_is_flushed_before_the_question_is_written(self) -> None:
        import termios
        events: list[str] = []

        class Err(io.StringIO):
            def write(self, text: str) -> int:
                events.append("write:" + text.strip())
                return len(text)

        def fake_read(fd: int, size: int) -> bytes:
            events.append(f"read:{fd}")
            return b"y\n"

        with patch.object(sys, "stdin", FakeTty()), patch.object(sys, "stderr", Err()), \
                patch.object(termios, "tcflush", lambda fd, queue: events.append(f"flush:{fd}:{queue == termios.TCIFLUSH}")), patch.object(os, "read", fake_read):
            answer = run._default_ask("Activate? [y/N]")
        self.assertEqual("y\n", answer)
        self.assertEqual(["flush:77:True", "write:Activate? [y/N]", "read:77"], events)

    def test_when_the_flush_fails_the_answer_is_empty_so_it_means_no(self) -> None:
        import termios
        err = io.StringIO()
        with patch.object(sys, "stdin", FakeTty("y\n")), patch.object(sys, "stderr", err), patch.object(termios, "tcflush", side_effect=termios.error(5, "bad")):
            self.assertEqual("", run._default_ask("Activate? [y/N]"))
        self.assertNotIn("Activate? [y/N]", err.getvalue())
        self.assertIn("could not be discarded", err.getvalue())

    def test_without_a_terminal_behavior_is_unchanged_and_nothing_is_flushed(self) -> None:
        import termios
        err = io.StringIO()
        with patch.object(sys, "stdin", io.StringIO("yes\nsecond\n")), patch.object(sys, "stderr", err), patch.object(termios, "tcflush") as flush:
            self.assertEqual("yes\n", run._default_ask("Go? [y/N]"))
            self.assertEqual("second\n", run._default_ask("Again?"))
            self.assertEqual("", run._default_ask("EOF?"))
        flush.assert_not_called()
        self.assertEqual("Go? [y/N] Again? EOF? ", err.getvalue())

    def test_the_product_prompt_seams_use_the_shared_terminal_ask(self) -> None:
        self.assertIs(run._default_ask, model_change.default_seams().ask)
        self.assertIs(run._default_ask, attention.default_seams().ask)

    def test_a_real_terminal_discards_what_was_pasted_before_the_question(self) -> None:
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        stdin = os.fdopen(slave, "r", closefd=True)
        self.addCleanup(stdin.close)
        os.write(master, b"forgecommand fleet activate --confirm abc\ny\n")  # pasted before the question appears

        class Err(io.StringIO):
            def write(self, text: str) -> int:
                if "Activate?" in text:  # the person types their real answer only once the question is on screen
                    os.write(master, b"n\n")
                return super().write(text)

        with patch.object(sys, "stdin", stdin), patch.object(sys, "stderr", Err()):
            self.assertEqual("n\n", run._default_ask("Activate? [y/N]"))
            self.assertFalse(run._yes("n\n"))

    def test_no_other_raw_input_calls_remain_in_the_product(self) -> None:
        source_root = Path(run.__file__).parent
        # terminal_input.py is the one guarded seam: terminal_ask discards typed-ahead keys, then calls input().
        offenders = [str(path.relative_to(source_root)) for path in source_root.rglob("*.py") if path.name != "terminal_input.py" and any("input(" in line and "def " not in line and "_input(" not in line and "digest_input" not in line
                                                                                                       and not line.lstrip().startswith("#") for line in path.read_text().splitlines())]
        self.assertEqual([], offenders)


if __name__ == "__main__":
    unittest.main()
