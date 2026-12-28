"""FC-QUAL-FAST QF-4b: run the wizard's several ``forgecommand qualification run`` processes at the same time.

The wizard has already asked every question and collected every yes.  What is left is waiting, so the runs overlap: at most ``limit`` at once, and never two
runs that read the same machine's swap, out-of-memory and restart counters (they queue behind each other).  Each child runs in its own process group with no
standard input (``qualification run`` never asks anything), its output is shown line by line as ``[name] line`` under one lock, and on Ctrl-C or any error nothing new
starts, each running group is sent SIGTERM (``qualification run`` treats it as a cancel and cleans up), and after a bounded wait SIGKILL, so no child outlives the wizard.
"""
from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .setup_wizard import WizardError, clean

LINE_LIMIT = 2000
STOP_GRACE_SECONDS = 20.0
_POLL_SECONDS = 0.5


@dataclass(frozen=True)
class RunJob:
    name: str               # the server's name (shown cleaned in the prefix)
    args: Sequence[str]     # the `forgecommand` arguments (never `--yes`; the runner checks)
    group: str              # runs with the same group never overlap ("" is the controller's own machine)


class Spawner:
    """What the engine needs from a runner: start one child in its own process group, output merged on one pipe, no standard input."""

    def spawn(self, args: Sequence[str]) -> subprocess.Popen[bytes]:      # pragma: no cover - the interface
        raise NotImplementedError


def _terminate(children: dict[str, subprocess.Popen[bytes]], grace: float, sleep: Callable[[float], None] = time.sleep) -> None:
    """SIGTERM every still-running group, wait a bounded time, then SIGKILL what is left and reap it."""
    def signal_all(sig: int) -> None:
        for child in children.values():
            if child.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(child.pid, sig)
    signal_all(signal.SIGTERM)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline and any(child.poll() is None for child in children.values()):
        sleep(0.05)
    signal_all(signal.SIGKILL)
    for child in children.values():
        with contextlib.suppress(Exception):
            child.wait(timeout=5)


def run_together(runner: Spawner, jobs: Sequence[RunJob], limit: int, write: Callable[[str], None], *, grace: float = STOP_GRACE_SECONDS) -> dict[str, int]:
    """Run ``jobs`` (at most ``limit`` at once, one per group at a time) and return each job's exit code.  Raises ``WizardError`` once, after every job has ended, naming
    each failed server; on an interrupt or an error it stops everything first and re-raises."""
    limit = max(1, limit)
    lock = threading.Lock()
    cond = threading.Condition()
    children: dict[str, subprocess.Popen[bytes]] = {}
    codes: dict[str, int] = {}
    waiting = list(jobs)
    running_groups: dict[str, str] = {}     # job name -> group

    def say(name: str, text: str) -> None:
        with lock:
            write(f"[{clean(name)}] {text}")

    def watch(job: RunJob, child: subprocess.Popen[bytes]) -> None:
        try:
            assert child.stdout is not None
            while True:
                raw = child.stdout.readline(LINE_LIMIT)
                if not raw:
                    break
                text = clean(raw.decode("utf-8", "replace").rstrip("\r\n"))
                if text.strip():
                    say(job.name, text)
        except Exception:     # noqa: BLE001 - an unreadable pipe ends the output, never the run's accounting
            pass
        finally:
            with contextlib.suppress(Exception):
                child.stdout.close()      # type: ignore[union-attr]
            code = child.wait()
            with cond:
                codes[job.name] = code
                running_groups.pop(job.name, None)
                cond.notify_all()

    previous = None
    if threading.current_thread() is threading.main_thread():
        def interrupted(*_: object) -> None:
            raise KeyboardInterrupt
        previous = signal.signal(signal.SIGTERM, interrupted)
    watchers: list[threading.Thread] = []
    try:
        while True:
            with cond:
                while len(running_groups) < limit:
                    job = next((item for item in waiting if item.group not in running_groups.values()), None)
                    if job is None:
                        break
                    waiting.remove(job)
                    running_groups[job.name] = job.group
                    child = runner.spawn(job.args)
                    children[job.name] = child
                    thread = threading.Thread(target=watch, args=(job, child), name=f"qualification-{job.name}", daemon=True)
                    watchers.append(thread)
                    thread.start()
                if not waiting and not running_groups:
                    break
                cond.wait(timeout=_POLL_SECONDS)
    except BaseException:
        # The children run in their own sessions, so a second Ctrl-C or SIGTERM must not cut the stop short and orphan them (they would keep the qualification lock).
        masked: dict[int, object] = {}
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                masked[sig] = signal.signal(sig, signal.SIG_IGN)
        try:
            _terminate(children, grace)
            for thread in watchers:
                thread.join(timeout=grace)
        finally:
            for sig, handler in masked.items():
                signal.signal(sig, handler)     # type: ignore[arg-type]
        raise
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
    for thread in watchers:
        thread.join(timeout=grace)
    failed = [(job.name, codes.get(job.name, -1)) for job in jobs if codes.get(job.name, -1) != 0]
    if failed:
        raise WizardError("These qualifications did not pass: " + "; ".join(f"{clean(name)!r} (the command exited with {code})" for name, code in failed)
                          + ". The servers that passed keep their results and are skipped when you retry. Read each command's own lines above, fix what they name, then choose retry.")
    return codes
