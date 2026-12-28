"""PX-R8 part B2 (ECO-D-146 S3): the acceptance test THROUGH a real installed user unit.

The worker's real unit text (``user_unit.unit_text``) is installed, under a throwaway name, into this account's REAL systemd user manager (in its runtime unit folder,
``$XDG_RUNTIME_DIR/systemd/user``, so nothing outlives a reboot; a test-only drop-in adds ``MemoryMax=4G``, never the unit text).  The controller is the real one of the
Stage 18a end-to-end world (``tests/worker_e2e.py``: real enrollment, the real ``WorkerService`` behind the real mutual-TLS ``WorkerListener`` on 127.0.0.1 port 0, the real
maintenance cycle), in this process.  The worker is the unit's own process (``forgecommand-worker --root <scratch> run`` through a wrapper that only sets PYTHONPATH), so
everything the worker does (its per-job cgroups, the real supervisor and sandbox, the stand-in agent ``tests/fake_agent.py`` that sleeps on a HANG task) happens in the unit.

Asserted: (a) ``verify_delegation`` finds nothing wrong with the real unit (Delegate=yes, KillMode=mixed, its cgroup under ``user@<uid>.service/[app.slice/]``, where
``job_group.unit_parents`` looks); (b) after ``systemctl --user restart`` the running job's agent process is gone, its end is recorded in the worker's ledger
(``RECORDED_END_STATES``) and the controller took the stop notice (``stopped: true``); (c) the restarted worker needs no reset: its first report has no ``space_guard`` field
(nothing held, not DEGRADED, the bound qualified) and it takes a job again; (d) the same unit text WITHOUT ``Delegate=yes`` (a second throwaway unit, running a probe that
builds the real ``WorkerRunner``) is UNQUALIFIED: ``space_guard.signal_bound()`` says ``no_job_cgroup`` and ``verify_delegation`` names the problem.
Units, drop-ins, scratch folders and processes are removed in cleanups, also on failure.  Skipped, with the reason, without a usable user manager, cgroup v2 or delegation.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest
import uuid
from pathlib import Path
from typing import Any

from forgecommand.worker import job_group
from forgecommand.worker.runner import RECORDED_END_STATES
from forgecommand.worker.user_unit import UnitTarget, unit_text, verify_delegation
from tests.worker_e2e import MACHINE, E2EWorld, setUpModule  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT.parent / "test-guard"      # (forgecommand-temp/test-guard: refuses 127.0.0.1:8000, the live controller's 8765 and any non-loopback address)
RESULTS = ROOT.parent / "results"
RUNTIME = Path(f"/run/user/{os.getuid()}")      # (the real one: tests/__init__.py points XDG_RUNTIME_DIR at a private folder for this process)
UNIT_FOLDER = RUNTIME / "systemd" / "user"
MANAGER_ENV = {**os.environ, "XDG_RUNTIME_DIR": str(RUNTIME)}
TEST_DROP_IN = "[Service]\nMemoryMax=4G\nMemorySwapMax=0\n"      # (test copy only: 4 GiB is the bound's own minimum, so the allocation still qualifies)

PROBE = r'''
import json, sys, time
from pathlib import Path
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.runner import WorkerRunner
root = Path(sys.argv[sys.argv.index("--root") + 1])
runner = WorkerRunner(WorkerConfig(root=root, controller="127.0.0.1:9", concurrency=1), stop_guard_enabled=True)      # (PX-R9 B4: the guard is off by default; this probe is about its qualification)
out = {"mechanism": runner.job_groups.mechanism, "reason": runner.job_groups.reason, "signal_bound": runner.space_guard.signal_bound()}
try:
    out["words"] = (runner.space_guard.report() or {}).get("words")
except Exception as exc:
    out["words"] = f"no report: {type(exc).__name__}"
(root / "probe.json").write_text(json.dumps(out))
time.sleep(600)
'''


def _systemctl(*argv: str, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["systemctl", "--user", *argv], capture_output=True, text=True, timeout=timeout, check=False, env=MANAGER_ENV)


def _manager_run(argv: list[str], capture: bool) -> tuple[int, str]:
    """user_unit's runner, talking to the real user manager."""
    done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False, timeout=60, env=MANAGER_ENV)
    return done.returncode, done.stdout or ""


TARGET = UnitTarget(run=_manager_run)


def skip_reason() -> str | None:
    if os.getuid() == 0:
        return "runs as root: a user manager test needs an ordinary account"
    if shutil.which("systemctl") is None or shutil.which("systemd-run") is None:
        return "no systemctl here"
    for tool in ("openssl", "git"):
        if shutil.which(tool) is None:
            return f"{tool} is needed by the end-to-end world"
    if not os.path.exists("/usr/bin/bwrap"):
        return "bubblewrap is needed by the worker's sandbox"
    if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        return "no cgroup v2 (unified) hierarchy"
    try:
        state = _systemctl("is-system-running", timeout=15).stdout.strip()
        version = subprocess.run(["systemctl", "--version"], capture_output=True, text=True, timeout=15, check=False).stdout.split()
    except (OSError, subprocess.SubprocessError) as exc:
        return f"the user manager cannot be asked ({type(exc).__name__})"
    if state not in ("running", "degraded"):
        return f"no usable systemd user manager (is-system-running: {state or 'no answer'})"
    if len(version) < 2 or not version[1].isdigit() or int(version[1]) < 240:
        return "the user manager is older than systemd 240 (no delegation to user units)"
    manager = Path(f"/sys/fs/cgroup/user.slice/user-{os.getuid()}.slice/user@{os.getuid()}.service")
    if not os.access(manager, os.W_OK) or not (manager / "cgroup.subtree_control").exists():
        return f"the user manager's cgroup {manager} is not delegated to this account"
    return None


SKIP = skip_reason()


def _start_ticks(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _agents(group: Path) -> dict[int, str | None]:
    """The stand-in agent's processes among the job group's members (pid -> start ticks, so a reused pid is not mistaken for it)."""
    found = {}
    for pid in job_group.members_of(group):
        try:
            command = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace")
        except OSError:
            continue
        if "fake-agent" in command:
            found[pid] = _start_ticks(pid)
    return found


@unittest.skipIf(SKIP is not None, SKIP or "")
class RealUserUnitAcceptanceTests(E2EWorld):
    lease_seconds = 120

    def setUp(self) -> None:
        super().setUp()
        self.tag = uuid.uuid4().hex[:10]
        self.scratch = Path(self.temp.name)
        self.units: list[str] = []
        self.made_folder = False
        self.addCleanup(self.remove_units)      # (runs before the scratch folder goes: cleanups are last in, first out)
        self.reports: list[dict[str, Any]] = []
        self.stops: list[tuple[str, dict[str, Any]]] = []
        report, stopped = self.service.report, self.service.stopped

        def recorded_report(machine: Any, body: Any) -> Any:
            self.reports.append(dict(body))
            return report(machine, body)

        def recorded_stopped(machine: Any, job_id: str, body: Any) -> Any:
            answer = stopped(machine, job_id, body)
            self.stops.append((job_id, dict(answer)))
            return answer
        self.service.report, self.service.stopped = recorded_report, recorded_stopped      # (the listener looks the handlers up on the service at each request)

    # ---- the units
    def wrapper(self, name: str, module: str | None = None, script: str | None = None) -> Path:
        """An executable that runs the worker (or the probe) with this tree and the test guard on PYTHONPATH; the unit's ExecStart is exactly ``<it> --root <root> run``."""
        paths = [str(GUARD)] if GUARD.is_dir() else []
        paths.append(str(ROOT / "src"))
        folder = self.scratch / "bin"
        folder.mkdir(exist_ok=True)
        path = folder / name
        if script is not None:
            (folder / f"{name}.py").write_text(script)
            target = f'{sys.executable} -P {folder / (name + ".py")} "$@"'
        else:
            target = f'{sys.executable} -m {module} "$@"'
        path.write_text(f"#!/bin/sh\nexport PYTHONPATH={':'.join(paths)}\nexec {target}\n")
        path.chmod(0o755)
        return path

    def install(self, text: str) -> str:
        name = f"forgecommand-worker-px11s3-{self.tag}-{len(self.units)}.service"
        if not UNIT_FOLDER.exists():
            UNIT_FOLDER.mkdir(parents=True)
            self.made_folder = True      # (made here, so removed here once it is empty again)
        self.units.append(name)
        (UNIT_FOLDER / name).write_text(text)
        drop = UNIT_FOLDER / f"{name}.d"
        drop.mkdir(exist_ok=True)
        (drop / "test-only.conf").write_text(TEST_DROP_IN + f"StandardOutput=append:{self.scratch}/{name}.log\nStandardError=inherit\n")
        self.assertEqual(0, _systemctl("daemon-reload").returncode)
        return name

    def start(self, name: str) -> None:
        done = _systemctl("start", name)
        self.assertEqual(0, done.returncode, done.stderr)
        self.wait(lambda: _systemctl("is-active", name).stdout.strip() == "active", 30, f"{name} to be active")

    def remove_units(self) -> None:
        for name in self.units:
            _systemctl("stop", name, timeout=150)
            _systemctl("reset-failed", name)
            log = self.scratch / f"{name}.log"
            if log.exists():      # (kept for whoever reads the run; the scratch folder goes)
                RESULTS.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(log, RESULTS / f"px11-r8b2-{name}.log")
            (UNIT_FOLDER / name).unlink(missing_ok=True)
            shutil.rmtree(UNIT_FOLDER / f"{name}.d", ignore_errors=True)
        if self.made_folder and UNIT_FOLDER.exists() and not any(UNIT_FOLDER.iterdir()):
            UNIT_FOLDER.rmdir()
        if self.units:
            _systemctl("daemon-reload")
        self.units = []

    def control_group(self, name: str) -> Path:
        shown = _systemctl("show", name, "--property=ControlGroup", "--value").stdout.strip()
        self.assertTrue(shown, f"{name} reports no cgroup")
        return Path("/sys/fs/cgroup" + shown)

    @staticmethod
    def wait(condition: Any, seconds: float, what: str) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.3)
        raise AssertionError(f"timed out waiting for {what}")

    # ---- what the worker's own ledger says (read only: the unit's worker owns it)
    def ledger(self, sql: str, args: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        path = self.worker_config().ledger_path
        if not path.exists():
            return []
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            return list(connection.execute(sql, args))
        except sqlite3.OperationalError:
            return []
        finally:
            connection.close()

    def ledger_state(self, job_id: str) -> str | None:
        rows = self.ledger("SELECT state FROM jobs WHERE job_id=?", (job_id,))
        return None if not rows else str(rows[0]["state"])

    def run_state(self, task_id: str) -> str | None:
        attempt = self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))
        rows = self.ledger("SELECT state FROM runtime_runs WHERE attempt_id=?", (attempt[0][0],)) if attempt else []
        return None if not rows else str(rows[0]["state"])

    def controller_jobs(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self.controller.db.query("SELECT * FROM worker_jobs WHERE machine_id=? ORDER BY offered_at", (MACHINE,))]

    # ---- the test
    def test_s3_a_planned_restart_of_the_real_unit_stops_the_job_records_its_end_and_needs_no_reset(self) -> None:
        worker = self.wrapper("forgecommand-worker", module="forgecommand.worker.main")
        self.enroll_worker()
        self.approve()
        name = self.install(unit_text(MACHINE, worker, self.worker_root))
        self.start(name)

        # (a) the real unit, as its service manager reports it
        self.assertIsNone(verify_delegation(TARGET, name))
        group = self.control_group(name)
        self.assertIn(group, job_group.unit_parents(os.getuid()), "the unit's cgroup is where a restarted worker and the reset look")

        self.pump(lambda: self.machine_row()["state"] == "APPROVED", seconds=150, message="the machine's test job to pass through the unit's worker")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_capabilities SET cost_rank=1 WHERE machine_id=?", (MACHINE,))
        task_id = self.plan_step("s3-hang", "HANG until the planned restart")
        self.pump(lambda: self.job(task_id)["state"] == "ACCEPTED" and self.run_state(task_id) == "RUNNING", seconds=120, message="the agent to be running in the unit")
        job_id = str(self.job(task_id)["job_id"])
        # PX-R9 B5: the guard is off, so the job has no cgroup of its own; the agent is found among the unit's members
        agents: dict[int, str | None] = {}
        self.wait(lambda: bool(agents.update(_agents(group)) or agents), 30, "the stand-in agent process in the unit's cgroup")
        self.assertTrue(all(pid != os.getpid() for pid in agents))
        reports_before = len(self.reports)

        # the planned restart
        restarted = _systemctl("restart", name, timeout=150)
        self.assertEqual(0, restarted.returncode, restarted.stderr)
        self.wait(lambda: _systemctl("is-active", name).stdout.strip() == "active", 30, "the restarted unit")

        # (b) the agent is gone, the end recorded in the worker's ledger, the controller took the stop notice
        for pid, ticks in agents.items():
            self.assertNotEqual(ticks, _start_ticks(pid), f"the agent process {pid} outlived the restart")
        self.assertIn(self.ledger_state(job_id), RECORDED_END_STATES, "the planned stop recorded the job's end")
        answers = [answer for stopped_job, answer in self.stops if stopped_job == job_id]
        self.assertTrue(answers and all(answer.get("stopped") is True or answer.get("duplicate") is True for answer in answers), answers)
        row = next(item for item in self.controller_jobs() if item["job_id"] == job_id)
        self.assertEqual("interrupt", row["stop_kind"])
        self.assertIn("the worker service was stopped", row["stop_proof"] or "")

        # (c) the restarted worker needs no reset: nothing held or DEGRADED, the bound qualified, and it takes a job again
        self.assertIsNone(verify_delegation(TARGET, name))
        self.wait(lambda: len(self.reports) > reports_before, 60, "the restarted worker's first report")
        first = self.reports[reports_before]
        # PX-R9 B5: with the guard off the report says so (unqualified) and holds nothing: no degraded job, nothing released or kept
        guard = first.get("space_guard") or {}
        self.assertEqual([], guard.get("degraded_jobs", []), guard)
        self.assertEqual([], guard.get("released", []), guard)
        self.assertIs(False, (guard.get("signal_bound") or {}).get("qualified"), guard)
        self.assertFalse(job_group.unqualified(self.worker_root), "no unqualified marker in the worker's root")
        self.plan_step("s3-after", "change one bounded file after the restart")
        self.pump(lambda: any(item["job_id"] != job_id and item["state"] in ("ACCEPTED", "FINISHED", "STOPPED") and item.get("accepted_at")
                              for item in self.controller_jobs() if item["offered_at"] >= row["offered_at"]),
                  seconds=120, message="the restarted worker to take a job")

    def test_s3_the_same_unit_without_delegation_is_unqualified(self) -> None:
        probe = self.wrapper("forgecommand-worker-probe", script=PROBE)
        root = self.scratch / "probe-root"
        root.mkdir()
        text = unit_text(MACHINE, probe, root)
        self.assertIn("Delegate=yes\n", text)
        name = self.install(text.replace("Delegate=yes\n", ""))
        self.start(name)
        problem = verify_delegation(TARGET, name)
        self.assertIsNotNone(problem)
        self.assertIn("Delegate=no", problem or "")
        self.wait(lambda: (root / "probe.json").exists(), 60, "the probe's answer")
        found = json.loads((root / "probe.json").read_text())
        self.assertEqual("fallback", found["mechanism"], found)
        self.assertIn("not delegated", found["reason"])
        self.assertEqual({"qualified": False, "reason": "no_job_cgroup"}, {key: found["signal_bound"][key] for key in ("qualified", "reason")}, found)
        self.assertIn("has no cgroup of its own for jobs", found["words"] or "")
        self.assertTrue(job_group.unqualified(root), "the worker marked its root as running without per-job cgroups")


if __name__ == "__main__":
    unittest.main()
