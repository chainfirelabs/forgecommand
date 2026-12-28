"""FC-QUAL-FAST QF-4b: the wizard runs several servers' qualification runs at the same time.

The engine (``setup_wizard_parallel.run_together``) is proven with real child processes that report what they see in a shared folder (events, not sleeps): two servers on
two machines overlap, two on one machine (or this machine) do not, the limit holds, a failure lets the others finish and is named once, and an interrupt stops every group.
The wizard tests then pin the collected-run flow with two remote servers and one local server, and the one activation question.
"""
from __future__ import annotations

import io
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_parallel as par
from forgecommand import setup_wizard_steps as steps_module
from tests import test_setup_wizard_more_servers_fleet as fleet

CHILD = r"""
import os, signal, sys, time
folder, name, target, wait, code, mode = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
if mode == "stubborn":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
mine = os.path.join(folder, "run-" + name)
open(mine, "w").close()
if mode in ("hang", "stubborn"):
    open(os.path.join(folder, "pid-" + name), "w").write(str(os.getpid()))
    print("ready " + name, flush=True)
    while True:
        time.sleep(0.05)
seen = 1
deadline = time.monotonic() + wait
while time.monotonic() < deadline:
    seen = max(seen, len([item for item in os.listdir(folder) if item.startswith("run-")]))
    if seen >= target:
        break
    time.sleep(0.01)
with open(os.path.join(folder, "seen-" + name), "w") as handle:
    handle.write(str(seen))
if seen >= target:           # stay until every overlapping run has also seen the overlap, so none leaves before the others looked
    open(os.path.join(folder, "ack-" + name), "w").close()
    while time.monotonic() < deadline + 30 and len([item for item in os.listdir(folder) if item.startswith("ack-")]) < target:
        time.sleep(0.01)
print("hello " + name, flush=True)
os.remove(mine)
sys.exit(code)
"""


class ScriptSpawner(par.Spawner):
    """Starts a child per job; the job's args are ``[name, target, wait, code, mode]``."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def spawn(self, args: Sequence[str]) -> subprocess.Popen[bytes]:
        name, target, wait, code, mode = args
        return subprocess.Popen([sys.executable, "-c", CHILD, str(self.folder), name, target, wait, code, mode], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, start_new_session=True)


def job(name: str, group: str, *, target: int = 1, wait: float = 0.0, code: int = 0, mode: str = "run") -> par.RunJob:
    return par.RunJob(name, [name, str(target), str(wait), str(code), mode], group)


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.folder = Path(self._temporary.name)
        self.lines: list[str] = []

    def run_jobs(self, jobs: Sequence[par.RunJob], limit: int) -> dict[str, int]:
        return par.run_together(ScriptSpawner(self.folder), jobs, limit, self.lines.append, grace=5.0)

    def seen(self, name: str) -> int:
        return int((self.folder / f"seen-{name}").read_text())

    def test_two_servers_on_two_machines_overlap(self) -> None:
        # each child waits (up to 30 s) until it sees the other's run; a run that did not overlap would see only itself and time out
        self.run_jobs([job("alpha", "machine-one", target=2, wait=30), job("beta", "machine-two", target=2, wait=30)], 2)
        self.assertEqual([2, 2], [self.seen("alpha"), self.seen("beta")])

    def test_two_servers_on_one_machine_or_this_machine_do_not_overlap(self) -> None:
        for group in ("", "machine-one"):
            with self.subTest(group=group):
                self.run_jobs([job("alpha", group, target=2, wait=0.6), job("beta", group, target=2, wait=0.6)], 2)
                self.assertEqual([1, 1], [self.seen("alpha"), self.seen("beta")])

    def test_case_lines_from_two_overlapping_runs_are_prefixed_and_interleaved(self) -> None:
        # each fake run prints its first case line, waits until the other has printed its own, then prints the second: so both first lines must come before either second line
        script = (
            "import os, sys, time\n"
            "folder, name = sys.argv[1], sys.argv[2]\n"
            "print('first case ' + name, file=sys.stderr, flush=True)\n"
            "open(os.path.join(folder, 'said-' + name), 'w').close()\n"
            "deadline = time.monotonic() + 30\n"
            "while len([i for i in os.listdir(folder) if i.startswith('said-')]) < 2 and time.monotonic() < deadline:\n"
            "    time.sleep(0.01)\n"
            "time.sleep(0.3)\n"
            "print('second case ' + name, file=sys.stderr, flush=True)\n")

        class Cases(par.Spawner):
            def spawn(inner, args: Sequence[str]) -> subprocess.Popen[bytes]:       # noqa: N805
                return subprocess.Popen([sys.executable, "-c", script, str(self.folder), args[0]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, start_new_session=True)

        par.run_together(Cases(), [par.RunJob("alpha", ["alpha"], "m1"), par.RunJob("beta", ["beta"], "m2")], 2, self.lines.append, grace=5.0)
        self.assertCountEqual(["[alpha] first case alpha", "[beta] first case beta", "[alpha] second case alpha", "[beta] second case beta"], self.lines)
        self.assertEqual({"first"}, {line.split()[1] for line in self.lines[:2]})
        self.assertEqual({"second"}, {line.split()[1] for line in self.lines[2:]})

    def test_with_a_limit_of_one_nothing_overlaps(self) -> None:
        self.run_jobs([job("alpha", "m1", target=2, wait=0.6), job("beta", "m2", target=2, wait=0.6), job("gamma", "m3", target=2, wait=0.6)], 1)
        self.assertEqual([1, 1, 1], [self.seen(name) for name in ("alpha", "beta", "gamma")])

    def test_the_limit_holds_with_three_runs(self) -> None:
        # every run waits for a third to appear; the limit of two means none ever does, and two of them do overlap
        self.run_jobs([job(name, f"m-{name}", target=3, wait=1.0) for name in ("alpha", "beta", "gamma")], 2)
        seen = [self.seen(name) for name in ("alpha", "beta", "gamma")]
        self.assertEqual(2, max(seen), seen)

    def test_output_is_prefixed_with_the_server_name(self) -> None:
        self.run_jobs([job("alpha", "m1"), job("beta", "m2")], 2)
        self.assertCountEqual(["[alpha] hello alpha", "[beta] hello beta"], self.lines)

    def test_one_failure_lets_the_other_finish_and_names_the_failed_server_with_its_exit_code(self) -> None:
        with self.assertRaises(sw.WizardError) as caught:
            self.run_jobs([job("alpha", "m1", code=3), job("beta", "m2")], 2)
        words = str(caught.exception)
        self.assertIn("'alpha' (the command exited with 3)", words)
        self.assertNotIn("'beta'", words)
        self.assertEqual(1, self.seen("beta"))              # beta ran to its end
        self.assertIn("[beta] hello beta", self.lines)

    def test_an_interrupt_stops_every_group_and_starts_nothing_new(self) -> None:
        ready: list[str] = []

        def write(line: str) -> None:
            ready.append(line)
            if len(ready) == 2:
                os.kill(os.getpid(), signal.SIGINT)         # Ctrl-C reaches the wizard's main thread

        jobs = [job("polite", "m1", mode="hang"), job("stubborn", "m2", mode="stubborn"), job("queued", "m1", mode="hang")]
        began = time.monotonic()
        with self.assertRaises(KeyboardInterrupt):
            par.run_together(ScriptSpawner(self.folder), jobs, 2, write, grace=1.0)
        self.assertLess(time.monotonic() - began, 30)
        pids = [int((self.folder / f"pid-{name}").read_text()) for name in ("polite", "stubborn")]
        for pid in pids:
            with self.assertRaises(ProcessLookupError):      # gone and reaped: no orphan, not even the one that ignored SIGTERM
                os.kill(pid, 0)
        self.assertFalse((self.folder / "pid-queued").exists())
        self.assertFalse((self.folder / "run-queued").exists())

    def test_a_second_interrupt_during_the_stop_does_not_orphan_the_children(self) -> None:
        ready: list[str] = []
        timers: list[threading.Timer] = []

        def write(line: str) -> None:
            ready.append(line)
            if len(ready) == 2:
                os.kill(os.getpid(), signal.SIGINT)         # the first Ctrl-C starts the stop path
                for sig in (signal.SIGINT, signal.SIGTERM):  # then a second SIGINT and a SIGTERM arrive while children ignoring SIGTERM are being waited for
                    timer = threading.Timer(0.3, os.kill, (os.getpid(), sig))
                    timers.append(timer)
                    timer.start()

        before = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
        children: list[subprocess.Popen[bytes]] = []

        class Recording(ScriptSpawner):
            def spawn(self, args: Sequence[str]) -> subprocess.Popen[bytes]:
                child = super().spawn(args)
                children.append(child)
                return child

        jobs = [job("one", "m1", mode="stubborn"), job("two", "m2", mode="stubborn")]
        try:
            with self.assertRaises(KeyboardInterrupt):
                par.run_together(Recording(self.folder), jobs, 2, write, grace=1.0)
        finally:
            for timer in timers:
                timer.join()
        self.assertEqual(2, len(children))
        self.assertTrue(all(child.poll() is not None for child in children))
        self.assertEqual(before, (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)))

    def test_the_wizard_survives_in_a_thread_free_state_after_a_run(self) -> None:
        before = threading.active_count()
        self.run_jobs([job("alpha", "m1"), job("beta", "m2")], 2)
        self.assertEqual(before, threading.active_count())


REMOTE_AND_LOCAL = (("alpha", "http://192.168.1.20:8000/v1", ["implementation"]), ("beta", "http://192.168.1.21:8000/v1", ["implementation"]),
                    ("gamma", "http://127.0.0.1:8125/v1", ["implementation"]))
DECLARED = (("beta", "implementation"), ("gamma", "implementation"))
BARRIER = r"""
import os, sys, time
folder, name = sys.argv[1], sys.argv[2]
open(os.path.join(folder, "start-" + name), "w").close()
if name in ("alpha", "beta"):
    other = "beta" if name == "alpha" else "alpha"
    deadline = time.monotonic() + 5
    while not os.path.exists(os.path.join(folder, "start-" + other)):
        if time.monotonic() > deadline:
            sys.exit(9)
        time.sleep(0.01)
print("done " + name, flush=True)
"""


class TogetherRunner(fleet.FakeRunner):
    """The fleet fake, whose spawned runs are real children: the two remote servers must see each other start before either finishes."""

    def __init__(self, world: fleet.World, folder: Path, *, home: str, setting: sw.CommandOutcome | None = None) -> None:
        super().__init__(world, home=home)
        self.folder = folder
        self.setting = setting
        self.failing: set[str] = set()

    def capture(self, args: Sequence[str], **kwargs) -> sw.CommandOutcome:       # type: ignore[no-untyped-def]
        if list(args)[:3] == ["setup", "setting", "list"]:
            if self.setting is None:
                return super().capture(args, **kwargs)
            self.argv.append(list(args))
            return self.setting
        return super().capture(args, **kwargs)

    def spawn(self, args: Sequence[str]) -> subprocess.Popen[bytes]:
        name = args[list(args).index("--endpoint") + 1]
        self.capture(args)
        if name in self.failing:
            self.world.qualified.pop(name, None)
            return subprocess.Popen([sys.executable, "-c", "print('refused'); raise SystemExit(1)"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        return subprocess.Popen([sys.executable, "-c", BARRIER, str(self.folder), name], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)


class WizardTogetherTests(fleet.MoreServersFleetCase):
    INPUTS = {**fleet.NAMES, "telemetry_machine@alpha": "machine-one", "telemetry_machine@beta": "machine-two",
              **{f"confirm_{kind}@{name}": True for name in ("alpha", "beta", "gamma") for kind in ("telemetry", "qualification")}}

    def runner(self, setting: sw.CommandOutcome | None = None) -> TogetherRunner:
        folder = self.root / "events"
        folder.mkdir()
        runner = TogetherRunner(fleet.World(REMOTE_AND_LOCAL), folder, home=self.home, setting=setting)
        runner.world.machines.update({"machine-one": "alpha", "machine-two": "beta"})
        runner.world.grants.update({"machine-one": "alpha", "machine-two": "beta"})
        self.import_fleet(runner, DECLARED)
        return runner

    def test_two_remote_servers_and_one_local_server_run_together_with_prefixed_lines(self) -> None:
        runner = self.runner()
        code, text = self.run_steps(runner, ("qualification",), {"qualification": self.INPUTS}, declared=DECLARED)
        runs = runner.of("qualification", "run")
        self.assertCountEqual(["alpha", "beta", "gamma"], [run[run.index("--endpoint") + 1] for run in runs])
        self.assertEqual(1, len(runner.of("setup", "setting", "list")))               # the limit comes from the controller's command
        self.assertIn("Now the 3 qualification runs start, at most 2 at the same time", text)
        self.assertTrue(all("--progress-lines" in run for run in runs))       # QF-4c: piped runs are asked for their case lines
        for name in ("alpha", "beta", "gamma"):
            self.assertIn(f"[{name}] done {name}", text)
        self.assertNotIn("edit", text.lower().replace("credit", ""))
        self.assertIn("Done: Every model server", text)
        self.assert_nothing_activates(runner)

    def test_an_unreadable_setting_runs_one_at_a_time_and_says_why(self) -> None:
        runner = self.runner(sw.CommandOutcome(1, "", "", None))
        code, text = self.run_steps(runner, ("qualification",), {"qualification": {**self.INPUTS, "telemetry_machine@beta": "machine-two"}}, declared=DECLARED)
        # alpha and beta wait for each other, so one at a time cannot finish them: the barrier children fail, and the failure names both
        self.assertNotEqual(0, code)
        self.assertIn("one after the other", text)
        self.assertIn("did not report how many may run at the same time", text)

    def test_one_failed_server_is_named_and_the_passed_ones_keep_their_record(self) -> None:
        runner = self.runner()
        world = runner.world
        runner.failing = {"gamma"}
        code, text = self.run_steps(runner, ("qualification",), {"qualification": self.INPUTS}, declared=DECLARED)
        self.assertNotEqual(0, code)
        self.assertIn("'gamma' (the command exited with 1)", text)
        self.assertNotIn("'alpha' (the command", text)
        self.assertIn("alpha", world.qualified)
        self.assertNotIn("gamma", world.qualified)


class BootMatchRunner(TogetherRunner):
    """The together fake whose machines report a boot id (or none)."""

    boots: dict[str, object] = {}

    def capture(self, args: Sequence[str], **kwargs) -> sw.CommandOutcome:       # type: ignore[no-untyped-def]
        outcome = super().capture(args, **kwargs)
        if list(args)[:2] == ["machine", "show"] and outcome.code == 0:
            machine = list(args)[-1]
            if machine in self.boots:
                outcome.data["enrollment"]["facts"] = {"telemetry": {"boot_id": self.boots[machine]}}
        return outcome


class BootMatchTests(fleet.MoreServersFleetCase):
    INPUTS = WizardTogetherTests.INPUTS

    def groups(self, boots: dict[str, object], local: str | None) -> tuple[dict[str, str], str]:
        folder = self.root / "events"
        folder.mkdir()
        runner = BootMatchRunner(fleet.World(REMOTE_AND_LOCAL), folder, home=self.home)
        runner.boots = boots
        runner.world.machines.update({"machine-one": "alpha", "machine-two": "beta"})
        runner.world.grants.update({"machine-one": "alpha", "machine-two": "beta"})
        self.import_fleet(runner, DECLARED)
        seen: dict[str, str] = {}

        def capture_jobs(_runner, jobs, _limit, _say):       # type: ignore[no-untyped-def]
            seen.update({item.name: item.group for item in jobs})
            return {}
        with mock.patch.object(steps_module, "_local_boot_id", return_value=local), mock.patch.object(par, "run_together", capture_jobs):
            _code, text = self.run_steps(runner, ("qualification",), {"qualification": self.INPUTS}, declared=DECLARED)
        return seen, text

    def test_a_machine_reporting_this_controllers_boot_queues_with_the_local_runs_and_says_why(self) -> None:
        seen, text = self.groups({"machine-one": " boot-x\n", "machine-two": "boot-y"}, "boot-x")
        self.assertEqual({"alpha": "", "beta": "machine-two", "gamma": ""}, seen)
        self.assertIn("The machine 'machine-one' reports the same boot as this controller's machine, so the model server 'alpha' is qualified after the local runs here", text)
        self.assertNotIn("'machine-two' reports the same boot", text)

    def test_a_different_boot_keeps_its_own_group(self) -> None:
        seen, text = self.groups({"machine-one": "boot-a", "machine-two": "boot-b"}, "boot-x")
        self.assertEqual({"alpha": "machine-one", "beta": "machine-two", "gamma": ""}, seen)
        self.assertNotIn("reports the same boot", text)

    def test_an_unreadable_local_boot_id_keeps_every_own_group(self) -> None:
        seen, text = self.groups({"machine-one": "boot-x", "machine-two": "boot-x"}, None)
        self.assertEqual({"alpha": "machine-one", "beta": "machine-two", "gamma": ""}, seen)
        self.assertNotIn("reports the same boot", text)

    def test_a_missing_or_malformed_reported_boot_id_keeps_its_own_group(self) -> None:
        seen, _text = self.groups({"machine-one": "", "machine-two": 7}, "boot-x")
        self.assertEqual({"alpha": "machine-one", "beta": "machine-two", "gamma": ""}, seen)

    def test_machines_reporting_no_boot_id_keep_their_own_group(self) -> None:
        seen, _text = self.groups({}, "boot-x")
        self.assertEqual({"alpha": "machine-one", "beta": "machine-two", "gamma": ""}, seen)


class OneActivationQuestionTests(fleet.MoreServersFleetCase):
    def test_three_servers_are_activated_with_one_question(self) -> None:
        world = fleet.World(REMOTE_AND_LOCAL)
        runner = fleet.FakeRunner(world, home=self.home)
        self.import_fleet(runner, DECLARED)
        world.qualified = {name: list(roles) for name, _url, roles in REMOTE_AND_LOCAL}
        prompts: list[str] = []

        def read_line(prompt: str) -> str:
            prompts.append(prompt)
            return "yes"

        session = sw.Session(steps=[step for step in steps_module.fleet_steps() if step.name == "activation"], look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=None, interactive=True, read_line=read_line)
        self.declare(session, DECLARED)
        sw.run_wizard(session)
        self.assertTrue(world.active)
        self.assertEqual(1, len(prompts), prompts)
        self.assertIn("Activate Fleet", prompts[0])


if __name__ == "__main__":
    unittest.main()
