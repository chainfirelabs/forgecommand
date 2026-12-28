"""setup writes the model host's worker as a systemd user unit, checks lingering, starts it and checks it is active.

A pretend account (tests/user_unit_world.py) stands in for the home folder, systemctl and loginctl; no real service manager, sudo or network is used."""
from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import setup as worker_setup
from forgecommand.worker.selftest import MODE_MODEL_HOST, MODE_WORK_MACHINE, run_self_test
from forgecommand.worker.config import WorkerEndpoint, load_config
from forgecommand.worker.user_unit import UnitStarted, start_user_unit, unit_text
from tests.services_world import place_services_list
from tests.test_worker_setup import HostCase
from tests.user_unit_world import STARTED_UNIT, FakeAccount, fake_account

MACHINE = "example-machine"
SERVICE = {"unit": "example-model.service", "scope": "system"}
RESUME = "forgecommand-worker setup --resume"


class UnitCase(unittest.TestCase):
    def setUp(self) -> None:
        self.account = fake_account(self)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        self.said: list[str] = []
        self.asks: list[str] = []
        self.answers: dict[str, str] = {"Install ": "y", "Turn on ": "y"}
        self.written: list[UnitStarted] = []

    def ask(self, prompt: str) -> str:
        self.asks.append(prompt)
        for start, answer in self.answers.items():
            if prompt.startswith(start):
                return answer
        return ""

    def go(self, account: FakeAccount | None = None, root: Path | None = None) -> UnitStarted | None:
        return start_user_unit(root=root or self.root, machine_id=MACHINE, ask=self.ask, say=self.said.append, target=(account or self.account).target, resume=RESUME, on_written=self.written.append)

    @property
    def text(self) -> str:
        return "\n".join(self.said)

    def planned(self) -> str:
        return unit_text(MACHINE, self.account.executable, self.root)


class WriteAndStartTests(UnitCase):
    def test_yes_writes_the_exact_unit_and_starts_it(self) -> None:
        started = self.go()
        planned = self.planned().encode()
        path = self.account.unit_path()
        self.assertEqual(planned, path.read_bytes())
        self.assertEqual(0o644, path.stat().st_mode & 0o777)
        self.assertEqual(0o700, path.parent.stat().st_mode & 0o777)
        self.assertEqual(UnitStarted(f"forgecommand-worker-{MACHINE}.service", hashlib.sha256(planned).hexdigest()), started)
        self.assertEqual([started], self.written)
        self.assertEqual([p.name for p in path.parent.iterdir()], [path.name])      # no temporary left behind
        name = started.name
        self.assertEqual(["loginctl show-user example-user --property=Linger --value", "systemctl --user daemon-reload", f"systemctl --user enable --now {name}", f"systemctl --user is-active {name}",
                          f"systemctl --user show {name} --property=Delegate --property=KillMode --property=ControlGroup"], self.account.commands())
        self.assertIn(planned.decode().rstrip("\n"), self.text)         # the whole text was shown before the question
        self.assertIn(str(path), self.asks[0])
        self.assertIn("NoNewPrivileges=yes", planned.decode())
        for line in ("Delegate=yes", "KillMode=mixed", "KillSignal=SIGTERM", "TimeoutStopSec=90"):
            self.assertIn(f"\n{line}\n", planned.decode())      # (PX-R8 S3)
        self.assertIn("is delegated (Delegate=yes)", self.text)
        self.assertIn(f"ExecStart={self.account.executable} --root {self.root} run", planned.decode())
        self.assertNotIn("forgecommand-worker.service", self.text)

    def test_the_xdg_config_home_is_used_when_it_is_absolute(self) -> None:
        self.account.env["XDG_CONFIG_HOME"] = str(self.account.base / "xdg")
        self.assertIsNotNone(self.go())
        self.assertTrue((self.account.base / "xdg" / "systemd" / "user" / f"forgecommand-worker-{MACHINE}.service").is_file())
        self.assertFalse((self.account.home / ".config").exists())

    def test_no_writes_nothing_and_prints_the_manual_steps(self) -> None:
        self.answers["Install "] = "n"
        self.assertIsNone(self.go())
        self.assertFalse(self.account.unit_path().exists())
        self.assertFalse((self.account.home / ".config").exists())
        self.assertEqual([], self.account.calls)
        self.assertEqual([], self.written)
        for needle in (str(self.account.unit_path()), "systemctl --user daemon-reload", f"systemctl --user enable --now forgecommand-worker-{MACHINE}.service", "loginctl enable-linger example-user", RESUME,
                       "ExecStart="):
            self.assertIn(needle, self.text)

    def test_an_identical_existing_unit_is_reused_without_a_write_question(self) -> None:
        path = self.account.unit_path()
        path.parent.mkdir(parents=True)
        path.write_text(self.planned(), encoding="utf-8")
        before = path.stat().st_mtime_ns
        self.assertIsNotNone(self.go())
        self.assertEqual([], [a for a in self.asks if a.startswith("Install ")])
        self.assertEqual(before, path.stat().st_mtime_ns)
        self.assertIn("already holds exactly this unit", self.text)
        self.assertEqual(1, len(self.written))

    def test_a_different_existing_unit_is_refused_showing_both_and_left_alone(self) -> None:
        path = self.account.unit_path()
        path.parent.mkdir(parents=True)
        path.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
        self.assertIsNone(self.go())
        self.assertEqual("[Service]\nExecStart=/bin/true\n", path.read_text(encoding="utf-8"))
        self.assertIn("ExecStart=/bin/true", self.text)
        self.assertIn("After=network-online.target", self.text)
        self.assertIn("sha256", self.text)
        self.assertEqual([], self.account.calls)
        self.assertEqual([], self.asks)
        self.assertEqual([], self.written)

    def test_a_link_in_place_of_the_unit_is_refused(self) -> None:
        path = self.account.unit_path()
        path.parent.mkdir(parents=True)
        target = self.account.base / "elsewhere"
        target.write_text("x", encoding="utf-8")
        path.symlink_to(target)
        self.assertIsNone(self.go())
        self.assertEqual("x", target.read_text(encoding="utf-8"))
        self.assertEqual([], self.account.calls)

    def test_root_is_refused_and_nothing_is_run_or_written(self) -> None:
        account = fake_account(self, uid=0)
        self.assertIsNone(self.go(account))
        self.assertIn("root", self.text)
        self.assertIn("system unit is a documented option", self.text)
        self.assertEqual([], account.calls)
        self.assertEqual([], self.asks)
        self.assertFalse((account.home / ".config").exists())

    def test_a_root_folder_with_odd_characters_is_refused(self) -> None:
        for odd in ("/tmp/with space", "/tmp/a%b", "/tmp/a$b", "/tmp/a\"b"):
            with self.subTest(odd=odd):
                self.said.clear()
                self.assertIsNone(self.go(root=Path(odd)))
                self.assertIn("--root", self.text)
                self.assertEqual([], self.account.calls)
                self.assertFalse(self.account.unit_path().exists())

    def test_a_worker_program_that_is_not_an_executable_file_is_refused(self) -> None:
        self.account.executable.chmod(0o644)
        self.assertIsNone(self.go())
        self.assertIn("not an executable file", self.text)
        self.account.executable.unlink()
        self.said.clear()
        self.assertIsNone(self.go())
        self.assertIn("not an executable file", self.text)
        self.assertFalse(self.account.unit_path().exists())

    def test_a_worker_program_path_with_odd_characters_is_refused(self) -> None:
        odd = self.account.base / "bin dir"
        odd.mkdir()
        (odd / "forgecommand-worker").write_text("#!/bin/sh\n", encoding="utf-8")
        (odd / "forgecommand-worker").chmod(0o755)
        self.account.executable = odd / "forgecommand-worker"
        self.assertIsNone(self.go())
        self.assertFalse(self.account.unit_path().exists())


class LingerTests(UnitCase):
    def test_linger_no_then_yes_runs_enable_linger_unprompted_and_rechecks(self) -> None:
        self.account.linger = "no"
        self.assertIsNotNone(self.go())
        self.assertEqual(1, len([a for a in self.asks if a.startswith("Turn on ")]))
        self.assertIn("stops when you log out", self.text.replace("would stop at logout", "stops when you log out"))
        enable = self.account.calls.index(["loginctl", "enable-linger", "example-user"])
        self.assertFalse(self.account.captures[enable])          # not captured, so a password prompt can reach the person
        self.assertEqual(2, len([c for c in self.account.calls if c[:2] == ["loginctl", "show-user"]]))
        self.assertIn("Lingering is now on", self.text)

    def test_linger_already_on_asks_nothing(self) -> None:
        self.assertIsNotNone(self.go())
        self.assertEqual([], [a for a in self.asks if a.startswith("Turn on ")])
        self.assertNotIn(["loginctl", "enable-linger", "example-user"], self.account.calls)

    def test_linger_declined_still_starts_and_says_it_stops_at_logout(self) -> None:
        self.account.linger = "no"
        self.answers["Turn on "] = "n"
        self.assertIsNotNone(self.go())
        self.assertNotIn(["loginctl", "enable-linger", "example-user"], self.account.calls)
        self.assertIn("stops when you log out", self.text)
        self.assertIn("loginctl enable-linger example-user", self.text)
        self.assertIn("systemctl --user enable --now", " ".join(self.account.commands()))

    def test_linger_refused_by_the_system_still_starts_with_the_warning(self) -> None:
        self.account.linger = "no"
        self.account.enable_linger_works = False
        self.assertIsNotNone(self.go())
        self.assertIn("Lingering is still off", self.text)
        self.assertIn("loginctl enable-linger example-user", self.text)

    def test_loginctl_missing_warns_and_carries_on(self) -> None:
        self.account.linger = None
        self.assertIsNotNone(self.go())
        self.assertIn("could not tell whether lingering is on", self.text)
        self.assertIn("loginctl enable-linger example-user", self.text)
        self.assertEqual([], [a for a in self.asks if a.startswith("Turn on ")])


class StartFailureTests(UnitCase):
    def test_not_active_after_the_retries_says_so_and_gives_the_journal_command(self) -> None:
        self.account.states = ["activating", "failed"]
        self.assertIsNone(self.go())
        self.assertEqual(4, len(self.account.sleeps))
        self.assertEqual(5, len([c for c in self.account.calls if c[2:3] == ["is-active"]]))
        self.assertIn(f"journalctl --user -u forgecommand-worker-{MACHINE}.service", self.text)
        self.assertIn(RESUME, self.text)
        self.assertEqual(1, len(self.written))               # the unit is in place, so the step is recorded as written

    def test_a_slow_start_that_turns_active_within_the_retries_is_accepted(self) -> None:
        self.account.states = ["activating", "activating", "active"]
        self.assertIsNotNone(self.go())
        self.assertEqual(2, len(self.account.sleeps))

    def test_no_user_manager_prints_the_manual_steps(self) -> None:
        self.account.fail["systemctl --user daemon-reload"] = (1, "Failed to connect to bus: No medium found")
        self.assertIsNone(self.go())
        self.assertIn("no user service manager", self.text)
        self.assertIn(f"systemctl --user enable --now forgecommand-worker-{MACHINE}.service", self.text)
        self.assertIn(RESUME, self.text)
        self.assertEqual(self.planned().encode(), self.account.unit_path().read_bytes())
        self.assertEqual([], [c for c in self.account.commands() if c.startswith("systemctl --user enable")])

    def test_systemctl_missing_prints_the_manual_steps(self) -> None:
        self.account.fail["systemctl --user daemon-reload"] = (127, "systemctl: No such file or directory")
        self.assertIsNone(self.go())
        self.assertIn("no user service manager", self.text)

    def test_an_enable_that_fails_says_what_failed(self) -> None:
        self.account.fail["systemctl --user enable"] = (1, "Unit file is masked")
        self.assertIsNone(self.go())
        self.assertIn("Unit file is masked", self.text)
        self.assertIn("journalctl --user", self.text)


class SetupStepTests(HostCase):
    """The step inside ``forgecommand-worker setup``: resumed from the progress record."""
    def prepare(self, step: str, unit: dict | None = None) -> None:
        self.enrolled_root()
        load_config(self.root).with_changes(endpoints=(WorkerEndpoint("example-model", "http://127.0.0.1:8791/v1", "m", "example-served"),)).save()
        worker_setup.write_progress(self.root, step=step, mode=MODE_MODEL_HOST, machine_id=MACHINE, address="127.0.0.1", service=SERVICE, unit=unit)
        place_services_list(self.services_world(), self.root, MACHINE, "example-model", SERVICE)      # a record at these steps is believed only while the list is really in place

    def go(self, account: FakeAccount, *, mode_work: bool = False) -> int:
        asks: list[str] = []

        def ask(prompt: str) -> str:
            asks.append(prompt)
            return "y" if prompt.startswith(("Install ", "Turn on ")) else ""
        self.asks = asks
        args = argparse.Namespace(root=str(self.root), json=False, resume=True)
        with patch.object(worker_setup, "run_self_test", lambda config, quick=False, mode=MODE_WORK_MACHINE: run_self_test(config, quick=True, mode=mode)):
            return worker_setup.run_setup(args, enroll=self.enroll_stub, ask=ask, ask_secret=lambda _p: "", say=self.said.append, report=lambda _c, _b: (200, {}),
                                          fetch_models=lambda _h, _p: [], sleep=lambda _s: None, lookup=lambda _a, _p: self.fail("no lookup"), services_target=self.services_world().target, unit_target=account.target)

    def progress(self) -> dict:
        return json.loads((self.root / worker_setup.PROGRESS_NAME).read_text(encoding="utf-8"))

    def test_resume_from_services_written_writes_starts_and_records_the_unit_digest(self) -> None:
        self.prepare("services-written")
        account = fake_account(self)
        self.assertEqual(0, self.go(account), self.text)
        record = self.progress()
        self.assertEqual("worker-started", record["step"])
        planned = unit_text(MACHINE, account.executable, self.root).encode()
        self.assertEqual({"name": f"forgecommand-worker-{MACHINE}.service", "sha256": hashlib.sha256(planned).hexdigest()}, record["unit"])
        self.assertEqual(SERVICE, record["service"])
        self.assertEqual(0o600, (self.root / worker_setup.PROGRESS_NAME).stat().st_mode & 0o777)
        self.assertNotIn("run with: forgecommand-worker", self.text)

    def test_not_active_exits_one_at_unit_written_and_resume_finishes(self) -> None:
        self.prepare("services-written")
        account = fake_account(self)
        account.states = ["failed"]
        self.assertEqual(1, self.go(account), self.text)
        self.assertEqual("unit-written", self.progress()["step"])
        self.assertEqual(f"forgecommand-worker-{MACHINE}.service", self.progress()["unit"]["name"])
        self.assertIn("setup --resume", self.text)
        self.said.clear()
        account.states = ["active"]
        account.calls.clear()
        self.assertEqual(0, self.go(account), self.text)
        self.assertEqual("worker-started", self.progress()["step"])
        self.assertEqual([], [a for a in self.asks if a.startswith("Install ")])        # the unit was already written and is reused
        self.assertIn("already holds exactly this unit", self.text)

    def test_bus_failure_exits_one_and_prints_the_manual_steps(self) -> None:
        self.prepare("services-written")
        account = fake_account(self)
        account.fail["systemctl --user daemon-reload"] = (1, "Failed to connect to bus")
        self.assertEqual(1, self.go(account), self.text)
        self.assertEqual("unit-written", self.progress()["step"])
        self.assertIn("systemctl --user enable --now", self.text)
        self.assertIn("The unit file is in place at ", self.text)
        self.assertNotIn("put this text in", self.text)           # the file is already there: no request to write it again

    def test_declining_the_unit_exits_one_and_does_not_advance_the_step(self) -> None:
        self.prepare("services-written")
        account = fake_account(self)
        args = argparse.Namespace(root=str(self.root), json=False, resume=True)
        with patch.object(worker_setup, "run_self_test", lambda config, quick=False, mode=MODE_WORK_MACHINE: run_self_test(config, quick=True, mode=mode)):
            code = worker_setup.run_setup(args, enroll=self.enroll_stub, ask=lambda _p: "n", ask_secret=lambda _p: "", say=self.said.append, report=lambda _c, _b: (200, {}),
                                          fetch_models=lambda _h, _p: [], sleep=lambda _s: None, lookup=lambda _a, _p: self.fail("no lookup"), services_target=self.services_world().target, unit_target=account.target)
        self.assertEqual(1, code)
        self.assertEqual("services-written", self.progress()["step"])
        self.assertFalse(account.unit_path().exists())

    def test_root_is_refused_in_setup(self) -> None:
        self.prepare("services-written")
        account = fake_account(self, uid=0)
        self.assertEqual(1, self.go(account), self.text)
        self.assertEqual("services-written", self.progress()["step"])
        self.assertEqual([], account.calls)

    def test_resume_from_worker_started_says_setup_is_done_and_runs_nothing(self) -> None:
        self.prepare("worker-started", STARTED_UNIT)
        account = fake_account(self)
        self.assertEqual(0, self.go(account), self.text)
        self.assertIn("already done", self.text)
        self.assertIn(STARTED_UNIT["name"], self.text)
        self.assertEqual([], account.calls)
        self.assertFalse(account.unit_path().exists())

    def test_a_work_machine_asks_for_its_agent_program_before_any_unit_step(self) -> None:
        """FC-P5-03: a work machine resumed at "enrolled" goes on to the agent program (tests.test_worker_setup_work_machine covers the rest);
        with no program accepted it stops, writes nothing and runs no unit command."""
        account = fake_account(self)
        self.enrolled_root()
        worker_setup.write_progress(self.root, step="enrolled", mode=MODE_WORK_MACHINE, machine_id=MACHINE)
        self.assertEqual(1, self.go(account), self.text)
        self.assertIn("No agent program was accepted", self.text)
        self.assertIn("setup --resume", self.text)
        self.assertEqual([], account.calls)
        self.assertFalse(account.unit_path().exists())
        self.assertEqual("enrolled", self.progress()["step"])


class ProgressParserTests(HostCase):
    def write(self, **fields: object) -> dict | None:
        body = {"step": "worker-started", "mode": MODE_MODEL_HOST, "machine_id": MACHINE, "address": "127.0.0.1", "service": SERVICE, "unit": dict(STARTED_UNIT), **fields}
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.root / worker_setup.PROGRESS_NAME
        path.write_text(json.dumps(body), encoding="utf-8")
        path.chmod(0o600)
        return worker_setup.read_progress(self.root)

    def test_unit_is_accepted_only_on_its_two_steps(self) -> None:
        self.assertIsNotNone(self.write())
        self.assertIsNotNone(self.write(step="unit-written"))
        for step in ("enrolling", "enrolled", "granted", "written", "service-found", "services-written"):
            with self.subTest(step=step):
                self.assertIsNone(self.write(step=step))

    def test_a_malformed_unit_is_rejected(self) -> None:
        bad = (None, "x", {"name": STARTED_UNIT["name"]}, {**STARTED_UNIT, "extra": 1}, {**STARTED_UNIT, "sha256": "ABC"}, {**STARTED_UNIT, "sha256": "0" * 63},
               {**STARTED_UNIT, "name": "forgecommand-worker.service"}, {**STARTED_UNIT, "name": "forgecommand-worker-other.service"}, {"name": 1, "sha256": "0" * 64})
        for unit in bad:
            with self.subTest(unit=unit):
                self.assertIsNone(self.write(unit=unit))

    def test_the_unit_may_be_absent_on_those_steps_and_the_service_is_allowed_with_it(self) -> None:
        body = {"step": "unit-written", "mode": MODE_MODEL_HOST, "machine_id": MACHINE, "address": None}
        path = self.root
        path.mkdir(parents=True, exist_ok=True)
        (path / worker_setup.PROGRESS_NAME).write_text(json.dumps(body), encoding="utf-8")
        (path / worker_setup.PROGRESS_NAME).chmod(0o600)
        self.assertIsNotNone(worker_setup.read_progress(self.root))


if __name__ == "__main__":
    unittest.main()
