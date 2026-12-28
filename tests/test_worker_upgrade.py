"""`forgecommand-worker upgrade` moves an enrolled worker's user unit to the release it runs from, behind a plan digest, and puts the old unit back if the new one does not start.

A pretend account (tests/user_unit_world.py) stands in for the home folder and systemctl; no real systemctl runs."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from forgecommand.errors import ConductorError
from forgecommand.worker import upgrade as worker_upgrade
from forgecommand.worker.main import build_parser
from forgecommand.worker.selftest import MODE_MODEL_HOST
from forgecommand.worker.setup import read_progress, run_setup, write_progress
from forgecommand.worker.upgrade import Refused, build_plan, run_upgrade
from forgecommand.worker.user_unit import unit_text
from tests.user_unit_world import FakeAccount, fake_account

MACHINE = "example-machine"
UNIT = f"forgecommand-worker-{MACHINE}.service"


class UpgradeCase(unittest.TestCase):
    def setUp(self) -> None:
        self.account: FakeAccount = fake_account(self)          # its executable is the NEW release's program
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(os.path.realpath(self.temp.name)) / "root"
        self.old_exe = Path(os.path.realpath(self.temp.name)) / "old" / "bin" / "forgecommand-worker"
        self.old_exe.parent.mkdir(parents=True)
        self.old_exe.write_text("#!/bin/sh\n", encoding="utf-8")
        self.old_exe.chmod(0o755)
        self.old_text = unit_text(MACHINE, self.old_exe, self.root)
        self.old_sha = hashlib.sha256(self.old_text.encode()).hexdigest()
        self.new_text = unit_text(MACHINE, self.account.executable, self.root)

    def enroll(self, *, unit: bool = True, step: str = "worker-started", ssh: bool = False) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "worker.json").write_text(json.dumps({"schema_version": "1.0", "controller": "worker.example.test:9443", "machine_id": MACHINE}), encoding="utf-8")
        if ssh:
            (self.root / "transport").write_text("ssh\n", encoding="utf-8")
        if unit:
            write_progress(self.root, step=step, mode=MODE_MODEL_HOST, machine_id=MACHINE, address="192.0.2.5", unit={"name": UNIT, "sha256": self.old_sha})
            path = self.account.unit_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(self.old_text, encoding="utf-8")

    def args(self, **kw: object) -> argparse.Namespace:
        base: dict[str, object] = {"root": str(self.root), "json": False, "confirm": None}
        base.update(kw)
        return argparse.Namespace(**base)

    def run_it(self, answers: list[str] | None = None, interactive: bool = False, **kw: object) -> tuple[int, str]:
        buffer = io.StringIO()
        replies = list(answers or [])
        with redirect_stdout(buffer):
            code = run_upgrade(self.args(**kw), target=self.account.target, ask=lambda _q: replies.pop(0) if replies else "", out=print, interactive=lambda: interactive)
        return code, buffer.getvalue()

    def digest(self) -> str:
        return worker_upgrade._digest_of(worker_upgrade._public(build_plan(self.root, self.account.target)))

    def on_disk(self) -> str:
        return self.account.unit_path().read_text(encoding="utf-8")

    def recorded(self) -> str:
        record = read_progress(self.root)
        assert record is not None
        return str(record["unit"]["sha256"])


class PlanTests(UpgradeCase):
    def test_the_plan_names_both_programs_and_changes_nothing(self) -> None:
        self.enroll()
        code, text = self.run_it()
        self.assertEqual(code, 0, text)
        for word in (MACHINE, str(self.old_exe), str(self.account.executable), self.digest(), f"upgrade --confirm {self.digest()}", "Nothing was changed"):
            self.assertIn(word, text)
        self.assertEqual(self.on_disk(), self.old_text)
        self.assertEqual(self.account.calls, [])

    def test_the_same_release_is_a_no_op(self) -> None:
        self.enroll()
        self.account.unit_path().write_text(self.new_text, encoding="utf-8")
        write_progress(self.root, step="worker-started", mode=MODE_MODEL_HOST, machine_id=MACHINE, address="192.0.2.5", unit={"name": UNIT, "sha256": hashlib.sha256(self.new_text.encode()).hexdigest()})
        code, text = self.run_it(confirm=self.digest())
        self.assertEqual(code, 0)
        self.assertIn("UPGRADE_NOT_NEEDED", text)
        self.assertEqual(self.account.calls, [])

    def test_json_plan(self) -> None:
        self.enroll()
        code, text = self.run_it(json=True)
        body = json.loads(text)
        self.assertEqual((code, body["result"], body["digest"]), (0, "UPGRADE_PLAN", self.digest()))
        self.assertNotIn("old_text", body["plan"])


class RefusalTests(UpgradeCase):
    def refused(self, *words: str) -> None:
        code, text = self.run_it()
        self.assertEqual(code, 1, text)
        self.assertIn("UPGRADE_REFUSED", text)
        for word in words:
            self.assertIn(word, text)
        self.assertEqual(self.account.calls, [])

    def test_not_enrolled(self) -> None:
        self.refused("no enrollment", "forgecommand-worker setup")

    def test_no_unit_in_the_record(self) -> None:
        self.enroll(unit=False)
        write_progress(self.root, step="enrolled", mode=MODE_MODEL_HOST, machine_id=MACHINE)
        self.refused("only workers that `forgecommand-worker setup` started as a user unit", "setup --resume")

    def test_a_unit_written_but_not_started_is_refused(self) -> None:
        self.enroll(step="unit-written")
        self.refused("finished starting")

    def test_an_ssh_machine_gets_the_authorized_keys_step(self) -> None:
        self.enroll(unit=False, ssh=True)
        self.refused("authorized_keys")

    def test_a_hand_changed_unit_is_refused_and_untouched(self) -> None:
        self.enroll()
        edited = self.old_text + "Environment=EDITED=1\n"
        self.account.unit_path().write_text(edited, encoding="utf-8")
        self.refused("not what setup wrote", "by hand")
        self.assertEqual(self.on_disk(), edited)

    def test_a_missing_unit_is_refused(self) -> None:
        self.enroll()
        self.account.unit_path().unlink()
        self.refused("not what setup wrote")

    def test_a_link_in_place_of_the_unit_is_refused(self) -> None:
        self.enroll()
        path = self.account.unit_path()
        other = path.parent / "other.service"
        path.rename(other)
        path.symlink_to(other)
        self.refused("link")

    def test_a_new_program_that_is_not_executable_is_refused(self) -> None:
        self.enroll()
        self.account.executable.chmod(stat.S_IRUSR | stat.S_IWUSR)
        self.refused("not an executable file")

    def test_root_is_refused(self) -> None:
        self.enroll()
        self.account.uid = 0
        self.refused("running as root")

    def test_wrong_digest_is_refused_and_names_the_plan_command(self) -> None:
        self.enroll()
        code, text = self.run_it(confirm="0" * 64)
        self.assertEqual(code, 1)
        self.assertIn("is not the one you confirmed", text)
        self.assertIn("forgecommand-worker --root", text)
        self.assertEqual(self.on_disk(), self.old_text)
        self.assertEqual(self.account.calls, [])

    def test_build_plan_raises_refused(self) -> None:
        with self.assertRaises(Refused):
            build_plan(self.root, self.account.target)


class ApplyTests(UpgradeCase):
    def test_confirm_writes_records_reloads_restarts_and_waits(self) -> None:
        self.enroll()
        code, text = self.run_it(confirm=self.digest())
        self.assertEqual(code, 0, text)
        self.assertIn("now runs", text)
        self.assertEqual(self.on_disk(), self.new_text)
        self.assertEqual(self.recorded(), hashlib.sha256(self.new_text.encode()).hexdigest())
        self.assertEqual(self.account.commands(), ["systemctl --user daemon-reload", "systemctl --user daemon-reload", f"systemctl --user restart {UNIT}", f"systemctl --user is-active {UNIT}",
                                                  f"systemctl --user show {UNIT} --property=Delegate --property=KillMode --property=ControlGroup"])
        self.assertEqual(stat.S_IMODE(self.account.unit_path().stat().st_mode), 0o644)
        self.assertTrue(self.old_exe.exists())

    def test_a_terminal_asks_once_and_yes_applies(self) -> None:
        self.enroll()
        code, text = self.run_it(["y"], interactive=True)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.on_disk(), self.new_text)

    def test_a_terminal_default_is_no(self) -> None:
        self.enroll()
        code, text = self.run_it(["", "", ""], interactive=True)
        self.assertEqual(code, 1)
        self.assertIn("Not confirmed", text)
        self.assertEqual(self.on_disk(), self.old_text)
        self.assertEqual(self.account.calls, [])

    def test_a_restart_failure_puts_the_old_unit_back(self) -> None:
        self.enroll()
        self.account.fail["systemctl --user restart"] = (1, "Job failed")
        code, text = self.run_it(confirm=self.digest())
        self.assertEqual(code, 1)
        self.assertIn("old unit", text)
        self.assertEqual(self.on_disk(), self.old_text)
        self.assertEqual(self.recorded(), self.old_sha)

    def test_a_worker_that_never_turns_active_rolls_back_and_says_the_old_release_runs(self) -> None:
        self.enroll()

        def flip(_argv: list[str]) -> None:
            self.account.states = ["failed"] if self.on_disk() == self.new_text else ["active"]
        self.account.on["systemctl --user is-active"] = flip
        code, text = self.run_it(confirm=self.digest())
        self.assertEqual(code, 1, text)
        self.assertEqual(self.on_disk(), self.old_text)
        self.assertEqual(self.recorded(), self.old_sha)
        self.assertIn("running the old release again", text)
        self.assertEqual(self.account.commands().count(f"systemctl --user restart {UNIT}"), 2)

    def test_no_user_manager_changes_nothing(self) -> None:
        self.enroll()
        self.account.fail["systemctl --user daemon-reload"] = (1, "Failed to connect to bus")
        code, text = self.run_it(confirm=self.digest())
        self.assertEqual(code, 1)
        self.assertIn("no working user service manager", text)
        self.assertEqual(self.on_disk(), self.old_text)

    def test_json_apply(self) -> None:
        self.enroll()
        code, text = self.run_it(confirm=self.digest(), json=True)
        body = json.loads(text)
        self.assertEqual((code, body["result"]), (0, "UPGRADE_DONE"))


class HandOverTests(UpgradeCase):
    def run_setup_here(self, **kw: object) -> tuple[int, str]:
        lines: list[str] = []

        def enroll(*_a: object, **_k: object) -> int:
            raise AssertionError("enroll must not run on an enrolled worker")
        args = argparse.Namespace(root=str(self.root), json=False, resume=kw.get("resume", False), confirm=None)
        code = run_setup(args, enroll=enroll, ask=lambda _q: "y", say=lines.append, unit_target=self.account.target, euid=lambda: 1000)
        return code, "\n".join(lines)

    def test_setup_on_a_started_worker_hands_over_to_the_upgrade(self) -> None:
        self.enroll()
        for resume in (False, True):
            self.account.unit_path().write_text(self.old_text, encoding="utf-8")
            write_progress(self.root, step="worker-started", mode=MODE_MODEL_HOST, machine_id=MACHINE, address="192.0.2.5", unit={"name": UNIT, "sha256": self.old_sha})
            self.account.calls.clear()
            code, text = self.run_setup_here(resume=resume)
            self.assertEqual(code, 0, text)
            self.assertIn("now runs", text)
            self.assertEqual(self.on_disk(), self.new_text)
            self.assertIn(f"systemctl --user restart {UNIT}", self.account.commands())

    def test_setup_on_an_enrolled_root_without_a_unit_keeps_its_refusal_and_names_upgrade(self) -> None:
        self.enroll(unit=False)
        with self.assertRaises(ConductorError) as caught:
            self.run_setup_here()
        self.assertIn("forgecommand-worker upgrade", str(caught.exception))
        self.assertIn("authorized_keys", str(caught.exception))

    def test_the_command_is_registered(self) -> None:
        parsed = build_parser().parse_args(["--root", "/x", "upgrade", "--confirm", "abc"])
        self.assertEqual((parsed.command, parsed.confirm), ("upgrade", "abc"))


if __name__ == "__main__":
    unittest.main()
