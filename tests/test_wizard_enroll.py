"""step 13 turns the listener on, makes the one-time code (shown once, never kept) and waits for the enrollment (fake runner; nothing is contacted)."""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_worker_listener
from forgecommand import setup_wizard_steps as steps_module
from tests.test_fc46g_wizard_remote import INPUTS, LISTEN, PLAN_DIGEST, RemoteRunner
from tests.test_setup_wizard_fleet import outcome
from tests.zone_pin import exact_words

SECRET = "ZX9-SECRET-CODE-4711-qwerty"
EXPIRES = "2030-01-01T01:00:00Z"
LISTEN_PLAN = {"status": "PLAN", "digest": "ab" * 32, "unit": "/u/unit.service", "listen": LISTEN, "exec_before": "serve", "exec_after": f"serve --worker-listen {LISTEN}",
               "restart": "restart it", "health_check": "check it", "rollback": "put it back", "replaced_lines": ["- old line", "+ new line"]}


class EnrollRunner(RemoteRunner):
    def __init__(self, home: str, *, listener: bool = True, codes: list[dict] | None = None, pending_after: int = 2, interrupt_at: int | None = None) -> None:
        super().__init__(home=home)
        if not listener:
            Path(home, ".config", "systemd", "user", "forgecommand-workstation.service").write_text("[Service]\nExecStart=/x/forgecommand serve\n", encoding="utf-8")
        self.codes = codes or []
        self.polls = 0
        self.pending_after = pending_after
        self.interrupt_at = interrupt_at
        self.listener_refusal: str | None = None
        self.unproven = False

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        if command[:2] == ["setup", "worker-listener"]:
            self.argv.append(command)
            if self.unproven and "--adopt" not in command:
                return outcome(1, {"error": {"code": "SETUP_WORKER_LISTENER_UNIT_UNPROVEN", "message": "The service unit is not what setup last wrote. These are the lines that would be replaced: - old line | + new line. Next: run the same command with --adopt."}})
            if self.listener_refusal:
                return outcome(1, {"error": {"code": "SETUP_WORKER_LISTENER_UNIT", "message": self.listener_refusal}})
            if "--plan" in command:
                return outcome(4, LISTEN_PLAN)
            return outcome(0, {"status": "LISTENING", "listen": LISTEN, "rollback_command": "forgecommand setup rollback --plan /p --record /r --confirm " + "cd" * 32})
        if command[:3] == ["machine", "code", "create"]:
            self.argv.append(command)
            return outcome(0, {"status": "CREATED", "machine_id": command[-1], "enrollment_secret": SECRET, "expires_at": EXPIRES, "valid_for_seconds": 3600, "secret_shown_once": True})
        if command[:3] == ["machine", "code", "revoke"]:
            self.argv.append(command)
            return outcome(0, {"state": "REVOKED"})
        if command[:3] == ["machine", "code", "list"]:
            self.argv.append(command)
            return outcome(0, {"codes": self.codes})
        if command[:2] == ["machine", "pending"]:
            self.argv.append(command)
            self.polls += 1
            if self.interrupt_at is not None and self.polls >= self.interrupt_at:
                raise KeyboardInterrupt
            return outcome(0, {"machines": [{"machine_id": "model-host-1"}] if self.polls > self.pending_after else [], "count": 0})
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class EnrollTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.home = str(self.root / "home")
        self.state = self.root / "state"

    def go(self, runner: EnrollRunner, extra: dict | None = None, clock: Clock | None = None, confirm: bool = True, seams=None) -> tuple[int, str]:
        clock = clock or Clock()
        out = io.StringIO()
        steps = [step for step in steps_module.fleet_steps(clock=clock, sleep=clock.sleep, restart_seams=seams) if step.name == "qualification"]
        values = {**INPUTS["qualification"], "telemetry_machine": "model-host-1", **(extra or {})}
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state, runner=runner,
                             answers=sw.Answers(confirmations={"qualification": confirm}, inputs={"qualification": values}), interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def written(self) -> str:
        return "\n".join(path.read_text(errors="replace") for path in self.root.rglob("*") if path.is_file())

    def test_listener_off_is_planned_shown_confirmed_and_applied_with_the_plan_digest(self) -> None:
        runner = EnrollRunner(self.home, listener=False)
        code, text = self.go(runner)
        commands = [c for c in runner.argv if c[:2] == ["setup", "worker-listener"]]
        self.assertEqual(2, len(commands), text)
        self.assertEqual(["--model-host", "192.168.1.20", "--plan"], commands[0][2:])
        self.assertEqual(["--model-host", "192.168.1.20", "--confirm", LISTEN_PLAN["digest"]], commands[1][2:])
        self.assertIn("put it back", text)
        self.assertIn(f"listens for machines on {LISTEN}", text)

    def test_listener_already_on_runs_no_listener_command(self) -> None:
        runner = EnrollRunner(self.home)
        _code, text = self.go(runner)
        self.assertEqual([], [c for c in runner.argv if c[:2] == ["setup", "worker-listener"]])
        self.assertIn(f"already listens for machines on {LISTEN}", text)

    # ------------------------------------------------------------------------------------------ FC-44m3a: the listener was already on
    def _service(self, runner: EnrollRunner, *, restart_code: int = 0, active: str = "active\n"):
        """Fake service manager and port probe; ``systemctl`` only has to exist on the runner's PATH."""
        bin_dir = self.root / "bin"
        bin_dir.mkdir(exist_ok=True)
        (bin_dir / "systemctl").write_text("#!/bin/sh\nexit 0\n")
        (bin_dir / "systemctl").chmod(0o755)
        runner._env["PATH"] = str(bin_dir)
        calls: list[list[str]] = []
        probes: list[tuple[str, int]] = []

        def systemctl(argv, env):
            calls.append(list(argv)[1:])
            if argv[2] == "restart":
                return restart_code, "" if restart_code == 0 else "Failed to restart: unit is masked"
            return 0, active

        return (systemctl, lambda host, port: probes.append((host, port)) or True), calls, probes

    def test_already_on_and_yes_restarts_the_controller_then_checks_it_is_healthy(self) -> None:
        runner = EnrollRunner(self.home)
        seams, calls, probes = self._service(runner)
        code, text = self.go(runner, {"restart_controller": True}, seams=seams)
        self.assertEqual(["--user", "restart", "forgecommand-workstation.service"], calls[0])
        self.assertIn(["--user", "is-active", "forgecommand-workstation.service"], calls[1:])
        self.assertEqual([("192.168.1.10", 9443)], probes)
        self.assertIn("restarted and is running again", text)
        self.assertEqual([], [c for c in runner.argv if c[:2] == ["setup", "worker-listener"]])
        self.assertLess(text.index("restarted and is running again"), text.index("Here is the one-time code"))

    def test_already_on_and_no_says_what_will_not_happen_gives_the_command_and_restarts_nothing(self) -> None:
        for extra in ({}, {"restart_controller": False}):
            with self.subTest(extra):
                runner = EnrollRunner(self.home)
                seams, calls, probes = self._service(runner)
                code, text = self.go(runner, extra, seams=seams)
                self.assertEqual([], calls)
                self.assertEqual([], probes)
                self.assertIn("grant will not arrive at the model host until the service restarts", text)
                self.assertIn("systemctl --user restart forgecommand-workstation.service", text)
                self.assertIn("Here is the one-time code", text)       # the wizard goes on

    def test_a_failed_restart_or_health_check_stops_with_what_to_do(self) -> None:
        for label, kw, words in (("restart", {"restart_code": 1}, "unit is masked"), ("health", {"active": "failed\n"}, "did not become healthy")):
            with self.subTest(label):
                runner = EnrollRunner(self.home)
                seams, calls, probes = self._service(runner, **kw)
                code, text = self.go(runner, {"restart_controller": True}, clock=Clock(), seams=seams)
                self.assertNotEqual(0, code)
                self.assertIn(words, text)
                self.assertIn("journalctl --user -u forgecommand-workstation.service", text)
                self.assertEqual([], [c for c in runner.argv if c[:3] == ["machine", "code", "create"]])

    def test_a_listener_the_wizard_just_turned_on_is_not_followed_by_a_second_restart_question(self) -> None:
        runner = EnrollRunner(self.home, listener=False)
        seams, calls, _probes = self._service(runner)
        code, text = self.go(runner, {"restart_controller": True}, seams=seams)
        self.assertEqual([], calls)
        self.assertNotIn("restarted and is running again", text)

    def test_a_refused_listener_plan_shows_the_commands_own_words(self) -> None:
        runner = EnrollRunner(self.home, listener=False)
        runner.listener_refusal = "192.0.2.77 is not an address of interface eth0. Nothing was changed. Next: use one of this interface's addresses."
        code, text = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("is not an address of interface eth0", text)
        self.assertNotIn("did not give a plan", text)

    def _unproven(self, runner: EnrollRunner) -> None:
        runner.unproven = True

    def test_a_unit_changed_outside_setup_is_adopted_only_on_a_yes_and_continues(self) -> None:
        runner = EnrollRunner(self.home, listener=False)
        self._unproven(runner)
        code, text = self.go(runner, {"adopt_unit": True})
        self.assertIn("changed outside setup", text)
        self.assertIn("- old line", text)
        self.assertIn("+ new line", text)
        commands = [c for c in runner.argv if c[:2] == ["setup", "worker-listener"]]
        self.assertEqual([["--model-host", "192.168.1.20", "--plan"], ["--model-host", "192.168.1.20", "--adopt", "--plan"],
                          ["--model-host", "192.168.1.20", "--adopt", "--confirm", LISTEN_PLAN["digest"]]], [c[2:] for c in commands])
        self.assertIn("forgecommand setup rollback --plan /p --record /r --confirm", text)
        self.assertIn(f"listens for machines on {LISTEN}", text)

    def test_the_adopt_plan_names_a_listener_the_new_unit_will_not_have_before_the_question(self) -> None:
        runner = EnrollRunner(self.home, listener=False)
        self._unproven(runner)
        command = "forgecommand setup api-listener --address 127.0.0.1:8799 --plan"
        with mock.patch.dict(LISTEN_PLAN, {"listeners_not_kept": [{"what": "The authenticated listener on 127.0.0.1:8799.", "commands": [command]}]}):
            code, text = self.go(runner, {"adopt_unit": True})
        self.assertIn(setup_worker_listener.NOT_KEPT_HEADER, text)
        self.assertIn(command, text)
        self.assertLess(text.index(command), text.index("Nothing has been changed yet. This is exactly what would change"))

    def test_a_unit_changed_outside_setup_without_a_yes_changes_nothing_and_names_the_command(self) -> None:
        runner = EnrollRunner(self.home, listener=False)
        self._unproven(runner)
        code, text = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("changed outside setup", text)
        self.assertIn("--adopt", text)
        self.assertNotIn("ExecStart", text)
        self.assertNotIn("add it to the service yourself", text)
        commands = [c for c in runner.argv if c[:2] == ["setup", "worker-listener"]]
        self.assertEqual([["--model-host", "192.168.1.20", "--plan"]], [c[2:] for c in commands])
        self.assertEqual([], [c for c in runner.argv if c[:3] == ["machine", "code", "create"]])

    def test_a_refusal_with_its_own_next_step_is_not_followed_by_a_second_one(self) -> None:
        runner = EnrollRunner(self.home, listener=False)
        runner.listener_refusal = ("The service unit does not match any setup this install has a record of applying. Nothing was changed. "
                                   "Next: make the unit's ExecStart line start the controller as `forgecommand serve --worker-listen 192.168.1.10:9443`, then choose retry.")
        code, text = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("`forgecommand serve --worker-listen 192.168.1.10:9443`", text)
        self.assertNotIn("If it names a line to add by hand", text)       # R4-1c: one next step, said once

    def test_the_code_is_shown_once_and_is_in_no_file_the_wizard_wrote(self) -> None:
        runner = EnrollRunner(self.home)
        code, text = self.go(runner)
        self.assertEqual(1, text.count(SECRET), text)
        self.assertIn(LISTEN, text)
        self.assertIn("./install.sh --worker", text)
        self.assertIn("forgecommand-worker setup", text)
        self.assertIn("about 60 minutes", text)
        creates = [c for c in runner.argv if c[:3] == ["machine", "code", "create"]]
        self.assertEqual([["machine", "code", "create", "--machine-id", "model-host-1"]], creates)
        self.assertTrue(list(self.state.rglob("*")), "the wizard wrote its record")
        self.assertNotIn(SECRET, self.written())
        self.assertNotIn("ZX9", self.written())

    def test_the_machine_id_fills_the_later_ask_and_the_wait_succeeds(self) -> None:
        runner = EnrollRunner(self.home, pending_after=3)
        code, text = self.go(runner)
        self.assertIn("has enrolled and is waiting for approval", text)
        self.assertGreaterEqual(runner.polls, 4)
        applies = [c for c in runner.argv if c[:3] == ["setup", "endpoint", "telemetry"] and "--confirm" in c]
        self.assertEqual("model-host-1", applies[0][applies[0].index("--machine") + 1])
        self.assertEqual(PLAN_DIGEST, applies[0][applies[0].index("--confirm") + 1])

    def test_a_bad_machine_id_is_refused_before_a_code(self) -> None:
        runner = EnrollRunner(self.home)
        code, text = self.go(runner, {"telemetry_machine": "Bad Name"})
        self.assertNotEqual(0, code)
        self.assertIn("not a usable machine ID", text)
        self.assertEqual([], [c for c in runner.argv if c[:3] == ["machine", "code", "create"]])

    def test_ctrl_c_prints_the_resume_line_and_that_the_code_stays_valid_without_the_secret(self) -> None:
        runner = EnrollRunner(self.home, interrupt_at=3)
        code, text = self.go(runner)
        self.assertEqual(sw.EXIT_INTERRUPTED, code)
        self.assertIn("setup wizard --resume", text)
        self.assertIn(f"stays valid until {exact_words(EXPIRES)}", text)      # row 79: shown in the system's zone
        self.assertEqual(1, text.count(SECRET))                      # the one showing, nothing repeated
        self.assertNotIn(SECRET, self.written())

    def test_resume_with_an_unused_code_makes_no_new_one_when_the_person_still_has_it(self) -> None:
        codes = [{"token_id": "abc123", "machine_id": "model-host-1", "state": "ACTIVE", "expires_at": "2099-01-01T00:00:00Z"}]
        runner = EnrollRunner(self.home, codes=codes)
        code, text = self.go(runner, {"have_code": True})
        self.assertEqual([], [c for c in runner.argv if c[:3] == ["machine", "code", "create"]])
        self.assertNotIn(SECRET, text)
        self.assertIn("has enrolled and is waiting for approval", text)

    def test_a_lost_code_is_revoked_and_replaced(self) -> None:
        codes = [{"token_id": "abc123", "machine_id": "model-host-1", "state": "ACTIVE", "expires_at": "2099-01-01T00:00:00Z"}]
        runner = EnrollRunner(self.home, codes=codes)
        _code, text = self.go(runner, {"have_code": False})
        revokes = [c for c in runner.argv if c[:3] == ["machine", "code", "revoke"]]
        self.assertEqual("abc123", revokes[0][revokes[0].index("--token") + 1])
        self.assertEqual(1, len([c for c in runner.argv if c[:3] == ["machine", "code", "create"]]))
        self.assertEqual(1, text.count(SECRET))

    def test_an_expired_code_is_said_in_plain_words_and_a_new_one_is_offered(self) -> None:
        runner = EnrollRunner(self.home, pending_after=10 ** 6)
        code, text = self.go(runner)
        self.assertNotEqual(0, code)
        self.assertIn("ran out", text)
        self.assertIn("make a new code", text)
        self.assertNotIn(SECRET, self.written())

    def test_declining_the_code_makes_none(self) -> None:
        runner = EnrollRunner(self.home)
        code, _text = self.go(runner, confirm=False)
        self.assertEqual([], [c for c in runner.argv if c[:3] == ["machine", "code", "create"]])


if __name__ == "__main__":
    unittest.main()
