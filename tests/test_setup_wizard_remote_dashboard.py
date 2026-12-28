"""The setup wizard's optional "dashboard from other machines" step (R22).  Offline: the service manager, the TCP probe, the listener record, the sign-in facts
and the wizard's child commands are fakes; the service unit is a real one that setup wrote in a scratch home."""
from __future__ import annotations

import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_reset, setup_wizard as sw, setup_wizard_steps as steps_module
from forgecommand import workstation_setup as ws
from tests import test_setup_api_listener as base
from tests.test_setup_reset import FakeRunner
from tests.test_setup_worker_listener import Clock

ADDRESS = base.ADDRESS
ORIGIN = base.ORIGIN
SECRET = base.SECRET
STEP = steps_module.REMOTE_DASHBOARD_STEP
_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}


class FakeCommands(sw.CommandRunner):
    """The wizard's child commands: ``setup setting list`` answers with the saved dashboard addresses; ``account ...`` is passed through to ``account``."""

    def __init__(self, env: dict[str, str], saved: list[str], account=None) -> None:
        super().__init__(env)
        self.saved, self.account, self.passed = saved, account, []

    def capture(self, args, **_kw):
        if list(args[:3]) == ["setup", "setting", "list"]:
            return sw.CommandOutcome(0, "", "", {"settings": [{"key": "api_allow_origins", "current": list(self.saved)}]})
        return sw.CommandOutcome(1, "", "", {"error": {"code": "UNEXPECTED", "message": " ".join(args)}})

    def passthrough(self, args):
        self.passed.append(list(args))
        return sw.CommandOutcome(self.account(list(args)) if self.account else 0, "", "", None)


class RemoteDashboardStepTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        home = self.base / "home"
        home.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        for tool in ("systemctl", "git"):
            (self.bin / tool).write_text("#!/bin/sh\nexit 0\n")
            (self.bin / tool).chmod(0o755)
        self.env = {"HOME": str(home), "XDG_STATE_HOME": str(home / "state"), "XDG_CONFIG_HOME": str(home / "cfg"), "XDG_DATA_HOME": str(home / "data"), "PATH": str(self.bin)}
        self.roots = setup_reset.setup_roots(self.env)
        self.unit = self.roots["unit"]
        patched = mock.patch.object(sys, "executable", str(self.base / "venv/bin/python"))
        patched.start()
        self.addCleanup(patched.stop)
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.roots["state"], repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.unit, env=self.env)
        planned = ws.plan(inspection, mode="CLEAN")
        ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.original = self.unit.read_bytes()
        self.state_root = self.base / "wizard"
        self.state_root.mkdir()
        self.clock = Clock()
        self.service = FakeRunner()

    def step(self, facts, connector=None) -> sw.Step:
        seams = {"facts": facts, "connector": connector or (lambda host, port: facts()["ready"]), "listener_status": base.Status(self.service, base.waiting())}
        return steps_module.api_listener_steps(run=self.service, clock=self.clock, sleep=self.clock.sleep, seams=seams)[0]

    def wizard(self, step: sw.Step, *, replies: list[str] | None = None, answers: sw.Answers | None = None, commands: FakeCommands | None = None,
               env: dict[str, str] | None = None) -> tuple[int, str, list[str]]:
        out, asked = io.StringIO(), []
        queue = list(replies or [])

        def reply(prompt: str) -> str:
            asked.append(prompt)
            if not queue:
                raise AssertionError(f"an unexpected question: {prompt}\n{out.getvalue()}")
            item = queue.pop(0)
            if isinstance(item, BaseException):       # Ctrl-C or the end of input at this prompt
                raise item
            return item
        session = sw.Session(steps=(step,), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state_root,
                             runner=commands or FakeCommands(env or self.env, [ORIGIN]), answers=answers, interactive=answers is None, read_line=reply,
                             completion=lambda: sw.FactResult(True, "Test end."))
        return sw.run_wizard(session), out.getvalue(), asked

    def restarts(self) -> list[list[str]]:
        return [call for call in self.service.calls if call[1] in {"daemon-reload", "restart"}]

    def exec_line(self) -> str:
        return next(line for line in self.unit.read_text().splitlines() if line.startswith("ExecStart="))

    def assert_unchanged(self) -> None:
        self.assertEqual(self.original, self.unit.read_bytes())
        self.assertEqual([], self.restarts())

    # ---------------------------------------------------------------------------------------------- the question
    def test_the_default_is_no_and_nothing_changes(self) -> None:
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), answers=sw.Answers(confirmations={}, inputs={}))
        self.assertEqual(0, code, out)
        self.assertIn("Skipped by your choice", out)
        self.assert_unchanged()

    def test_on_a_single_machine_the_sign_in_page_is_offered_and_yes_is_the_default(self) -> None:
        step = self.step(lambda: dict(base.READY))
        self.assertEqual("The sign-in page (optional)", step.title)
        code, out, asked = self.wizard(step, replies=["", ADDRESS, "", "no", "x"])
        self.assertIn("Open the sign-in page on this machine", asked[0])
        self.assertIn("127.0.0.1:8766", asked[0])
        self.assertIn("[yes]", asked[0])
        self.assertNotIn("other machines", asked[0])
        self.assertIn("Nothing has been changed yet", out)       # the default yes reached the plan, which is still shown and asked
        self.assert_unchanged()

    def test_with_a_worker_listener_the_question_is_the_old_one_and_the_default_stays_no(self) -> None:
        text = self.unit.read_text()
        self.unit.write_text("".join(line.rstrip("\n") + " --worker-listen 127.0.0.1:8770\n" if line.startswith("ExecStart=") else line for line in text.splitlines(keepends=True)))
        code, out, asked = self.wizard(self.step(lambda: dict(base.READY)), replies=[""])
        self.assertEqual(0, code, out)
        self.assertIn("Must people reach the dashboard from other machines?", asked[0])
        self.assertIn("[no]", asked[0])
        self.assertIn("Skipped by your choice", out)

    def test_no_at_the_terminal_changes_nothing(self) -> None:
        code, out, asked = self.wizard(self.step(lambda: dict(base.READY)), replies=["no"])
        self.assertEqual(0, code, out)
        self.assertEqual(1, len(asked))
        self.assert_unchanged()

    def test_yes_shows_the_plan_and_no_to_the_plan_changes_nothing(self) -> None:
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, "", "no", "x"])
        self.assertIn("Nothing has been changed yet", out)
        self.assertIn("dashboard addresses: none", out)            # issues row 151: the saved dashboard addresses are not copied unless the person types them
        self.assert_unchanged()

    def test_yes_turns_the_listener_on_with_the_dashboard_addresses_that_were_typed(self) -> None:
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, ORIGIN, "yes"])
        self.assertEqual(0, code, out)
        self.assertIn(f"--api-listen {ADDRESS}", self.exec_line())
        self.assertIn(ORIGIN, self.exec_line())
        self.assertEqual(["daemon-reload", "restart"], [call[1] for call in self.restarts()])
        self.assertIn(f"The sign-in listener is on at {ADDRESS}", out)
        # Already on: the next run says so and asks nothing.
        code, out, asked = self.wizard(self.step(lambda: dict(base.READY)), replies=[])
        self.assertEqual((0, []), (code, asked), out)
        self.assertIn("Other machines can already reach the dashboard", out)

    def test_a_trailing_slash_is_taken_off_and_the_step_goes_on(self) -> None:
        """RC-ORIGIN-SLASH: the address as a browser shows it is accepted; the line says what is used."""
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, "https://host.example.lan/", "yes"])
        self.assertEqual(0, code, out)
        self.assertIn("Using https://host.example.lan (the trailing / is not part of a dashboard address).", " ".join(out.split()))
        self.assertIn("--api-allow-origin https://host.example.lan", self.exec_line())
        self.assertNotIn("is not an origin", out)

    def test_a_path_is_refused_with_the_form_to_type_and_the_question_is_asked_again(self) -> None:
        code, out, asked = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, "https://host.example.lan/dashboard", "https://host.example.lan", "yes"])
        self.assertEqual(0, code, out)
        self.assertIn("Remove /dashboard: type https://host.example.lan", " ".join(out.split()))
        self.assertEqual(2, sum("Dashboard addresses, as" in item for item in asked), asked)

    def test_a_refused_answer_makes_retry_ask_the_question_again(self) -> None:
        """An answer the plan refuses reaches the failure menu; there retry asks the question again (the same answer would fail the same way)."""
        busy = ADDRESS.rsplit(":", 1)[0] + ":8765"                # the read-only port is refused for the listener
        code, out, asked = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", busy, "none", "r", "yes", ADDRESS, "none", "yes"])
        self.assertEqual(0, code, out)
        words = " ".join(out.split())
        self.assertIn("R) retry: type the refused answer again", words)
        self.assertNotIn("C) change the answer", words)
        self.assertEqual(2, sum("Where the sign-in listener answers" in item for item in asked), asked)

    def test_typing_none_says_that_the_saved_addresses_stay_allowed(self) -> None:
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, "none", "yes"])
        self.assertEqual(0, code, out)
        self.assertNotIn(ORIGIN, self.exec_line())
        words = " ".join(out.split())
        self.assertIn(f"saved in the settings, and still allowed: {ORIGIN}", words)
        self.assertIn("forgecommand setup setting api_allow_origins --remove ADDRESS", words)

    def test_the_wizard_says_it_copies_the_saved_addresses_onto_the_start_line(self) -> None:
        _, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, ORIGIN, "no", "x"])
        words = " ".join(out.split())
        self.assertIn(f"These dashboard addresses were already saved in the settings: {ORIGIN}. The wizard copies them onto the controller's start line as well", words)
        for reply in ("", "none"):          # nothing typed: the start line carries nothing the person did not ask for
            _, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, reply, "no", "x"])
            self.assertNotIn("copies them onto", out)

    def test_the_start_lines_are_shown_whole_however_long(self) -> None:
        saved = [f"https://dashboard-number-{number}.long-name-for-the-example.test" for number in range(6)]
        _, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, " ".join(saved), "no", "x"], commands=FakeCommands(self.env, saved))
        after = next(line for line in out.splitlines() if "start line after:" in line)
        self.assertGreater(len(after), 400)
        for origin in saved:
            self.assertIn(f"--api-allow-origin {origin}", after)

    def test_the_saved_line_is_left_out_when_the_plan_already_lists_them(self) -> None:
        _, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, ORIGIN, "no", "x"])
        self.assertNotIn("still allowed", out)

    def test_an_answers_file_needs_its_own_true_before_anything_restarts(self) -> None:
        answers = sw.Answers(confirmations={}, inputs={STEP: {"remote_dashboard": True, "api_listen_address": ADDRESS}})
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), answers=answers)
        self.assertNotEqual(0, code)
        self.assertIn("turn_on_api_listener", out)
        self.assert_unchanged()
        answers = sw.Answers(confirmations={}, inputs={STEP: {"remote_dashboard": True, "api_listen_address": ADDRESS, "dashboard_origins": "none",
                                                              "turn_on_api_listener": True}})
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), answers=answers)
        self.assertEqual(0, code, out)
        self.assertIn(f"--api-listen {ADDRESS}", self.exec_line())
        self.assertNotIn(ORIGIN, self.exec_line())

    def test_a_replayed_yes_is_not_a_yes_to_restart(self) -> None:
        """--resume checks earlier steps again from their kept answers.  A kept yes to the question makes the step "not done"; it never restarts anything."""
        step = self.step(lambda: dict(base.READY))
        session = sw.Session(steps=(step,), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.state_root,
                             runner=FakeCommands(self.env, [ORIGIN]), interactive=True, read_line=lambda prompt: "yes")
        context = sw.StepContext(session, step)
        context.given.update({"remote_dashboard": True})
        session.replaying = True
        self.assertFalse(step.check(context).done)
        session.replaying = False
        self.assertEqual({"remote_dashboard": True}, context.kept_answers())     # a plain choice; never a yes to the change
        self.assertFalse(context.person_confirmed)
        self.assert_unchanged()

    def test_a_remembered_address_that_is_no_longer_valid_is_not_offered(self) -> None:
        self.assertIsNone(steps_module.remembered_listen_address("0.0.0.0:8766"))
        self.assertEqual(ADDRESS, steps_module.remembered_listen_address(ADDRESS))
        self.assertIsNone(steps_module.remembered_dashboard_addresses("https://dash.example.test/path"))

    # ---------------------------------------------------------------------------------------------- the first account
    def test_the_first_account_is_offered_through_the_account_commands_and_the_code_is_not_kept(self) -> None:
        made: dict[str, bool] = {"accounts": False, "ready": False}

        def account(args: list[str]) -> int:      # stands in for the child `forgecommand account ...`: it prints the code on the person's terminal only
            if args[1] == "create":
                made["accounts"] = True
            else:
                made["ready"] = True
            return 0
        commands = FakeCommands(self.env, [ORIGIN], account)
        code, out, _ = self.wizard(self.step(lambda: dict(made), connector=lambda host, port: made["ready"]), replies=["yes", ADDRESS, "", "yes", "Alex"], commands=commands)
        self.assertEqual(0, code, out)
        self.assertEqual([["account", "create", "Alex", "--role", "admin"], ["account", "setup-code", "Alex"]], commands.passed)
        self.assertIn("The account Alex was made and the listener is up", out)
        for path in self.base.rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET.encode(), path.read_bytes(), path)

    def test_an_interrupted_first_account_prompt_is_not_done_and_the_account_is_offered_again(self) -> None:
        """USE-07: Ctrl-C or the end of input at the name prompt leaves the step open, and the next run asks for the account again."""
        self.interrupted_account_prompt(KeyboardInterrupt())

    def test_the_end_of_input_at_the_first_account_prompt_is_not_done_either(self) -> None:
        self.interrupted_account_prompt(EOFError())

    def interrupted_account_prompt(self, interruption: BaseException) -> None:
        made: dict[str, bool] = {"accounts": False, "ready": False}

        def account(args: list[str]) -> int:
            made["accounts" if args[1] == "create" else "ready"] = True
            return 0
        commands = FakeCommands(self.env, [ORIGIN], account)
        step = self.step(lambda: dict(made), connector=lambda host, port: made["ready"])
        code, out, _ = self.wizard(step, replies=["yes", ADDRESS, "", "yes", interruption], commands=commands)
        self.assertNotEqual(0, code, out)
        self.assertNotIn("Done:", out)
        self.assertIn(f"--api-listen {ADDRESS}", self.exec_line())       # the listener was turned on before the prompt
        restarts = len(self.restarts())
        code, out, asked = self.wizard(step, replies=["Alex"], commands=commands)
        self.assertEqual(0, code, out)
        self.assertEqual(1, len(asked), asked)
        self.assertIn("first administrator", asked[0])
        self.assertEqual([["account", "create", "Alex", "--role", "admin"], ["account", "setup-code", "Alex"]], commands.passed)
        self.assertEqual(restarts, len(self.restarts()))                  # offering the account again restarts nothing

    def test_a_listener_that_is_on_with_an_account_is_done_and_asks_nothing(self) -> None:
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, "", "yes"])
        self.assertEqual(0, code, out)
        code, out, asked = self.wizard(self.step(lambda: dict(base.READY)), replies=[])
        self.assertEqual((0, []), (code, asked), out)
        self.assertIn("Done: Other machines can already reach", out)

    def test_no_to_the_account_command_is_reported_and_no_code_is_claimed(self) -> None:
        commands = FakeCommands(self.env, [ORIGIN], lambda args: 0)       # the person answered no: the command exits 0 and nothing is made
        code, out, _ = self.wizard(self.step(lambda: dict(base.NO_SIGN_IN), connector=lambda host, port: False), replies=["yes", ADDRESS, "", "yes", "Alex"],
                                   commands=commands)
        self.assertEqual(0, code, out)
        self.assertEqual([["account", "create", "Alex", "--role", "admin"]], commands.passed)
        self.assertIn("No account was made", out)
        self.assertNotIn("shown above", out)
        self.assertIn("forgecommand account create Alex --role admin", out)

    # ---------------------------------------------------------------------------------------------- container and Kubernetes
    def test_the_container_install_is_told_what_to_run_on_the_host(self) -> None:
        env = {**self.env, "FORGECOMMAND_CONTAINER": "1"}
        answers = sw.Answers(confirmations={}, inputs={STEP: {"remote_dashboard": True}})
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), answers=answers, commands=FakeCommands(env, []), env=env)
        self.assertNotEqual(0, code)
        self.assertIn("settings.sh plan --listen", out)
        self.assert_unchanged()
        on = {**env, "FORGECOMMAND_API_LISTEN": "0.0.0.0:8766"}
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), answers=answers, commands=FakeCommands(on, []), env=on)
        self.assertEqual(0, code, out)
        self.assertIn("Other machines can already reach the dashboard", out)

    def test_the_skip_words_name_setup_api_listener_only_on_a_workstation(self) -> None:
        """ECO-D-289: a container or Kubernetes reader is never sent to ``setup api-listener``, which refuses there."""
        answers = sw.Answers(confirmations={}, inputs={STEP: {"remote_dashboard": False}})
        _, out, _ = self.wizard(self.step(lambda: dict(base.READY)), answers=answers)
        self.assertIn("forgecommand setup api-listener --plan", out)
        env = {**self.env, "FORGECOMMAND_CONTAINER": "1"}
        code, out, _ = self.wizard(self.step(lambda: dict(base.READY)), answers=answers, commands=FakeCommands(env, []), env=env)
        self.assertEqual(0, code, out)
        self.assertIn("Skipped by your choice", out)
        self.assertIn("run this wizard again and answer yes.", out)
        self.assertNotIn("api-listener", out)

    def test_the_guide_says_a_new_controller_is_not_paused(self) -> None:
        """USE-17: a new controller reports Paused: no, so the guide must not say it stays paused until resumed."""
        text = (Path(__file__).resolve().parent.parent / "docs" / "guides" / "setup-wizard.md").read_text(encoding="utf-8")
        self.assertNotIn("stays paused", text)
        self.assertIn("A new controller is not paused, but it takes no work until a Fleet with fresh qualification is active", text)

    def test_the_guide_names_the_step_title_and_both_questions(self) -> None:
        text = (Path(__file__).resolve().parent.parent / "docs" / "guides" / "setup-wizard.md").read_text(encoding="utf-8")
        self.assertIn("### The sign-in page (optional)\n", text)
        self.assertIn("Open the sign-in page on this machine, at 127.0.0.1:8766, and then make the first administrator account?", text)
        self.assertIn("Must people reach the dashboard from other machines?", text)

    def test_the_guide_names_the_other_install_kinds_where_it_names_setup_api_listener(self) -> None:
        guides = Path(__file__).resolve().parent.parent / "docs" / "guides"
        self.assertIn("`forgecommand setup api-listener` makes the same change by itself.", (guides / "setup-wizard.md").read_text(encoding="utf-8"))
        self.assertIn("sh deploy/compose/settings.sh plan --listen 0.0.0.0:8766", (guides / "install-container.md").read_text(encoding="utf-8"))
        self.assertIn("listener.enabled=true", (guides / "install-kubernetes.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
