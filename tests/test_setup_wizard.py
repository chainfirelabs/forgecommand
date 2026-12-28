"""FC-41.1b: the setup wizard's step engine, plain look, resume record and answers file, with fake steps only."""
from __future__ import annotations

import io
import hashlib
import json
import os
import pty
import re
import select
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from tests import wizard_fakes as fakes

ROOT = Path(__file__).resolve().parents[1]
STEP_LINE = re.compile(r"Step (\d+) of (\d+): ")


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


class WizardWorld(unittest.TestCase):
    def setUp(self) -> None:
        fakes.use_path_shim(self)
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.base = Path(self._temporary.name)
        self.world = self.base / "world"
        self.world.mkdir()
        (self.world / "state").write_text("A")
        self.logs = self.base / "logs"
        self.logs.mkdir()
        self.bin = self.base / "bin"
        fakes.install_fake_command(self.bin)
        self.state_root = self.base / "state-root"
        self.env = {"PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "HOME": str(self.base), "FAKE_LOG_DIR": str(self.logs),
                    "FAKE_WORLD": str(self.world), "TERM": "xterm-256color"}

    def answers_file(self, content: object, *, mode: int = 0o600) -> Path:
        path = self.base / "answers.json"
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        path.chmod(mode)
        return path

    def run_wizard(self, steps: list[sw.Step], *, answers: Path | None = None, resume: bool = False, plain: bool = True,
                   completion: object = None, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = sw.run_from_arguments(resume=resume, answers_path=None if answers is None else str(answers), plain=plain, state_root=str(self.state_root),
                                     out=out, err=err, env=env or self.env, steps=steps, completion=completion, interactive=False)  # type: ignore[arg-type]
        return code, out.getvalue(), err.getvalue()

    def scripted(self, steps: list[sw.Step], replies: list[str], *, resume: sw.ResumeRecord | None = None, secrets: list[str] | None = None,
                 out: io.StringIO | None = None, completion: object = None) -> tuple[int, str, list[str]]:
        queue, prompts = list(replies), []

        def read_line(prompt: str) -> str:
            prompts.append(prompt)
            if not queue:
                raise EOFError
            return queue.pop(0)

        secret_queue = list(secrets or [])
        out = out or io.StringIO()
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env), interactive=True, resume=resume, read_line=read_line,
                             read_secret=lambda _prompt: secret_queue.pop(0), completion=completion)  # type: ignore[arg-type]
        return sw.run_wizard(session), out.getvalue(), prompts

    def record(self) -> dict[str, object]:
        return json.loads((self.state_root / sw.RECORD_NAME).read_text())

    def acts(self) -> list[str]:
        path = self.world / "acts.log"
        return path.read_text().split() if path.exists() else []

    def argv_log(self) -> list[list[str]]:
        path = self.logs / "argv.log"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


class EngineTests(WizardWorld):
    def test_steps_run_by_phase_then_registration_with_consecutive_numbers(self) -> None:
        steps = fakes.fake_steps(self.world) + [fakes.simple_step(self.world, "later", "prerequisites")]
        self.assertEqual(["prereqs", "later", "install", "model", "activate"], [step.name for step in sw.ordered_steps(steps)])
        answers = self.answers_file({"schema_version": "1.0", "confirmations": {"model": True}, "inputs": {"install": {"target": "example.test"}}})
        code, out, _ = self.run_wizard(steps, answers=answers)
        self.assertEqual(1, code)
        self.assertEqual([(str(n), "5") for n in range(1, 6)], STEP_LINE.findall(out))
        self.assertEqual(["prereqs", "later", "install", "model"], self.acts())
        self.assertEqual("example.test", (self.world / "done-install").read_text())

    def test_unknown_phase_duplicate_name_and_bad_name_are_refused(self) -> None:
        good = fakes.simple_step(self.world, "one", "models")
        with self.assertRaises(ValueError):
            sw.ordered_steps([sw.Step("two", "Two", "no such phase", good.check, good.act)])
        with self.assertRaises(ValueError):
            sw.ordered_steps([good, good])
        with self.assertRaises(ValueError):
            sw.ordered_steps([sw.Step("Bad Name", "x", "models", good.check, good.act)])

    def test_phases_are_in_the_fixed_order(self) -> None:
        self.assertEqual(("prerequisites", "install and configure", "service and readiness", "models", "Fleet and qualification and activation"), sw.PHASES)

    def test_a_step_that_is_never_in_answers_stops_the_scripted_run_with_the_interactive_command(self) -> None:
        for step in ("prereqs", "install", "model"):
            (self.world / f"done-{step}").write_text("x")
        answers = self.answers_file({"schema_version": "1.0", "confirmations": {"activate": True}})
        code, out, _ = self.run_wizard(fakes.fake_steps(self.world), answers=answers)
        self.assertEqual(1, code)
        self.assertIn("never run from an answers file", out)
        self.assertIn("To continue at a terminal, run:\n    forgecommand setup wizard --resume", out)
        self.assertNotIn("activate", self.acts())
        self.assertFalse((self.world / "done-activate").exists())
        self.assertIn("Not complete", out)

    def test_answers_mode_never_builds_an_activation_command(self) -> None:
        def act(context: sw.StepContext) -> None:
            context.passthrough(["fleet", "activate"])

        step = sw.Step("activate", "Activate", "Fleet and qualification and activation", lambda _c: sw.FactResult(False, "not active"), act, never_in_answers=True)
        answers = self.answers_file({"schema_version": "1.0", "confirmations": {"activate": True}})
        self.run_wizard([step], answers=answers)
        flat = [word for argv in self.argv_log() for word in argv]
        self.assertNotIn("activate", flat)
        self.assertNotIn("confirm-activation", flat)

    def test_a_missing_confirmation_stops_at_that_step(self) -> None:
        answers = self.answers_file({"schema_version": "1.0", "confirmations": {"model": False}, "inputs": {"install": {"target": "example.test"}}})
        code, out, _ = self.run_wizard(fakes.fake_steps(self.world), answers=answers)
        self.assertEqual(1, code)
        self.assertEqual(["prereqs", "install"], self.acts())
        self.assertIn("does not say true to confirm this step", out)
        self.assertIn("forgecommand setup wizard --resume", out)

    def test_a_missing_answer_stops_at_that_step_not_with_a_default(self) -> None:
        answers = self.answers_file({"schema_version": "1.0"})
        code, out, _ = self.run_wizard(fakes.fake_steps(self.world), answers=answers)
        self.assertEqual(1, code)
        self.assertIn("has no answer 'target'", out)
        self.assertFalse((self.world / "done-install").exists())

    def test_a_run_with_no_steps_is_not_complete_and_creates_nothing(self) -> None:
        code, out, _ = self.run_wizard([])
        self.assertEqual(1, code)
        self.assertIn("setup is not complete", out)
        self.assertNotIn("succeeded", out.lower())
        self.assertFalse(self.state_root.exists())

    def test_complete_only_when_the_controller_check_says_so(self) -> None:
        for name in ("prereqs", "install", "model", "activate"):
            (self.world / f"done-{name}").write_text("x")
        steps = fakes.fake_steps(self.world)
        code, out, _ = self.run_wizard(steps)
        self.assertEqual(1, code)
        self.assertIn("Not complete: setup is not complete", out)
        self.assertNotIn("succeeded", out.lower())
        code, out, _ = self.run_wizard(steps, completion=lambda: sw.FactResult(False, "no active Fleet"))
        self.assertEqual((1, True), (code, "Not complete: no active Fleet" in out))
        code, out, _ = self.run_wizard(steps, completion=lambda: sw.FactResult(True, "the Fleet is active and qualified"))
        self.assertEqual((0, True), (code, "Complete: the Fleet is active and qualified" in out))

    def test_no_reference_to_a_settings_menu(self) -> None:
        source = (ROOT / "src/forgecommand/setup_wizard.py").read_text().lower()
        self.assertNotIn("settings menu", source)
        _, out, _ = self.run_wizard(fakes.fake_steps(self.world))
        self.assertNotIn("settings menu", out.lower())

    def test_a_step_check_that_breaks_is_not_done(self) -> None:
        def check(_context: sw.StepContext) -> sw.FactResult:
            raise RuntimeError("boom")

        step = sw.Step("odd", "Odd", "models", check, lambda _c: None)
        code, out, _ = self.run_wizard([step], answers=self.answers_file({"schema_version": "1.0"}))
        self.assertEqual(1, code)
        self.assertIn("The check could not run (RuntimeError).", out)
        self.assertNotIn("boom", out)


class CompleteNextStepsTests(WizardWorld):
    """P4-07: the Complete ending says the controller and workers are paused, names the two resume commands for where setup ran, and gives the dashboard address."""

    DONE = staticmethod(lambda: sw.FactResult(True, "the Fleet is active and qualified"))

    def finish(self, env: dict[str, str], *, origins: list[str] | None = None, status: dict | None = None, answers: sw.Answers | None = None) -> str:
        from unittest import mock
        status = status if status is not None else ({"enabled": True, "address": "127.0.0.1:8766", "allowed_origins": origins} if origins else {"enabled": False, "allowed_origins": []})
        with mock.patch("forgecommand.intents.api_listener_status", return_value=status), mock.patch("forgecommand.config.Settings.from_root", return_value=mock.Mock(database=self.base / "db" / "c.db")):
            code, out, _err = self._run_complete(env, answers)
        self.assertEqual(0, code, out)
        self.assertNotIn("\x1b", out)
        return out

    def _run_complete(self, env: dict[str, str], answers: sw.Answers | None = None) -> tuple[int, str, str]:
        out = io.StringIO()
        session = sw.Session(steps=[fakes.simple_step(self.world, "only", "prerequisites")], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(env), answers=answers or sw.Answers({}, {}), interactive=False, completion=self.DONE)
        return sw.run_wizard(session), out.getvalue(), ""

    def test_native_names_both_commands_and_the_address(self) -> None:
        text = self.finish(self.env, origins=["http://127.0.0.1:8766"])
        self.assertIn("Complete:", text)
        self.assertIn("If either is, these commands start work:", text)
        self.assertRegex(text, r"(?m)^\s+forgecommand resume$")
        self.assertRegex(text, r"(?m)^\s+forgecommand workers resume$")
        self.assertIn("Then open the dashboard: http://127.0.0.1:8766", text)

    def test_native_with_the_listener_off_says_so_and_names_doctor(self) -> None:
        text = self.finish(self.env)
        self.assertIn("the browser listener is not running", text)
        self.assertIn("`forgecommand doctor` shows its state.", text)
        self.assertIn("answer yes when it asks to open the sign-in page", text)
        self.assertNotIn("api_allow_origins", text)
        self.assertNotIn("controller.json", text)

    def test_no_allowed_origin_gives_the_listeners_own_address(self) -> None:
        text = self.finish(self.env, status={"enabled": True, "address": "127.0.0.1:8770", "allowed_origins": []})
        self.assertIn("Then open the dashboard: http://127.0.0.1:8770", text)

    def test_a_listener_waiting_for_sign_in_says_so(self) -> None:
        text = self.finish(self.env, status={"enabled": True, "address": "127.0.0.1:8770", "allowed_origins": [], "waiting_for_token": True})
        self.assertIn("http://127.0.0.1:8770. It answers once someone has a way to sign in; `forgecommand doctor` names the command", text)

    def test_a_stale_record_is_not_an_address(self) -> None:
        text = self.finish(self.env, status={"enabled": False, "stale": True, "address": None, "allowed_origins": ["http://127.0.0.1:8766"]})
        self.assertNotIn("Then open the dashboard", text)

    def test_container_uses_the_host_compose_exec_form(self) -> None:
        text = self.finish({**self.env, "FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_ROOT": str(self.base / "state-volume")}, origins=["http://127.0.0.1:8766"])
        self.assertIn("docker compose exec forgecommand forgecommand resume", text)
        self.assertIn("docker compose exec forgecommand forgecommand workers resume", text)
        self.assertIn("Then open the dashboard: http://127.0.0.1:8766", text)

    def test_the_pods_own_wizard_stays_silent_because_its_host_half_prints_the_steps(self) -> None:
        text = self.finish({**self.env, "FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": "1"})
        self.assertNotIn("To start work", text)

    def test_the_styled_summary_after_the_alternate_screen_shows_them(self) -> None:
        from unittest import mock
        out = io.StringIO()
        session = sw.Session(steps=[fakes.simple_step(self.world, "only", "prerequisites")], look=sw.Look(True, False, width=70, rows=24), out=out, err=io.StringIO(),
                             state_root=self.state_root, runner=sw.CommandRunner(self.env), interactive=True, read_line=lambda _p: "", completion=self.DONE)
        with mock.patch("forgecommand.intents.api_listener_status", return_value={"enabled": True, "address": "127.0.0.1:8766", "allowed_origins": ["http://127.0.0.1:8766"]}), \
                mock.patch("forgecommand.config.Settings.from_root", return_value=mock.Mock(database=self.base / "db" / "c.db")):
            self.assertEqual(0, sw.run_wizard(session))
        text = out.getvalue()
        after = text[text.rindex("\x1b[?1049l"):]
        self.assertIn("Setup is complete.", after)
        self.assertIn("forgecommand resume", after)
        self.assertIn("forgecommand workers resume", after)
        self.assertIn("Then open the dashboard: http://127.0.0.1:8766", after)
        self.assertEqual(1, after.count("Setup is complete."), after)

    def test_the_listener_being_off_is_said_to_be_expected_unless_this_setup_asked_for_one(self) -> None:
        text = self.finish(self.env)
        self.assertIn("which is expected because this setup did not ask for one", text)
        asked = self.finish(self.env, answers=sw.Answers({}, {"configure": {"dashboard_port": 8800}}))
        self.assertNotIn("which is expected", asked)
        self.assertIn("This setup asked for a dashboard port", asked)
        self.assertIn("`forgecommand doctor` shows its state and what to run", asked)
        self.assertNotIn("--api-listen", text + asked)


class NoTerminalTests(WizardWorld):
    def test_without_a_terminal_or_an_answers_file_a_question_stops_the_run_plainly(self) -> None:
        code, out, _ = self.run_wizard(fakes.fake_steps(self.world))      # not interactive, no answers file
        self.assertEqual(1, code)
        self.assertIn("needs a terminal (or an answers file)", out)
        self.assertIn("forgecommand setup wizard --resume", out)
        self.assertEqual(["prereqs", "install"], self.acts(), "install started, asked its question, and the run stopped there")
        self.assertFalse((self.world / "done-install").exists())

    def test_answers_mode_answers_a_commands_own_prompt_only_after_an_explicit_true(self) -> None:
        for confirmed, applied in ((True, True), (False, False)):
            with self.subTest(confirmed=confirmed):
                (self.world / "applied").unlink(missing_ok=True)
                (self.world / "state").write_text("A")
                step = fakes.passthrough_step(self.world)
                step = sw.Step(step.name, step.title, step.phase, step.check, step.act, confirm="Turn the example setting on.")
                answers = self.answers_file({"schema_version": "1.0", "confirmations": {"cloud": confirmed}})
                code, out, _ = self.run_wizard([step], answers=answers)
                self.assertEqual(applied, (self.world / "applied").exists())
                self.assertEqual(1, code)
                self.assertEqual(not applied, "does not say true to confirm" in out)


class InteractiveTests(WizardWorld):
    def test_failure_screen_offers_retry_change_and_exit_with_the_resume_command(self) -> None:
        (self.world / "fail-install").write_text("")
        code, out, prompts = self.scripted(fakes.fake_steps(self.world), ["example.test", "2", "other.test", "1", "3"], out=io.StringIO())
        self.assertEqual(1, code)
        self.assertIn("Failed: the fake step install could not finish", out)
        for words in ("R) retry", "C) change the answer", "X) exit", "S) start over"):
            self.assertIn(words, out)
        self.assertIn("Stopped at step 2 of 4. Nothing was undone.\nTo continue later, run:\n    forgecommand setup wizard --resume\n", out)
        self.assertEqual(1, out.count("Step 2 of 4:"), "a retry does not renumber or repeat the step header")
        self.assertEqual(["Value for install: ", "Choose R, C, X or S: ", "Value for install: ", "Choose R, C, X or S: ", "Choose R, C, X or S: "], prompts)

    def test_a_step_that_asks_nothing_does_not_offer_to_change_the_answer(self) -> None:
        def check(_context: sw.StepContext) -> sw.FactResult:
            return sw.FactResult(False, "Git is not installed")

        def act(_context: sw.StepContext) -> None:
            raise sw.WizardError("Install Git, then choose retry.")

        step = sw.Step("git", "Git is installed", sw.default_steps()[0].phase, check, act, asks_questions=False)
        code, out, prompts = self.scripted([step], ["2"], out=io.StringIO())
        self.assertEqual(1, code)
        self.assertNotIn("change the answer", out)
        self.assertNotIn("C)", out)
        self.assertIn("R) retry", out)
        self.assertIn("S) start over", out)
        self.assertEqual("Choose R, X or S: ", prompts[0])
        self.assertIn("Stopped at step 1 of 1. Nothing was undone.", out, "the digit 2 is exit when there is no change option")

    def test_the_explanation_a_step_gives_is_printed_once_however_often_it_is_retried(self) -> None:
        explained = "The configuration folder is where the agent tool keeps its settings."

        def check(_context: sw.StepContext) -> sw.FactResult:
            return sw.FactResult(False, "not configured")

        def act(context: sw.StepContext) -> None:
            context.say_once(explained)
            raise sw.WizardError("The folder does not exist.")

        step = sw.Step("configure", "Configured", sw.default_steps()[0].phase, check, act)
        code, out, _ = self.scripted([step], ["1", "2", "1", "3"], out=io.StringIO())
        self.assertEqual(1, code)
        self.assertEqual(1, out.count(explained), out)

    def test_the_agent_tool_explanation_goes_through_say_once(self) -> None:
        source = (ROOT / "src" / "forgecommand" / "setup_wizard_steps.py").read_text(encoding="utf-8")
        self.assertIn("context.say_once(_OMP_CONFIG_EXPLAINED)", source)
        self.assertNotIn("context.say(_OMP_CONFIG_EXPLAINED)", source)

    def test_in_a_kubernetes_pod_the_continue_later_line_names_the_host_half_not_docker_compose(self) -> None:
        # The chart sets both signals in the pod; the Kubernetes one wins, so the person is sent to the host half, never to `docker compose exec` (P2-02 follow-up).
        self.env = {**self.env, "FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": "1", "FORGECOMMAND_ROOT": str(self.base)}
        (self.world / "fail-install").write_text("")
        code, out, _ = self.scripted(fakes.fake_steps(self.world), ["example.test", "3"], out=io.StringIO())
        self.assertEqual(1, code)
        self.assertIn("To continue later, run:\n    forgecommand setup kubernetes --resume\n", out)
        self.assertNotIn("docker", out)
        self.assertNotIn("compose", out)

    def test_retry_then_success_keeps_numbers_consecutive(self) -> None:
        (self.world / "once-install").write_text("")
        code, out, _ = self.scripted(fakes.fake_steps(self.world)[:3], ["example.test", "1"])
        self.assertEqual(1, code)           # the last step has no final check yet, so setup is not complete
        self.assertEqual([("1", "3"), ("2", "3"), ("3", "3")], STEP_LINE.findall(out))
        self.assertEqual(1, out.count("Failed:"))
        self.assertEqual(["prereqs", "install", "install", "activate"], self.acts())

    def test_resume_after_an_exit_at_each_step(self) -> None:
        names = ["prereqs", "install", "model", "activate"]
        replies = {"install": ["example.test"], "model": ["yes"]}
        for index, failing in enumerate(names):
            with self.subTest(step=failing):
                for leftover in self.world.glob("done-*"):
                    leftover.unlink()
                (self.world / f"fail-{failing}").write_text("")
                steps = fakes.fake_steps(self.world)
                script: list[str] = []
                for name in names[: index + 1]:
                    script += replies.get(name, [])
                script.append("3")
                code, out, _ = self.scripted(steps, script)
                self.assertEqual(1, code)
                self.assertIn("forgecommand setup wizard --resume", out)
                self.assertEqual(failing, self.record()["reached_step"])
                self.assertEqual(0o600, stat.S_IMODE((self.state_root / sw.RECORD_NAME).stat().st_mode))
                note = self.state_root / (sw.RECORD_NAME + sw.DIGEST_NOTE_SUFFIX)       # what `setup reset` checks before it removes the record
                self.assertEqual(hashlib.sha256((self.state_root / sw.RECORD_NAME).read_bytes()).hexdigest() + "\n", note.read_text())
                self.assertEqual(0o600, stat.S_IMODE(note.stat().st_mode))
                self.assertEqual([], list(self.state_root.glob(".wizard-*")))
                (self.world / f"fail-{failing}").unlink()
                record = sw.read_record(self.state_root)
                script = []
                for name in names[index:]:
                    script += replies.get(name, [])
                code, out, _ = self.scripted(steps, script, resume=record)
                self.assertIn("Resuming. Last time you stopped at step", out)
                for name in names:
                    self.assertTrue((self.world / f"done-{name}").exists(), name)

    def test_declining_the_confirmation_changes_nothing(self) -> None:
        (self.world / "done-prereqs").write_text("")
        (self.world / "done-install").write_text("")
        code, out, _ = self.scripted(fakes.fake_steps(self.world), ["no"])
        self.assertEqual(1, code)
        self.assertIn("you chose not to go ahead", out)
        self.assertFalse((self.world / "done-model").exists())

    def test_an_exception_with_a_secret_in_its_message_shows_only_its_class(self) -> None:
        def act(_context: sw.StepContext) -> None:
            raise ValueError("token=SENTINEL-IN-EXCEPTION")

        step = sw.Step("odd", "Odd", "models", lambda _c: sw.FactResult(False, "not yet"), act)
        _, out, _ = self.scripted([step], ["3"])
        self.assertIn("The step stopped unexpectedly (ValueError).", out)
        self.assertNotIn("SENTINEL-IN-EXCEPTION", out)

    def test_input_ending_at_a_question_inside_a_step_says_input_ended_and_how_to_continue(self) -> None:
        def act(context: sw.StepContext) -> None:
            context.choice("which", "Use the first one? ")

        step = sw.Step("asks", "Asks", "models", lambda _c: sw.FactResult(False, "not yet"), act)
        code, out, _ = self.scripted([step], [])
        self.assertEqual(1, code)
        self.assertIn("input ended. To continue, run:", out)
        self.assertNotIn("stopped unexpectedly", out)
        self.assertNotIn("EOFError", out)


class FilesAreUntrustedTests(WizardWorld):
    def test_a_record_writable_by_others_is_refused_and_nothing_runs(self) -> None:
        sw.write_record(self.state_root, sw.ResumeRecord())
        for mode in (0o660, 0o606, 0o666):
            (self.state_root / sw.RECORD_NAME).chmod(mode)
            code, out, err = self.run_wizard(fakes.fake_steps(self.world), resume=True)
            self.assertEqual(1, code)
            self.assertIn("can be changed by other users", err)
            self.assertEqual("", out)
        self.assertEqual([], self.acts())

    def test_a_bad_record_is_refused(self) -> None:
        sw.write_record(self.state_root, sw.ResumeRecord())
        path = self.state_root / sw.RECORD_NAME
        digest = "a" * 64
        for body in ("not json", "[]", "{" + '"a": 1, ' * (sw.RECORD_MAX_BYTES // 8) + '"b": 2}',
                     json.dumps({"schema_version": "2.0", "reached_step": "", "steps": {}}),
                     json.dumps({"schema_version": "1.0", "reached_step": "", "steps": {}, "extra": 1}),
                     json.dumps({"schema_version": "1.0", "reached_step": "Not A Name", "steps": {}}),
                     json.dumps({"schema_version": "1.0", "reached_step": "", "steps": {"prereqs": {"input_digest": "short"}}}),
                     json.dumps({"schema_version": "1.0", "reached_step": "", "steps": {"prereqs": {"input_digest": digest, "secret": "x"}}}),
                     '{"schema_version": "1.0", "schema_version": "1.0", "reached_step": "", "steps": {}}',
                     '{"schema_version": "1.0", "reached_step": NaN, "steps": {}}'):
            path.write_text(body)
            path.chmod(0o600)
            code, _, err = self.run_wizard(fakes.fake_steps(self.world), resume=True)
            self.assertEqual(1, code, body[:40])
            self.assertTrue(err.strip(), body[:40])
        self.assertEqual([], self.acts())

    def test_a_record_that_is_a_link_or_belongs_to_nobody_we_trust_is_refused(self) -> None:
        self.state_root.mkdir()
        target = self.base / "elsewhere.json"
        target.write_text(json.dumps(sw.ResumeRecord().to_object()))
        target.chmod(0o600)
        (self.state_root / sw.RECORD_NAME).symlink_to(target)
        code, _, err = self.run_wizard(fakes.fake_steps(self.world), resume=True)
        self.assertEqual(1, code)
        self.assertIn("could not be opened", err)

    def test_resume_with_no_record_says_so_plainly(self) -> None:
        code, _, err = self.run_wizard(fakes.fake_steps(self.world), resume=True)
        self.assertEqual(1, code)
        self.assertIn("nothing to resume", err)

    def test_a_forged_record_claiming_everything_done_never_skips_a_step(self) -> None:
        forged = sw.ResumeRecord(reached_step="activate", digests={name: "b" * 64 for name in ("prereqs", "install", "model", "activate")})
        sw.write_record(self.state_root, forged)
        answers = self.answers_file({"schema_version": "1.0", "confirmations": {"model": True}, "inputs": {"install": {"target": "example.test"}}})
        code, out, _ = self.run_wizard(fakes.fake_steps(self.world), answers=answers, resume=True)
        self.assertEqual(1, code)
        self.assertEqual(["prereqs", "install", "model"], self.acts(), "every step with a fact that is not done ran")
        self.assertIn("Not done: prereqs is not in place yet", out)

    def test_a_record_cannot_make_a_done_step_run_again_or_a_missing_step_count(self) -> None:
        (self.world / "done-prereqs").write_text("")
        sw.write_record(self.state_root, sw.ResumeRecord(reached_step="gone-step"))
        _, out, _ = self.run_wizard(fakes.fake_steps(self.world)[2:3], answers=self.answers_file({"schema_version": "1.0"}), resume=True)
        self.assertIn("Done: prereqs is in place", out)
        self.assertEqual([], self.acts())

    def test_the_record_holds_only_the_cursor_and_digests(self) -> None:
        answers = self.answers_file({"schema_version": "1.0", "confirmations": {"model": True}, "inputs": {"install": {"target": "example.test"}}})
        self.run_wizard(fakes.fake_steps(self.world), answers=answers)
        raw = (self.state_root / sw.RECORD_NAME).read_text()
        data = json.loads(raw)
        self.assertEqual({"schema_version", "reached_step", "steps", "install_started_at"}, set(data))   # QF-1: the start time is the only other field
        self.assertEqual("activate", data["reached_step"])
        for entry in data["steps"].values():
            self.assertRegex(entry["input_digest"], r"^[0-9a-f]{64}$")
            self.assertLessEqual(set(entry), {"input_digest", "answers"})
        # R16: the answers a person gave are kept (so a resume does not ask again), under "answers" only; a confirmation is not an answer and is never kept
        self.assertEqual(1, raw.count("example.test"))
        self.assertEqual({"target": "example.test"}, data["steps"]["install"]["answers"])
        self.assertNotIn("answers", data["steps"]["model"])
        self.assertEqual(sw.input_digest({"target": "example.test"}), data["steps"]["install"]["input_digest"])

    def test_an_answers_file_writable_by_others_is_refused(self) -> None:
        for mode in (0o620, 0o602, 0o666):
            path = self.answers_file({"schema_version": "1.0"}, mode=mode)
            code, out, err = self.run_wizard(fakes.fake_steps(self.world), answers=path)
            self.assertEqual((1, ""), (code, out))
            self.assertIn("can be changed by other users", err)
        self.assertEqual([], self.acts())

    def test_a_bad_answers_file_is_refused(self) -> None:
        bad = [
            "not json", "[]", json.dumps({"schema_version": "9.9"}), json.dumps({"schema_version": "1.0", "extra": {}}),
            json.dumps({"schema_version": "1.0", "confirmations": {"model": "true"}}),
            json.dumps({"schema_version": "1.0", "confirmations": {"model": 1}}),
            json.dumps({"schema_version": "1.0", "confirmations": {"nonexistent": True}}),
            json.dumps({"schema_version": "1.0", "inputs": {"install": {"api_key": "x"}}}),
            json.dumps({"schema_version": "1.0", "inputs": {"install": {"password": "x"}}}),
            json.dumps({"schema_version": "1.0", "inputs": {"install": {"Target": "x"}}}),
            json.dumps({"schema_version": "1.0", "inputs": {"install": {"target": ["x"]}}}),
            json.dumps({"schema_version": "1.0", "inputs": {"install": {"target": "a\x1b[2Jb"}}}),
            json.dumps({"schema_version": "1.0", "inputs": {"install": {"target": "x" * 600}}}),
            '{"schema_version": "1.0", "schema_version": "1.0"}',
            '{"schema_version": "1.0", "confirmations": {"model": true, "model": true}}',
            " " * (sw.ANSWERS_MAX_BYTES + 1) + "{}",
        ]
        for content in bad:
            path = self.answers_file(content)
            code, out, err = self.run_wizard(fakes.fake_steps(self.world), answers=path)
            self.assertEqual((1, ""), (code, out), content[:50])
            self.assertTrue(err.strip(), content[:50])
        self.assertEqual([], self.acts())

    def test_an_answers_file_may_name_a_stored_key_but_not_hold_one(self) -> None:
        good = self.answers_file({"schema_version": "1.0", "inputs": {"install": {"stored_key_name": "primary"}}})
        self.assertEqual("primary", sw.load_answers(good).inputs["install"]["stored_key_name"])

    def test_an_answers_file_that_is_a_link_is_refused(self) -> None:
        real = self.answers_file({"schema_version": "1.0"})
        link = self.base / "link.json"
        link.symlink_to(real)
        code, _, err = self.run_wizard(fakes.fake_steps(self.world), answers=link)
        self.assertEqual(1, code)
        self.assertIn("could not be opened", err)


class LookTests(WizardWorld):
    def test_plain_has_no_escape_byte_in_every_way_to_get_it(self) -> None:
        hostile = sw.Step("odd", "Title \x1b[31mred", "models", lambda _c: sw.FactResult(False, "reason \x1b[2J here\x07"),
                          lambda _c: (_ for _ in ()).throw(sw.WizardError("failure \x1b]0;x\x07 text")))
        cases = {"flag": (True, {"TERM": "xterm"}, _Terminal()), "no_color": (False, {"TERM": "xterm", "NO_COLOR": "1"}, _Terminal()),
                 "dumb": (False, {"TERM": "dumb"}, _Terminal()), "unset_term": (False, {}, _Terminal()), "not_a_terminal": (False, {"TERM": "xterm"}, io.StringIO())}
        for label, (plain, env, stream) in cases.items():
            with self.subTest(look=label):
                self.assertFalse(sw.resolve_look(plain, env, stream).styled)
                session = sw.Session(steps=[hostile], look=sw.resolve_look(plain, env, stream), out=stream, err=io.StringIO(), state_root=self.state_root,
                                     runner=sw.CommandRunner(self.env), answers=sw.Answers({}, {}), interactive=False)
                sw.run_wizard(session)
                self.assertNotIn("\x1b", stream.getvalue())
                self.assertNotIn("\x07", stream.getvalue())
                self.assertIn("Step 1 of 1: Title [31mred", stream.getvalue())

    def test_styled_look_adds_colour_but_states_stay_in_words_and_hostile_escapes_stay_out(self) -> None:
        stream = _Terminal()
        look = sw.resolve_look(False, {"TERM": "xterm-256color"}, stream)
        self.assertTrue(look.styled)
        hostile = sw.Step("odd", "Title", "models", lambda _c: sw.FactResult(False, "reason \x1b[2J here"), lambda _c: None)
        session = sw.Session(steps=[hostile], look=look, out=stream, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env), answers=sw.Answers({}, {}), interactive=False)
        sw.run_wizard(session)
        text = stream.getvalue()
        self.assertIn("\x1b[", text)
        self.assertNotIn("\x1b[2J", text)
        plain_words = re.sub(r" +", " ", re.sub(r"\x1b\[[0-9;]*m", "", text))
        for words in ("[ STEP 1 OF 1 ]", "║ Title ", " NOT DONE reason [2J here", " FAILED reason [2J here", " NOT COMPLETE setup is not complete."):
            self.assertIn(words, plain_words)

    def styled_run(self, env: dict[str, str], title: str = "Register a local model", reason: str = "no model is registered yet") -> str:
        stream = _Terminal()
        look = sw.resolve_look(False, env, stream)
        step = sw.Step("odd", title, "models", lambda _c: sw.FactResult(False, reason),
                       lambda _c: (_ for _ in ()).throw(sw.WizardError("failure \x1b[2J \x1b]0;x\x07 text")))
        session = sw.Session(steps=[step], look=look, out=stream, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env), answers=sw.Answers({}, {"odd": {}}), interactive=False)
        sw.run_wizard(session)
        return stream.getvalue()

    def test_truecolour_look_has_bracketed_states_and_the_orange_token(self) -> None:
        for colorterm in ("truecolor", "24bit"):
            with self.subTest(colorterm=colorterm):
                text = self.styled_run({"TERM": "xterm-256color", "COLORTERM": colorterm})
                self.assertIn("[ FAILED ]", text)
                self.assertIn("[ NOT DONE ]", text)
                self.assertIn("[ NOT COMPLETE ]", text)
                self.assertIn("38;2;247;148;29", text, "--primary orange")
                self.assertIn("38;2;139;45;26", text, "--ember")
                self.assertIn("╔", text)
                self.assertIn("<", sw.Look(True, True).key("R", "retry", "1"))

    def test_sixteen_colour_look_uses_inverse_blocks_and_no_truecolour(self) -> None:
        text = self.styled_run({"TERM": "xterm-256color"})
        self.assertNotRegex(text, r"\x1b\[[0-9;]*[34]8;2;")
        self.assertIn("\x1b[1;7;31m FAILED \x1b[0m", text)
        self.assertIn("\x1b[1;7;33m NOT DONE \x1b[0m", text)
        self.assertIn("\x1b[1;7;32m DONE \x1b[0m", sw.Look(True, False).state("Done"))
        self.assertNotIn("[ FAILED ]", text)

    def test_plain_look_has_no_escape_byte_and_no_box_art(self) -> None:
        for env in ({"TERM": "xterm", "NO_COLOR": "1"}, {"TERM": "dumb"}, {"TERM": "xterm", "COLORTERM": "truecolor", "NO_COLOR": "1"}):
            with self.subTest(env=env):
                text = self.styled_run(env)
                self.assertNotIn("\x1b", text)
                self.assertNotRegex(text, "[\u2500-\u259f]")
                self.assertIn("Failed: ", text)
                self.assertIn("Step 1 of 1: Register a local model", text)

    def test_styled_look_strips_a_childs_escape_from_step_text_and_stays_within_80_columns(self) -> None:
        for env in ({"TERM": "xterm"}, {"TERM": "xterm", "COLORTERM": "truecolor"}):
            with self.subTest(env=env):
                text = self.styled_run(env, title="Title \x1b[2J long " + "word " * 30, reason="reason \x1b]0;x\x07 here")
                self.assertNotIn("\x1b[2J", text)
                self.assertNotIn("\x1b]", text)
                self.assertNotIn("\x07", text)
                stripped = re.sub(r"\x1b\[[0-9;]*m", "", text)
                self.assertIn("reason ]0;x here", stripped)
                framed = [row for row in stripped.splitlines() if "forgecommand " not in row]      # a too-wide command is printed whole
                self.assertLessEqual(max(len(row) for row in framed), 80)
                self.assertTrue(all("run: forgecommand " in row for row in stripped.splitlines() if len(row) > 80))


    def test_styled_look_prints_a_too_wide_command_whole_outside_the_frame(self) -> None:
        command = "forgecommand setup wizard --resume --state-root /" + "a" * 80       # FC-44c look: a command whose one word is wider than the frame
        for look in (sw.Look(True, True), sw.Look(True, False)):
            with self.subTest(truecolor=look.truecolor):
                self.assertEqual(look.panel_line(f"To continue, run: {command}"), f"To continue, run: {command}")
                self.assertIn("║", look.panel_line("To continue, run: forgecommand setup wizard --resume"))


class RunnerTests(WizardWorld):
    def test_pass_through_answers_the_commands_own_prompt_after_the_state_moved(self) -> None:
        for answer, applied in (("y", True), ("n", False)):
            with self.subTest(answer=answer):
                for leftover in (self.world / "applied", self.logs / "argv.log"):
                    leftover.unlink(missing_ok=True)
                (self.world / "state").write_text("A")
                code, out = run_in_pty([sys.executable, "-m", "tests.wizard_fakes", str(self.world), "pass", "--plain", "--state-root", str(self.state_root)],
                                       self.env, [("Not done: the setting is A", None), ("(it is now B). Apply? [y/N] ", answer)]
                                       + ([] if applied else [("Choose R, C, X or S: ", "3")]))
                self.assertIn("Not done: the setting is A", out, "the wizard's screen showed the old state")
                self.assertIn("This will change the setting (it is now B)", out, "the command's own text showed the new state")
                self.assertEqual(applied, (self.world / "applied").exists())
                if applied:
                    self.assertEqual("B", (self.world / "applied").read_text())
                flat = [word for argv in self.argv_log() for word in argv]
                self.assertNotIn("--yes", flat)
                self.assertNotIn("-y", flat)
                self.assertEqual([["settings", "set", "cloud", "on"]], self.argv_log())
                self.assertEqual(applied, "Done: the setting is B" in out)
                self.assertEqual(not applied, "Failed: the command did not apply the change" in out)

    def test_the_runner_refuses_yes_and_non_text_arguments_and_never_uses_a_shell(self) -> None:
        runner = sw.CommandRunner(self.env)
        with self.assertRaises(sw.WizardError):
            runner.capture(["settings", "set", "--yes"])
        with self.assertRaises(sw.WizardError):
            runner.passthrough(["settings", "-y"])
        with self.assertRaises(sw.WizardError):
            runner.capture(["x", sw.Secret("s")])        # type: ignore[list-item]
        outcome = runner.capture(["models", "list; touch " + str(self.base / "pwned")])
        self.assertEqual({"ok": True}, outcome.data)
        self.assertFalse((self.base / "pwned").exists())
        self.assertIn("--json", self.argv_log()[-1])

    def test_apply_plan_needs_the_persons_yes_and_a_real_digest(self) -> None:
        digest = "c" * 64
        seen: list[str] = []

        def act(context: sw.StepContext) -> None:
            context.apply_plan(["setup", "apply", "--plan", "plan.json"], "short")

        def act_ok(context: sw.StepContext) -> None:
            seen.append(str(context.apply_plan(["setup", "apply", "--plan", "plan.json"], digest).data))

        failing = sw.Step("one", "One", "install and configure", lambda _c: sw.FactResult(False, "no"), act, confirm="Apply the plan.")
        working = sw.Step("two", "Two", "install and configure", lambda _c: sw.FactResult(False, "no"), act_ok, confirm="Apply the plan.")
        self.scripted([failing], ["yes", "3"])
        self.assertEqual([], self.argv_log())
        self.scripted([working], ["yes", "3"])
        self.assertEqual([["setup", "apply", "--plan", "plan.json", "--confirm", digest, "--json"]], self.argv_log())
        self.assertEqual(["{'ok': True}"], seen)
        unconfirmed = sw.Step("three", "Three", "install and configure", lambda _c: sw.FactResult(False, "no"), act_ok)
        _, out, _ = self.scripted([unconfirmed], ["3"])
        self.assertIn("will not apply a plan until you have said yes", out)


class SecretTests(WizardWorld):
    def _run(self, sentinel: str, *, fail: bool) -> tuple[str, bytes]:
        for leftover in list(self.world.glob("key-*")) + list(self.logs.glob("*")):
            leftover.unlink()
        env = dict(self.env, FAKE_FAIL="1" if fail else "0")
        self.env = env
        out = io.StringIO()
        _, text, _ = self.scripted([fakes.key_step(self.world)], ["", "3"] if fail else [""], secrets=[sentinel] * 3, out=out)
        return text, (self.state_root / sw.RECORD_NAME).read_bytes()

    def test_two_runs_differing_only_in_the_secret_give_identical_records(self) -> None:
        text_a, record_a = self._run("SENTINEL-ALPHA-1111", fail=False)
        text_b, record_b = self._run("SENTINEL-BRAVO-2222", fail=False)
        self.assertNotEqual("", json.loads(record_a)["install_started_at"])
        without_clock = [{key: value for key, value in json.loads(item).items() if key != "install_started_at"} for item in (record_a, record_b)]   # QF-1: the clock differs per run
        self.assertEqual(without_clock[0], without_clock[1])
        self.assertEqual(text_a, text_b)
        self.assertEqual({"key"}, set(json.loads(record_a)["steps"]))
        self.assertEqual(sw.input_digest({"key_name": "primary"}), json.loads(record_a)["steps"]["key"]["input_digest"])

    def test_the_secret_appears_in_no_argv_environment_file_or_output(self) -> None:
        for fail in (False, True):
            sentinel = f"SENTINEL-{'FAIL' if fail else 'OK'}-9f3a7c"
            text, record = self._run(sentinel, fail=fail)
            self.assertEqual(sentinel, (self.logs / "stdin.bin").read_text(), "the child did receive the secret on its standard input")
            scanned = [text.encode(), record]
            for name in ("argv.log", "env.log"):
                scanned.append((self.logs / name).read_bytes())
            for path in list(self.state_root.rglob("*")) + list(self.world.rglob("*")):
                if path.is_file():
                    scanned.append(path.read_bytes())
            for blob in scanned:
                self.assertNotIn(sentinel.encode(), blob)
            self.assertEqual([["secrets", "add", "primary", "--json"]], [argv for argv in self.argv_log()][:1])
            if fail:
                self.assertIn("withheld because it repeated a secret", text)
                self.assertIn("Failed:", text)

    def test_a_secret_object_cannot_be_printed_copied_or_saved(self) -> None:
        import copy
        import pickle
        secret = sw.Secret("SENTINEL-OBJECT")
        for rendering in (str(secret), repr(secret), f"{secret}", json.dumps({"k": repr(secret)})):
            self.assertNotIn("SENTINEL-OBJECT", rendering)
        for action in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaises(TypeError):
                action(secret)
        with self.assertRaises(TypeError):
            json.dumps({"k": secret})
        with self.assertRaises(AttributeError):
            secret.extra = 1    # type: ignore[attr-defined]

    def test_answers_mode_never_asks_for_or_reads_a_secret(self) -> None:
        answers = self.answers_file({"schema_version": "1.0", "inputs": {"key": {"key_name": "primary"}}})
        code, out, _ = self.run_wizard([fakes.key_step(self.world)], answers=answers)
        self.assertEqual(1, code)
        self.assertIn("never read from a file", out)
        self.assertEqual([], self.argv_log())


class CommandLineTests(WizardWorld):
    def test_the_real_command_ends_not_complete_while_no_final_check_exists(self) -> None:
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(["src", os.environ.get("PYTHONPATH", "")]), HOME=str(self.base), PATH=os.defpath, NO_COLOR="1")
        done = subprocess.run([sys.executable, "-m", "forgecommand.cli", "setup", "wizard", "--plain", "--state-root", str(self.state_root)],
                              cwd=ROOT, env=env, capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(1, done.returncode, done.stderr)
        self.assertIn("setup is not complete", done.stdout)
        self.assertNotIn("\x1b", done.stdout + done.stderr)
        self.assertNotIn("succeeded", done.stdout.lower())

    def test_the_real_command_documents_its_options(self) -> None:
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(["src", os.environ.get("PYTHONPATH", "")]), HOME=str(self.base))
        done = subprocess.run([sys.executable, "-m", "forgecommand.cli", "setup", "wizard", "--help"], cwd=ROOT, env=env, capture_output=True,
                              text=True, timeout=120, check=False)
        for option in ("--resume", "--answers", "--plain", "--state-root", "--start-over"):
            self.assertIn(option, done.stdout)

    def test_start_over_forgets_only_the_resume_record(self) -> None:
        record = self.state_root / sw.RECORD_NAME
        note = self.state_root / (sw.RECORD_NAME + sw.DIGEST_NOTE_SUFFIX)
        other = self.state_root / "other-file"
        self.state_root.mkdir(parents=True, exist_ok=True)
        for path in (record, note, other):
            path.write_text("x")
        out, err = io.StringIO(), io.StringIO()
        code = sw.run_from_arguments(resume=False, answers_path=None, plain=True, state_root=str(self.state_root), out=out, err=err, env=self.env,
                                     steps=[], interactive=False, start_over=True)
        self.assertEqual(code, 0, out.getvalue() + err.getvalue())
        self.assertFalse(record.exists())
        self.assertFalse(note.exists())
        self.assertTrue(other.exists())
        self.assertIn("resume record", out.getvalue())

    def test_a_custom_state_root_is_in_the_resume_command(self) -> None:
        (self.world / "fail-prereqs").write_text("")
        _, out, _ = self.scripted(fakes.fake_steps(self.world), ["3"])
        self.assertIn("forgecommand setup wizard --resume\n", out)
        session = sw.Session(steps=[], look=sw.Look(False), out=io.StringIO(), err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(dict(os.environ, HOME=str(self.base), PATH="")), custom_state_root=True)
        self.assertEqual(f"forgecommand setup wizard --resume --state-root {self.state_root}", session.resume_command())


def run_in_pty(argv: list[str], env: dict[str, str], script: list[tuple[str, str | None]], *, timeout: float = 60.0) -> tuple[int, str]:
    """Run ``argv`` with a pseudo-terminal as its stdin, stdout and stderr; send each reply once its expected text has appeared."""
    master, slave = pty.openpty()
    child = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, cwd=ROOT, start_new_session=True, close_fds=True,
                             env=dict(env, PYTHONPATH=os.pathsep.join(["src", os.environ.get("PYTHONPATH", "")])))
    os.close(slave)
    seen, cursor, deadline = b"", 0, time.monotonic() + timeout
    try:
        for expected, reply in script:
            while expected.encode() not in seen[cursor:]:
                if time.monotonic() > deadline:
                    raise AssertionError(f"timed out waiting for {expected!r}; saw {seen[-400:]!r}")
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        chunk = b""
                    if not chunk:
                        raise AssertionError(f"the program ended before {expected!r}; saw {seen[-400:]!r}")
                    seen += chunk
            cursor = seen.index(expected.encode(), cursor) + len(expected)
            if reply is not None:
                os.write(master, reply.encode() + b"\n")
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                seen += chunk
            elif child.poll() is not None:
                break
        code = child.wait(timeout=30)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        os.close(master)
    return code, seen.decode("utf-8", "replace").replace("\r\n", "\n")


class PseudoTerminalTests(WizardWorld):
    def engine(self, *options: str) -> list[str]:
        return [sys.executable, "-m", "tests.wizard_fakes", str(self.world), "engine", "--state-root", str(self.state_root), *options]

    def test_styled_look_through_a_pty_with_a_change_of_answer(self) -> None:
        (self.world / "once-install").write_text("")
        code, out = run_in_pty(self.engine(), self.env, [("Value for install: ", "example.test"), ("Choose R, C, X or S: ", "2"),
                                                          ("Value for install: ", "again.example.test"), ("to go ahead", "yes"),
                                                          ("final check is not part of this build", None)])
        self.assertEqual(1, code, out)
        self.assertIn("\x1b[", out, "the styled look uses colour on a terminal")
        text = re.sub(r" +", " ", re.sub(r"\x1b\[[0-9;]*m", "", out))
        self.assertEqual([(str(n), "4") for n in range(1, 5)], re.findall(r"STEP (\d+) OF (\d+) \]", text))
        self.assertIn("<R> retry", text)
        for words in (" DONE prereqs is in place", " FAILED the fake step install could not finish", " DONE install is in place",
                      " DONE activate is in place", " NOT COMPLETE setup is not complete."):
            self.assertIn(words, text)
        self.assertEqual("again.example.test", (self.world / "done-install").read_text())
        self.assertEqual(["prereqs", "install", "install", "model", "activate"], self.acts())
        self.assertEqual("activate", self.record()["reached_step"])

    def test_plain_look_through_a_pty_has_no_escape_byte(self) -> None:
        (self.world / "once-install").write_text("")
        code, out = run_in_pty(self.engine("--plain"), self.env, [("Value for install: ", "example.test"), ("Choose R, C, X or S: ", "3")])
        self.assertEqual(1, code, out)
        self.assertNotIn("\x1b", out)
        self.assertIn("Failed: the fake step install could not finish", out)
        self.assertIn("To continue later, run:\n    forgecommand setup wizard --resume", out)

    def test_no_color_and_dumb_terminals_through_a_pty_are_plain(self) -> None:
        for extra in ({"NO_COLOR": "1"}, {"TERM": "dumb"}):
            with self.subTest(extra=extra):
                for name in ("prereqs", "install", "model"):
                    (self.world / f"done-{name}").write_text("")
                (self.world / "done-activate").unlink(missing_ok=True)
                code, out = run_in_pty(self.engine(), dict(self.env, **extra), [("final check is not part of this build", None)])
                self.assertEqual(1, code, out)
                self.assertNotIn("\x1b", out)
                self.assertIn("Done: model is in place", out)


if __name__ == "__main__":
    unittest.main()


class FC44aPromptTests(WizardWorld):
    """FC-44a: a prompt re-asks on an answer it does not know, Ctrl-C stops plainly, back and start over, and the resume command works in a new login shell."""

    def test_the_go_ahead_prompt_asks_again_on_an_unknown_reply(self) -> None:
        (self.world / "done-prereqs").write_text("")
        (self.world / "done-install").write_text("")
        code, out, prompts = self.scripted(fakes.fake_steps(self.world), ["q", "", "maybe", "no"])
        self.assertEqual(1, code)
        self.assertEqual(3, out.count("Please type yes or no."), out)
        self.assertEqual(["Type yes to go ahead, or no to stop: "] * 4, prompts[:4])
        self.assertIn("you chose not to go ahead", out)
        self.assertFalse((self.world / "done-model").exists())

    def test_a_choice_asks_again_instead_of_taking_no(self) -> None:
        def act(context: sw.StepContext) -> None:
            self.assertTrue(context.choice("jobs", "More jobs?", default=False))
            (self.world / "done-c").write_text("")
        step = sw.Step(name="c", title="Choice", phase="models", check=lambda _c: sw.FactResult((self.world / "done-c").exists(), "x"), act=act)
        code, out, prompts = self.scripted([step], ["yse", "yes"])
        self.assertEqual(["More jobs? [no]: "] * 2, prompts)
        self.assertIn("Please type yes or no.", out)

    def test_the_plan_confirmation_asks_again_and_exact_needs_the_whole_word(self) -> None:
        said: list[bool] = []

        def act(context: sw.StepContext) -> None:
            said.append(context.confirm_plan("Go?", exact=True))
        step = sw.Step(name="p", title="Plan", phase="models", check=lambda _c: sw.FactResult(False, "x"), act=act)
        _, out, prompts = self.scripted([step], ["y", "huh", "yes", "3"])
        self.assertEqual([True], said)
        self.assertEqual(2, out.count("Please type the whole word yes, or no."))

    def test_ctrl_c_at_a_prompt_is_one_plain_line_exit_130_no_traceback_and_the_record_stays(self) -> None:
        def read_line(prompt: str) -> str:
            raise KeyboardInterrupt
        out = io.StringIO()
        session = sw.Session(steps=fakes.fake_steps(self.world), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env), interactive=True, read_line=read_line)
        self.assertEqual(130, sw.run_wizard(session))
        text = out.getvalue()
        self.assertNotIn("Traceback", text)
        self.assertEqual(1, text.count("Stopped:") + text.count("Stopped "), text)
        self.assertIn("forgecommand setup wizard --resume", text)
        self.assertTrue(text.rstrip().endswith("To continue, run:\n    forgecommand setup wizard --resume"), "FC-47h1: the last two lines are what stopped and the command")
        self.assertTrue((self.state_root / sw.RECORD_NAME).exists())

    def test_ctrl_c_during_a_step_also_exits_130(self) -> None:
        def act(_context: sw.StepContext) -> None:
            raise KeyboardInterrupt
        step = sw.Step(name="k", title="Slow", phase="models", check=lambda _c: sw.FactResult(False, "x"), act=act)
        code, out, _ = self.scripted([step], [])
        self.assertEqual(130, code)
        self.assertNotIn("Traceback", out)

    def test_back_restarts_the_steps_questions_with_earlier_answers_as_defaults(self) -> None:
        def act(context: sw.StepContext) -> None:
            first = context.value("first", "First")
            second = context.value("second", "Second")
            (self.world / "done-b").write_text(f"{first}/{second}")
        step = sw.Step(name="b", title="Two questions", phase="models", check=lambda _c: sw.FactResult((self.world / "done-b").exists(), "x"), act=act)
        code, out, prompts = self.scripted([step], ["one", "back", "", "two"])
        self.assertEqual(["First: ", "Second: ", "First [one]: ", "Second: "], prompts)
        self.assertEqual("one/two", (self.world / "done-b").read_text())
        self.assertIn("Going back", out)

    def test_back_at_the_first_question_asks_it_again(self) -> None:
        def act(context: sw.StepContext) -> None:
            (self.world / "done-b").write_text(str(context.value("first", "First")))
        step = sw.Step(name="b", title="One question", phase="models", check=lambda _c: sw.FactResult((self.world / "done-b").exists(), "x"), act=act)
        _, _, prompts = self.scripted([step], ["back", "back", "x"])
        self.assertEqual(["First: "] * 3, prompts)

    def test_start_over_removes_only_the_record_after_a_yes_and_says_what_to_run(self) -> None:
        (self.world / "fail-install").write_text("")
        (self.state_root / "other.txt").parent.mkdir(parents=True, exist_ok=True)
        (self.state_root / "other.txt").write_text("keep")
        code, out, prompts = self.scripted(fakes.fake_steps(self.world), ["example.test", "4", "no", "4", "yes"])
        self.assertEqual(1, code)
        self.assertFalse((self.state_root / sw.RECORD_NAME).exists())
        self.assertFalse((self.state_root / (sw.RECORD_NAME + sw.DIGEST_NOTE_SUFFIX)).exists(), "the digest note goes with the record")
        self.assertTrue((self.state_root / "other.txt").exists())
        self.assertTrue((self.world / "done-prereqs").exists(), "what the steps set up is not undone")
        self.assertIn("To start again, run:\n    forgecommand setup wizard\n", out)

    def command(self, env: dict[str, str], *, custom: bool = False) -> str:
        session = sw.Session(steps=[], look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(env), custom_state_root=custom)
        return session.resume_command()

    def test_a_written_launcher_off_the_path_is_named_by_its_full_path(self) -> None:
        launcher = self.base / ".local" / "bin" / "forgecommand"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/bin/sh\n")
        launcher.chmod(0o755)
        command = self.command(self.env)
        self.assertEqual(f"{launcher} setup wizard --resume", command)
        self.assertTrue(Path(command.split(" ", 1)[0]).is_file())
        on_path = {**self.env, "PATH": f"{launcher.parent}{os.pathsep}{self.env['PATH']}"}
        self.assertEqual("forgecommand setup wizard --resume", self.command(on_path))

    def test_without_a_launcher_the_installer_named_by_the_environment_is_printed(self) -> None:
        installer = self.base / "install.sh"
        installer.write_text("#!/bin/sh\n")
        env = {**self.env, sw.INSTALLER_VARIABLE: str(installer)}
        self.assertEqual(str(installer), self.command(env))
        self.assertTrue(Path(self.command(env)).is_file())
        self.assertEqual(f"{installer} -- --resume --state-root {self.state_root}", self.command(env, custom=True))
        for bad in ("install.sh", str(self.base / "missing.sh"), str(self.base)):
            self.assertNotEqual(bad, self.command({**self.env, sw.INSTALLER_VARIABLE: bad}), bad)

    def test_with_neither_a_command_inside_a_virtual_environment_is_printed_by_its_full_path(self) -> None:
        venv = self.base / "venv"
        fakes.install_fake_command(venv / "bin")
        (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
        env = {**self.env, "PATH": f"{venv / 'bin'}{os.pathsep}{self.env['PATH']}"}
        command = self.command(env, custom=True)
        program = command.split(" ", 1)[0]
        self.assertEqual(str(venv / "bin" / "forgecommand"), program)
        self.assertTrue(Path(program).is_file())
        self.assertTrue(command.endswith(f"--resume --state-root {self.state_root}"))


class FC44cLookTests(WizardWorld):
    """FC-44c: the frame follows the terminal, every row joins, prompts and commands stay inside, the header is a progress bar and is pinned."""

    def strip(self, text: str) -> str:
        return re.sub(r"\x1b\[[0-9;]*[A-Za-z]|\x1b[78]", "", text)

    def test_resolve_look_measures_columns_and_clamps(self) -> None:
        for columns, expected in (("40", 60), ("90", 90), ("300", 120), ("junk", 78)):
            with self.subTest(columns=columns):
                look = sw.resolve_look(False, {"TERM": "xterm", "COLUMNS": columns}, _Terminal())
                self.assertEqual(expected, look.width)
        self.assertEqual(78, sw.Look(True).width)

    def test_top_side_and_bottom_rows_are_exactly_the_width_at_60_80_and_120(self) -> None:
        for width in (60, 80, 120):
            for truecolor in (True, False):
                with self.subTest(width=width, truecolor=truecolor):
                    look = sw.Look(True, truecolor, width=width)
                    rows = [look.panel_top("STEP 12 OF 15"), look.panel_line("short"), look.panel_line("word " * 60), look.panel_bottom()]
                    for row in "\n".join(rows).splitlines():
                        plain = self.strip(row)
                        self.assertEqual(width, len(plain), plain)
                    self.assertTrue(self.strip(rows[0]).startswith("╔═[ STEP 12 OF 15 ]"))
                    self.assertTrue(self.strip(rows[0]).endswith("╗"))
                    self.assertTrue(self.strip(rows[-1]).startswith("╚") and self.strip(rows[-1]).endswith("╝"))

    def test_a_long_command_breaks_only_at_spaces_with_a_continuation_mark(self) -> None:
        command = "forgecommand setup wizard --resume --state-root /home/a/state --other-option value --more-options here"
        for width in (60, 80, 120):
            with self.subTest(width=width):
                look = sw.Look(True, True, width=width)
                rows = [self.strip(row) for row in look.panel_line(f"To continue, run: {command}").splitlines()]
                self.assertTrue(all(len(row) == width for row in rows))
                inner = [row[2:-2].rstrip() for row in rows]
                start = next(n for n, row in enumerate(inner) if "forgecommand" in row)
                tail = inner[start:]
                tail[0] = tail[0][tail[0].index("forgecommand"):]
                self.assertTrue(all(row.endswith(" \\") for row in tail[:-1]))
                self.assertFalse(tail[-1].endswith("\\"))
                self.assertEqual(command, " ".join(row.removesuffix(" \\").strip() for row in tail))

    def test_a_command_after_a_sentence_still_breaks_with_a_continuation_mark(self) -> None:
        command = "systemctl --user enable --now example.service"
        for width in (60, 120):
            with self.subTest(width=width):
                look = sw.Look(True, True, width=width)
                rows = [self.strip(row) for row in look.panel_line(f"Nothing has been started yet. This will run: {command}").splitlines()]
                self.assertTrue(all(len(row) == width for row in rows))
                inner = [row[2:-2].rstrip() for row in rows]
                start = next(n for n, row in enumerate(inner) if "systemctl" in row)
                tail = inner[start:]
                tail[0] = tail[0][tail[0].index("systemctl"):]
                self.assertTrue(all(row.endswith(" \\") for row in tail[:-1]))
                self.assertFalse(tail[-1].endswith("\\"))
                joined = " ".join(row.removesuffix(" \\").strip() for row in tail)
                self.assertEqual(command, joined)

    def test_a_token_wider_than_the_frame_is_printed_whole(self) -> None:
        text = "To continue, run: forgecommand setup wizard --state-root /" + "a" * 90
        self.assertEqual(text, sw.Look(True, True, width=60).panel_line(text))

    def test_the_prompts_are_drawn_inside_the_frame(self) -> None:
        for width in (60, 120):
            with self.subTest(width=width):
                stream = _Terminal()
                session = sw.Session(steps=[], look=sw.Look(True, False, width=width), out=stream, err=io.StringIO(), state_root=self.state_root,
                                     runner=sw.CommandRunner(self.env), read_line=lambda prompt: "yes", framed=True)
                self.assertTrue(session.ask_yes_no("Write these files? Type yes to write them, or anything else to stop: " * 2, exact=True))
                drawn, redrawn = stream.getvalue().split("\x1b[J")
                above = self.strip(drawn).splitlines()
                self.assertTrue(len(above) >= 2 and all(len(row) == width and row.endswith(" ║") for row in above[:-1]), above)
                self.assertTrue(above[-1].startswith("║ ") and not above[-1].endswith("║"), "the last row is open: no right border to overwrite")
                rows = self.strip(redrawn).splitlines()
                self.assertTrue(rows and all(len(row) == width and row.startswith("║ ") and row.endswith(" ║") for row in rows), rows)

    def test_the_header_counts_completed_phases_with_flames_and_a_uniform_checker(self) -> None:
        look = sw.Look(True, True, width=70)
        for done in (0, 2, len(sw.PHASES)):
            bar = self.strip(look.progress(done))
            self.assertEqual(done, bar.count(sw.FLAME))
            self.assertNotRegex(bar, "[░▒▓]")
            self.assertEqual(set(bar.replace(sw.FLAME, "")) - {"▀", "▄"}, set())
        self.assertNotRegex(look.welcome(), "[░▒▓]")

    def test_the_bar_is_exactly_the_width_with_one_flame_per_completed_step(self) -> None:
        for width in (60, 61, 78, 99, 120):
            for flame in (sw.FLAME, sw.FLAME_EMOJI):
                for total in (4, 15):
                    for done in sorted({0, 4, 7, 15} & set(range(total + 1))):
                        with self.subTest(width=width, flame=flame, done=done, total=total):
                            look = sw.Look(True, True, width=width, flame=flame)
                            title, bar = (self.strip(row) for row in look.header_rows(done, total))
                            self.assertEqual(width, sum(2 if char == sw.FLAME_EMOJI else 1 for char in bar))
                            self.assertEqual(done, bar.count(flame.strip()))
                            self.assertEqual(set(bar.replace(flame, "")) - {"▀", "▄"}, set())
                            self.assertTrue(title.endswith(f"{done} of {total} steps done"), title)

    def test_the_default_flame_is_the_triangle_and_the_emoji_is_an_option(self) -> None:
        env = {"TERM": "xterm", "COLUMNS": "80"}
        self.assertEqual("▲ ", sw.resolve_look(False, env, _Terminal()).flame)
        self.assertEqual(sw.FLAME_EMOJI, sw.resolve_look(False, {**env, "FORGECOMMAND_SETUP_EMOJI": "1"}, _Terminal()).flame)
        self.assertEqual("▲ ", sw.resolve_look(False, {**env, "FORGECOMMAND_SETUP_EMOJI": "0"}, _Terminal()).flame)
        text = self.run_styled(self.steps_in_two_phases(), sw.Look(True, True, width=80))
        self.assertNotIn("\U0001F525", text)

    def test_the_header_shows_the_completed_steps_not_the_phase(self) -> None:
        done = lambda _c: sw.FactResult(True, "fine")  # noqa: E731
        inner_calls: list[int] = []

        def action(context: object) -> None:
            inner_calls.append(1)

        steps = [sw.Step(f"s{n}", f"S{n}", sw.PHASES[0], done, action) for n in range(4)]
        text = self.run_styled(steps, sw.Look(True, True, width=80), complete=True)
        titles = [int(m) for m in re.findall(r"(\d+) of 4 steps done", self.strip(text))]
        self.assertEqual([0, 1, 2, 3, 4], titles, "step N shows N-1; the final Complete shows the total; the actions add none")
        self.assertEqual(0 + 1 + 2 + 3 + 4, self.strip(text).count("▲"))

    def test_the_header_for_step_one_shows_none_and_step_three_shows_two(self) -> None:
        stream = _Terminal()
        session = sw.Session(steps=[], look=sw.Look(True, True, width=80), out=stream, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env))
        session.show_header(0, 15)
        session.show_header(2, 15)
        text = self.strip(stream.getvalue())
        self.assertIn("0 of 15 steps done", text)
        self.assertIn("2 of 15 steps done", text)
        self.assertEqual(2, text.count("▲"))

    def answered(self, answer: str, width: int, columns: int | None = None) -> tuple[str, str]:
        stream = _Terminal()
        session = sw.Session(steps=[], look=sw.Look(True, False, width=width, columns=columns or width), out=stream, err=io.StringIO(),
                             state_root=self.state_root, runner=sw.CommandRunner(self.env), read_line=lambda prompt: answer,
                             read_secret=lambda prompt: answer, framed=True)
        session.ask("Name the folder: ")
        text = stream.getvalue()
        return text, text.split("\x1b[J")[-1]

    def test_a_long_answer_is_redrawn_inside_the_frame(self) -> None:
        for width in (60, 120):
            for answer in ("short", "x" * (width - 10), "word " * 60, "y" * 400):
                with self.subTest(width=width, length=len(answer)):
                    text, redrawn = self.answered(answer, width)
                    rows = self.strip(redrawn).splitlines()
                    self.assertTrue(all(len(row) == width and row.startswith("║ ") and row.endswith(" ║") for row in rows), rows)
                    self.assertEqual(answer.replace(" ", ""), "".join(row[2:-2] for row in rows).replace("Name the folder:", "").replace(" ", ""))
                    for row in self.strip(text).replace("\x1b", "").splitlines():
                        self.assertLessEqual(len(row), width + 8)
        text, _ = self.answered("z" * 200, 60, columns=80)
        up = int(re.search(r"\x1b\[(\d+)A", text).group(1))
        self.assertEqual(-(-(2 + len("Name the folder:") + 1 + 200) // 80), up)

    def test_a_secret_never_reaches_the_output_and_the_prompt_is_redrawn(self) -> None:
        text, redrawn = self.answered("hunter2-secret", 70)
        stream = _Terminal()
        session = sw.Session(steps=[], look=sw.Look(True, False, width=70), out=stream, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env), read_secret=lambda prompt: "hunter2-secret", framed=True)
        self.assertEqual("hunter2-secret", session.ask_secret("Token: "))
        out = stream.getvalue()
        self.assertNotIn("hunter2", out)
        rows = self.strip(out.split("\x1b[J")[-1]).splitlines()
        self.assertEqual(["║ Token:" + " " * (70 - len("║ Token: ║")) + " ║"], rows)

    def test_the_framed_secret_prompt_is_drawn_only_by_the_hidden_read(self) -> None:
        from unittest import mock
        stream = _Terminal()
        session = sw.Session(steps=[], look=sw.Look(True, False, width=70), out=stream, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env), interactive=True, framed=True)
        seen: dict[str, str] = {}

        def hidden(prompt: str = "", stream: object = None) -> str:      # stands for getpass: by now echo is off, and only now may the prompt appear
            seen["before"], seen["prompt"] = out.getvalue(), prompt
            return "hunter2-secret"

        out = stream
        with mock.patch("getpass.getpass", hidden):
            self.assertEqual("hunter2-secret", session.ask_secret("Token: "))
        self.assertNotIn("Token:", seen["before"])
        self.assertIn("Token:", self.strip(seen["prompt"]))
        self.assertIn("║", seen["prompt"])

    def run_styled(self, steps: list[sw.Step], look: sw.Look, interrupt: bool = False, complete: bool = False) -> str:
        stream = _Terminal()
        session = sw.Session(steps=steps, look=look, out=stream, err=io.StringIO(), state_root=self.state_root, runner=sw.CommandRunner(self.env),
                             answers=sw.Answers({}, {}), interactive=False,
                             completion=(lambda: sw.FactResult(True, "all done")) if complete else None)
        try:
            sw.run_wizard(session)
        except RuntimeError:
            pass
        return stream.getvalue()

    def steps_in_two_phases(self) -> list[sw.Step]:
        done = lambda _c: sw.FactResult(True, "fine")  # noqa: E731
        return [sw.Step("one", "One", sw.PHASES[0], done, lambda _c: None), sw.Step("two", "Two", sw.PHASES[1], done, lambda _c: None)]

    def test_the_header_is_pinned_and_always_released_on_a_tall_styled_terminal(self) -> None:
        look = sw.Look(True, True, width=80, rows=30)
        text = self.run_styled(self.steps_in_two_phases(), look)
        self.assertIn("\x1b[3;30r", text)
        self.assertNotIn("\x1b[2J", text)
        self.assertEqual(1, text.count("\x1b[3;30r"))
        self.assertIn("\x1b[r\x1b[?25h\x1b[0m\x1b[?1049l", text, "the region is released, then the alternate screen is left (FC-49f)")
        self.assertIn("\x1b7", text)
        self.assertEqual(1, text.count("\x1b7"), "the header is redrawn in place once, when the second phase begins")

    def test_the_scroll_region_is_released_when_a_step_raises_or_is_interrupted(self) -> None:
        for error in (RuntimeError("boom"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                def explode(_c: object, error: BaseException = error) -> sw.FactResult:
                    raise error
                step = sw.Step("odd", "Odd", sw.PHASES[0], explode, lambda _c: None)
                text = self.run_styled([step], sw.Look(True, True, width=80, rows=30))
                self.assertIn("\x1b[3;30r", text)
                self.assertIn("\x1b[r\x1b[?25h\x1b[0m\x1b[?1049l", text, "the region is released, then the alternate screen is left (FC-49f)")

    def test_no_scroll_region_on_a_short_terminal_unknown_height_or_the_plain_look(self) -> None:
        for look in (sw.Look(True, True, rows=11), sw.Look(True, True, rows=0), sw.Look(False, rows=40)):
            with self.subTest(look=look):
                text = self.run_styled(self.steps_in_two_phases(), look)
                self.assertNotRegex(text, r"\x1b\[[0-9;]*r")
        self.assertNotIn("\x1b", self.run_styled(self.steps_in_two_phases(), sw.Look(False, rows=40)))
