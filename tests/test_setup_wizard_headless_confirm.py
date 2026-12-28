"""Row 11o FC-HEADLESS-CONFIRM: an answers file confirms adding a model connection or a job assignment ONLY by naming the exact connection id.

Fake-runner tests pin the argument lists, the refusals (no command run) and the unchanged terminal path; one test runs the real runner's argument
building with the process launch replaced, to pin that `--yes` and the reason are added only by the confirmed path.
"""
from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module

CONNECTION = "model-server-1"
REASON = "confirmed by answers file"
JOBS = ("planner", "reviewer", "approval_recommender", "answerer")


def outcome(code: int, data: Any = None) -> sw.CommandOutcome:
    return sw.CommandOutcome(code, "", "", data)


class World(sw.CommandRunner):
    """One model server (roles: implementation and planner), the connections and job lists held in memory.  Records every command."""

    def __init__(self, *, connections: list[str] | None = None, hosted: bool = False) -> None:
        super().__init__(env={"PATH": ""})
        self.connections = list(connections or [])
        self.assigned: dict[str, list[str]] = {}
        self.argv: list[list[str]] = []
        self.confirmed: list[list[str]] = []
        self.terminal: list[list[str]] = []
        self.hosted = hosted

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        assert not any(item in ("--yes", "-y") for item in command), command
        assert not answer_yes, command
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": "model-server-1", "url": "http://127.0.0.1:8123/v1", "model_roles": ["implementation", "planner"]}]})
        if command[:2] == ["models", "list"]:
            kind = "hosted-api" if self.hosted else "local-model"
            return outcome(0, {"connections": [{"id": name, "kind": kind, "endpoint_id": None if self.hosted else "model-server-1"} for name in self.connections]})
        if command[:2] == ["models", "test"]:
            return outcome(0, {"ok": True})
        if command[:2] == ["jobs", "show"]:
            return outcome(0, {"jobs": [{"job": job, "entries": [{"connection_id": name} for name in self.assigned.get(job, [])]} for job in JOBS]})
        raise AssertionError(f"unexpected command {command}")

    def capture_confirmed(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        self.confirmed.append(command)
        if command[:2] == ["models", "add"]:
            self.connections.append(command[2])
        elif command[:2] == ["jobs", "assign"]:
            self.assigned[command[2]] = command[3:]
        else:
            raise AssertionError(f"unexpected confirmed command {command}")
        return outcome(0)

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        self.terminal.append(command)
        return outcome(0)


class HeadlessConfirmTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_step(self, name: str, steps: Sequence[sw.Step], runner: World, inputs: dict[str, Any], *, confirm: bool = True) -> tuple[int, str]:
        out = io.StringIO()
        step = [item for item in steps if item.name == name]
        answers = sw.Answers(confirmations={name: confirm}, inputs={name: inputs})
        session = sw.Session(steps=step, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def connection(self, runner: World, extra: dict[str, Any], **kwargs: Any) -> tuple[int, str]:
        return self.run_step("model-connection", steps_module.local_model_steps(), runner, {"endpoint_id": "model-server-1", "connection_id": CONNECTION, **extra}, **kwargs)

    def jobs(self, runner: World, extra: dict[str, Any]) -> tuple[int, str]:
        return self.run_step("model-jobs", steps_module.fleet_steps(), runner, {"connection_id": CONNECTION, **extra})

    # --- the model-connection step

    def test_the_exact_id_adds_the_connection_with_yes_and_the_reason(self) -> None:
        runner = World()
        _code, text = self.connection(runner, {"confirm_connection": CONNECTION})
        self.assertEqual([["models", "add", CONNECTION, "--kind", "local-model", "--endpoint", "model-server-1"]], runner.confirmed)
        self.assertEqual([], runner.terminal)
        self.assertIn(CONNECTION, runner.connections)
        self.assertIn(f"Done: The connection '{CONNECTION}'", text)

    def test_a_missing_confirmation_stops_naming_the_key_and_the_id_and_runs_nothing(self) -> None:
        runner = World()
        code, text = self.connection(runner, {})
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.argv)
        self.assertIn(f'"confirm_connection": "{CONNECTION}"', text)
        self.assertIn("nothing was changed", text)

    def test_a_step_confirmation_alone_does_not_confirm_the_connection(self) -> None:
        runner = World()
        code, text = self.connection(runner, {}, confirm=True)       # the step's own `true` is not enough
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.argv)
        self.assertIn("confirm_connection", text)

    def test_any_other_value_is_refused_naming_the_id_and_runs_nothing(self) -> None:
        for bad in (True, False, "yes", "model-server-2", "", CONNECTION.upper(), f" {CONNECTION}", f"{CONNECTION},model-server-2", 1):
            with self.subTest(bad=bad):
                runner = World()
                code, text = self.connection(runner, {"confirm_connection": bad})
                self.assertNotEqual(0, code)
                self.assertEqual([], runner.argv, bad)
                self.assertIn(CONNECTION, text)
                self.assertIn("Nothing was changed", text)

    def test_a_list_is_refused_for_one_connection(self) -> None:
        runner = World()
        code, text = self.connection(runner, {"confirm_connection": [CONNECTION]})
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.argv)
        self.assertIn(f'"confirm_connection": "{CONNECTION}"', text)

    def test_the_hosted_connection_step_works_the_same_way(self) -> None:
        inputs = {"hosted": True, "connection_id": "hosted-1", "api": "openai-chat", "base_url": "https://api.example.test/v1", "model": "example-model", "key_name": "hosted-1"}
        runner = World(hosted=True)
        _code, text = self.run_step("hosted-connection", steps_module.hosted_steps(), runner, {**inputs, "confirm_connection": "hosted-1"})
        self.assertEqual(1, len(runner.confirmed), text)
        self.assertEqual(["models", "add", "hosted-1", "--kind", "hosted-api"], runner.confirmed[0][:5])
        for bad in (True, "hosted-2", ["hosted-1"]):
            runner = World(hosted=True)
            code, text = self.run_step("hosted-connection", steps_module.hosted_steps(), runner, {**inputs, "confirm_connection": bad})
            self.assertNotEqual(0, code)
            self.assertEqual([], runner.argv, bad)
            self.assertIn("hosted-1", text)
        runner = World(hosted=True)
        code, text = self.run_step("hosted-connection", steps_module.hosted_steps(), runner, inputs)
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.argv)
        self.assertIn('"confirm_connection": "hosted-1"', text)

    # --- the model-jobs step

    def test_the_exact_id_as_text_or_as_a_list_assigns_the_jobs(self) -> None:
        for given in (CONNECTION, [CONNECTION]):
            with self.subTest(given=given):
                runner = World(connections=[CONNECTION])
                _code, text = self.jobs(runner, {"confirm_assignment": given})
                self.assertEqual([["jobs", "assign", "planner", CONNECTION]], runner.confirmed, text)
                self.assertEqual([], runner.terminal)

    def test_a_missing_or_wrong_assignment_confirmation_runs_nothing(self) -> None:
        for given, words in ((None, 'give "confirm_assignment": "model-server-1"'), (True, CONNECTION), ("model-server-2", CONNECTION), ("", CONNECTION),
                             (["model-server-1", "model-server-2"], "model-server-2"), (["model-server-2"], CONNECTION), (7, CONNECTION)):
            with self.subTest(given=given):
                runner = World(connections=[CONNECTION])
                code, text = self.jobs(runner, {} if given is None else {"confirm_assignment": given})
                self.assertNotEqual(0, code)
                self.assertEqual([], runner.argv, given)
                self.assertIn(words.replace('give ', '') if given is None else words, text)

    def test_a_named_connection_the_step_is_not_assigning_is_refused(self) -> None:
        runner = World(connections=[CONNECTION])
        runner.assigned["planner"] = [CONNECTION]        # already assigned: the step is not assigning it
        _code, text = self.jobs(runner, {"confirm_assignment": CONNECTION})
        self.assertEqual([], runner.argv)
        self.assertIn("Done:", text)                     # nothing to do: the step is Done and the confirmation is not read

    # --- the context method and the runner

    def context(self, runner: World, answers: sw.Answers | None) -> sw.StepContext:
        step = sw.Step("model-connection", "t", "models", lambda c: sw.FactResult(True, ""), lambda c: None)
        session = sw.Session(steps=[step], look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.root, runner=runner, answers=answers, interactive=False)
        return sw.StepContext(session, step)

    def test_run_answers_confirmed_refuses_without_a_recorded_exact_id_and_clears_it_after(self) -> None:
        runner = World()
        answers = sw.Answers(confirmations={}, inputs={"model-connection": {"confirm_connection": CONNECTION}})
        context = self.context(runner, answers)
        with self.assertRaises(sw.WizardError):
            context.run_answers_confirmed(["models", "add", CONNECTION], CONNECTION)
        context.confirm_named("confirm_connection", [CONNECTION], what="x")
        with self.assertRaises(sw.WizardError):
            context.run_answers_confirmed(["models", "add", "model-server-2"], "model-server-2")       # another id
        with self.assertRaises(sw.WizardError):
            context.run_answers_confirmed(["models", "remove", CONNECTION], CONNECTION)               # another command
        self.assertEqual([], runner.argv)
        context.run_answers_confirmed(["models", "add", CONNECTION], CONNECTION)
        context.withdraw_confirmation()
        with self.assertRaises(sw.WizardError):
            context.run_answers_confirmed(["models", "add", CONNECTION], CONNECTION)
        self.assertEqual(1, len(runner.argv))

    def test_no_answers_file_means_no_confirmed_run(self) -> None:
        runner = World()
        context = self.context(runner, None)
        with self.assertRaises(sw.WizardError):
            context.confirm_named("confirm_connection", [CONNECTION], what="x")
        with self.assertRaises(sw.WizardError):
            context.run_answers_confirmed(["models", "add", CONNECTION], CONNECTION)
        self.assertEqual([], runner.argv)

    def test_the_real_runner_adds_yes_and_the_reason_only_on_the_confirmed_path(self) -> None:
        runner = sw.CommandRunner(env={"PATH": ""})
        seen: list[list[str]] = []

        def fake_run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        with mock.patch.object(sw.subprocess, "run", fake_run):
            runner.capture_confirmed(["models", "add", CONNECTION, "--kind", "local-model"])
            runner.capture(["models", "list"])
        self.assertEqual(["--yes", "--reason", REASON], seen[0][-3:])
        self.assertNotIn("--json", seen[0])
        self.assertNotIn("--yes", seen[1])
        for args in (["models", "add", "x", "--yes"], ["jobs", "assign", "planner", "x", "-y"]):
            with self.assertRaises(sw.WizardError):
                runner.capture_confirmed(args)
            with self.assertRaises(sw.WizardError):
                runner.capture(args)
        self.assertEqual(2, len(seen))

    # --- the answers file itself and the terminal path

    def test_a_list_is_accepted_in_the_file_only_for_the_two_confirmation_keys(self) -> None:
        def load(inputs: dict[str, Any]) -> sw.Answers:
            path = self.root / "answers.json"
            path.write_text(json.dumps({"schema_version": sw.SCHEMA_VERSION, "inputs": {"model-jobs": inputs}}))
            path.chmod(0o600)
            return sw.load_answers(path)

        self.assertEqual((CONNECTION, "model-server-2"), load({"confirm_assignment": [CONNECTION, "model-server-2"]}).inputs["model-jobs"]["confirm_assignment"])
        for bad in ({"connection_id": [CONNECTION]}, {"confirm_assignment": []}, {"confirm_assignment": [1]}, {"confirm_assignment": [[CONNECTION]]}, {"confirm_assignment": {"a": "b"}}):
            with self.assertRaises(sw.WizardError, msg=bad):
                load(bad)

    def test_at_a_terminal_the_commands_run_as_before_without_yes_or_a_reason(self) -> None:
        runner = World()
        context = self.context(runner, None)             # no answers file: the person's terminal
        command = ["models", "add", CONNECTION, "--kind", "local-model", "--endpoint", "model-server-1"]
        steps_module._add_connection(context, CONNECTION, command)
        self.assertEqual([], runner.confirmed)
        self.assertEqual([command], runner.terminal)
        self.assertFalse(any(item in ("--yes", "--reason") for item in runner.terminal[0]))


if __name__ == "__main__":
    unittest.main()
