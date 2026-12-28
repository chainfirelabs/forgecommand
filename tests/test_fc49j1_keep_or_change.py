"""FC-49j1 (contract D12(b)): model-connection, model-jobs and fleet-import never pass silently on a value found from an earlier run."""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_fleet import DIGEST_A, FakeFleetRunner, outcome

ASK = "Keep it, or change it?"


class ModelRunner(sw.CommandRunner):
    """One declared server, one connection that passes its test, and one job list that holds it.  Terminal commands are only recorded."""

    def __init__(self, jobs_done: bool = True) -> None:
        super().__init__(env={"PATH": ""})
        self.argv: list[list[str]] = []
        self.passed: list[list[str]] = []
        self.jobs_done = jobs_done

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        assert not answer_yes and not any(item in ("--yes", "-y") for item in command), command
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": "local-1", "url": "http://127.0.0.1:8123/v1", "model_roles": ["implementation", "planner"]}]})
        if command[:2] == ["models", "list"]:
            return outcome(0, {"connections": [{"id": "conn-1", "kind": "local-model", "endpoint_id": "local-1"}]})
        if command[:2] == ["models", "test"]:
            return outcome(0, {"ok": True})
        if command[:2] == ["jobs", "show"]:
            entries = [{"connection_id": "conn-1"}] if self.jobs_done else []
            return outcome(0, {"jobs": [{"job": "planner", "entries": entries}]})
        raise AssertionError(f"unexpected command {command}")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        self.passed.append(list(args))
        return outcome(0, None)


class TrackingFleetRunner(FakeFleetRunner):
    """The Fleets imported so far are listed by id, so a second import is a second Fleet."""

    def __init__(self) -> None:
        super().__init__()
        self.fleets: dict[str, str] = {"fleet-1": DIGEST_A}
        self.profiles: dict[str, str] = {"fleet-1": "deployment-1"}

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        if command[:2] == ["fleet", "list"]:
            self.argv.append(command)
            return outcome(0, {"active_fleet_id": None, "fleets": [{"fleet_id": key, "manifest_digest": value, "versions": 1, "state": "INACTIVE"} for key, value in self.fleets.items()]})
        if command[:2] == ["fleet", "status"]:
            self.argv.append(command)
            fleet = command[command.index("--fleet-id") + 1]
            return outcome(0, {"fleet_id": fleet, "deployment_profile_id": self.profiles.get(fleet, "deployment-1"), "capabilities": {"implementation": {"endpoint_id": "local-1"}}})
        result = super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)
        if command[:2] == ["fleet", "import"] and self.drafted is not None:
            payload: dict[str, Any] = self.drafted["payload"]
            self.fleets[str(payload["fleet_id"])] = DIGEST_A
            self.profiles[str(payload["fleet_id"])] = str(payload["deployment_profile_id"])
        return result

    def imports(self) -> list[list[str]]:
        return [command for command in self.argv if command[:2] == ["fleet", "import"]]


class StepKeepOrChangeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def terminal(self, steps: Sequence[sw.Step], runner: sw.CommandRunner, replies: dict[str, list[str]]) -> tuple[int, str, list[str]]:
        out = io.StringIO()
        asked: list[str] = []

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            for start, queue in replies.items():
                if prompt.startswith(start) and queue:
                    return queue.pop(0)
            if len(asked) > 40:
                raise AssertionError(f"too many prompts: {out.getvalue()[-600:]}")
            return ""
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=None, interactive=True, read_line=read_line)
        return sw.run_wizard(session), out.getvalue(), asked

    def plain(self, steps: Sequence[sw.Step], runner: sw.CommandRunner, name: str, inputs: dict[str, str | int | bool]) -> tuple[int, str]:
        out = io.StringIO()
        answers = sw.Answers(confirmations={name: True}, inputs={name: inputs})
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def step(self, name: str) -> list[sw.Step]:
        found = [item for item in (*steps_module.local_model_steps(), *steps_module.fleet_steps()) if item.name == name]
        self.assertTrue(found)
        return found[:1]

    # ---- model-connection (keep-only: no safe in-place change command)

    def test_connection_found_value_is_shown_and_keep_applies_nothing(self) -> None:
        for reply in ("", "keep"):
            runner = ModelRunner()
            code, text, asked = self.terminal(self.step("model-connection"), runner, {ASK: [reply]})
            self.assertIn("Found: The connection 'conn-1' uses the model server 'local-1' and its test passed.", text, code)
            self.assertIn("Done: The connection 'conn-1'", text)
            self.assertTrue(any(prompt.startswith(ASK) for prompt in asked))
            self.assertEqual([], runner.passed)

    def test_connection_change_edits_it_in_setup_with_the_commands_own_yes(self) -> None:
        runner = ModelRunner()
        code, text, _asked = self.terminal(self.step("model-connection"), runner, {ASK: ["change"], "What to edit": ["label"], "The new label": ["Example label"]})
        self.assertEqual([["models", "edit", "conn-1", "--label", "Example label"]], runner.passed, (code, text))
        self.assertNotIn("Leave setup", text)
        self.assertNotIn("outside setup", text)
        self.assertIn("Done: The connection 'conn-1'", text)

    def test_connection_given_this_run_is_not_asked_and_non_interactive_says_reused(self) -> None:
        code, text = self.plain(self.step("model-connection"), ModelRunner(), "model-connection", {"endpoint_id": "local-1", "connection_id": "conn-1"})
        self.assertIn("Done: The connection", text, code)
        self.assertNotIn("Reused from an earlier run", text)
        code, text = self.plain(self.step("model-connection"), ModelRunner(), "model-connection", {"endpoint_id": "local-1"})
        self.assertIn("Done: The connection", text, code)
        self.assertEqual(1, text.count("Reused from an earlier run: The connection 'conn-1'"))
        self.assertNotIn(ASK, text)

    # ---- model-jobs (keep-only: roles follow the declared server)

    def test_jobs_found_value_is_shown_and_keep_applies_nothing(self) -> None:
        runner = ModelRunner()
        code, text, asked = self.terminal(self.step("model-jobs"), runner, {ASK: ["keep"]})
        self.assertIn("Found: 'conn-1' is in the list of every job it can do (planner).", text, code)
        self.assertIn("Done: 'conn-1'", text)
        self.assertTrue(any(prompt.startswith(ASK) for prompt in asked))
        self.assertEqual([], runner.passed)

    def test_jobs_change_says_why_it_is_kept_and_assigns_nothing(self) -> None:
        runner = ModelRunner()
        steps = self.step("model-jobs")
        code, text, _asked = self.terminal(steps, runner, {ASK: ["change"]})
        self.assertIn("The job lists are kept as they are", text, code)
        self.assertNotIn("Leave setup", text)
        self.assertEqual([], runner.passed)

    def test_jobs_given_this_run_is_not_asked_and_non_interactive_says_reused(self) -> None:
        code, text = self.plain(self.step("model-jobs"), ModelRunner(), "model-jobs", {"connection_id": "conn-1", "server_jobs": False})
        self.assertIn("Done: 'conn-1'", text, code)
        self.assertNotIn("Reused from an earlier run", text)
        code, text = self.plain(self.step("model-jobs"), ModelRunner(), "model-jobs", {"connection_id": "conn-1"})
        self.assertEqual(1, text.count("Reused from an earlier run: 'conn-1' is in the list of every job it can do (planner)."), (code, text))
        self.assertNotIn(ASK, text)

    # ---- fleet-import (a real change: a new Fleet under a new name, through the step's own plan and yes)

    def test_fleet_found_value_is_shown_and_keep_imports_nothing(self) -> None:
        for reply in ("", "keep"):
            runner = TrackingFleetRunner()
            code, text, asked = self.terminal(self.step("fleet-import"), runner, {ASK: [reply]})
            self.assertIn("Found: Fleet 'fleet-1' is imported", text, code)
            self.assertIn("Done: Fleet 'fleet-1'", text)
            self.assertTrue(any(prompt.startswith(ASK) for prompt in asked))
            self.assertEqual([], runner.imports())

    def test_fleet_change_imports_a_new_fleet_after_its_own_plan_and_yes(self) -> None:
        runner = TrackingFleetRunner()
        replies = {ASK: ["change"], "A short name for the new Fleet": ["fleet-2"], "A short name for the new deployment": ["deployment-2"], "Import this Fleet?": ["yes"]}
        code, text, _asked = self.terminal(self.step("fleet-import"), runner, replies)
        self.assertIn("cannot be reused", text, code)
        self.assertIn("Change asks for a new value", text)
        self.assertIn("Nothing has been imported yet.", text)
        self.assertEqual(1, len(runner.imports()))
        self.assertEqual({"fleet-1", "fleet-2"}, set(runner.fleets))
        self.assertEqual("deployment-2", runner.profiles["fleet-2"])
        self.assertIn("Done: Fleet 'fleet-2' is imported", text)

    def test_fleet_change_without_a_yes_imports_nothing(self) -> None:
        runner = TrackingFleetRunner()
        replies = {ASK: ["change"], "A short name for the new Fleet": ["fleet-2"], "Import this Fleet?": ["no"], "Choose": ["x"]}
        self.terminal(self.step("fleet-import"), runner, replies)
        self.assertEqual([], runner.imports())
        self.assertEqual({"fleet-1"}, set(runner.fleets))

    def test_fleet_change_with_the_old_name_is_refused_and_keeps_it(self) -> None:
        runner = TrackingFleetRunner()
        code, text, _asked = self.terminal(self.step("fleet-import"), runner, {ASK: ["change"], "A short name for the new Fleet": ["fleet-1"]})
        self.assertIn("must differ from 'fleet-1'", text, code)
        self.assertIn("Done: Fleet 'fleet-1'", text)
        self.assertEqual([], runner.imports())

    def test_fleet_given_this_run_is_not_asked_and_non_interactive_says_reused(self) -> None:
        names = {"endpoint_id": "local-1", "fleet_id": "fleet-1", "deployment_profile_id": "deployment-1"}
        runner = TrackingFleetRunner()
        runner.profiles["fleet-1"] = "deployment-1"
        code, text = self.plain(self.step("fleet-import"), runner, "fleet-import", names)
        self.assertIn("Done: Fleet 'fleet-1'", text, code)
        self.assertNotIn("Reused from an earlier run", text)
        code, text = self.plain(self.step("fleet-import"), TrackingFleetRunner(), "fleet-import", {"endpoint_id": "local-1"})
        self.assertEqual(1, text.count("Reused from an earlier run: Fleet 'fleet-1' is imported"), (code, text))
        self.assertNotIn(ASK, text)


if __name__ == "__main__":
    unittest.main()
