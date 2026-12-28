"""R16-WIZARD-ASSISTANT: the setup wizard connects an agent program the person is signed in to (no key) for the planning and review jobs.

A fake signed-in tool fixture (a runner that answers the existing `settings`, `models` and `jobs` commands in memory) pins that the path uses the same
commands as the command line, each with its own y/N, and that nothing changes when the person leaves it.
"""
from __future__ import annotations

import io
import stat
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand.adapter_builtins import TOOL_KINDS
from tests.test_setup_wizard_models import outcome

QUESTION = "Also use a cloud model for planning and review?"


class SignedInRunner(sw.CommandRunner):
    """A controller in memory: cloud setting, connections, job lists.  Terminal commands (the ones that ask y/N themselves) are recorded and applied."""

    def __init__(self, path: str = "") -> None:
        super().__init__(env={"PATH": path})
        self.cloud = "off"
        self.connections: dict[str, dict[str, Any]] = {}
        self.jobs: dict[str, list[str]] = {"planner": ["local-1"], "reviewer": ["local-1"]}
        self.qualified: set[tuple[str, str]] = set()
        self.reads: list[list[str]] = []
        self.terminal: list[list[str]] = []

    def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
        command = list(args)
        self.reads.append(command)
        assert not kwargs.get("answer_yes") and not any(item in ("--yes", "-y") for item in command), command
        if command[:2] == ["settings", "show"]:
            return outcome(0, {"cloud": {"state": self.cloud}})
        if command[:2] == ["models", "list"]:
            return outcome(0, {"connections": [{"id": name, **row} for name, row in self.connections.items()]})
        if command[:2] == ["models", "test"]:
            return outcome(0, {"ok": command[2] in self.connections, "words": "The tool answered."})
        if command[:2] == ["jobs", "show"]:
            return outcome(0, {"jobs": [{"job": job, "entries": [{"connection_id": name, "state": "QUALIFIED" if (name, job) in self.qualified or name == "local-1" else "NOT_QUALIFIED"} for name in names]}
                                        for job, names in self.jobs.items()]})
        if command == ["status"]:
            return outcome(0, {"paused": True, "workers_drain": True, "emergency_stop": False})
        raise AssertionError(f"unexpected read {command}")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        self.terminal.append(command)
        if command[:2] == ["settings", "set"]:
            self.cloud = "on"
        elif command[:2] == ["models", "add"]:
            flags = {word: command[index + 1] for index, word in enumerate(command) if word.startswith("--") and index + 1 < len(command)}
            self.connections[command[2]] = {"kind": flags["--kind"], "model": flags.get("--model"), "effort": flags.get("--effort"), "executable": flags.get("--executable")}
        elif command[:2] == ["jobs", "qualify"]:
            self.qualified.add((command[2], command[3]))
        elif command[:2] == ["jobs", "assign"]:
            self.jobs[command[2]] = command[3:]
        else:
            raise AssertionError(f"unexpected terminal command {command}")
        return outcome(0)


def fake_tool_folder(root: Path) -> str:
    """A folder holding a signed-in stand-in for the codex program (never run: the runner is in memory)."""
    program = root / "codex"
    program.write_text("#!/bin/sh\n")
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    return str(root)


class AssistantPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.tools = fake_tool_folder(self.root)

    def run_steps(self, steps: Sequence[sw.Step], runner: sw.CommandRunner, replies: list[str]) -> tuple[str, int]:
        out = io.StringIO()
        lines = iter(replies)
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=None, interactive=True,
                             read_line=lambda prompt: (out.write(prompt), next(lines))[1])
        code = sw.run_wizard(session)
        return out.getvalue(), code

    def steps(self) -> tuple[sw.Step, ...]:
        return (*steps_module.hosted_steps()[:1], *steps_module.assistant_steps())

    def test_the_one_plain_choice_names_all_three_ways_and_defaults_to_local_only(self) -> None:
        runner = SignedInRunner(self.tools)
        text, _code = self.run_steps(self.steps(), runner, [""])
        self.assertIn(QUESTION, text)
        self.assertIn("1) No, local models only", text)
        self.assertIn("2) An agent program you are signed in to (for example Codex)", text)
        self.assertIn("3) A cloud provider's model API, paid with an API key", text)
        self.assertNotIn("hosted API for the jobs", text)
        self.assertEqual([], runner.terminal)

    def test_path_two_adds_tests_qualifies_and_assigns_through_the_existing_commands(self) -> None:
        runner = SignedInRunner(self.tools)
        replies = ["2",                                    # the choice; cloud is turned on by the command's own y/N (the fake records it)
                   "1", "", "", "example-model", "high",      # the kind (codex first), its name, the program found on PATH, the model, the effort
                   "planner, reviewer", "first"]
        text, _code = self.run_steps(self.steps(), runner, replies)
        self.assertEqual("on", runner.cloud)
        added = next(command for command in runner.terminal if command[:2] == ["models", "add"])
        self.assertEqual(["models", "add", "assistant-1", "--kind", "codex-cli"], added[:5])
        self.assertIn("example-model", added)
        self.assertIn(str(Path(self.tools) / "codex"), added)
        self.assertEqual({("assistant-1", "planner"), ("assistant-1", "reviewer")}, runner.qualified)
        self.assertEqual(["assistant-1", "local-1"], runner.jobs["planner"])
        self.assertIn(["models", "test", "assistant-1"], runner.reads)
        self.assertIn("using the account it is signed in with", text)
        self.assertIn("forgecommand repo cloud grant", text)
        self.assertNotIn("--yes", " ".join(" ".join(command) for command in runner.terminal))

    def test_the_kinds_offered_come_from_the_adapter_table_and_leave_out_a_tool_that_cannot_be_isolated(self) -> None:
        offered = steps_module.assistant_kinds()
        self.assertEqual([kind for kind, info in TOOL_KINDS.items() if info.isolated], offered)
        self.assertIn("codex-cli", offered)

    def test_the_air_gapped_lock_refuses_path_two_and_nothing_is_added(self) -> None:
        runner = SignedInRunner(self.tools)
        runner.cloud = "locked"
        text, _code = self.run_steps(self.steps(), runner, ["2", "3"])
        self.assertIn("air-gapped lock", text)
        self.assertEqual([], runner.terminal)
        self.assertEqual({}, runner.connections)

    def test_none_at_the_first_question_of_the_path_leaves_it_with_nothing_changed(self) -> None:
        runner = SignedInRunner(self.tools)
        text, _code = self.run_steps(self.steps(), runner, ["2", "none"])
        self.assertEqual({}, runner.connections)
        self.assertEqual({"planner": ["local-1"], "reviewer": ["local-1"]}, runner.jobs)
        self.assertEqual(set(), runner.qualified)
        self.assertNotIn("models", [command[0] for command in runner.terminal])
        self.assertNotIn("Failed", text)

    def test_the_old_hosted_answer_in_a_file_still_means_the_cloud_provider_path(self) -> None:
        answers = sw.Answers(confirmations={}, inputs={"cloud-on": {"hosted": True}})
        out = io.StringIO()
        session = sw.Session(steps=steps_module.hosted_steps()[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=SignedInRunner(self.tools),
                             answers=answers, interactive=False)
        sw.run_wizard(session)
        self.assertNotIn("Skipped by your choice", out.getvalue())

    def test_the_new_answers_key_picks_the_path_in_a_file(self) -> None:
        for value, skipped in (("none", True), ("agent", False), ("api", False)):
            answers = sw.Answers(confirmations={}, inputs={"cloud-on": {"cloud_model": value}})
            out = io.StringIO()
            session = sw.Session(steps=steps_module.hosted_steps()[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(tempfile.mkdtemp(dir=self.root)),
                                 runner=SignedInRunner(self.tools), answers=answers, interactive=False)
            sw.run_wizard(session)
            self.assertEqual(skipped, "Skipped by your choice" in out.getvalue(), value)

    def test_path_three_still_asks_for_its_key_and_is_retitled_in_plain_terms(self) -> None:
        titles = [step.title for step in steps_module.hosted_steps()]
        self.assertFalse([title for title in titles if "hosted API" in title], titles)
        runner = SignedInRunner(self.tools)
        text, _code = self.run_steps(self.steps(), runner, ["3"])
        self.assertEqual([["settings", "set", "cloud.connections", "on", "--reason", "turned on by the setup wizard to connect a cloud model"]], runner.terminal)
        self.assertEqual(2, text.count("Skipped by your choice"), text)      # the two agent program steps pass, saying so


if __name__ == "__main__":
    unittest.main()
