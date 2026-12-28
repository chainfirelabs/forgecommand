"""Change at a step makes the change inside setup, or says plainly why it is kept (R16-WIZARD-CHANGE).

Project locations: add one and remove one, each with the command's own plan and a yes.  Model connection: edit one field, with the edit command's own
question.  Model jobs and configure: one plain line that says why they are kept, never a request to leave setup.

A fake runner, scratch directories, neutral names, no network, no live controller.
"""
from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_fc49j1_keep_or_change import ASK, ModelRunner
from tests.test_setup_wizard_models import outcome

FIRST, SECOND = "/example/projects-one", "/example/projects-two"


class RootsRunner(sw.CommandRunner):
    """The approved locations kept in memory; `setup setting project_roots` plans and confirms like the real command (digest of the change)."""

    def __init__(self) -> None:
        super().__init__(env={"PATH": ""})
        self.roots: list[dict[str, str]] = [{"path": FIRST, "allowed": "everyone"}]
        self.argv: list[list[str]] = []

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        assert secret is None and as_json and not answer_yes and not any(item in ("--yes", "-y") for item in command), command
        if command[:3] == ["setup", "setting", "list"]:
            return outcome(0, {"settings": [{"key": "project_roots", "current": self.roots}]})
        if command[:2] == ["account", "list"]:
            return outcome(0, {"accounts": [{"account_id": "a1", "removed": False}]})
        if command[:3] == ["setup", "setting", "project_roots"]:
            adding = "--add" in command
            folder = command[command.index("--add" if adding else "--remove") + 1]
            digest = hashlib.sha256(("add" if adding else "remove").encode() + folder.encode()).hexdigest()
            if "--plan" in command:
                return outcome(4, {"status": "PLAN", "digest": digest, "takes_effect": "for new work, at once"})
            self.assertion = command[-2:] == ["--confirm", digest]
            assert self.assertion, command
            if adding:
                self.roots.append({"path": folder, "allowed": "everyone"})
            else:
                self.roots = [row for row in self.roots if row["path"] != folder]
            return outcome(0, {"status": "SETTING_CHANGED"})
        raise AssertionError(f"unexpected command {command}")


class ChangeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def terminal(self, steps: Sequence[sw.Step], runner: sw.CommandRunner, replies: list[tuple[str, str]]) -> tuple[str, list[str]]:
        out = io.StringIO()
        asked: list[str] = []

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            if len(asked) > 30:
                raise AssertionError(f"too many prompts: {out.getvalue()[-600:]}")
            for words, reply in replies:
                if words in prompt:
                    return reply
            return ""
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=None,
                             interactive=True, read_line=read_line)
        sw.run_wizard(session)
        return out.getvalue(), asked

    def locations(self) -> list[sw.Step]:
        return [item for item in steps_module.install_steps() if item.name == "project-locations"]

    def test_change_at_project_locations_adds_one_with_its_plan_and_a_yes(self) -> None:
        runner = RootsRunner()
        text, _asked = self.terminal(self.locations(), runner, [(ASK, "change"), ("Add a location or remove one", "add"), ("Full path of the folder to add", SECOND),
                                                                 ("Approve this folder?", "yes")])
        self.assertEqual([FIRST, SECOND], [row["path"] for row in runner.roots], text)
        self.assertIn("Nothing has been written yet.", text)
        self.assertNotIn("Leave setup", text)
        self.assertNotIn("cannot replace", text)
        self.assertIn("2 approved locations are already set", text)

    def test_change_at_project_locations_removes_one_with_its_plan_and_a_yes(self) -> None:
        runner = RootsRunner()
        text, _asked = self.terminal(self.locations(), runner, [(ASK, "change"), ("Add a location or remove one", "remove"), ("Which approved folder to remove", FIRST),
                                                                 ("Remove this folder?", "yes")])
        self.assertEqual([], runner.roots, text)
        self.assertIn(f"folder to remove: {FIRST}", text)
        self.assertNotIn("Leave setup", text)

    def test_a_no_at_the_plan_changes_nothing_and_says_so_without_sending_the_person_away(self) -> None:
        runner = RootsRunner()
        text, _asked = self.terminal(self.locations(), runner, [(ASK, "change"), ("Add a location or remove one", "add"), ("Full path of the folder to add", SECOND),
                                                                 ("Approve this folder?", "no")])
        self.assertEqual([FIRST], [row["path"] for row in runner.roots], text)
        self.assertIn("The approved locations are kept as they were.", text)
        self.assertNotIn("Leave setup", text)

    def test_change_at_the_model_connection_edits_it_in_the_step(self) -> None:
        runner = ModelRunner()
        step = [item for item in steps_module.local_model_steps() if item.name == "model-connection"]
        text, _asked = self.terminal(step, runner, [(ASK, "change"), ("What to edit", "label"), ("The new label", "Example label")])
        self.assertEqual([["models", "edit", "conn-1", "--label", "Example label"]], runner.passed, text)
        self.assertNotIn("Leave setup", text)
        self.assertNotIn("Nothing was changed here", text)

    def test_change_at_the_model_jobs_and_configure_steps_says_why_in_one_line(self) -> None:
        text, _asked = self.terminal([item for item in steps_module.local_model_steps() if item.name == "model-jobs"], ModelRunner(), [(ASK, "change")])
        self.assertIn("The job lists are kept as they are", text)
        for words in ("Leave setup", "outside setup", "cannot replace", "forgecommand jobs assign"):
            self.assertNotIn(words, text)


if __name__ == "__main__":
    unittest.main()


class NoStepLeavesSetupTests(unittest.TestCase):
    """R16-WIZARD-CHANGE (coordinator repair): Change at every keep-or-change step either changes inside setup or says why the value is kept; no step sends the person out of setup."""

    def test_every_keep_only_change_is_a_plain_kept_line(self) -> None:
        every = [*steps_module.install_steps(), *steps_module.registered_model_steps(), *steps_module.fleet_steps()]
        kept = sorted(item.name for item in every if item.keep_or_change and getattr(item.change, "keep_only", False))
        self.assertEqual(["configure", "model-jobs"], kept)
        self.assertFalse(hasattr(steps_module, "_keep_only"), "the change path that told the person to leave setup is gone")

    def test_the_cloud_connection_steps_edit_inside_setup(self) -> None:
        for item in [*steps_module.hosted_steps(), *steps_module.assistant_steps()]:
            if item.name in ("hosted-connection", "assistant-connection"):
                self.assertTrue(callable(item.change), item.name)
                self.assertFalse(getattr(item.change, "keep_only", False), item.name)
