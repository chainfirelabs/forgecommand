"""FC-49j1b: configure, repository and the hosted connection ask keep or change on a value found from an earlier run; agent-program asks its value every run."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_fleet import outcome

ASK = "Keep it, or change it?"
SECRET = "sentinel-key-CCCC3333xxxx"


class Runner(sw.CommandRunner):
    """Records every command; a hosted connection that passes its test is the only fact it reports."""

    def __init__(self, root: Path) -> None:
        super().__init__(env={"PATH": "", "FORGECOMMAND_ROOT": str(root)})
        self.argv: list[list[str]] = []
        self.passed: list[list[str]] = []

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        assert not answer_yes, command
        if command[:2] == ["models", "list"]:
            return outcome(0, {"connections": [{"id": "hosted-1", "kind": "hosted-api", "base_url": f"https://user:{SECRET}@api.example.test/v1"}]})
        if command[:2] == ["models", "test"]:
            return outcome(0, {"ok": True})
        raise AssertionError(f"unexpected command {command}")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        self.passed.append(list(args))
        return outcome(0, None)


class KeepOrChangeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.state = self.root / "state"
        (self.root / "config").mkdir()
        (self.root / "config" / "controller.json").write_text("{}\n")
        (self.root / "config" / "repositories.json").write_text(json.dumps({"repositories": {"example/project": {}}}))
        self.runner = Runner(self.root)

    def terminal(self, steps: Sequence[sw.Step], replies: dict[str, list[str]], runner: sw.CommandRunner | None = None) -> tuple[int, str, list[str]]:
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
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state, runner=runner or self.runner, answers=None, interactive=True, read_line=read_line)
        return sw.run_wizard(session), out.getvalue(), asked

    def plain(self, steps: Sequence[sw.Step], name: str, inputs: dict[str, str | int | bool]) -> tuple[int, str]:
        out = io.StringIO()
        answers = sw.Answers(confirmations={name: True}, inputs={name: inputs})
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state, runner=self.runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def configure(self) -> list[sw.Step]:
        return self._find("configure")

    def _find(self, name: str) -> list[sw.Step]:
        found = [item for item in steps_module.install_steps() if item.name == name]
        return found[:1]

    def repository(self) -> list[sw.Step]:
        return self._find("repository")

    def hosted(self) -> list[sw.Step]:
        return list(steps_module.hosted_steps()[2:3])

    # ---- agent-program: the value is asked every run, so nothing is reused and no keep question is needed

    def test_agent_program_is_asked_every_run_not_reused(self) -> None:
        steps = [item for item in steps_module.prerequisite_steps() if item.name == "agent-program"]
        self.assertEqual((), steps[0].keep_or_change)
        _code, text, asked = self.terminal(steps, {"Name or full path of the agent command-line tool": ["/bin/sh"], "": ["x"]})   # the prerequisite check itself is not faked: the step stops at its menu, and x exits
        self.assertTrue(any(prompt.startswith("Name or full path of the agent") for prompt in asked))
        self.assertFalse(any(prompt.startswith(ASK) for prompt in asked))
        self.assertNotIn("Reused from an earlier run", text)

    # ---- configure (keep-only)

    def test_configure_found_keep_and_change_apply_nothing(self) -> None:
        for reply, expect in (("", "Done: The controller's configuration exists"), ("change", "setup setting list")):
            runner = Runner(self.root)
            with mock.patch.object(steps_module, "_service_files_needing_repair", return_value=[]):
                code, text, asked = self.terminal(self.configure(), {ASK: [reply]}, runner)
            self.assertIn("Found: The controller's configuration exists", text, code)
            self.assertIn(expect, text)
            self.assertTrue(any(prompt.startswith(ASK) for prompt in asked))
            self.assertEqual([], runner.passed)
            self.assertEqual("{}\n", (self.root / "config" / "controller.json").read_text())

    def test_configure_given_this_run_asks_nothing_and_non_interactive_says_reused(self) -> None:
        with mock.patch.object(steps_module, "_service_files_needing_repair", return_value=[]):
            code, text = self.plain(self.configure(), "configure", {"omp_executable": "/bin/sh"})
            self.assertNotIn("Reused from an earlier run", text, code)
            self.assertNotIn(ASK, text)
            code, text = self.plain(self.configure(), "configure", {})
        self.assertEqual(1, text.count("Reused from an earlier run: The controller's configuration exists"), (code, text))

    # ---- repository (keep-only)

    def test_repository_found_keep_and_change_apply_nothing(self) -> None:
        # R16-WIZARD-CHANGE: Change registers another checkout inside setup, through the repository's own plan; a refused answer keeps every registered one.
        for reply, expect in (("keep", "Done: 1 repository is registered"), ("change", "The registered repositories are kept as they were.")):
            runner = Runner(self.root)
            code, text, asked = self.terminal(self.repository(), {ASK: [reply], "Full path of the Git checkout": ["example/not-a-full-path"]}, runner)
            self.assertIn("Found: 1 repository is registered: example/project.", text, code)
            self.assertIn(expect, text)
            self.assertIn("Done: 1 repository is registered", text)
            self.assertTrue(any(prompt.startswith(ASK) for prompt in asked))
            self.assertEqual([], runner.passed)

    def test_the_repository_step_says_what_kind_of_repository_to_give(self) -> None:
        runner = Runner(self.root)
        _code, text, asked = self.terminal(self.repository(), {ASK: ["change"], "Full path of the Git checkout": ["example/not-a-full-path"]}, runner)
        said = " ".join(text.split())
        for words in ("A test repository is fine for setup", "\x60forgecommand repo add\x60", "at least one commit (pushed, if it has a remote)",
                      "A checkout without a remote is registered as local only", "must be named origin", "Publishing needs a remote"):
            self.assertIn(words, said)
        self.assertNotIn("needs an origin remote", " ".join([said, *asked]))

    def test_repository_given_this_run_asks_nothing_and_non_interactive_says_reused(self) -> None:
        code, text = self.plain(self.repository(), "repository", {"repository_path": "/home/example/project"})
        self.assertNotIn("Reused from an earlier run", text, code)
        self.assertNotIn(ASK, text)
        code, text = self.plain(self.repository(), "repository", {})
        self.assertEqual(1, text.count("Reused from an earlier run: 1 repository is registered: example/project."), (code, text))

    # ---- hosted connection (keep-only; no secret anywhere)

    def test_hosted_found_keep_applies_nothing_and_change_edits_inside_setup_with_no_secret(self) -> None:
        # R16-WIZARD-CHANGE (coordinator repair): Change edits the connection inside setup with `models edit` (it asks y/N itself), never "leave setup".
        for reply, expect, passed in (("", "Done: The hosted connection 'hosted-1'", []),
                                      ("change", "The connection 'hosted-1' can be edited here", [["models", "edit", "hosted-1", "--label", "Example label"]])):
            runner = Runner(self.root)
            code, text, asked = self.terminal(self.hosted(), {"Your choice (1, 2 or 3)": ["3"], ASK: [reply], "What to edit": ["label"], "The new label": ["Example label"]}, runner)
            self.assertIn("Found: The hosted connection 'hosted-1' exists and its test passed.", text, code)
            self.assertIn(expect, text)
            self.assertNotIn("Leave setup with X", text)
            self.assertTrue(any(prompt.startswith(ASK) for prompt in asked))
            self.assertEqual(passed, runner.passed)
            self.assertNotIn(SECRET, text + "".join(asked))

    def test_hosted_not_chosen_asks_no_keep_question(self) -> None:
        code, text, asked = self.terminal(self.hosted(), {"Your choice (1, 2 or 3)": ["1"]})
        self.assertIn("Skipped by your choice", text, code)
        self.assertFalse(any(prompt.startswith(ASK) for prompt in asked))
        code, text = self.plain(self.hosted(), "hosted-connection", {})
        self.assertNotIn("Reused from an earlier run", text, code)

    def test_hosted_given_this_run_asks_nothing_and_non_interactive_says_reused(self) -> None:
        code, text = self.plain(self.hosted(), "hosted-connection", {"hosted": True, "connection_id": "hosted-1"})
        self.assertIn("Done: The hosted connection", text, code)
        self.assertNotIn("Reused from an earlier run", text)
        # the check needs connection_id from the file (it has no default without a person), so a non-interactive run never reuses it silently: it stops and says what is missing
        code, text = self.plain(self.hosted(), "hosted-connection", {"hosted": True})
        self.assertIn("answers file has no answer 'connection_id'", text, code)
        self.assertNotIn(SECRET, text)


if __name__ == "__main__":
    unittest.main()
