"""FC-49j (contract D12(b)): a wizard step that finds a value of the person's own shows it and asks keep or change; it never passes silently on it."""
from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import DIGEST, LIMITS, FakeRunner, fake_resolver

OLD_URL = "http://127.0.0.1:8123/v1"


def existing_runner() -> FakeRunner:
    runner = FakeRunner()
    runner.endpoints.append({"endpoint_id": "old-1", "url": OLD_URL, "model_roles": ["implementation"]})
    return runner


class KeepOrChangeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def terminal(self, runner: FakeRunner, replies: dict[str, list[str]]) -> tuple[int, str, list[str]]:
        """Scripted prompts: each reply list is used, in order, for the prompts that start with its key."""
        out = io.StringIO()
        asked: list[str] = []

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            for start, queue in replies.items():
                if prompt.startswith(start) and queue:
                    return queue.pop(0)
            if prompt.startswith("Choose") or len(asked) > 60:
                raise AssertionError(f"the step failed and showed its menu: {out.getvalue()[-600:]}")
            return ""       # Enter: the default of any other question (the jobs question defaults to no)
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([]))[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=None, interactive=True, read_line=read_line)
        return sw.run_wizard(session), out.getvalue(), asked

    def non_interactive(self, runner: FakeRunner, inputs: dict[str, str | int | bool]) -> tuple[int, str]:
        out = io.StringIO()
        answers = sw.Answers(confirmations={"model-server": True}, inputs={"model-server": inputs})
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([]))[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def found_step(self, reason: str, *, several: bool) -> sw.Step:
        return sw.Step(name="found", title="Something is found", phase="install and configure", check=lambda _context: sw.FactResult(True, reason, several=several),
                       act=lambda _context: None, keep_or_change=("found_value",))

    def ask_found(self, step: sw.Step, replies: list[str]) -> tuple[int, str, list[str]]:
        out = io.StringIO()
        asked: list[str] = []
        queue = list(replies)

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            if not queue:
                raise AssertionError(f"asked more than expected: {out.getvalue()[-400:]}")
            return queue.pop(0)
        session = sw.Session(steps=(step,), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=FakeRunner(), answers=None,
                             interactive=True, read_line=read_line)
        return sw.run_wizard(session), out.getvalue(), asked

    def test_keep_it_and_change_it_are_accepted_and_a_wrong_reply_names_every_accepted_one(self) -> None:
        code, text, asked = self.ask_found(self.found_step("The thing is at /x.", several=False), ["keep it"])
        self.assertIn("Done: The thing", text, code)
        self.assertEqual(len(asked), 1, asked)                                  # "keep it" is taken the first time
        code, text, asked = self.ask_found(self.found_step("The thing is at /x.", several=False), ["maybe", "Keep it"])
        self.assertIn("Done: The thing", text, code)
        self.assertEqual(len(asked), 2, asked)
        self.assertIn("Please type keep (or k, or press Enter) or change (or c).", text)

    def test_several_found_items_get_a_question_for_several(self) -> None:
        _code, text, asked = self.ask_found(self.found_step("3 repositories are registered: a, b, c.", several=True), ["keep them"])
        self.assertTrue(asked[0].startswith("Keep them, or change them?"), asked)
        self.assertIn("Keep leaves them as they are", text)
        self.assertNotIn("Keep it, or change it?", text)

    def test_a_found_server_is_shown_and_keep_changes_nothing(self) -> None:
        runner = existing_runner()
        for reply in ("", "keep"):
            code, text, asked = self.terminal(existing_runner(), {"A short name": ["old-1"], "Keep it, or change it?": [reply]})
            self.assertIn("Done: The model server", text, code)
            self.assertIn(OLD_URL, text)
            self.assertTrue(any(prompt.startswith("Keep it, or change it?") for prompt in asked))
        _code, _text, _asked = self.terminal(runner, {"A short name": ["old-1"], "Keep it, or change it?": ["keep"]})
        self.assertEqual([], [c for c in runner.argv if c[:3] in (["setup", "endpoint", "add"], ["setup", "endpoint", "remove"])])
        self.assertEqual(["old-1"], [row["endpoint_id"] for row in runner.endpoints])

    def test_change_retires_the_old_server_with_plan_and_yes_then_adds_the_new_address_under_a_new_name(self) -> None:
        runner = existing_runner()
        replies = {"A short name": ["old-1", "old-1", "new-1"], "Keep it, or change it?": ["change"], "Retire 'old-1'?": ["yes"],
                   "Address of the model server": ["127.0.0.1:8124"], "Add this model server?": ["yes"],
                   "Context window in tokens": ["65536"], "Most tokens in one reply": ["8192"], "Does the server accept": ["yes"]}
        code, text, _asked = self.terminal(runner, replies)
        removes = [c for c in runner.argv if c[:3] == ["setup", "endpoint", "remove"]]
        self.assertEqual([["setup", "endpoint", "remove", "old-1", "--plan"], ["setup", "endpoint", "remove", "old-1", "--confirm", DIGEST]], removes, text)
        self.assertIn("cannot be used again", text)
        adds = [c for c in runner.argv if c[:3] == ["setup", "endpoint", "add"] and "--confirm" in c]
        self.assertEqual(1, len(adds))
        self.assertEqual("new-1", adds[0][3])
        self.assertIn("http://127.0.0.1:8124/v1", adds[0])
        self.assertEqual(["new-1"], [row["endpoint_id"] for row in runner.endpoints])

    def test_a_change_that_is_not_confirmed_retires_nothing(self) -> None:
        runner = existing_runner()
        _code, text, _asked = self.terminal(runner, {"A short name": ["old-1"], "Keep it, or change it?": ["change"], "Retire 'old-1'?": ["no"]})
        self.assertIn("nothing is replaced", text)
        self.assertEqual(["old-1"], [row["endpoint_id"] for row in runner.endpoints])

    def test_without_a_terminal_the_value_is_reused_and_said_so(self) -> None:
        runner = existing_runner()
        code, text = self.non_interactive(runner, {"endpoint_id": "old-1", **LIMITS})
        self.assertIn("Done: The model server", text, code)
        self.assertIn("Reused from an earlier run:", text)
        self.assertIn(OLD_URL, text)
        self.assertNotIn("Keep it, or change it?", text)

    def test_a_value_given_in_this_run_is_not_asked_about(self) -> None:
        runner = existing_runner()
        code, text = self.non_interactive(runner, {"endpoint_id": "old-1", "server": "127.0.0.1:8123", **LIMITS})
        self.assertIn("Done: The model server", text, code)
        self.assertNotIn("Reused from an earlier run", text)
        self.assertNotIn("Keep it, or change it?", text)


if __name__ == "__main__":
    unittest.main()
