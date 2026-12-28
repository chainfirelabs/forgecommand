"""FC-48s4: the agent-tool step asks one question at a terminal, and remembers a decline for the same candidate across runs."""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_fc48g3_setup_agent_tool import SHA, Runner

OTHER = "cd" * 32


class Once(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_terminal(self, replies: list[str], *, resume: sw.ResumeRecord | None = None, sha: str = SHA) -> tuple[Runner, list[str], str]:
        runner = Runner("candidate")
        if sha != SHA:
            original = runner.capture

            def capture(args, **kwargs):  # type: ignore[no-untyped-def]
                outcome = original(args, **kwargs)
                if list(args)[:2] == ["agent-tool", "status"]:
                    outcome.data["candidate"]["evidence"]["source_sha256"] = sha
                return outcome
            runner.capture = capture  # type: ignore[method-assign]
        prompts: list[str] = []
        queue = list(replies)

        def read_line(prompt: str) -> str:
            prompts.append(prompt)
            return queue.pop(0)
        step = next(item for item in steps_module.fleet_steps() if item.name == "agent-tool")
        out = io.StringIO()
        session = sw.Session(steps=[step], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, interactive=True,
                             read_line=read_line, resume=resume)
        sw.run_wizard(session)
        return runner, prompts, out.getvalue()

    @staticmethod
    def qualifies(runner: Runner) -> list[list[str]]:
        return [c for c in runner.argv if c[:2] == ["agent-tool", "qualify"]]

    def test_yes_asks_one_question_and_runs_one_qualify(self) -> None:
        runner, prompts, said = self.run_terminal(["yes"])
        self.assertEqual(1, len(prompts), prompts)
        self.assertEqual(1, len(self.qualifies(runner)))
        self.assertNotIn("Failed:", said)

    def test_no_asks_one_question_runs_nothing_and_says_how_to_qualify_later(self) -> None:
        runner, prompts, said = self.run_terminal(["no"])
        self.assertEqual(1, len(prompts), prompts)
        self.assertEqual([], self.qualifies(runner))
        self.assertIn("Done:", said)
        self.assertIn("Nothing was changed", said)
        self.assertIn("forgecommand agent-tool qualify", said)
        self.assertEqual(SHA, sw.read_record(self.root).declined_agent_tool)

    def test_a_second_run_with_the_loaded_record_asks_nothing(self) -> None:
        self.run_terminal(["no"])
        runner, prompts, said = self.run_terminal([], resume=sw.read_record(self.root))
        self.assertEqual([], prompts)
        self.assertEqual([], self.qualifies(runner))
        self.assertIn("earlier", said)
        self.assertIn("forgecommand agent-tool qualify", said)
        self.assertEqual(SHA, sw.read_record(self.root).declined_agent_tool)

    def test_a_different_candidate_asks_again(self) -> None:
        self.run_terminal(["no"])
        runner, prompts, _said = self.run_terminal(["yes"], resume=sw.read_record(self.root), sha=OTHER)
        self.assertEqual(1, len(prompts))
        self.assertEqual(1, len(self.qualifies(runner)))
        self.assertEqual("", sw.read_record(self.root).declined_agent_tool)

    def test_an_old_record_without_the_field_reads(self) -> None:
        sw.write_record(self.root, sw.ResumeRecord(reached_step="agent-tool"))
        raw = json.loads((self.root / sw.RECORD_NAME).read_text())
        self.assertNotIn("declined_agent_tool", raw)
        self.assertEqual("", sw.read_record(self.root).declined_agent_tool)

    def test_a_malformed_field_is_refused(self) -> None:
        sw.write_record(self.root, sw.ResumeRecord(reached_step="agent-tool"))
        path = self.root / sw.RECORD_NAME
        for bad in ("XY", "AB" * 32, "ab" * 31, 5, None, ["ab" * 32]):
            raw = json.loads(path.read_text())
            raw["declined_agent_tool"] = bad
            path.write_text(json.dumps(raw))
            os.chmod(path, 0o600)
            with self.assertRaises(sw.WizardError, msg=repr(bad)):
                sw.read_record(self.root)


    def test_an_answers_file_true_wins_over_an_earlier_decline(self) -> None:
        runner = Runner("candidate")
        session = sw.Session(steps=[next(item for item in steps_module.fleet_steps() if item.name == "agent-tool")], look=sw.Look(styled=False), out=io.StringIO(),
                             err=io.StringIO(), state_root=self.root, runner=runner, interactive=False,
                             answers=sw.Answers(confirmations={"agent-tool": True}, inputs={"agent-tool": {"agent_tool_qualify": True}}),
                             resume=sw.ResumeRecord(declined_agent_tool=SHA))
        sw.run_wizard(session)
        self.assertEqual([c for c in runner.argv if c[:2] == ["agent-tool", "qualify"]], [["agent-tool", "qualify", "--reason", "Qualify the configured agent tool from the setup wizard"]])
        self.assertEqual(sw.read_record(self.root).declined_agent_tool, "")

if __name__ == "__main__":
    unittest.main()
