"""R17-WIZARD-OUTPUT: what the wizard prints is wrapped to the screen, in both looks.

Resume lines carry a badge and wrap; a passed-through command's lines are drawn inside the step box; the stop summary lists what was done one step
to a line; the agent program's model name is asked for in words and checked with the rule `models add` uses.
"""
from __future__ import annotations

import io
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import wizard_fakes as fakes
from tests.test_setup_wizard import WizardWorld, run_in_pty
from tests.test_setup_wizard_assistant import SignedInRunner, fake_tool_folder

WIDTH = 80
ESCAPES = re.compile(r"\x1b(\[[0-9;?]*[A-Za-z]|[78])")
LONG = "a-step-with-a-long-name-for-wrapping-lines-x"
LOOKS = (("plain", sw.Look(styled=False, width=WIDTH)), ("styled", sw.Look(styled=True, truecolor=True, width=WIDTH)))


def bare(text: str) -> str:
    return ESCAPES.sub("", text)


def block(text: str, start: str) -> list[str]:
    """The line that starts with ``start`` (after any badge) and the indented lines that continue it."""
    lines = bare(text).splitlines()
    for number, line in enumerate(lines):
        if line.lstrip("║ ").startswith(start):
            rest = []
            for follow in lines[number + 1:]:
                if not follow.startswith("  ") or not follow.strip():
                    break
                rest.append(follow)
            return [line, *rest]
    raise AssertionError(f"no line starts with {start!r} in {bare(text)[-600:]!r}")


class ResumeOutput(WizardWorld):
    def steps(self) -> list[sw.Step]:
        return [fakes.simple_step(self.world, LONG, "prerequisites"), fakes.simple_step(self.world, "second", "prerequisites"),
                fakes.simple_step(self.world, "third", "models", confirm="Add the example model connection at example.test."),
                fakes.simple_step(self.world, "last", "models")]

    def resume_record(self) -> sw.ResumeRecord:
        (self.world / "fail-last").write_text("")
        code, _, _ = self.scripted(self.steps(), ["yes", "3"])
        self.assertEqual(1, code)
        (self.world / "fail-last").unlink()
        return sw.read_record(self.state_root)

    def resume(self, look: sw.Look, record: sw.ResumeRecord) -> str:
        out = io.StringIO()
        session = sw.Session(steps=self.steps(), look=look, out=out, err=io.StringIO(), state_root=self.state_root, runner=sw.CommandRunner(self.env),
                             interactive=True, resume=record, read_line=lambda _prompt: "3")
        sw.run_wizard(session)
        return out.getvalue()

    def test_row_21_resume_lines_are_badges_wrapped_and_the_reason_appears_once(self) -> None:
        for name, look in LOOKS:
            with self.subTest(look=name):
                record = self.resume_record()
                (self.world / f"done-{LONG}").unlink()          # the first step changed after the person stopped
                text = self.resume(look, record)
                changed = block(text, "[ CHANGED ]" if look.styled else "Changed")
                self.assertTrue(all(len(line) <= WIDTH for line in changed), changed)
                self.assertIn("since you stopped: Set up " + LONG[:12], " ".join(" ".join(changed).split()))
                self.assertNotIn("but now", changed[0], "the reason is not repeated on the outside line")
                self.assertEqual(1, bare(text).replace("║", " ").count(LONG + " is not in place yet"), bare(text))
                self.assertIn("but now " + LONG[:6], " ".join(bare(text).replace("║", " ").split()), "the box says it in lowercase after but now")
                if look.styled:
                    self.assertIn("[ CHANGED ]", text)
                    self.assertIn("[ DONE ]", text)
                self.assertTrue(all(len(line) <= WIDTH for line in block(text, "[ DONE ]" if look.styled else "Done:")))
                (self.world / f"done-{LONG}").write_text("")


class StopSummary(WizardWorld):
    def test_row_32_done_this_run_is_a_heading_and_one_bullet_per_step(self) -> None:
        (self.world / "fail-third").write_text("")
        steps = [fakes.simple_step(self.world, LONG, "prerequisites"), fakes.simple_step(self.world, "second", "prerequisites"),
                 fakes.simple_step(self.world, "third", "models")]
        out = io.StringIO()
        session = sw.Session(steps=steps, look=sw.Look(styled=True, truecolor=True, width=WIDTH), out=out, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env), interactive=True, read_line=lambda _prompt: "3")
        sw.run_wizard(session)
        after = bare(out.getvalue()[out.getvalue().rindex("\x1b[?1049l"):])
        lines = after.splitlines()
        self.assertIn("Done this run:", lines)
        bullets = lines[lines.index("Done this run:") + 1:]
        self.assertTrue(bullets[0].startswith("  - Step 1: Set up a-step-with"), bullets)
        self.assertIn("  - Step 2: Set up second", bullets)
        self.assertNotIn("Done this run: ", after)
        self.assertTrue(all(len(line) <= WIDTH for line in lines), [line for line in lines if len(line) > WIDTH])


class PassthroughFrame(WizardWorld):
    COMMAND = '''#!{python}
import sys
sys.stdout.write("This will add the connection example-connection with a model name that is long enough to need more than one row. Add it? [y/N] ")
sys.stdout.flush()
answer = sys.stdin.readline().strip().lower()
sys.stderr.write("The connection was refused because the example model id is not one this program offers, and nothing was changed here at all.\\n")
sys.stderr.write("(Full result logged to a file in the example folder, named after the command that was run.)\\n")
sys.exit(1)
'''

    def run_step(self, look: sw.Look) -> str:
        executable = self.bin / "forgecommand"
        executable.write_text(self.COMMAND.format(python=sys.executable))
        executable.chmod(0o755)

        def act(context: sw.StepContext) -> None:
            context.passthrough(["models", "add", "example-connection"])
            raise sw.WizardError("the command did not apply the change")

        step = sw.Step(name="cloud", title="Add the connection", phase="models", check=lambda _c: sw.FactResult(False, "not added"), act=act)
        out = io.StringIO()
        session = sw.Session(steps=[step], look=look, out=out, err=io.StringIO(), state_root=self.state_root, runner=sw.CommandRunner(self.env),
                             interactive=True, read_line=lambda _prompt: "3")
        null = os.open(os.devnull, os.O_RDONLY)
        saved = os.dup(0)
        os.dup2(null, 0)
        try:
            sw.run_wizard(session)
        finally:
            os.dup2(saved, 0)
            os.close(saved)
            os.close(null)
        return out.getvalue()

    def test_row_24_and_row_23a_the_commands_lines_are_inside_the_step_box_and_wrapped(self) -> None:
        text = self.run_step(sw.Look(styled=True, truecolor=True, width=WIDTH))
        lines = bare(text).splitlines()
        start = next(number for number, line in enumerate(lines) if "This will add the connection" in line)
        shown = lines[start:start + 9]
        self.assertTrue(all(line.startswith("║ ") for line in shown), shown)
        self.assertTrue(all(len(line) <= WIDTH for line in shown), shown)
        flat = " ".join(line.strip("║ ").strip() for line in lines)
        self.assertIn("The connection was refused because", flat)
        self.assertTrue(any("Full result logged" in line and line.startswith("║ ") for line in lines) or "(Full result logged" in flat)
        refusal = next(line for line in lines if "refused" in line)
        self.assertTrue(refusal.startswith("║ ") and refusal.endswith(" ║"), refusal)

    def test_row_24_a_real_terminal_still_answers_the_commands_own_prompt(self) -> None:
        for answer, applied in (("y", True), ("n", False)):
            with self.subTest(answer=answer):
                for leftover in (self.world / "applied", self.logs / "argv.log"):
                    leftover.unlink(missing_ok=True)
                (self.world / "state").write_text("A")
                script = [("/N] ", answer)] + ([] if applied else [("Choose R, C, X or S: ", "3")])
                code, out = run_in_pty([sys.executable, "-m", "tests.wizard_fakes", str(self.world), "pass", "--state-root", str(self.state_root)],
                                       dict(self.env, COLORTERM="truecolor"), script)
                self.assertEqual(applied, (self.world / "applied").exists())
                self.assertIn("║ This will change the setting (it is now B)", bare(out), "the command's own line is inside the box")


class AgentModelPrompt(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.tools = fake_tool_folder(self.root)
        (self.root / "codex").chmod(stat.S_IRWXU)

    def run_path(self, replies: list[str]) -> tuple[str, SignedInRunner]:
        runner, out, lines = SignedInRunner(self.tools), io.StringIO(), iter(replies)
        steps = (*steps_module.hosted_steps()[:1], *steps_module.assistant_steps())
        session = sw.Session(steps=steps, look=sw.Look(styled=False, width=WIDTH), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=None,
                             interactive=True, read_line=lambda prompt: (out.write(prompt), next(lines))[1])
        sw.run_wizard(session)
        return out.getvalue(), runner

    def test_row_23b_the_model_prompt_says_what_it_wants_with_an_example(self) -> None:
        text, _ = self.run_path(["2", "1", "", "", "example-model-id", "high", "planner, reviewer", "first"])
        self.assertIn("program spells it", text)
        prompt = next(line for line in text.splitlines() if "program spells" in line)
        self.assertIn("model id as the program spells it", prompt)
        self.assertIn("example-model-id", prompt)

    def test_row_23c_a_bad_model_name_is_refused_at_the_prompt_and_asked_again(self) -> None:
        text, runner = self.run_path(["2", "1", "", "", "not a model!", "example-model-id", "high", "planner, reviewer", "first"])
        self.assertIn("The model name 'not a model!' is not allowed", text)
        added = next(command for command in runner.terminal if command[:2] == ["models", "add"])
        self.assertEqual("example-model-id", added[added.index("--model") + 1])
        self.assertEqual(2, text.count("program spells it"), "the prompt came back in place")


if __name__ == "__main__":
    unittest.main()
