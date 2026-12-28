"""P3a: an answers file may skip the agent tool (`"agent-program": {"skip_agent_program": true}`); setup then ends in "Set up except the agent tool", never Complete."""
from __future__ import annotations

import dataclasses
import io
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from tests.test_setup_wizard import WizardWorld

FLEET = "Fleet and qualification and activation"


def _step(world: Path, name: str, phase: str, *, needs: bool) -> sw.Step:
    marker = world / f"done-{name}"

    def check(_context: sw.StepContext) -> sw.FactResult:
        return sw.FactResult(marker.exists(), "it is done" if marker.exists() else "it is not done")

    def act(_context: sw.StepContext) -> None:
        with (world / "acts.log").open("a") as handle:
            handle.write(name + "\n")
        marker.write_text("x")

    return sw.Step(name, f"Title of {name}", phase, check, act, needs_agent_program=needs)


class SkipAgentTests(WizardWorld):
    def setUp(self) -> None:
        super().setUp()
        self.container_env = {**self.env, "FORGECOMMAND_CONTAINER": "1"}

    def steps(self) -> list[sw.Step]:
        return [_step(self.world, "python", "prerequisites", needs=False), _step(self.world, "agent-program", "prerequisites", needs=True),
                _step(self.world, "service", "service and readiness", needs=False), _step(self.world, "qualification", FLEET, needs=True)]

    def skip_file(self, extra: dict | None = None) -> Path:
        return self.answers_file({"schema_version": "1.0", "inputs": {"agent-program": {"skip_agent_program": True, **(extra or {})}}})

    def test_container_skip_reaches_the_new_state_with_exit_three(self) -> None:
        def complete() -> sw.FactResult:
            raise AssertionError("completion must not be called when a step was skipped")

        code, out, _ = self.run_wizard(self.steps(), answers=self.skip_file(), env=self.container_env, completion=complete)
        self.assertEqual(3, code)
        self.assertEqual(sw.EXIT_EXCEPT_AGENT_TOOL, code)
        self.assertEqual(["python", "service"], self.acts())
        self.assertIn("Set up except the agent tool", out)
        self.assertIn("Skipped: this step needs the agent tool", out)
        self.assertIn("Skipped, because they need the agent tool: Title of agent-program; Title of qualification.", out)
        self.assertIn("give agent_program in the answers file", out)
        self.assertIn("forgecommand setup wizard --resume", out)
        self.assertNotIn("Complete:", out)
        self.assertNotIn("Not complete", out)
        self.assertEqual(["python", "service"], sorted(self.record()["steps"]))      # a skipped step is not recorded as done

    def test_a_step_already_done_stays_done_and_nothing_skipped_means_no_new_state(self) -> None:
        (self.world / "done-agent-program").write_text("x")
        (self.world / "done-qualification").write_text("x")
        code, out, _ = self.run_wizard(self.steps(), answers=self.skip_file(), env=self.container_env, completion=lambda: sw.FactResult(True, "all good"))
        self.assertEqual(0, code)
        self.assertNotIn("Skipped", out)
        self.assertNotIn("Set up except", out)

    def test_the_summary_and_headline_say_the_same_state(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        session = sw.Session(steps=self.steps(), look=sw.Look(styled=False), out=out, err=err, state_root=self.state_root, runner=sw.CommandRunner(self.container_env),
                             answers=sw.load_answers(self.skip_file()), interactive=False)
        self.assertEqual(3, sw.run_wizard(session))
        self.assertEqual("Set up except the agent tool.", session.stop_headline)
        self.assertEqual("Set up except the agent tool.", session.position)
        self.assertIn("Title of qualification", session.stop_reason)
        self.assertEqual(["Title of agent-program", "Title of qualification"], session.skipped_steps)
        self.assertEqual("SET UP EXCEPT AGENT TOOL", sw.Look(styled=True, truecolor=True).state("Set up except the agent tool").split("[ ")[1].split(" ]")[0])

    def test_skip_on_a_host_is_refused_before_any_step(self) -> None:
        code, out, err = self.run_wizard(self.steps(), answers=self.skip_file())
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
        self.assertEqual("", out)
        self.assertEqual([], self.acts())
        self.assertIn("cannot be skipped here", err)
        self.assertIn("give agent_program", err)

    def test_skip_with_an_agent_program_is_refused(self) -> None:
        code, out, err = self.run_wizard(self.steps(), answers=self.skip_file({"agent_program": "/opt/agent"}), env=self.container_env)
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
        self.assertEqual([], self.acts())
        self.assertIn("contradict", err)

    def test_skip_must_be_exactly_true(self) -> None:
        for value in (False, "yes", "true", 1):
            with self.subTest(value=value):
                path = self.answers_file({"schema_version": "1.0", "inputs": {"agent-program": {"skip_agent_program": value}}})
                with self.assertRaises(sw.WizardError) as raised:
                    sw.load_answers(path)
                self.assertIn("exactly true", str(raised.exception))
                code, _out, err = self.run_wizard(self.steps(), answers=path, env=self.container_env)
                self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
                self.assertEqual([], self.acts())
                self.assertIn("exactly true", err)

    def test_without_skip_the_agent_program_step_runs_as_before(self) -> None:
        def stuck_act(_context: sw.StepContext) -> None:
            raise sw.WizardError("no agent program was found")

        steps = self.steps()
        steps[1] = dataclasses.replace(steps[1], act=stuck_act)
        answers = self.answers_file({"schema_version": "1.0"})
        code, out, _ = self.run_wizard(steps, answers=answers, env=self.container_env)
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
        self.assertIn("Failed:", out)
        self.assertNotIn("Skipped", out)
        self.assertNotIn("Set up except", out)
        self.assertEqual(["python"], self.acts())

    def test_the_four_steps_that_need_the_agent_tool_are_marked(self) -> None:
        marked = {step.name for step in sw.default_steps() if step.needs_agent_program}
        self.assertEqual({"agent-program", "qualification", "activation", "requalify-activate", "agent-tool"}, marked)


if __name__ == "__main__":
    unittest.main()
