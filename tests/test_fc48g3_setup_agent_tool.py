"""FC-48g3: the setup wizard offers to qualify a candidate agent tool through the existing ``agent-tool qualify`` job, never a path of its own."""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module

SHA = "ab" * 32


def outcome(code: int, data: Any = None) -> sw.CommandOutcome:
    return sw.CommandOutcome(code, "", "", data)


def status(kind: str) -> Any:
    if kind == "none":
        return {"status": "HEALTHY", "candidate": {"status": "HEALTHY", "reason": "The configured agent tool (abababababab) is a qualified tool.", "evidence": {"source_sha256": SHA}}}
    if kind == "candidate":
        return {"status": "DEGRADED", "candidate": {"status": "DEGRADED", "reason": "The configured agent tool (abababababab) is available, not qualified.",
                                                    "remediation": "Qualify it.", "evidence": {"source_sha256": SHA}}}
    return {"unexpected": True}


class Runner(sw.CommandRunner):
    def __init__(self, kind: str, qualify: sw.CommandOutcome | None = None, container_client: tuple[str, ...] = ()) -> None:
        super().__init__(env={"PATH": ""})
        self.kind = kind
        self.container_client = container_client
        self.qualify = qualify or outcome(0, {"state": "READY_TO_ACTIVATE"})
        self.argv: list[list[str]] = []

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        assert not any(item in ("--yes", "-y") for item in command), command
        if command[:2] == ["agent-tool", "status"]:
            return outcome(1, {**status(self.kind), "container_client_endpoints": [{"endpoint_id": name, "unit": f"{name}.service"} for name in self.container_client]})
        if command[:3] == ["setup", "endpoint", "telemetry"] and "--local" in command:
            if "--confirm" in command:
                return outcome(0, {"status": "APPLIED"})
            return outcome(4, {"status": "PLAN", "digest": "c" * 64, "unit": f"{command[3]}.service", "system": False, "container": "container-1", "sentence": "Recorded.", "changes": {}})
        if command[:2] == ["agent-tool", "qualify"]:
            return self.qualify
        raise AssertionError(command)


class AgentToolStepTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)

    def step(self) -> sw.Step:
        return next(item for item in steps_module.fleet_steps() if item.name == "agent-tool")

    def run_step(self, runner: Runner, *, ask: bool | None, confirm: bool = True) -> tuple[int, str]:
        inputs: dict[str, dict[str, str | int | bool]] = {"agent-tool": {"agent_tool_qualify": ask}} if ask is not None else {}
        out = io.StringIO()
        session = sw.Session(steps=[self.step()], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(self._temporary.name), runner=runner,
                             answers=sw.Answers(confirmations={"agent-tool": confirm}, inputs=inputs), interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def qualifies(self, runner: Runner) -> list[list[str]]:
        return [command for command in runner.argv if command[:2] == ["agent-tool", "qualify"]]

    def test_the_step_sits_between_activation_and_the_jobs_step(self) -> None:
        names = [item.name for item in steps_module.fleet_steps()]
        self.assertEqual(["activation", "requalify-activate", "agent-tool", "model-jobs"], names[names.index("activation"):])

    def test_no_candidate_is_done_and_runs_nothing(self) -> None:
        runner = Runner("none")
        _code, said = self.run_step(runner, ask=None)
        self.assertNotIn("Failed:", said)
        self.assertIn("Done:", said)
        self.assertIn("is a qualified tool", said)
        self.assertEqual([], self.qualifies(runner))

    def test_a_candidate_is_not_done_with_its_words_until_the_person_answers(self) -> None:
        runner = Runner("candidate")
        fact = self.step().check(sw.StepContext(sw.Session(steps=[self.step()], look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(),
                                                           state_root=Path(self._temporary.name), runner=runner,
                                                           answers=sw.Answers(confirmations={}, inputs={"agent-tool": {"agent_tool_qualify": True}}),
                                                           interactive=False), self.step()))
        self.assertFalse(fact.done)
        self.assertIn("available, not qualified", fact.reason)
        self.assertIn("never runs work until qualified and activated", fact.reason)

    def test_yes_runs_exactly_one_qualify_and_leaves_activation_to_a_person(self) -> None:
        runner = Runner("candidate")
        _code, said = self.run_step(runner, ask=True)
        self.assertNotIn("Failed:", said)
        self.assertIn("Done:", said)
        self.assertEqual([["agent-tool", "qualify", "--reason", steps_module._AGENT_TOOL_REASON]], self.qualifies(runner))
        self.assertIn("not switched yet", said)
        self.assertIn("Activate", said)

    def test_a_container_client_unit_is_offered_the_telemetry_fix_before_the_qualify(self) -> None:       # 11m2c1
        runner = Runner("candidate", container_client=("model-server-1",))
        _code, said = self.run_step(runner, ask=True)
        self.assertIn("Done:", said)
        commands = [command[:4] for command in runner.argv if command[:3] == ["setup", "endpoint", "telemetry"]]
        self.assertEqual([["setup", "endpoint", "telemetry", "model-server-1"]] * 2, commands)       # the plan, then the confirmed apply
        self.assertTrue(any("--confirm" in command for command in runner.argv))
        first_fix = next(index for index, command in enumerate(runner.argv) if command[:3] == ["setup", "endpoint", "telemetry"])
        qualify = next(index for index, command in enumerate(runner.argv) if command[:2] == ["agent-tool", "qualify"])
        self.assertLess(first_fix, qualify)
        self.assertIn("forgecommand agent-tool activate JOB_ID", said)
        self.assertIn("forgecommand workers resume", said)

    def test_no_container_client_unit_asks_nothing_about_telemetry(self) -> None:
        runner = Runner("candidate")
        self.run_step(runner, ask=True)
        self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "telemetry"]])

    def test_a_refusal_fails_with_the_commands_words_and_what_to_do(self) -> None:
        refusal = outcome(3, {"error": {"code": "REQUALIFY_REFUSED", "message": "A requalification is already running."}})
        runner = Runner("candidate", qualify=refusal)
        _code, said = self.run_step(runner, ask=True)
        self.assertIn("Failed:", said)
        self.assertIn("A requalification is already running.", said)
        self.assertIn("Nothing was switched", said)
        self.assertIn("agent-tool status", said)
        self.assertEqual(1, len(self.qualifies(runner)))

    def test_no_runs_nothing_and_does_not_block_setup(self) -> None:
        runner = Runner("candidate")
        _code, said = self.run_step(runner, ask=False)
        self.assertNotIn("Failed:", said)
        self.assertIn("Done:", said)
        self.assertIn("stays unused", said)
        self.assertEqual([], self.qualifies(runner))

    def test_the_default_without_an_answer_is_no(self) -> None:
        runner = Runner("candidate")
        _code, said = self.run_step(runner, ask=None)
        self.assertNotIn("Failed:", said)
        self.assertIn("Done:", said)
        self.assertEqual([], self.qualifies(runner))

    def test_an_unreadable_status_is_not_done_and_runs_nothing(self) -> None:
        runner = Runner("unreadable")
        _code, said = self.run_step(runner, ask=True)
        self.assertIn("Failed:", said)
        self.assertIn("did not give a readable answer", said)
        self.assertEqual([], self.qualifies(runner))


if __name__ == "__main__":
    unittest.main()
