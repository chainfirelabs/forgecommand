"""The setup wizard's pickers and lists say what each choice is (R17-WIZARD-PICKERS).

Server picker: each server says whether it is the primary and every Fleet it is in (the active one first, marked); Enter picks the primary; a declaration at
another one's address is shown as its duplicate and offered for retirement.  Agent program: existing connections are found first (keep, change or add).
Job lists: entries that cannot be used are shown and dropped by default, every chosen job is tried, one outcome line each.  Qualify: the server chosen at the
Fleet step is carried over; an unqualified candidate agent tool is named before the run and as the open question when it fails.

A fake runner, scratch directories, neutral names, no network, no live controller.
"""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import outcome

PRIMARY = "example-primary"
DIGEST = "a" * 64


def endpoint(name: str, port: int, *, primary: bool = False, suffix: str = "/v1") -> dict[str, object]:
    return {"endpoint_id": name, "url": f"http://model-host.example:{port}{suffix}", "primary": primary, "served_model_id": "example-model",
            "model_roles": ["implementation"], "retired": False}


class PickRunner(sw.CommandRunner):
    """Declared servers, imported Fleets (the active one listed second), connections, job lists and the agent tool's status, all in memory."""

    def __init__(self, endpoints: list[dict[str, object]], fleets: dict[str, list[str]] | None = None, active: str | None = None, *,
                 connections: Sequence[dict[str, object]] = (), jobs: Sequence[dict[str, object]] = (), failing: Sequence[list[str]] = ()) -> None:
        super().__init__(env={"PATH": ""})
        self.endpoints = endpoints
        self.fleets = fleets or {}
        self.active = active
        self.connections = list(connections)
        self.jobs = list(jobs)
        self.failing = [list(item) for item in failing]
        self.passed: list[list[str]] = []
        self.argv: list[list[str]] = []

    def capture(self, args: Sequence[str], **_kwargs):      # type: ignore[no-untyped-def]
        command = list(args)
        self.argv.append(command)
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": self.endpoints})
        if command[:3] == ["setup", "endpoint", "remove"]:
            if "--plan" in command:
                row = next(item for item in self.endpoints if item["endpoint_id"] == command[3])
                return outcome(steps_module.PLAN_EXIT_CODE, {"status": "PLAN", "digest": DIGEST, "removing": row})
            for row in self.endpoints:
                if row["endpoint_id"] == command[3]:
                    row["retired"] = True
            return outcome(0, {"status": "RETIRED"})
        if command[:2] == ["fleet", "list"]:
            rows = [{"fleet_id": name, "manifest_digest": f"{index:064x}"} for index, name in enumerate(self.fleets, 1)]
            return outcome(0, {"active_fleet_id": self.active, "fleets": rows})
        if command[:2] == ["fleet", "status"]:
            fleet_id = command[command.index("--fleet-id") + 1]
            servers = self.fleets[fleet_id]
            return outcome(0, {"fleet_id": fleet_id, "deployment_profile_id": f"{fleet_id}-deploy",
                               "capabilities": {f"role-{index}": {"endpoint_id": name} for index, name in enumerate(servers)}})
        if command[:1] == ["doctor"]:
            return outcome(0, {"checks": [{"check_id": "inference.network_policy", "evidence": {"disabled_endpoint_names": [], "disabled_endpoints": []}}]})
        if command[:2] == ["models", "list"]:
            return outcome(0, {"connections": self.connections})
        if command[:2] == ["models", "test"]:
            return outcome(0, {"ok": True})
        if command[:2] == ["jobs", "show"]:
            return outcome(0, {"jobs": self.jobs})
        if command[:2] == ["agent-tool", "status"]:
            return outcome(0, {"candidate": {"status": "BLOCKED", "reason": "The configured agent tool has not been qualified.", "evidence": {"source_sha256": DIGEST}}})
        raise AssertionError(f"unexpected command {command}")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        self.passed.append(list(args))
        return outcome(1 if list(args) in self.failing else 0, None)


class PickerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_steps(self, steps: Sequence[sw.Step], runner: sw.CommandRunner, replies: list[str]) -> tuple[str, list[str]]:
        out = io.StringIO()
        asked: list[str] = []
        feed = iter(replies)

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            if len(asked) > 40:
                raise AssertionError(f"too many prompts: {out.getvalue()[-800:]}")
            try:
                return next(feed)
            except StopIteration:
                raise EOFError from None

        session = sw.Session(steps=tuple(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=None,
                             interactive=True, read_line=read_line)
        try:
            sw.run_wizard(session)
        except EOFError:
            pass
        return out.getvalue(), asked

    @staticmethod
    def probe(name: str, call: Callable[[sw.StepContext], object], found: list[object]) -> sw.Step:
        def act(context: sw.StepContext) -> None:
            found.append(call(context))

        return sw.Step(name=name, title=name, phase=steps_module.MODELS_PHASE, check=lambda _context: sw.FactResult(bool(found) and found[-1] is not None, "not yet"), act=act)

    # -- 1: the server picker
    def servers(self) -> PickRunner:
        rows = [endpoint("model-server-1", 8081), endpoint(PRIMARY, 8080, primary=True), endpoint("model-server-2", 8082, suffix=""),
                endpoint("model-server-3", 8081, suffix="")]          # model-server-3 is at model-server-1's address (no /v1)
        return PickRunner(rows, {"fleet-1": [PRIMARY, "model-server-1"], "fleet-2": [PRIMARY]}, "fleet-2")

    def test_each_server_says_primary_and_every_fleet_and_enter_picks_the_primary(self) -> None:
        found: list[object] = []
        pick = getattr(steps_module, "_endpoint_id")
        text, asked = self.run_steps([self.probe("probe", lambda context: pick(context, None, entered=True), found)], self.servers(), ["", ""])
        self.assertIn("  1) model-server-1 (not the primary; in Fleet fleet-1)", text)
        self.assertIn("  2) example-primary (the primary; in Fleets fleet-2 (active), fleet-1)", text)
        self.assertIn("  3) model-server-2 (not the primary; not in any Fleet)", text)
        self.assertNotIn("not the active one", text)
        self.assertIn("Type its number [2]: ", asked)
        self.assertEqual(PRIMARY, found[0], text)

    def test_a_server_at_another_ones_address_is_shown_as_its_duplicate_and_offered_for_retirement(self) -> None:
        found: list[object] = []
        pick = getattr(steps_module, "_endpoint_id")
        runner = self.servers()
        text, asked = self.run_steps([self.probe("probe", lambda context: pick(context, None, entered=True), found)], runner, ["yes", "yes", ""])
        self.assertIn("'model-server-3' is a duplicate of 'model-server-1': the same address (http://model-host.example:8081), so it is not offered as a choice.", text)
        self.assertIn("Retire the duplicate model server 'model-server-3'? It is kept unless you say yes. [no]: ", asked)
        self.assertNotIn(") model-server-3", text)
        self.assertIn(["setup", "endpoint", "remove", "model-server-3", "--confirm", DIGEST], runner.argv)
        self.assertIn("Retired 'model-server-3'.", text)

    def test_the_duplicate_is_kept_by_default(self) -> None:
        found: list[object] = []
        pick = getattr(steps_module, "_endpoint_id")
        runner = self.servers()
        text, _asked = self.run_steps([self.probe("probe", lambda context: pick(context, None, entered=True), found)], runner, ["", ""])
        self.assertFalse(any(command[:3] == ["setup", "endpoint", "remove"] for command in runner.argv), text)
        self.assertEqual(PRIMARY, found[0], text)

    # -- 2: the agent program connection
    def agent_runner(self) -> PickRunner:
        kind = steps_module.assistant_kinds()[0]
        connections = [{"id": "assistant-1", "kind": kind, "model": "example-model", "effort": "high"}, {"id": "model-server-1", "kind": "local-model", "endpoint_id": "model-server-1"}]
        jobs = [{"job": "planner", "entries": [{"connection_id": "assistant-1", "state": "QUALIFIED", "usable": True}]}, {"job": "reviewer", "entries": []}]
        return PickRunner([endpoint(PRIMARY, 8080, primary=True)], connections=connections, jobs=jobs)

    def test_an_existing_agent_program_connection_is_found_and_kept_before_any_name_is_asked(self) -> None:
        runner = self.agent_runner()
        text, asked = self.run_steps(steps_module.assistant_steps()[:1], runner, ["2", ""])
        kind = steps_module.assistant_kinds()[0]
        self.assertIn(f"Found: assistant-1, {kind}, model example-model, effort high, used by planner.", text)
        self.assertIn("Keep it, change its model or effort, or add another connection? Type keep, change or add [keep]: ", asked)
        self.assertFalse(any("short name for this connection" in prompt for prompt in asked), asked)
        self.assertFalse(any(command[:2] == ["models", "add"] for command in runner.passed), runner.passed)

    def test_change_edits_the_existing_agent_program_connection_with_its_own_question(self) -> None:
        runner = self.agent_runner()
        _text, _asked = self.run_steps(steps_module.assistant_steps()[:1], runner, ["2", "change", "effort", "medium"])
        self.assertIn(["models", "edit", "assistant-1", "--effort", "medium"], runner.passed)
        self.assertFalse(any(command[:2] == ["models", "add"] for command in runner.passed), runner.passed)

    # -- 3: job lists with a position
    def test_unusable_entries_are_dropped_by_default_and_every_job_is_tried(self) -> None:
        jobs = [{"job": "planner", "entries": [{"connection_id": "model-server-1", "state": "QUALIFIED", "usable": True},
                                               {"connection_id": "old-assistant", "kind": "unknown", "state": "NOT_QUALIFIED", "usable": False, "words": "it is not qualified for this job"}]},
                {"job": "reviewer", "entries": []}, {"job": "answerer", "entries": []}]
        failing = [["jobs", "qualify", "assistant-1", "reviewer"], ["jobs", "assign", "answerer", "assistant-1"]]
        runner = PickRunner([endpoint(PRIMARY, 8080, primary=True)], jobs=jobs, failing=failing)
        text, _asked = self.run_steps(steps_module.assistant_steps()[1:], runner, ["2", "", "planner,reviewer,answerer", "", ""])
        self.assertIn("In the planner list, 'old-assistant' cannot be used: it is not qualified for this job.", text)
        self.assertIn(["jobs", "assign", "planner", "assistant-1", "model-server-1"], runner.passed)
        self.assertIn("planner: done: 'assistant-1' is first in the list, then model-server-1. Dropped: old-assistant.", text)
        self.assertIn("reviewer: not done: The command did not qualify 'assistant-1' for reviewer", text)
        self.assertIn(["jobs", "qualify", "assistant-1", "answerer"], runner.passed)
        self.assertIn("answerer: not done: The command did not put 'assistant-1' first in the answerer list", text)
        self.assertNotIn("first the", text)
        self.assertNotIn(["jobs", "assign", "reviewer", "assistant-1"], runner.passed)

    # -- 4: the qualify step
    def test_the_server_chosen_at_the_fleet_step_is_carried_into_the_qualify_step(self) -> None:
        runner = PickRunner([endpoint(PRIMARY, 8080, primary=True), endpoint("model-server-1", 8081)], {"fleet-1": [PRIMARY], "fleet-2": ["model-server-1"]}, "fleet-1")
        inputs = getattr(steps_module, "_fleet_inputs")
        fleet: list[object] = []
        qualify: list[object] = []
        steps = [self.probe("fleet-probe", lambda context: inputs(context), fleet), self.probe("qualify-probe", lambda context: inputs(context, qualify=True), qualify)]
        text, asked = self.run_steps(steps, runner, ["2", ""])
        chosen = tuple(fleet[0][:2])        # type: ignore[index]
        self.assertEqual("model-server-1", chosen[0], text)
        self.assertIn(f"Qualify 'model-server-1' for Fleet '{chosen[1]}' (chosen at the Fleet step).", text)
        self.assertIn("Qualify a different model server? [no]: ", asked)
        self.assertEqual(chosen, tuple(qualify[0][:2]), text)     # type: ignore[index]
        self.assertEqual(1, sum("Type its number" in prompt for prompt in asked), asked)

    def test_an_unqualified_candidate_agent_tool_is_named_before_the_run_and_as_the_open_question(self) -> None:
        runner = PickRunner([endpoint(PRIMARY, 8080, primary=True)])
        wrap = getattr(steps_module, "_with_agent_tool_question")

        def failing() -> None:
            raise sw.WizardError("The worker role implementation did not pass.")

        found: list[object] = []
        text, _asked = self.run_steps([self.probe("probe", lambda context: wrap(context, failing), found)], runner, [])
        self.assertIn("The configured agent tool is an unqualified candidate (The configured agent tool has not been qualified.); the worker roles in this qualification run with it.", text)
        self.assertIn("The worker role implementation did not pass. Open question: the agent tool.", text)


if __name__ == "__main__":
    unittest.main()
