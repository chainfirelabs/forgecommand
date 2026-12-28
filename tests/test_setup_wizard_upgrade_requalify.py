"""The setup wizard's requalification step after an upgrade (issue 232 item 2b).

After an upgrade the Fleet's qualifications are void (cause BUILD_MISMATCH) and all work is refused until a person activates a new one.  The step ``requalify-activate``
watches a running requalification, offers to start one, shows what changed when it waits, and runs ``agent-tool activate JOB_ID`` at a terminal (that command asks the
person itself).  An answers file never activates.  Fake runner, neutral names, no network, no live controller.
"""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import outcome

FLEET, JOB, FIRST, SECOND = "example-fleet", "job-example-1", "example-first", "example-second"
STEP = "requalify-activate"
_READY = "READY_TO_ACTIVATE"
REFUSED = "Work stays refused until the new qualification is activated."
LATER = "2999-01-01T00:00:00+00:00"
PAST = "2000-01-01T00:00:00+00:00"


def endpoint(name: str, state: str, *, total: int = 2, reason: str = "") -> dict[str, Any]:
    return {"endpoint_id": name, "state": state, "role_total": total, "reason": reason}


def ready(expires: str = LATER, *, workstation: str | None = None) -> dict[str, Any]:
    models = [{"endpoint_id": name, "qualification": {"qualification_id": f"q-{name}", "roles": ["implementation", "review"], "expires_at": LATER}} for name in (FIRST, SECOND)]
    return {"fleet_id": FLEET, "plan_digest": "ab" * 32, "needs_workstation": workstation, "expires_at": expires, "models": models}


def status(state: str | None = None, *, need: bool = True, eligible: bool = True, endpoints: Sequence[dict[str, Any]] = (), ready_body: dict[str, Any] | None = None,
           message: str = "", elapsed: int = 0) -> dict[str, Any]:
    job = None if state is None else {"job_id": JOB, "state": state, "state_words": state.replace("_", " ").capitalize(), "fleet_id": FLEET, "cause": "BUILD_MISMATCH", "message": message,
                                      "elapsed_seconds": elapsed, "endpoints": list(endpoints), "ready": ready_body}
    return {"schema_version": "1.0", "job": job,
            "eligibility": {"code": "BUILD_MISMATCH" if need else "NOTHING_TO_DO", "eligible": eligible, "reason": "The build changed." if eligible else "Work is running that cannot be paused.",
                            "fleet_id": FLEET, "steps": [], "endpoints": [{"endpoint_id": FIRST, "cause": "BUILD_MISMATCH"}] if need else []}}


ACTIVE = status("ACTIVATED", need=False)


class World(sw.CommandRunner):
    """The controller's requalification status, served in turn (the last one stays); a command that was passed to the person's terminal is recorded and may change the status."""

    def __init__(self, *queue: dict[str, Any], on: dict[str, dict[str, Any]] | None = None) -> None:
        super().__init__(env={"PATH": ""})
        self.queue = list(queue)
        self.on = on or {}
        self.argv: list[list[str]] = []
        self.passed: list[list[str]] = []
        self.reads = 0

    def capture(self, args: Sequence[str], **_kwargs: Any) -> sw.CommandOutcome:       # type: ignore[override]
        command = list(args)
        self.argv.append(command)
        if command[:2] == ["qualification", "requalify-status"]:
            self.reads += 1
            return outcome(0, self.queue.pop(0) if len(self.queue) > 1 else self.queue[0])
        raise AssertionError(f"unexpected command {command}")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        command = list(args)
        self.passed.append(command)
        if command[1] in self.on:
            self.queue = [self.on[command[1]]]
        return outcome(0)

    def called(self, name: str) -> list[list[str]]:
        return [command for command in self.passed if command[1] == name]


class Clock:
    """A clock that only moves when the step sleeps, ten seconds at a time."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps = 0

    def __call__(self) -> float:
        return self.now

    def sleep(self, _seconds: float) -> None:
        self.sleeps += 1
        self.now += 10.0


class RequalifyStepTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.clock = Clock()

    def step(self) -> sw.Step:
        return next(item for item in steps_module.fleet_steps(clock=self.clock, sleep=self.clock.sleep) if item.name == STEP)

    def terminal(self, world: World, replies: Sequence[str] = ()) -> tuple[int | None, str, list[str]]:
        asked: list[str] = []
        feed = iter(replies)

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            try:
                return next(feed)
            except StopIteration:
                raise EOFError from None
        out = io.StringIO()
        session = sw.Session(steps=[self.step()], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=world, answers=None, interactive=True, read_line=read_line)
        try:
            code: int | None = sw.run_wizard(session)
        except EOFError:
            code = None
        return code, out.getvalue(), asked

    def from_file(self, world: World, *, confirmed: bool = False) -> tuple[int, str]:
        out = io.StringIO()
        answers = sw.Answers(confirmations={STEP: confirmed} if confirmed else {}, inputs={})
        session = sw.Session(steps=[self.step()], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=world, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def test_the_step_sits_after_activation_and_before_the_agent_tool(self) -> None:
        names = [item.name for item in steps_module.fleet_steps()]
        self.assertEqual(["activation", STEP, "agent-tool", "model-jobs"], names[names.index("activation"):])
        self.assertEqual(steps_module.FLEET_PHASE, self.step().phase)

    def test_a_running_job_shows_each_model_and_a_heartbeat(self) -> None:
        waiting = [endpoint(FIRST, "WAITING"), endpoint(SECOND, "WAITING")]
        first = [endpoint(FIRST, "RUNNING"), endpoint(SECOND, "WAITING")]
        second = [endpoint(FIRST, "PASSED"), endpoint(SECOND, "RUNNING")]
        both = [endpoint(FIRST, "PASSED"), endpoint(SECOND, "PASSED")]
        running = lambda items: status("REQUALIFYING", endpoints=items, message="Testing the second model.", elapsed=130)      # noqa: E731
        world = World(running(waiting), running(waiting), running(first), running(second), running(second), running(second), running(second), running(second), running(second),
                      status(_READY, endpoints=both, ready_body=ready()))
        code, text, asked = self.terminal(world)
        self.assertNotIn("Failed:", text)       # the exit code is 1 either way: a run of one step has no final check
        self.assertEqual([], asked)
        self.assertLess(text.index(f"Model '{FIRST}' started"), text.index(f"Model '{FIRST}' passed."))
        self.assertLess(text.index(f"Model '{FIRST}' passed."), text.index(f"Model '{SECOND}' started"))
        self.assertLess(text.index(f"Model '{SECOND}' started"), text.index(f"Model '{SECOND}' passed."))
        self.assertIn("Still requalifying: Requalifying. Testing the second model. (2 min so far)", text)
        self.assertEqual(1, text.count("Still requalifying"), "one line for each 30 seconds without news, not one for each poll")
        self.assertGreaterEqual(self.clock.sleeps, 6)
        self.assertEqual([["agent-tool", "activate", JOB]], world.called("activate"))

    def test_ready_and_yes_activates_through_the_command_and_asks_nothing_itself(self) -> None:
        world = World(status(_READY, ready_body=ready()), on={"activate": ACTIVE})
        code, text, asked = self.terminal(world)
        self.assertNotIn("Failed:", text)       # the exit code is 1 either way: a run of one step has no final check
        self.assertEqual([], asked, "the command asks the person; the wizard does not ask twice")
        self.assertEqual([["agent-tool", "activate", JOB]], world.passed)
        self.assertIn(f"Every model passed requalification {JOB}. Nothing is switched yet.", text)
        self.assertIn(f"Model '{FIRST}': roles implementation, review; valid until", text)
        self.assertIn("It can be activated until", text)
        self.assertIn("The Fleet is active on the new qualification", text)
        self.assertNotIn(REFUSED, text)
        self.assertIn("Done:", text)

    def test_ready_and_no_leaves_it_waiting_and_says_work_stays_refused(self) -> None:
        world = World(status(_READY, ready_body=ready()))
        code, text, asked = self.terminal(world)
        self.assertNotIn("Failed:", text)       # the exit code is 1 either way: a run of one step has no final check
        self.assertEqual([], asked)
        self.assertEqual([["agent-tool", "activate", JOB]], world.passed)
        self.assertIn(f"{REFUSED} To activate it, run `forgecommand agent-tool activate {JOB}` at a terminal, or Activate on the Fleet and qualification card.", text)
        self.assertIn("Done:", text)
        self.assertNotIn("Failed:", text)

    def test_no_job_and_a_build_mismatch_starts_a_requalification_after_a_yes(self) -> None:
        world = World(status(None), on={"requalify-fleet": status(_READY, ready_body=ready()), "activate": ACTIVE})
        code, text, asked = self.terminal(world, ["yes"])
        self.assertNotIn("Failed:", text)       # the exit code is 1 either way: a run of one step has no final check
        self.assertEqual(1, len(asked), asked)
        self.assertIn("Requalify the Fleet for this release now?", asked[0])
        start = world.passed[0]
        self.assertTrue(start[3].strip(), "the actor is named")
        self.assertEqual(["qualification", "requalify-fleet", "--actor", "--reason", "requalify after an upgrade", "--no-activate"], start[:3] + start[4:])
        self.assertEqual([["agent-tool", "activate", JOB]], world.passed[1:])
        self.assertIn("It does not activate anything", text)
        self.assertIn("The Fleet is active on the new qualification", text)

    def test_declining_to_requalify_starts_nothing_and_says_work_stays_refused(self) -> None:
        world = World(status(None))
        code, text, asked = self.terminal(world, ["no"])
        self.assertNotIn("Failed:", text)       # the exit code is 1 either way: a run of one step has no final check
        self.assertEqual(1, len(asked), asked)
        self.assertEqual([], world.passed)
        self.assertIn("Nothing was started. Work stays refused until the Fleet is requalified and the new qualification is activated.", text)
        self.assertIn("agent-tool activate JOB_ID", text)
        self.assertIn("Done:", text)

    def test_an_answers_file_never_activates(self) -> None:
        for confirmed in (False, True):
            with self.subTest(confirmed=confirmed):
                world = World(status(_READY, ready_body=ready()), on={"activate": ACTIVE})
                code, text = self.from_file(world, confirmed=confirmed)
                self.assertNotEqual(0, code, text)
                self.assertEqual([], world.passed)
                self.assertIn("only a person at a terminal may do it", text)
                self.assertIn(f"forgecommand agent-tool activate {JOB}", text)
                self.assertIn(f"Every model passed requalification {JOB}", text)

    def test_an_answers_file_without_a_yes_starts_nothing(self) -> None:
        world = World(status(None))
        code, text = self.from_file(world)
        self.assertNotEqual(0, code, text)
        self.assertEqual([], world.passed)

    def test_a_failed_job_stops_with_its_message_and_what_to_do(self) -> None:
        running = status("REQUALIFYING", endpoints=[endpoint(FIRST, "RUNNING")])
        failed = status("FAILED", endpoints=[endpoint(FIRST, "FAILED", reason="the server did not answer")], message="Model 'example-first' failed its qualification.")
        world = World(running, running, failed)
        code, text, _asked = self.terminal(world)
        self.assertNotEqual(0, code)
        self.assertIn("Failed: The requalification failed: Model 'example-first' failed its qualification. Nothing was activated", text)
        self.assertIn("forgecommand qualification requalify-status", text)
        self.assertIn("Model 'example-first' failed: the server did not answer", text)
        self.assertEqual([], world.passed)

    def test_a_job_that_needs_a_person_stops_with_its_message(self) -> None:
        running = status("REQUALIFYING", endpoints=[endpoint(FIRST, "RUNNING")])
        world = World(running, running, status("NEEDS_PERSON", message="The workstation must be reachable."))
        code, text, _asked = self.terminal(world)
        self.assertNotEqual(0, code)
        self.assertIn("The requalification needs a person: The workstation must be reachable.", text)

    def test_an_expired_waiting_job_is_said_and_a_new_one_is_offered(self) -> None:
        world = World(status(_READY, ready_body=ready(PAST)), on={"requalify-fleet": status(_READY, ready_body=ready()), "activate": ACTIVE})
        code, text, asked = self.terminal(world, ["yes"])
        self.assertNotIn("Failed:", text)       # the exit code is 1 either way: a run of one step has no final check
        self.assertIn("it can no longer be used", text)
        self.assertEqual(1, len(asked), asked)
        self.assertIn("Start a new requalification now?", asked[0])
        self.assertEqual(["requalify-fleet", "activate"], [command[1] for command in world.passed])

    def test_nothing_to_do_is_done_and_runs_nothing(self) -> None:
        world = World(status(None, need=False))
        code, text, asked = self.terminal(world)
        self.assertNotIn("Failed:", text)       # the exit code is 1 either way: a run of one step has no final check
        self.assertEqual([], asked)
        self.assertEqual([], world.passed)
        self.assertIn("No requalification is needed", text)

    def test_a_build_mismatch_that_cannot_be_started_names_the_reason(self) -> None:
        world = World(status(None, eligible=False))
        code, text, asked = self.terminal(world)
        self.assertNotEqual(0, code)
        self.assertNotIn("Requalify the Fleet for this release now?", " ".join(asked))
        self.assertIn("The Fleet cannot be requalified now: Work is running that cannot be paused.", text)
        self.assertEqual([], world.passed)


if __name__ == "__main__":
    unittest.main()
