"""R19-WIZARD-FINISH: the end of a setup run and what a later ``--resume`` makes of it.

- A run whose last step (the job lists step) applies a job list change left for it ends with Complete and the next steps, and a ``--resume`` after that run
  says the last run finished, never "you stopped at the last step".
- On ``--resume``, the quiet check of the model server step keeps the model server the controller declares when the kept answers name none; it never asks
  for a name (Enter there would declare another server).
- The job lists step offers only local-model connections of declared servers, says what it adds to which lists, and asks nothing when there is one.
- The time to the first activation is said only on a first setup, in units a person reads at a glance.
Fake controllers, neutral names, no network, no live controller."""
from __future__ import annotations

import io
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import test_setup_wizard_remembered as remembered
from tests.test_setup_wizard_back import BUILD_STALE, Harness, Runner
from tests.test_setup_wizard_models import outcome

DONE = sw.FactResult(True, "the active Fleet is qualified and every job has a usable entry.")
NAME_PROMPT = getattr(steps_module, "_NAME_PROMPT")


def stand_in(name: str) -> sw.Step:
    return sw.Step(name=name, title=name, phase=steps_module.FLEET_PHASE, check=lambda _c: sw.FactResult(True, "done", nothing_found=True), act=lambda _c: None)


def jobs_step() -> sw.Step:
    return next(step for step in steps_module.local_model_steps() if step.name == "model-jobs")


class TerminalRun(Harness):
    """One run at a terminal in a state folder that later runs share, with a completion check that says Complete."""

    def go(self, steps: Sequence[sw.Step], runner: sw.CommandRunner, replies: list[str], *, resume: bool = False, choice: str | None = None) -> tuple[int, str, list[str]]:
        out = io.StringIO()
        pending = list(replies)
        asked: list[str] = []

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            if not pending:
                raise EOFError
            reply = pending.pop(0)
            out.write(prompt + reply + "\n")
            return reply
        session = sw.Session(steps=list(steps), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "state", runner=runner,
                             interactive=True, read_line=read_line, completion=lambda: DONE)
        session.existing_choice = choice
        session.next_dashboard = "Then open the dashboard: https://example.test"     # never read from this machine's own listener record
        if resume:
            session.resume = sw.read_record(self.root / "state")
        try:
            code = sw.run_wizard(session)
        except EOFError:
            code = -1
        return code, out.getvalue(), asked


# ----------------------------------------------------------------------------- row 45 (a): the last step applies a waiting list change, and the run ends


class DeferredChangeAtTheLastStepTests(TerminalRun):
    def chain(self) -> list[sw.Step]:
        return [steps_module.assistant_steps()[1], stand_in("qualification"), stand_in("activation"), jobs_step()]

    def runner(self) -> Runner:
        runner = self.agent(used=False)
        runner.connections["local-1"] = {"kind": "local-model", "endpoint_id": "model-server-1"}
        runner.entries = {"planner": [{"connection_id": "local-1", "kind": "local-model", "cloud": False, "state": "STALE_IDENTITY", "usable": False,
                                       "words": BUILD_STALE}]}
        return runner

    def test_the_run_ends_complete_with_the_next_steps_after_the_waiting_change_is_applied(self) -> None:
        runner = self.runner()
        code, text, _asked = self.go(self.chain(), runner, ["2", "", "planner", "", "2"])
        self.assertIn(["jobs", "assign", "planner", "assistant-1", "local-1"], runner.terminal, text)
        self.assertEqual(sw.EXIT_COMPLETE, code, text)
        self.assertIn("Complete: the active Fleet is qualified", text)
        self.assertIn("Next: The controller is paused and its workers are drained.", text)
        self.assertNotIn("Resuming", text)
        self.assertTrue(sw.read_record(self.root / "state").last_run_complete, text)

    def test_a_resume_after_a_finished_run_says_it_finished_and_checks_every_step_quietly(self) -> None:
        runner = self.runner()
        self.go(self.chain(), runner, ["2", "", "planner", "", "2"])
        code, text, asked = self.go(self.chain(), runner, [], resume=True)
        self.assertNotIn("Last time you stopped at step 4 of 4", text)
        self.assertIn("Resuming. The last run finished setup; all 4 steps are checked again quietly.", text)
        self.assertIn("Steps 1 to 4 are still done.", text)
        self.assertEqual([], asked, text)
        self.assertEqual(sw.EXIT_COMPLETE, code, text)

    def test_a_later_run_that_stops_clears_the_finished_mark(self) -> None:
        runner = self.runner()
        self.go(self.chain(), runner, ["2", "", "planner", "", "2"])
        stop = sw.Step(name="activation", title="activation", phase=steps_module.FLEET_PHASE, check=lambda _c: sw.FactResult(False, "not active"),
                       act=lambda _c: None, confirm="Activate?")
        self.go([*self.chain()[:2], stop, jobs_step()], runner, [])
        record = sw.read_record(self.root / "state")
        self.assertFalse(record.last_run_complete)
        self.assertNotEqual("", record.reached_step)


# ----------------------------------------------------------------------------- row 45 (b): the quiet check of the model server step on --resume


class ResumeKeepsTheDeclaredServerTests(TerminalRun):
    def steps(self) -> list[sw.Step]:
        return [steps_module.local_model_steps()[0], stand_in("later")]

    def stopped_after_the_server_step(self, answers: dict[str, dict[str, Any]] | None = None) -> None:
        """The record an Upgrade leaves: the server step was done without a name being asked (it kept the declared server), and the run stopped later."""
        sw.write_record(self.root / "state", sw.ResumeRecord(reached_step="later", digests={"model-server": "0" * 64}, completed_at=datetime(2026, 1, 1, tzinfo=UTC).isoformat(),
                                                               answers=answers or {}))

    def test_the_declared_server_passes_quietly_and_no_name_is_asked(self) -> None:
        self.stopped_after_the_server_step()
        _code, text, asked = self.go(self.steps(), remembered.Fleets(), [], resume=True)
        self.assertFalse(any(prompt.startswith(NAME_PROMPT) for prompt in asked), (asked, text))
        self.assertNotIn("Asking again", text)
        self.assertIn("Step 1 is still done.", text)

    def test_a_kept_name_is_still_checked_by_that_name(self) -> None:
        self.stopped_after_the_server_step({"model-server": {"endpoint_id": "example-other"}})
        _code, text, _asked = self.go(self.steps(), remembered.Fleets(), [], resume=True)
        self.assertNotIn("Step 1 is still done.", text)

    def test_with_nothing_declared_the_name_is_asked_as_before(self) -> None:
        self.stopped_after_the_server_step()
        _code, _text, asked = self.go(self.steps(), remembered.Fleets(servers=()), [], resume=True)
        self.assertTrue(any(prompt.startswith(NAME_PROMPT) for prompt in asked), asked)


# ----------------------------------------------------------------------------- row 42: which connection the job lists step adds, and the words


class TwoServers(Runner):
    """Two declared servers (the first is the primary) and a retired one."""

    def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
        if list(args)[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": "server-a", "primary": True, "url": "http://127.0.0.1:8081", "model_roles": ["implementation", "planner"]},
                                             {"endpoint_id": "server-b", "primary": False, "url": "http://127.0.0.1:8082", "model_roles": ["implementation"]}],
                                "retired_endpoints": [{"endpoint_id": "server-old"}]})
        return super().capture(args, **kwargs)


class ActiveWithoutThePrimary(TwoServers):
    """The active Fleet names only the second server, which also does planning here; the primary is in no Fleet."""

    def capture(self, args: Sequence[str], **kwargs: Any) -> sw.CommandOutcome:
        if list(args)[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": "server-a", "primary": True, "url": "http://127.0.0.1:8081", "model_roles": ["implementation", "planner"]},
                                             {"endpoint_id": "server-b", "primary": False, "url": "http://127.0.0.1:8082", "model_roles": ["implementation", "planner"]}]})
        if list(args)[:2] == ["fleet", "list"]:
            return outcome(0, {"active_fleet_id": "fleet-1", "fleets": [{"fleet_id": "fleet-1", "manifest_digest": "a" * 64}]})
        if list(args)[:2] == ["fleet", "status"]:
            return outcome(0, {"capabilities": {"implementation": {"endpoint_id": "server-b"}}})
        return super().capture(args, **kwargs)


class WhichConnectionTests(TerminalRun):
    def runner(self, runner: Runner | None = None) -> Runner:
        runner = runner or self.agent(used=False)
        runner.connections["local-1"] = {"kind": "local-model", "endpoint_id": "model-server-1"}
        runner.connections["local-old"] = {"kind": "local-model", "endpoint_id": "server-old"}
        runner.entries = {"planner": [], "answerer": []}
        return runner

    def test_one_local_connection_of_a_declared_server_is_used_without_a_question(self) -> None:
        runner = self.runner()
        _code, text, asked = self.go([jobs_step()], runner, [])
        self.assertNotIn("Which", text)
        self.assertFalse(any(prompt.startswith("Type its number") for prompt in asked), asked)

    def test_several_offer_only_local_connections_of_declared_servers_with_the_primarys_as_default(self) -> None:
        runner = self.runner(TwoServers(self.tools))
        runner.connections = {**runner.connections, "local-a": {"kind": "local-model", "endpoint_id": "server-a"},
                              "local-b": {"kind": "local-model", "endpoint_id": "server-b"}}
        _code, text, asked = self.go([jobs_step()], runner, [""])
        question = text[text.index("Which local model connection"):text.index("Type its number")]
        self.assertIn("1) local-a", question)
        self.assertIn("2) local-b", question)
        for left_out in ("assistant-1", "local-old", "local-1"):
            self.assertNotIn(left_out, question)
        self.assertIn("Type its number [1]", " ".join(asked))
        self.assertIn("the wizard asks about each job that connection's model server declares, one job at a time", text)
        self.assertIn("Leaving the connection out of a job's list is the default.", text)
        self.assertIn("A change to a list shows what changes and asks its own yes.", text)
        self.assertNotIn("used for every job", text)

    def test_the_default_is_the_active_fleets_server_when_that_is_not_the_primary(self) -> None:
        runner = self.runner(ActiveWithoutThePrimary(self.tools))
        runner.connections = {**runner.connections, "local-a": {"kind": "local-model", "endpoint_id": "server-a"},
                              "local-b": {"kind": "local-model", "endpoint_id": "server-b"}}
        _code, text, asked = self.go([jobs_step()], runner, ["", "2"])
        question = text[text.index("Which local model connection"):text.index("Type its number")]
        self.assertIn("1) local-b", question)
        self.assertIn("2) local-a", question)
        self.assertIn("model server server-b; in the active Fleet", question)
        self.assertEqual(1, question.count("in the active Fleet"), question)
        self.assertIn("Type its number [1]", " ".join(asked))
        self.assertIn(["jobs", "assign", "planner", "local-b"], runner.terminal, text)
        self.assertFalse(any("local-a" in command for command in runner.terminal), runner.terminal)


# ----------------------------------------------------------------------------- row 44: a list change shows the list now and after on lines of their own


class ChangeLineTests(TerminalRun):
    CONNECTIONS = [{"id": "local-1", "label": "Local", "kind": "local-model", "endpoint_id": "server-a"},
                   {"id": "assistant-1", "label": "assistant-1", "kind": "codex-cli", "model": "example-model"},
                   {"id": "old-1", "label": "Old", "kind": "local-model", "endpoint_id": "server-b"}]

    def test_a_job_list_change_prints_now_and_after_on_separate_lines(self) -> None:
        from forgecommand import connections as connections_module
        lines = connections_module.assignment_change_lines({"planner": ["old-1", "local-1"]}, {"planner": ["assistant-1", "local-1"]}, self.CONNECTIONS)
        end = connections_module.LIST_END["planner"]
        self.assertEqual(["Planner: the list changes.", f"  Now:   Old (old-1) → Local (local-1), {end}", f"  After: assistant-1 (assistant-1) → Local (local-1), {end}"], lines)

    def test_a_connection_change_prints_now_and_after_on_separate_lines(self) -> None:
        from forgecommand import connections as connections_module
        before = [dict(self.CONNECTIONS[1])]
        after = [{**self.CONNECTIONS[1], "model": "example-model-2"}]
        lines = connections_module.connection_change_lines(before, after)
        self.assertEqual("Change the connection assistant-1 (assistant-1):", lines[0])
        self.assertTrue(lines[1].startswith("  Now:   ") and "model example-model," in lines[1], lines)
        self.assertTrue(lines[2].startswith("  After: ") and "model example-model-2," in lines[2], lines)
        self.assertEqual(3, len(lines))


# ----------------------------------------------------------------------------- row 43: the time to the first activation


class ActivationTimeTests(TerminalRun):
    LINE = "Time from the start of setup to the first activation"

    def note(self, record: sw.ResumeRecord, now: datetime, choice: str | None = None) -> str:
        out = io.StringIO()
        session = sw.Session(steps=[], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "state", runner=sw.CommandRunner({}),
                             interactive=False, clock=lambda: now)
        session.existing_choice = choice
        session.record = record
        session.note_first_activation()
        return out.getvalue()

    def test_a_first_setup_says_it_in_readable_units(self) -> None:
        start = datetime(2026, 1, 2, tzinfo=UTC)
        for seconds, words in ((42, "42 s"), (754, "12 min 34 s"), (2 * 3600 + 5 * 60 + 9, "2 h 5 min"), (3 * 86400 + 4 * 3600 + 70, "3 days 4 h")):
            with self.subTest(seconds=seconds):
                text = self.note(sw.ResumeRecord(install_started_at=start.isoformat()), start + timedelta(seconds=seconds))
                self.assertIn(f"{self.LINE}: {words}.", text)

    def test_an_upgrade_or_a_finished_setup_says_nothing(self) -> None:
        start = datetime(2026, 1, 2, tzinfo=UTC)
        later = start + timedelta(days=15, minutes=11)
        self.assertEqual("", self.note(sw.ResumeRecord(install_started_at=start.isoformat()), later, choice="upgrade"))
        self.assertEqual("", self.note(sw.ResumeRecord(install_started_at=start.isoformat(), completed_at=start.isoformat()), later))
