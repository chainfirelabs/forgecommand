"""R20-RECENT-RUN-CONFIRM: an interactive ``setup wizard`` that starts shortly after a run that finished asks before it starts again.

Every test runs in a scratch HOME and its own setup-state folder; no test touches a live controller, a port or a network.
"""
from __future__ import annotations

import io
import json
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import test_setup_existing as existing
from tests import test_setup_wizard_fleet as one_server
from tests import test_setup_wizard_qualify_together as together
from tests import wizard_fakes as fakes
from tests.test_setup_wizard import WizardWorld
from tests.zone_pin import pin_zone

NOW = datetime(2026, 3, 4, 15, 30, tzinfo=UTC)
QUESTION = "Start setup again? [y/N]"


def clock() -> datetime:
    return NOW


def local(moment: datetime) -> str:
    return moment.astimezone().strftime("%I:%M %p %Z").lstrip("0")


class _Typed(io.StringIO):
    """A terminal's input holding what the person types.  An exception in ``raising`` is raised at the first read instead."""

    def __init__(self, text: str = "", *, terminal: bool = True, raising: type[BaseException] | None = None) -> None:
        super().__init__(text)
        self.terminal, self.raising = terminal, raising

    def isatty(self) -> bool:
        return self.terminal

    def readline(self, size: int = -1) -> str:      # type: ignore[override]
        if self.raising is not None:
            raise self.raising
        return super().readline(size)


class RecentWorld(WizardWorld):
    def finished(self, ago: timedelta = timedelta(minutes=10), *, fleet: str = "example-fleet", **changes: object) -> None:
        """The record a run that ended Complete ``ago`` before NOW leaves."""
        at = (NOW - ago).isoformat()
        fields: dict[str, object] = {"reached_step": "only", "completed_at": at, "last_run_complete": True, "last_finished_at": at, "last_qualified_fleet": fleet}
        fields.update(changes)
        sw.write_record(self.state_root, sw.ResumeRecord(**fields))      # type: ignore[arg-type]

    def raw(self, **changes: object) -> None:
        """The record as written by hand: ``changes`` replace fields of a finished run's record (None removes one)."""
        self.finished()
        path = self.state_root / sw.RECORD_NAME
        body = json.loads(path.read_text())
        for key, value in changes.items():
            if value is None:
                body.pop(key, None)
            else:
                body[key] = value
        path.write_text(json.dumps(body))
        path.chmod(0o600)

    def files(self) -> dict[str, bytes]:
        return {str(p): p.read_bytes() for p in self.base.rglob("*") if p.is_file() and "logs" not in p.parts}

    def go(self, typed: _Typed | None = None, *, resume: bool = False, interactive: bool | None = True, answers: Path | None = None,
           env: dict[str, str] | None = None, completion: object = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        step = fakes.simple_step(self.world, "only", "prerequisites")
        with mock.patch.object(sys, "stdin", typed or _Typed()):
            code = sw.run_from_arguments(resume=resume, answers_path=None if answers is None else str(answers), plain=True, state_root=str(self.state_root),
                                         out=out, err=err, env=env or self.env, steps=[step], interactive=interactive,
                                         completion=completion or (lambda: sw.FactResult(True, "all done")), clock=clock)      # type: ignore[arg-type]
        return code, out.getvalue(), err.getvalue()

    def ran(self) -> bool:
        return (self.world / "done-only").exists()


class QuestionTests(RecentWorld):
    def test_no_and_enter_stop_with_nothing_changed(self) -> None:
        self.finished()
        before = self.files()
        for reply in ("n\n", "\n", "no\n", "something else\n"):
            code, out, _ = self.go(_Typed(reply))
            self.assertEqual(sw.EXIT_NOT_COMPLETE, code, out)
            self.assertIn(f"Setup finished at {local(NOW - timedelta(minutes=10))} (Fleet example-fleet qualified). {QUESTION} ", out)
            self.assertEqual(1, out.count(QUESTION), "one question, asked once")
            self.assertIn("Stopped: You chose Exit. Nothing was changed.", out)
            self.assertNotIn("Not complete", out, "setup did finish a short while ago, so a No does not say it is not complete")
            self.assertNotIn("Step 1 of 1", out)
            self.assertFalse(self.ran())
            self.assertEqual(before, self.files())

    def test_a_resume_is_asked_too_and_no_stops_before_the_resume_banner(self) -> None:
        self.finished()
        before = self.files()
        code, out, _ = self.go(_Typed("n\n"), resume=True)
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code, out)
        self.assertIn(QUESTION, out)
        self.assertNotIn("Resuming.", out)
        self.assertEqual(before, self.files())

    def test_yes_carries_on_as_before(self) -> None:
        for reply, resume in (("y\n", False), ("YES\n", True)):
            self.finished()
            code, out, _ = self.go(_Typed(reply), resume=resume)
            self.assertEqual(sw.EXIT_COMPLETE, code, out)
            self.assertEqual(1, out.count(QUESTION))
            self.assertTrue(self.ran())
            if resume:
                self.assertLess(out.index(QUESTION), out.index("Resuming. The last run finished setup"))
            (self.world / "done-only").unlink()

    def test_ctrl_c_and_end_of_input_stop_as_the_earlier_install_menu_does(self) -> None:
        self.finished()
        before = self.files()
        code, out, _ = self.go(_Typed(raising=KeyboardInterrupt))
        self.assertEqual(sw.EXIT_INTERRUPTED, code, out)
        self.assertIn("Stopped: You pressed Ctrl-C. Nothing was changed.", out)
        self.assertIn("Not complete: setup is not complete.", out)
        code, out, _ = self.go(_Typed(""))
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code, out)
        self.assertIn("Stopped: Input ended. Nothing was changed.", out)
        self.assertIn("Not complete: setup is not complete.", out)
        self.assertFalse(self.ran())
        self.assertEqual(before, self.files())

    def test_keys_typed_ahead_are_dropped_when_the_answer_ends_the_run(self) -> None:
        self.finished()
        with mock.patch.object(sw, "discard_typed_ahead") as dropped:
            self.go(_Typed("n\n"))
        self.assertEqual(2, dropped.call_count)      # before the question, and when the run ends

    def test_a_run_that_qualified_no_fleet_leaves_out_the_fleet(self) -> None:
        self.finished(fleet="")
        _code, out, _ = self.go(_Typed("n\n"))
        self.assertIn(f"Setup finished at {local(NOW - timedelta(minutes=10))}. {QUESTION}", out)
        self.assertNotIn("qualified", out)

    def test_exactly_thirty_minutes_is_still_recent(self) -> None:
        self.finished(timedelta(minutes=30))
        _code, out, _ = self.go(_Typed("n\n"))
        self.assertIn(QUESTION, out)

    def test_the_container_is_asked_too(self) -> None:
        self.finished()
        before = self.files()
        code, out, _ = self.go(_Typed("n\n"), env={**self.env, "FORGECOMMAND_CONTAINER": "1"})
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code, out)
        self.assertIn(QUESTION, out)
        self.assertEqual(before, self.files())

    def test_a_terminal_is_recognized_from_the_input_itself(self) -> None:
        self.finished()
        _code, out, _ = self.go(_Typed("n\n"), interactive=None)
        self.assertIn(QUESTION, out)
        self.assertFalse(self.ran())


class NotAskedTests(RecentWorld):
    def assert_not_asked(self, **kwargs: object) -> tuple[int, str, str]:
        code, out, err = self.go(**kwargs)      # type: ignore[arg-type]
        self.assertNotIn(QUESTION, out + err)
        return code, out, err

    def test_thirty_one_minutes_is_not_recent(self) -> None:
        self.finished(timedelta(minutes=31))
        code, out, _ = self.assert_not_asked()
        self.assertEqual(sw.EXIT_COMPLETE, code, out)
        self.assertTrue(self.ran())

    def test_a_time_in_the_future_is_not_recent(self) -> None:
        self.finished(timedelta(minutes=-5))
        code, out, _ = self.assert_not_asked(resume=True)
        self.assertEqual(sw.EXIT_COMPLETE, code, out)

    def test_a_garbage_time_or_an_unreadable_record_does_not_ask_and_does_not_fail_a_plain_run(self) -> None:
        for broken in ({"last_finished_at": "soon"}, {"last_finished_at": 12}, {"last_finished_at": "2026-03-04T15:20:00"}, {"last_qualified_fleet": ["x"]},
                       {"unknown_key": True}):
            self.raw(**broken)
            code, out, _ = self.assert_not_asked()
            self.assertEqual(sw.EXIT_COMPLETE, code, out)
            (self.world / "done-only").unlink()
        (self.state_root / sw.RECORD_NAME).write_text("not JSON")
        code, out, _ = self.assert_not_asked()
        self.assertEqual(sw.EXIT_COMPLETE, code, out)

    def test_a_garbage_time_is_refused_by_a_resume_like_any_other_malformed_time(self) -> None:
        self.raw(last_finished_at="soon")
        code, _out, err = self.assert_not_asked(resume=True)
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
        self.assertIn("has a time that is not in the expected form", err)

    def test_a_record_written_before_the_finish_time_loads_and_is_not_asked(self) -> None:
        self.raw(last_finished_at=None, last_qualified_fleet=None)
        self.assertTrue(sw.read_record(self.state_root).last_run_complete)
        code, out, _ = self.assert_not_asked(resume=True)
        self.assertEqual(sw.EXIT_COMPLETE, code, out)

    def test_a_record_whose_last_run_did_not_finish_is_not_asked(self) -> None:
        self.raw(last_run_complete=None)
        self.assert_not_asked()

    def test_no_record_is_not_asked(self) -> None:
        code, out, _ = self.assert_not_asked()
        self.assertEqual(sw.EXIT_COMPLETE, code, out)

    def test_an_answers_run_is_never_asked(self) -> None:
        self.finished()
        answers = self.answers_file({"schema_version": "1.0"})
        for interactive in (None, True):
            code, out, _ = self.assert_not_asked(answers=answers, interactive=interactive, typed=_Typed("n\n"))
            self.assertEqual(sw.EXIT_COMPLETE, code, out)
            self.finished()

    def test_input_that_is_not_a_terminal_is_never_asked(self) -> None:
        for interactive in (None, False):
            self.finished()
            code, out, _ = self.assert_not_asked(interactive=interactive, typed=_Typed("n\n", terminal=False))
            self.assertEqual(sw.EXIT_COMPLETE, code, out)


class RecordTests(RecentWorld):
    def body(self) -> dict[str, object]:
        return json.loads((self.state_root / sw.RECORD_NAME).read_text())

    def test_a_run_that_ends_complete_writes_the_finish_time_and_the_next_run_asks(self) -> None:
        code, out, _ = self.go(interactive=False)
        self.assertEqual(sw.EXIT_COMPLETE, code, out)
        self.assertEqual(NOW.isoformat(), self.body()["last_finished_at"])
        self.assertNotIn("last_qualified_fleet", self.body())       # this run qualified nothing
        _code, out, _ = self.go(_Typed("n\n"))
        self.assertIn(f"Setup finished at {local(NOW)}. {QUESTION}", out)

    def test_end_to_end_with_the_real_clock_the_run_after_a_finished_run_asks_and_no_runs_nothing(self) -> None:
        code, out, _ = self.run_wizard([fakes.simple_step(self.world, "only", "prerequisites")], completion=lambda: sw.FactResult(True, "all done"))
        self.assertEqual(sw.EXIT_COMPLETE, code, out)
        (self.world / "done-only").unlink()
        again = io.StringIO()
        with mock.patch.object(sys, "stdin", _Typed("n\n")):
            code = sw.run_from_arguments(resume=False, answers_path=None, plain=True, state_root=str(self.state_root), out=again, err=io.StringIO(), env=self.env,
                                         steps=[fakes.simple_step(self.world, "only", "prerequisites", confirm="Add the example thing.")],
                                         completion=lambda: sw.FactResult(True, "all done"), interactive=True)
        self.assertIn(QUESTION, again.getvalue())
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code, again.getvalue())
        self.assertFalse(self.ran())

    def test_a_later_run_that_does_not_finish_drops_the_finish_time_and_the_fleet(self) -> None:
        self.finished()
        code, out, _ = self.go(interactive=False, completion=lambda: sw.FactResult(False, "not yet"))
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code, out)
        self.assertNotIn("last_finished_at", self.body())
        self.assertNotIn("last_qualified_fleet", self.body())
        _code, out, _ = self.go(_Typed("n\n"))
        self.assertNotIn(QUESTION, out)

    def qualification_run(self, runner: one_server.FakeFleetRunner) -> tuple[int, str]:
        answers = sw.Answers(confirmations={"qualification": True}, inputs={"qualification": one_server.NAMES})
        out = io.StringIO()
        session = sw.Session(steps=[step for step in steps_module.fleet_steps() if step.name == "qualification"], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.state_root, runner=runner, answers=answers, interactive=False, completion=lambda: sw.FactResult(True, "all done"), clock=clock)
        return sw.run_wizard(session), out.getvalue()

    def test_the_fleet_this_run_qualified_is_recorded(self) -> None:
        class Passing(one_server.FakeFleetRunner):
            def capture(self, args, **kwargs):      # type: ignore[no-untyped-def]
                if list(args)[:2] == ["qualification", "run"]:       # with an answers file the run's output is captured, not passed through
                    self.records.append(one_server.good_record())
                return super().capture(args, **kwargs)

        runner = Passing()
        runner.imported = one_server.DIGEST_A
        code, out = self.qualification_run(runner)
        self.assertEqual(sw.EXIT_COMPLETE, code, out)
        self.assertEqual("fleet-1", self.body()["last_qualified_fleet"])
        code, out = self.qualification_run(runner)       # already qualified: this run qualifies nothing
        self.assertEqual(sw.EXIT_COMPLETE, code, out)
        self.assertNotIn("last_qualified_fleet", self.body())


class SeveralServersTests(together.fleet.MoreServersFleetCase):
    runner = together.WizardTogetherTests.runner

    def noted(self, failing: set[str]) -> list[str]:
        runner = self.runner()
        runner.failing = failing
        names: list[str] = []
        with mock.patch.object(sw.StepContext, "note_qualified_fleet", lambda _context, name: names.append(name)):
            self.run_steps(runner, ("qualification",), {"qualification": together.WizardTogetherTests.INPUTS}, declared=together.DECLARED)
        runs = runner.of("qualification", "run")
        self.fleet_ids = {run[run.index("--fleet-id") + 1] for run in runs}
        return names

    def test_runs_together_that_all_pass_note_their_fleet(self) -> None:
        names = self.noted(set())
        self.assertEqual(sorted(self.fleet_ids), names)

    def test_runs_together_with_a_failure_note_nothing(self) -> None:
        self.assertEqual([], self.noted({"gamma"}))


class EarlierInstallTests(existing.World):
    def go(self, typed: str) -> tuple[int, str]:
        self.install()
        sw.write_record(self.state, sw.ResumeRecord(reached_step="only", completed_at=NOW.isoformat(), last_run_complete=True, last_finished_at=NOW.isoformat()))
        self.before = self.tree()
        world = self.base / "world"
        world.mkdir()
        out = io.StringIO()
        with mock.patch.object(sys, "executable", self.python_two), mock.patch.object(sys, "stdin", _Typed(typed)):
            code = sw.run_from_arguments(resume=False, answers_path=None, plain=True, state_root=str(self.state), out=out, err=io.StringIO(), env=self.env,
                                         steps=[fakes.simple_step(world, "only", "prerequisites")], interactive=True, clock=clock)
        self.assertFalse((world / "done-only").exists())
        return code, out.getvalue()

    def test_no_stops_before_the_earlier_install_menu_with_the_same_closing_lines_as_its_exit(self) -> None:
        code, out = self.go("n\n")
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code, out)
        self.assertNotIn("An earlier ForgeCommand install was found", out)
        self.assertIn("was left in place: Exit changes nothing.", out)
        self.assertEqual(self.before, self.tree())

    def test_yes_shows_the_earlier_install_menu_as_before(self) -> None:
        code, out = self.go("y\nx\n")
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code, out)
        self.assertLess(out.index(QUESTION), out.index("An earlier ForgeCommand install was found"))
        self.assertEqual(self.before, self.tree())


class OneTimeCodeLineTests(unittest.TestCase):
    def test_the_code_line_keeps_two_spaces_between_its_sentences(self) -> None:
        pin_zone(self)
        said: list[str] = []
        made = SimpleNamespace(code=0, data={"enrollment_secret": "example-secret", "expires_at": "2026-02-07T01:00:00+00:00", "valid_for_seconds": 3600})
        context = SimpleNamespace(confirm_plan=lambda *a, **k: True, run_confirmed=lambda argv: made, warn=said.append, say=said.append, say_commands=lambda *lines: None)
        getattr(steps_module, "_make_code")(context, "example-machine", "192.0.2.1:8767")  # noqa: B009 (a module-level helper under test)
        line = next(item for item in said if "The code works once" in item)
        self.assertIn("(until 2026-02-06 8:00 PM EST).  If it is lost or runs out, the wizard makes a new one.", line)


if __name__ == "__main__":
    unittest.main()
