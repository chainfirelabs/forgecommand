"""RC-RUN-COMMAND FUN-12: `run --watch` prints one line per change of state, has no default time cap, and ends on Ctrl-C or --watch-seconds."""
from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import forgecommand.cli as cli
from forgecommand.render import render


def _summary(status: str, states: list[str]) -> dict[str, object]:
    return {"status": status, "tasks": [{"task_id": f"t{i}", "task_state": state} for i, state in enumerate(states)]}


class FakeController:
    def __init__(self, summaries: list[dict[str, object]]) -> None:
        self.summaries = summaries
        self.calls = 0

    def objective_summary(self, plan_id: str) -> dict[str, object]:  # noqa: ARG002 - the stub keeps the controller signature
        item = self.summaries[min(self.calls, len(self.summaries) - 1)]
        self.calls += 1
        return item


class FakeClock:
    """Each sleep(1) moves the clock one second; nothing really waits."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps = 0

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        self.now += seconds

    def __call__(self) -> float:
        return self.now


def _watch(controller: object, *, json_mode: bool = False, **kwargs: object) -> tuple[dict[str, object], str, str]:
    clock = FakeClock()
    out, err = io.StringIO(), io.StringIO()
    with patch.object(cli._OUTPUT, "json", json_mode), redirect_stdout(out), redirect_stderr(err):  # noqa: SLF001
        result = cli._watch_objective(controller, "plan-1", sleep=clock.sleep, clock=clock, **kwargs)  # noqa: SLF001
    return result, out.getvalue(), err.getvalue()


class RunWatchTests(unittest.TestCase):
    def test_one_line_per_change_and_none_for_repeats(self) -> None:
        running = _summary("RUNNING", ["RUNNING"])
        controller = FakeController([running, running, running, _summary("RUNNING", ["ACCEPTED", "RUNNING"]), _summary("ACCEPTED", ["ACCEPTED", "ACCEPTED"])])
        result, out, _err = _watch(controller)
        self.assertEqual(["running: 0 of 1, 0:00", "running: 1 of 2, 0:03", "accepted: 2 of 2, 0:04"], out.splitlines())
        self.assertFalse(result["bounded"])
        self.assertEqual(3, len(result["snapshots"]))  # type: ignore[arg-type]

    def test_stops_when_the_plan_needs_a_person(self) -> None:
        controller = FakeController([_summary("RUNNING", ["RUNNING"]), _summary("APPROVAL_REQUIRED", ["HUMAN_APPROVAL_REQUIRED"])])
        result, out, _err = _watch(controller)
        self.assertFalse(result["bounded"])
        self.assertEqual("approval required: 0 of 1, 0:01", out.splitlines()[-1])

    def test_no_default_cap(self) -> None:
        controller = FakeController([_summary("RUNNING", ["RUNNING"])] * 500 + [_summary("ACCEPTED", ["ACCEPTED"])])
        result, _out, _err = _watch(controller)
        self.assertFalse(result["bounded"])
        self.assertEqual(500, controller.calls - 1)

    def test_cap_ends_the_watch_and_the_plain_answer_says_so(self) -> None:
        controller = FakeController([_summary("RUNNING", ["RUNNING"])])
        result, _out, _err = _watch(controller, seconds=5)
        self.assertTrue(result["bounded"])
        self.assertEqual(5, result["stopped_after_seconds"])
        text = render(("run",), {"status": "PLANNED", "plan_id": "plan-1", "watch": result}, None)
        self.assertIn("Stopped watching after 5 seconds; the work continues. Follow it: forgecommand objective show plan-1", text)

    def test_ctrl_c_ends_only_the_watch(self) -> None:
        controller = FakeController([_summary("RUNNING", ["RUNNING"])])
        clock = FakeClock()
        calls = {"n": 0}

        def sleeper(seconds: float) -> None:
            calls["n"] += 1
            if calls["n"] == 2:
                raise KeyboardInterrupt
            clock.sleep(seconds)

        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli._OUTPUT, "json", False), redirect_stdout(out), redirect_stderr(err):  # noqa: SLF001
            result = cli._watch_objective(controller, "plan-1", sleep=sleeper, clock=clock)  # noqa: SLF001
        self.assertTrue(result["bounded"])
        self.assertIsNone(result["stopped_after_seconds"])
        self.assertIn("the work continues", err.getvalue())
        self.assertIn("forgecommand objective show plan-1", err.getvalue())

    def test_json_mode_prints_no_progress_on_stdout(self) -> None:
        controller = FakeController([_summary("RUNNING", ["RUNNING"]), _summary("ACCEPTED", ["ACCEPTED"])])
        result, out, _err = _watch(controller, json_mode=True)
        self.assertEqual("", out)
        self.assertFalse(result["bounded"])

    def test_json_mode_interrupt_note_goes_to_stderr(self) -> None:
        controller = FakeController([_summary("RUNNING", ["RUNNING"])])

        def sleeper(seconds: float) -> None:
            raise KeyboardInterrupt

        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli._OUTPUT, "json", True), redirect_stdout(out), redirect_stderr(err):  # noqa: SLF001
            cli._watch_objective(controller, "plan-1", sleep=sleeper, clock=FakeClock())  # noqa: SLF001
        self.assertEqual("", out.getvalue())
        self.assertIn("objective show plan-1", err.getvalue())

    def test_run_has_the_watch_seconds_option(self) -> None:
        args = cli.build_parser().parse_args(["run", "do it", "--watch", "--watch-seconds", "90"])
        self.assertEqual(90, args.watch_seconds)
        self.assertIsNone(cli.build_parser().parse_args(["run", "do it", "--watch"]).watch_seconds)

    def test_socket_path_passes_the_cap_to_the_watch(self) -> None:
        from types import SimpleNamespace

        from forgecommand import objective_socket
        args = SimpleNamespace(command="run", prompt="x", scope=[], check=[], risk="LOW", local_only=False, repo=None, watch=True, watch_seconds=7)
        seen: dict[str, object] = {}

        def watcher(controller: object, plan_id: str, **kwargs: object) -> dict[str, object]:
            seen.update(kwargs)
            return {"bounded": False}

        with patch.object(objective_socket, "send", return_value={"status": "PLANNED", "body": {"plan_id": "p"}}), \
                patch("forgecommand.controller.Controller.from_root", return_value=object()), patch.object(cli, "emit"):
            objective_socket.run(args, "unused", root=__import__("pathlib").Path("."), watch=watcher)
        self.assertEqual({"seconds": 7}, seen)


if __name__ == "__main__":
    unittest.main()
