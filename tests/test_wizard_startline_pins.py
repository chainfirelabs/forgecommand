"""The wizard shows a start line whole, however long: no cut at 300 characters and no cut marker, for the worker listener step and the API listener step."""
from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw, setup_wizard_steps as steps_module
from tests import test_setup_api_listener as base
from tests import test_setup_wizard_remote_dashboard as dashboard

ADDRESS, FakeCommands = dashboard.ADDRESS, dashboard.FakeCommands

DIGEST = "ab" * 32
LAST_TOKEN = "--last-marker-fern099"
LONG_TAIL = " --quill-marker " + "-".join(f"fern{n:03d}" for n in range(100)) + " " + LAST_TOKEN
BEFORE = "ExecStart=/opt/example/bin/forgecommand serve --old-marker" + LONG_TAIL
AFTER = "ExecStart=/opt/example/bin/forgecommand serve --worker-listen 192.0.2.5:9443" + "".join(f" --worker-name w{n}-plum-plum-plum.example.test" for n in range(9)) + " " + LAST_TOKEN


class WorkerPlanCommands(sw.CommandRunner):
    """Answers the worker listener's plan with long start lines, and its apply with a listening address."""

    def capture(self, args, **_kw):
        args = list(args)
        if args[:2] != ["setup", "worker-listener"]:
            return sw.CommandOutcome(1, "", "", {"error": {"code": "UNEXPECTED", "message": " ".join(args)}})
        if "--confirm" in args:
            return sw.CommandOutcome(0, "", "", {"status": "LISTENING", "listen": "192.0.2.5:9443"})
        plan = {"status": "PLAN", "digest": DIGEST, "unit": "example.service", "listen": "192.0.2.5:9443", "exec_before": BEFORE, "exec_after": AFTER,
                "restart": "restart example.service", "health_check": "connect to 192.0.2.5:9443", "rollback": "put the saved unit back"}
        return sw.CommandOutcome(4, "", "", plan)


def printed(out: str, label: str) -> str:
    return next(line for line in out.splitlines() if f"{label}:" in line)


class WorkerListenerStepTests(unittest.TestCase):
    def test_both_start_lines_are_shown_whole(self) -> None:
        self.assertGreater(len(BEFORE), 300)
        self.assertGreater(len(AFTER), 300)
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as scratch:
            replies = ["192.0.2.5", "yes"]
            session = sw.Session(steps=(), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(scratch), runner=WorkerPlanCommands({}),
                                 interactive=True, read_line=lambda prompt: replies.pop(0))
            step = sw.Step(name="listener-probe", title="A probe", phase="install and configure", check=lambda _c: sw.FactResult(False, "Not yet."), act=lambda _c: None)
            turn_on = vars(steps_module)["_turn_on_listener"]      # the step has no public entry that skips the earlier questions
            listen = turn_on(sw.StepContext(session, step), {"url": "http://192.0.2.5:8000"})
        self.assertEqual("192.0.2.5:9443", listen)
        text = out.getvalue()
        self.assertTrue(printed(text, "start line before").endswith(BEFORE), "the start line before was cut")
        self.assertTrue(printed(text, "start line after").endswith(AFTER), "the start line after was cut")
        self.assertGreater(len(printed(text, "start line before")), 300)
        self.assertGreater(len(printed(text, "start line after")), 300)


ADOPT_COMMAND = "forgecommand setup worker-listener 192.0.2.5:9443 --adopt --confirm"
ADOPT_TAIL = " --note " + "-".join(f"plum{n:03d}" for n in range(60)) + " " + ADOPT_COMMAND


class WorkerAdoptTailCommands(WorkerPlanCommands):
    """The same plan, with the --adopt command (the row 151 case) at the very end of both long start lines."""

    def capture(self, args, **kw):
        outcome = super().capture(args, **kw)
        if isinstance(outcome.data, dict) and outcome.data.get("status") == "PLAN":
            outcome.data["exec_before"] = BEFORE + ADOPT_TAIL
            outcome.data["exec_after"] = AFTER + ADOPT_TAIL
        return outcome


class WorkerAdoptTailTests(unittest.TestCase):
    def test_the_adopt_command_at_the_end_of_a_long_start_line_is_still_shown(self) -> None:
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as scratch:
            replies = ["192.0.2.5", "yes"]
            session = sw.Session(steps=(), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=Path(scratch), runner=WorkerAdoptTailCommands({}),
                                 interactive=True, read_line=lambda prompt: replies.pop(0))
            step = sw.Step(name="listener-probe", title="A probe", phase="install and configure", check=lambda _c: sw.FactResult(False, "Not yet."), act=lambda _c: None)
            vars(steps_module)["_turn_on_listener"](sw.StepContext(session, step), {"url": "http://192.0.2.5:8000"})
        for label in ("start line before", "start line after"):
            line = printed(out.getvalue(), label)
            self.assertGreater(len(line), 600)
            self.assertTrue(line.endswith(ADOPT_COMMAND), f"the {label} lost its --adopt tail")


class ApiListenerStepTests(unittest.TestCase):
    step = dashboard.RemoteDashboardStepTests.step
    wizard = dashboard.RemoteDashboardStepTests.wizard
    exec_line = dashboard.RemoteDashboardStepTests.exec_line

    def setUp(self) -> None:
        # The start line setup wrote holds the path of the interpreter, so a long scratch folder name makes a long line before.
        made = tempfile.TemporaryDirectory

        def long_folder(*args, **kwargs):
            return made(*args, prefix="plum-" * 40, **kwargs)
        with mock.patch.object(tempfile, "TemporaryDirectory", long_folder):
            dashboard.RemoteDashboardStepTests.setUp(self)

    def test_the_start_line_before_is_shown_whole(self) -> None:
        _, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, "none", "no", "x"])
        before = printed(out, "start line before")
        self.assertGreater(len(before), 300)
        whole = self.exec_line().removeprefix("ExecStart=")
        self.assertTrue(before.endswith(whole), "the start line before was cut")

    def test_an_adopt_command_at_the_end_of_both_long_start_lines_is_still_shown(self) -> None:
        from forgecommand import setup_api_listener as sal
        real = sal.describe

        def with_tail(plan):
            shown = dict(real(plan))
            shown["exec_before"] += ADOPT_TAIL
            shown["exec_after"] += ADOPT_TAIL
            return shown
        with mock.patch.object(sal, "describe", with_tail):
            _, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, "none", "no", "x"])
        for label in ("start line before", "start line after"):
            self.assertTrue(printed(out, label).endswith(ADOPT_COMMAND), f"the {label} lost its --adopt tail")

    def test_the_start_line_after_is_shown_whole(self) -> None:
        saved = [f"https://dashboard-number-{number}.long-name-for-the-example.test" for number in range(6)]
        _, out, _ = self.wizard(self.step(lambda: dict(base.READY)), replies=["yes", ADDRESS, " ".join(saved), "no", "x"], commands=FakeCommands(self.env, saved))
        after = printed(out, "start line after")
        self.assertGreater(len(after), 300)
        for origin in saved:
            self.assertIn(f"--api-allow-origin {origin}", after, "the start line after was cut")


if __name__ == "__main__":
    unittest.main()
