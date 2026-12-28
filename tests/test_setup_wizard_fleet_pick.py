"""The Fleet a step is about, when several imported Fleets include the server (R16-WIZARD-SERVERS item 5).

The active Fleet, or the one imported in this run, is used without a question; earlier versions are labelled and listed only on request.
Fake runner, neutral names, no network, no live controller.
"""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import outcome

SERVER = "example-server"
FLEETS = ["example", *(f"example-{number:03d}" for number in range(1, 5))]     # one Fleet per earlier model change; the last is active


class FleetRunner(sw.CommandRunner):
    def __init__(self, fleets: Sequence[str], active: str | None) -> None:
        super().__init__(env={"PATH": ""})
        self.fleets = list(fleets)
        self.active = active

    def capture(self, args: Sequence[str], **_kwargs):      # type: ignore[no-untyped-def]
        command = list(args)
        if command[:2] == ["fleet", "list"]:
            rows = [{"fleet_id": name, "manifest_digest": f"{index:064x}", "versions": 1, "state": "ACTIVE" if name == self.active else "INACTIVE"}
                    for index, name in enumerate(self.fleets, 1)]
            return outcome(0, {"active_fleet_id": self.active, "fleets": rows})
        if command[:2] == ["fleet", "status"]:
            fleet_id = command[command.index("--fleet-id") + 1]
            return outcome(0, {"fleet_id": fleet_id, "deployment_profile_id": f"{fleet_id}-deploy", "capabilities": {"implementation": {"endpoint_id": SERVER}}})
        raise AssertionError(f"unexpected command {command}")


class FleetPickTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def pick(self, runner: FleetRunner, replies: list[str], *, imported_now: str | None = None) -> tuple[list[str], str, list[str]]:
        found: list[str] = []
        asked: list[str] = []
        feed = iter(replies)

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            try:
                return next(feed)
            except StopIteration:
                raise EOFError from None

        def act(context: sw.StepContext) -> None:
            if imported_now is not None:
                context.offer(steps_module.ADD_FLEET_OFFER, imported_now)
            found.append(getattr(steps_module, "_existing_fleet")(context, SERVER))
            found.append(getattr(steps_module, "_existing_fleet")(context, SERVER, profile=True))

        step = sw.Step(name="probe", title="probe", phase=steps_module.MODELS_PHASE, check=lambda _context: sw.FactResult(bool(found), "not yet"), act=act)
        out = io.StringIO()
        session = sw.Session(steps=(step,), look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=None,
                             interactive=True, read_line=read_line)
        try:
            sw.run_wizard(session)
        except EOFError:
            pass
        return found, out.getvalue(), asked

    def test_the_active_fleet_is_used_without_a_question_and_earlier_versions_are_only_counted(self) -> None:
        found, text, asked = self.pick(FleetRunner(FLEETS, "example-004"), [])
        self.assertEqual(["example-004", "example-004-deploy"], found[:2], text)
        self.assertEqual([], asked)
        self.assertIn("This step is about the Fleet 'example-004' (active), which includes the server example-server. "
                      "4 earlier Fleet versions that include it are left as they are.", text)
        self.assertNotIn("example-001", text)

    def test_the_fleet_imported_in_this_run_is_used_when_none_is_active(self) -> None:
        found, text, asked = self.pick(FleetRunner(FLEETS, None), [], imported_now="example-002")
        self.assertEqual(["example-002", "example-002-deploy"], found[:2], text)
        self.assertEqual([], asked)
        self.assertIn("(imported now)", text)

    def test_imported_now_and_active_are_offered_and_more_shows_the_earlier_versions(self) -> None:
        found, text, _asked = self.pick(FleetRunner(FLEETS, "example-004"), ["3", "2"], imported_now="example-003")
        first_list = text[:text.index("1) example (earlier version)")]
        self.assertIn("1) example-003 (imported now)", first_list)
        self.assertIn("2) example-004 (active)", first_list)
        self.assertIn("3) more (see the 3 earlier Fleet versions)", first_list)
        self.assertNotIn("example-001", first_list)
        self.assertEqual(["example-001", "example-001-deploy"], found[:2], text)


if __name__ == "__main__":
    unittest.main()
