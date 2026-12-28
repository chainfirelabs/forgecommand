"""The Fleet step when the server entered in this run would replace a server the active Fleet holds (R16-WIZARD-SERVERS item 6).

One outcome with one Next, never an instruction to edit the configuration by hand; at a terminal, the real replace path is offered: a new Fleet under the next
free id, imported with its own plan and yes (qualification and activation follow in their own steps).  Fake runner, neutral names, no network, no live controller.
"""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import outcome

OLD, NEW, ACTIVE, NEXT = "example-old", "example-new", "example-fleet", "example-fleet-001"
DIGEST = "ab" * 32


class Runner(sw.CommandRunner):
    def __init__(self) -> None:
        super().__init__(env={"PATH": ""})
        self.argv: list[list[str]] = []
        self.imported: list[str] = []

    def capture(self, args: Sequence[str], **_kwargs):      # type: ignore[no-untyped-def]
        command = list(args)
        self.argv.append(command)
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": OLD, "url": "http://127.0.0.1:1/v1", "primary": True},
                                             {"endpoint_id": NEW, "url": "http://127.0.0.1:2/v1"}]})
        if command[:2] == ["fleet", "list"]:
            rows = [{"fleet_id": ACTIVE, "manifest_digest": DIGEST, "versions": 1, "state": "ACTIVE"}]
            rows += [{"fleet_id": name, "manifest_digest": "cd" * 32, "versions": 1, "state": "INACTIVE"} for name in self.imported]
            return outcome(0, {"active_fleet_id": ACTIVE, "fleets": rows})
        if command[:2] == ["fleet", "status"]:
            fleet_id = command[command.index("--fleet-id") + 1]
            held = OLD if fleet_id == ACTIVE else NEW
            return outcome(0, {"fleet_id": fleet_id, "deployment_profile_id": "example-deploy", "capabilities": {"implementation": {"endpoint_id": held}}})
        if command[:2] == ["fleet", "check-id"]:
            if command[2] == ACTIVE:
                return outcome(0, {"fleet_id": ACTIVE, "available": False, "message": f"Fleet '{ACTIVE}' is active and taken, so a different manifest cannot be imported "
                                                                                       f"under it. Use the next free id '{NEXT}' (or deactivate '{ACTIVE}' first)."})
            return outcome(0, {"fleet_id": command[2], "available": True, "message": "free"})
        if command[:2] == ["fleet", "draft"]:
            fleet_id = command[command.index("--fleet-id") + 1]
            payload = {"fleet_id": fleet_id, "deployment_profile_id": "example-deploy", "network": "LOOPBACK",
                       "endpoints": [{"endpoint_id": NEW, "url": "http://127.0.0.1:2/v1", "model": "example-model", "roles": ["implementation"]}]}
            draft = {"object_id": fleet_id, "payload": payload, "payload_sha256": "cd" * 32, "schema_version": "1.0"}
            return sw.CommandOutcome(0, json.dumps(draft), "", draft)
        if command[:2] == ["fleet", "import"]:
            body = json.loads(Path(command[command.index("--manifest") + 1]).read_text())
            self.imported.append(body["object_id"])
            return outcome(0, {"fleet_id": body["object_id"]})
        raise AssertionError(f"unexpected command {command}")


class FleetReplaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_step(self, replies: list[str], *, answers: sw.Answers | None = None) -> tuple[str, Runner]:
        runner = Runner()
        self.asked: list[str] = []
        out = io.StringIO()
        feed = iter(replies)

        def read_line(prompt: str) -> str:
            self.asked.append(prompt)
            try:
                return next(feed)
            except StopIteration:
                raise EOFError from None
        session = sw.Session(steps=steps_module.fleet_steps()[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root,
                             runner=runner, answers=answers, interactive=answers is None, read_line=read_line)
        session.offered[getattr(steps_module, "_ENTERED_PREFIX") + NEW] = "yes"
        session.names["fleet_id"] = ACTIVE
        try:
            sw.run_wizard(session)
        except EOFError:
            pass
        return out.getvalue(), runner

    def test_a_replaced_server_is_one_refusal_with_one_next_and_no_hand_edit(self) -> None:
        text, runner = self.run_step(["no", "x"])
        self.assertNotIn("is active and taken", text)
        self.assertNotIn("configuration first", text)
        self.assertEqual(1, text.count("Next: to replace 'example-old'"), text)
        self.assertEqual([], runner.imported)

    def test_at_a_terminal_the_new_set_can_be_recorded_as_a_new_fleet(self) -> None:
        text, runner = self.run_step(["yes", "", "yes"])
        self.assertTrue(any(f"Record '{NEW}' as a new Fleet instead?" in prompt for prompt in self.asked), self.asked)
        self.assertEqual([NEXT], runner.imported, text)
        self.assertNotIn("is active and taken", text)



if __name__ == "__main__":
    unittest.main()
