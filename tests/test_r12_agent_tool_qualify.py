"""R12: the bare `forgecommand agent-tool qualify` qualifies the configured tool as the dashboard does, even when every model is already qualified.

`agent-tool status` tells a person to run it once the configured tool differs from the qualified one; it must not answer that every model is qualified.  When the configured
tool IS the qualified one, it says so in the words `agent-tool status` uses, and pauses nothing.  The setup wizard runs the same command, so it reaches the same route."""
from __future__ import annotations

import json
import unittest

from forgecommand import fleet_requalify as fr

from tests.test_fc48f3_candidate import QualifyCliTests, SOURCE_VERSION, setUpModule  # noqa: F401
from tests.test_fc48f6_candidate_cause import CurrentFleetWorld


class BareQualifyOnACurrentFleetTests(CurrentFleetWorld):
    run_cli = QualifyCliTests.run_cli

    def change_the_configured_tool(self) -> None:
        original = self.source.read_bytes()      # (the program file is shared by the module's tests: put it back)
        self.addCleanup(self.source.write_bytes, original)
        self.source.write_bytes(b"#!/bin/sh\necho a newer agent\n")
        self.source.chmod(0o755)

    def test_a_changed_configured_tool_is_qualified_though_every_model_is_current(self) -> None:
        self.change_the_configured_tool()
        head = self.head_event()
        code, out, err = self.run_cli()
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(fr.READY_TO_ACTIVATE, result["state"])
        self.assertEqual("source", result["agent_tools"][0]["requested"])
        self.assertNotIn("REQUALIFY_NOT_AVAILABLE", out + err)
        self.assertEqual(head, self.head_event(), "nothing is switched until a person says yes")

    def test_the_wizards_command_reaches_the_same_route(self) -> None:
        self.change_the_configured_tool()
        code, out, err = self.run_cli("--reason", "Qualify the configured agent tool from the setup wizard")   # (the argv the step runs; pinned in test_fc48g3_setup_agent_tool)
        self.assertEqual(0, code, out + err)
        self.assertEqual(fr.READY_TO_ACTIVATE, json.loads(out)["state"])

    def test_the_configured_tool_being_the_qualified_one_is_refused_in_the_status_words_with_nothing_paused(self) -> None:
        head = self.head_event()
        code, out, err = self.run_cli()
        self.assertEqual(1, code, out + err)
        self.assertIn("The configured agent tool is the qualified one; there is nothing to qualify.", out + err)
        self.assertNotIn("Every model in the active Fleet", out + err)
        self.assertEqual(0, self.jobs())
        self.unchanged(head)


if __name__ == "__main__":
    unittest.main()
