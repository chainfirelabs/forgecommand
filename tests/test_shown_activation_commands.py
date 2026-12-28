"""R22-ADMIN-TRUTH-2: the activation commands the setup wizard, a requalification and the operations guide show run as a sequence.

Each command is read from what ForgeCommand really prints (or from the guide), the stand-ins are filled in as the words beside them say, and it is run through the command
line of this source tree against a scratch controller.  Standard output goes to a real file where the command says ``> file``, without the test package's JSON switch.
"""
from __future__ import annotations

import json
import re
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand.fleet_lifecycle import FleetLifecycle
from tests import fast_fixtures
from tests import test_setup_wizard_activation as wizard_activation
from tests import test_setup_wizard_fleet as wizard_fleet
from tests.test_admin_workstation_activation import ACTOR, CommandLine
from tests.test_fc48c_dispatch_agent_tool import PROGRAM_V1, PROGRAM_V2, VERSION_1, VERSION_2, tool_of
from tests.test_fc48f2_agent_tool_rollback import RollbackWorld
from tests.test_fleet_requalify import RequalifyWorld
from tests.test_qualified_dispatch import iso

GUIDE = Path(__file__).resolve().parents[1] / "docs" / "operations" / "README.md"
ROLLBACK_HEADING = "## Go back to the previous activation (agent tool rollback)"
TYPES = ("FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY", "PROFILE_CHANGE")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def tomorrow() -> str:
    return iso(datetime.now(UTC) + timedelta(days=1))


class WizardManualActivationTests(wizard_fleet.FleetWorld):
    """The setup wizard stopped by an answers file: its "by hand" commands run in a shell, in order, and the Fleet is then active."""

    record = wizard_fleet.ControllerFactTests.record
    prepare = wizard_activation.RealActivationTests.prepare
    fleet_active = wizard_activation.RealActivationTests.fleet_active

    def shell(self, command: str) -> subprocess.CompletedProcess[str]:
        """``forgecommand`` on this PATH is the test's own launcher for the worktree source, against the scratch controller root."""
        return subprocess.run(["/bin/bash", "-c", command], env=self.env(), cwd=self.base, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, check=False)

    def test_the_commands_printed_for_activating_by_hand_activate_the_fleet(self) -> None:
        self.prepare()
        answers = self.write_answers({"fleet-import": {"endpoint_id": "local-1", "fleet_id": "fleet-1", "deployment_profile_id": "deployment-1"},
                                      "qualification": {"endpoint_id": "local-1", "fleet_id": "fleet-1", "deployment_profile_id": "deployment-1", "service_unit": "scratch-model.service"},
                                      "activation": {"fleet_id": "fleet-1"}},
                                     {"fleet-import": True, "qualification": True, "activation": True})
        code, text = self.wizard_fleet(answers, resume=False)
        self.assertNotEqual(0, code, text)
        commands = [line.strip() for line in text.splitlines() if line.strip().startswith("forgecommand fleet ")]
        self.assertEqual(3, len(commands), text)
        plan_step, confirm_step, activate_step = commands
        words = " ".join(text.split())
        planned = self.shell(plan_step)      # as printed
        self.assertEqual(0, planned.returncode, planned.stdout + planned.stderr)
        saved = self.base / "activation-plan.json"
        self.assertTrue(saved.is_file(), "the first command saves no plan: " + plan_step)
        self.assertRegex(planned.stderr, r"needs 1 confirmation\(s\)[^:]*: FLEET_ACTIVATION\.")
        self.assertFalse(self.fleet_active())
        for expected in ("activation-plan.json", "plan_digest", "--confirm-id", "FLEET_ACTIVATION", "in place of the-plan-digest"):
            self.assertIn(expected, words)
        confirmed = self.shell(confirm_step)      # as printed
        self.assertEqual(0, confirmed.returncode, confirmed.stdout + confirmed.stderr)
        digest = json.loads(saved.read_text(encoding="utf-8"))["plan_digest"]
        self.assertEqual(1, activate_step.count("the-plan-digest"), activate_step)
        activated = self.shell(activate_step.replace("the-plan-digest", digest))
        self.assertEqual(0, activated.returncode, activated.stdout + activated.stderr)
        self.assertTrue(self.fleet_active())


class RequalifyWorkstationCommandsTests(CommandLine, RequalifyWorld):
    """A requalification that needs a confirmation only the workstation can give: its commands run in order and activate the new results."""

    def setUp(self) -> None:
        super().setUp()
        self.configure_pane_transport_on_disk()

    def follow(self, types: tuple[str, ...]) -> None:
        clock = self.active_expiring_in(1)
        before = self.head_event()
        requalifier = self.requalifier(clock=clock)
        with patch.object(FleetLifecycle, "_required_confirmation_types", lambda life, connection, plan: set(types)):
            started = requalifier.start("local:uid:1000")
            words = started["ready"]["needs_workstation"]
            commands = re.findall(r"`(forgecommand [^`]*)`", words)
            self.assertEqual(3, len(commands), words)
            plan_step, confirm_step, activate_step = commands
            pairs = re.findall(r"(confirm-[a-z0-9-]+) for (" + "|".join(TYPES) + r")\b", words)
            self.assertEqual(sorted(types), sorted(kind for _, kind in pairs), words)
            message = self.job(started["job_id"])["message"]      # the job message is bounded: it must cut neither the commands nor what follows them
            self.assertIn(words, message)
            self.assertTrue(message.endswith("until you activate, it runs on the current Fleet."), message)
            status, saved, note = self.run_shown(plan_step)
            self.assertEqual(0, status, saved + note)
            self.assertEqual(self.manifest.digest, json.loads(saved)["manifest_digest"])
            self.assertIn("with your name in place of <your-name>", words)
            for ident, kind in pairs:
                filled = confirm_step.replace("the-confirmation-id", ident).replace("the-confirmation-type", kind).replace("<your-name>", ACTOR)
                status, said, error = self.run_shown(filled)
                self.assertEqual(0, status, said + error)
            self.assertEqual(before, self.head_event())
            status, said, error = self.run_shown(activate_step.replace("the-plan-digest", self.plan_digest()).replace("<your-name>", ACTOR))
            self.assertEqual(0, status, said + error)
        self.assertEqual(f"activate-{started['job_id']}-by-hand", self.head_event())

    def test_one_extra_confirmation(self) -> None:
        self.follow(TYPES[:2])

    def test_two_extra_confirmations(self) -> None:
        self.follow(TYPES)


class GuideRollbackCommandsTests(CommandLine, RollbackWorld):
    """The command block under "Go back to the previous activation" in the operations guide."""

    def block(self) -> list[str]:
        section = GUIDE.read_text(encoding="utf-8").split(ROLLBACK_HEADING + "\n", 1)[1].split("\n## ", 1)[0]
        code = section.split("```bash\n", 1)[1].split("```", 1)[0]
        return [line for line in code.replace("\\\n", " ").splitlines() if line.strip()]

    def test_the_three_commands_roll_the_fleet_back(self) -> None:
        self.store_tool(PROGRAM_V1, VERSION_1)
        self.store_tool(PROGRAM_V2, VERSION_2)
        self.two_activations({"agent_tool": tool_of(VERSION_1, PROGRAM_V1)})
        before = self.events()
        commands = self.block()
        self.assertEqual(3, len(commands), commands)
        values = {"CONFIRM_ONE": "confirm-hand", "TIME": tomorrow(), "NAME": ACTOR, "ROLLBACK_EVENT": "activation-three"}

        def filled(command: str) -> str:
            for name, value in values.items():
                command = command.replace(name, value)
            return command

        plan_step, confirm_step, activate_step = commands
        status, saved, note = self.run_shown(filled(plan_step))
        self.assertEqual(4, status, saved + note)      # a plan that waits for confirmation
        self.assertTrue(saved.lstrip().startswith("{"), "the saved plan is not JSON, so the next commands cannot read it:\n" + saved[:300])
        values["PLAN_DIGEST"] = json.loads(saved)["plan_digest"]
        status, said, error = self.run_shown(filled(confirm_step))
        self.assertEqual(0, status, said + error)
        self.assertEqual(before, self.events())
        status, said, error = self.run_shown(filled(activate_step))
        self.assertEqual(0, status, said + error)
        self.assertEqual(before + 1, self.events())


if __name__ == "__main__":
    unittest.main()
