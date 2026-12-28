"""RC-S3: a step that may use a skill is offered a remote machine that receives skills.

Selection keeps today's stop (only this machine, the recorded reason ``skill_needs_this_machine``) when the skills could not be delivered there: the machine does not receive skills,
an approved script could apply, or the machine's agent tool is another kind.  Steering is not authority: the dispatch-time refusal stays (checked in the last test).
The frozen skills are not known at selection (``freeze`` runs when the packet is made), so the script test asks whether any approved command exists at all.
"""
from __future__ import annotations

import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import skill_loading
from forgecommand.dispatch import SKILL_NEEDS_THIS_MACHINE
from tests import fast_fixtures
from tests.test_p12_01b_prefer_local import PreferLocalWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class _Adapter:
    def __init__(self, receives: bool) -> None:
        self.receives = receives
        self.asked: list[str] = []

    def receives_skills(self, machine_id: str, job_id: str | None = None) -> bool:
        self.asked.append(machine_id if job_id is None else f"{machine_id}/{job_id}")
        return self.receives


class SkillsSteeringTests(PreferLocalWorld):
    """Same fixture as the P12-01 tests (a local and a remote capability, one skill assigned); only the tests differ."""

    def setUp(self) -> None:
        super().setUp()
        self.controller.machine_adapter = _Adapter(True)

    def excluded(self) -> dict:
        return self.events("DISPATCH_CAPABILITY_EXCLUDED")[-1]["excluded"]

    def test_a_machine_that_receives_skills_stays_in_the_choice(self) -> None:
        self.offer(self.local, self.remote)
        self.assertEqual("remote-cap", self.select().capability_id)
        self.assertEqual(["machine-two"], self.controller.machine_adapter.asked[:1])

    def test_a_machine_without_the_feature_keeps_the_step_here(self) -> None:
        self.controller.machine_adapter = _Adapter(False)
        self.offer(self.local, self.remote)
        self.assertEqual(self.local.capability_id, self.select().capability_id)
        self.assertEqual([SKILL_NEEDS_THIS_MACHINE], self.excluded()["remote-cap"])

    def test_no_machine_adapter_keeps_the_step_here(self) -> None:
        self.controller.machine_adapter = None
        self.offer(self.local, self.remote)
        self.assertEqual(self.local.capability_id, self.select().capability_id)

    def test_an_approved_script_keeps_the_step_here(self) -> None:
        self.offer(self.local, self.remote)
        with patch.object(skill_loading, "may_carry_scripts", return_value=True):
            self.assertEqual(self.local.capability_id, self.select().capability_id)
        self.assertEqual([SKILL_NEEDS_THIS_MACHINE], self.excluded()["remote-cap"])

    def test_another_kind_of_agent_tool_keeps_the_step_here(self) -> None:
        self.offer(self.local, replace(self.remote, runtime_adapter="another-kind"))
        self.assertEqual(self.local.capability_id, self.select().capability_id)
        self.assertEqual([SKILL_NEEDS_THIS_MACHINE], self.excluded()["remote-cap"])

    def test_a_step_without_skills_is_steered_as_before(self) -> None:
        self.unassign("skill:needed", "deployment")
        self.controller.machine_adapter = _Adapter(False)
        self.offer(self.local, self.remote)
        self.assertEqual("remote-cap", self.select().capability_id)
        self.assertEqual([], self.controller.machine_adapter.asked)

    def test_the_dispatch_time_refusal_is_still_in_the_code(self) -> None:
        import inspect

        from forgecommand import dispatch
        source = inspect.getsource(dispatch)
        self.assertIn("skill_loading.refuse_remote(capabilities, machine_name)", source)


if __name__ == "__main__":
    unittest.main()
