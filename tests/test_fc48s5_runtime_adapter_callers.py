"""FC-48s5: every caller of ``exact_qualification`` judges a record's agent program the way dispatch does (it passes the runtime adapter of the dispatch
capability), so status, environment eligibility, a model change's read-back of the previous Fleet and an agent configuration's model reference all refuse an
ACP-transport record that names no agent program, and accept one that names it."""
from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import UTC, datetime

from forgecommand import adapter_builtins as adapters
from forgecommand import model_change as mc
from forgecommand import agent_configurations as agents
from forgecommand import qualification_gate as gate
from forgecommand.build_identity import controller_build
from forgecommand.qualification_gate import AGENT_TOOL_UNRECORDED
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID

from tests import fast_fixtures
from tests import test_environment_eligibility as eligibility_base
from tests.test_qualified_dispatch import ENDPOINT, QualifiedWorld, setUpModule as _setup_module  # noqa: F401  (the module's scratch databases)

TOOL = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "example-agent/1.0", "sha256": "c" * 64}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class AcpWorld(QualifiedWorld):
    """A Fleet activated (the dispatch-grade check stood in for) while the controller runs the ACP transport."""

    def setUp(self) -> None:
        super().setUp()
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.settings = self.controller.settings

    def activate_with(self, tool: dict | None) -> None:
        self.activate_without_dispatch_grade({"agent_tool": dict(tool)} if tool is not None else {})

    def read(self, call):
        with self.controller.db.transaction(immediate=False) as connection:
            return call(connection)


class StatusTests(AcpWorld):
    def unusable(self) -> dict:
        return self.read(lambda connection: gate.fleet_unusable_endpoints(connection, self.settings, now=datetime.now(UTC), min_kind="QUICK", build=controller_build()))

    def summary(self):
        return self.read(lambda connection: gate._qualified_summary(connection, ENDPOINT, now=datetime.now(UTC), min_kind="QUICK", build=controller_build(),
                                                                    runtime_adapter=gate.runtime_adapter_of(gate.dispatch_capability_id(self.settings, ENDPOINT))))

    def test_missing_roles_list_refuses_a_record_without_an_agent_tool(self) -> None:
        self.activate_with(None)
        found = self.unusable()
        self.assertEqual([ENDPOINT], sorted(found))
        self.assertEqual(AGENT_TOOL_UNRECORDED, found[ENDPOINT]["reason"])

    def test_missing_roles_list_accepts_a_record_naming_the_acp_program(self) -> None:
        self.activate_with(TOOL)
        self.assertEqual({}, self.unusable())

    def test_the_endpoint_summary_is_not_positive_for_a_record_without_an_agent_tool(self) -> None:
        self.activate_with(None)
        self.assertIsNone(self.read(lambda connection: gate._qualified_summary(connection, ENDPOINT, now=datetime.now(UTC), min_kind="QUICK", build=controller_build(),
                                                                                runtime_adapter=RUNTIME_ADAPTER_ID)))

    def test_the_endpoint_summary_is_positive_for_a_record_naming_the_acp_program(self) -> None:
        self.activate_with(TOOL)
        self.assertIsNotNone(self.summary())


class ModelChangeReadBackTests(AcpWorld):
    def problems(self) -> list[str]:
        row = self.controller.db.query("SELECT event_id,payload_sha256 FROM fleet_activation_events ORDER BY rowid DESC LIMIT 1")[0]
        plan = {"fleet": {"previous": {"activation_event_id": row["event_id"], "activation_event_digest": row["payload_sha256"], "fleet_id": "fleet-one",
                                       "manifest_digest": self.manifest.digest}}}
        return self.read(lambda connection: mc.previous_qualification_problems(connection, self.settings, plan))

    def test_a_previous_record_without_an_agent_tool_is_a_problem(self) -> None:
        self.activate_with(None)
        self.assertTrue(any(AGENT_TOOL_UNRECORDED in item for item in self.problems()), self.problems())

    def test_a_previous_record_naming_the_acp_program_is_usable(self) -> None:
        self.activate_with(TOOL)
        self.assertEqual([], self.problems())


class AgentConfigurationTests(AcpWorld):
    CONTENT = {"id": "tidy-worker", "adapter": adapters.WORKER_ADAPTER_ID, "configuration": {"model_ref": ENDPOINT}, "compatibility": {"roles": ["implementation"]}}

    def problem(self):
        return agents.model_ref_problem(self.controller.db, self.CONTENT, {}, None, self.settings)

    def test_a_model_whose_record_names_no_agent_tool_cannot_be_named(self) -> None:
        self.activate_with(None)
        self.assertIn(AGENT_TOOL_UNRECORDED, self.problem())

    def test_a_model_whose_record_names_the_acp_program_can_be_named(self) -> None:
        self.activate_with(TOOL)
        self.assertIsNone(self.problem())

    def test_without_the_settings_the_reference_is_refused_never_assumed(self) -> None:
        self.activate_with(TOOL)
        self.assertIn("could not be checked", agents.model_ref_problem(self.controller.db, self.CONTENT, {}, None, None))


class EligibilityTests(eligibility_base.EnvironmentEligibilityIntegrationTests):
    """The environment path: the default fixture's record names the ACP program; ``agent_tool = None`` makes one that names none."""

    def test_a_record_without_an_agent_tool_blocks_the_environment_selection(self) -> None:
        self.agent_tool = None
        service, execution, node_id, now, _ledger, _life = self._activated_fixture()
        decision = service.evaluate(execution, node_id, now=now)
        self.assertEqual(("BLOCKED", [AGENT_TOOL_UNRECORDED]), (decision["availability"], decision["reason_codes"]))

    def test_a_record_naming_the_acp_program_is_selected(self) -> None:
        service, execution, node_id, now, _ledger, _life = self._activated_fixture()
        self.assertEqual("AVAILABLE", service.evaluate(execution, node_id, now=now)["availability"])


for _name in [name for name in dir(eligibility_base.EnvironmentEligibilityIntegrationTests) if name.startswith("test_") and name not in EligibilityTests.__dict__]:
    setattr(EligibilityTests, _name, None)      # the inherited tests are run by their own module


if __name__ == "__main__":
    unittest.main()
