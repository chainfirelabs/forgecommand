"""FC-48e2: ordinary doctor reports `agent_tool.candidate` through the helper that `agent-tool status` also uses."""
from __future__ import annotations

import os
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import doctor
from forgecommand.config import LocalUnitSource, MachineServiceSource
from forgecommand.doctor import ReadOnlyDoctorContext
from forgecommand.qualification_run import TelemetryUnavailable, check_local_unit_sources, container_client_problems


from tests.test_fc48c_dispatch_agent_tool import PROGRAM_V2, AcpDispatchWorld, setUpModule as _setup_module  # noqa: F401


class DoctorAgentToolTests(AcpDispatchWorld):
    def context(self) -> ReadOnlyDoctorContext:
        context = ReadOnlyDoctorContext(self.root)
        context.settings = replace(context.settings, omp_executable=str(self.source))
        return context

    def check(self) -> doctor.Diagnostic:
        context = self.context()
        return doctor._agent_tool_check(context, context.db_problem)

    def test_run_doctor_includes_the_agent_tool_check(self) -> None:
        self.qualify()
        context = self.context()
        with patch.object(doctor, "_agent_tool_check", wraps=doctor._agent_tool_check) as wrapped:
            report = doctor.run_doctor(context)
        wrapped.assert_called_once()
        self.assertIn("agent_tool.candidate", [item["check_id"] for item in report["checks"]])

    def test_a_matching_source_is_healthy(self) -> None:
        self.qualify()
        self.assertEqual("HEALTHY", self.check().status)

    def test_a_candidate_with_an_intact_copy_is_degraded(self) -> None:
        self.qualify()
        self.source.write_bytes(PROGRAM_V2)
        item = self.check()
        self.assertEqual(("agent_tool.candidate", "DEGRADED"), (item.check_id, item.status))

    def test_no_active_fleet_is_blocked(self) -> None:
        self.assertEqual("BLOCKED", self.check().status)

    def test_a_database_problem_skips_the_check_as_degraded(self) -> None:
        item = doctor._agent_tool_check(self.context(), "the controller database could not be read")
        self.assertEqual("DEGRADED", item.status)
        self.assertIn("skipped", item.reason)
        self.assertTrue(item.remediation)

    def test_an_unreadable_database_is_never_healthy(self) -> None:
        context = self.context()
        os.replace(context.settings.database, str(context.settings.database) + ".gone")
        item = doctor._agent_tool_check(context, None)
        self.assertEqual("DEGRADED", item.status)
        self.assertIn("skipped", item.reason)


class LocalUnitSourceTests(unittest.TestCase):
    """11m2c1: a unit recorded with no container whose main process is a container client is found before a requalification; read-only, never healthy when unknown."""

    @staticmethod
    def settings(sources: dict) -> SimpleNamespace:
        return SimpleNamespace(inference_endpoints=[SimpleNamespace(endpoint_id=name) for name in sources], telemetry_source=lambda name: sources.get(name))

    def test_the_helper_names_only_a_unit_without_a_container_that_is_a_container_client(self) -> None:
        settings = self.settings({"model-server-1": LocalUnitSource("model-server-1.service", False, None), "model-server-2": LocalUnitSource("model-server-2.service", False, "model-2"),
                                  "model-server-3": LocalUnitSource("model-server-3.service", True, None), "model-server-4": MachineServiceSource("machine-1", "service-1")})
        read: list[str] = []

        def reader(unit: str, system: bool) -> dict:
            read.append(unit)
            return {"ContainerClient": True} if unit == "model-server-1.service" else {"Memory": {}}
        found = container_client_problems(settings, ["model-server-1", "model-server-2", "model-server-3", "model-server-4", "model-server-5"], reader=reader)
        self.assertEqual(["model-server-1"], [item.endpoint_id for item in found])
        self.assertEqual("forgecommand setup endpoint telemetry model-server-1 --local", found[0].fix_command)
        self.assertEqual(["model-server-1.service", "model-server-3.service"], sorted(read))      # a container, a machine service and no source are never read

    def test_an_unreadable_unit_is_unknown_and_is_not_a_container_problem(self) -> None:
        settings = self.settings({"model-server-1": LocalUnitSource("model-server-1.service", False, None)})

        def reader(unit: str, system: bool) -> dict:
            raise TelemetryUnavailable("systemctl could not be run")
        self.assertEqual([], container_client_problems(settings, ["model-server-1"], reader=reader))
        self.assertEqual(["unknown"], [item.status for item in check_local_unit_sources(settings, ["model-server-1"], reader=reader)])

    def test_doctor_has_one_finding_per_endpoint_with_the_fix_and_never_calls_unknown_healthy(self) -> None:
        settings = self.settings({"model-server-1": LocalUnitSource("model-server-1.service", False, None), "model-server-3": LocalUnitSource("model-server-3.service", False, None),
                                  "model-server-4": LocalUnitSource("model-server-4.service", False, None)})

        def reader(unit: str, system: bool) -> dict:
            if unit == "model-server-3.service":
                raise TelemetryUnavailable("systemctl could not be run")
            return {"ContainerClient": True} if unit == "model-server-1.service" else {"Memory": {}}
        found = {item.check_id: item for item in doctor.local_unit_checks(settings, reader)}
        blocked = found["telemetry.local_unit.model-server-1"]
        self.assertEqual("BLOCKED", blocked.status)
        self.assertIn("forgecommand setup endpoint telemetry model-server-1 --local", blocked.remediation)
        self.assertEqual("DEGRADED", found["telemetry.local_unit.model-server-3"].status)
        self.assertIn("unknown", found["telemetry.local_unit.model-server-3"].reason)
        self.assertEqual("HEALTHY", found["telemetry.local_unit.model-server-4"].status)


if __name__ == "__main__":
    unittest.main()
