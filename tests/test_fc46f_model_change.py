"""FC-46f: ``model change`` and ``model rollback`` accept a machine's restart-telemetry source (flags or the endpoint's configured source)."""
from __future__ import annotations

from unittest.mock import patch

from forgecommand import model_change as mc, qualification_run as qrun
from forgecommand.config import LocalUnitSource, MachineServiceSource, Settings
from tests.test_model_change import ACTOR, ENDPOINT, CliWorld, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

MACHINE = ("example-machine", "model-a")


def refusing_execute(captured: list):
    def execute(request, seams):
        captured.append(request)
        raise qrun.QualificationRefusal("STOPPED", "stopped here on purpose")
    return execute


class MachineSourceWorld(CliWorld):
    def change(self, **options):
        self.change_server()
        plan, _ = self.plan(service_unit=None)
        captured: list = []
        values = dict(service_unit=None)
        values.update(options)
        with patch.object(qrun, "execute", refusing_execute(captured)):
            status, result = self.run_change(plan, self.mcs("y"), **values)
        return status, result, captured

    def changed_without_a_stored_unit(self) -> None:
        self.change_server()
        plan, _ = self.plan(service_unit=None)
        self.assertEqual(0, self.run_change(plan, self.mcs("y", "y"))[0])
        self.revert_server()

    def rollback_requalify(self, **options):
        self.changed_without_a_stored_unit()
        captured: list = []
        with patch.object(qrun, "execute", refusing_execute(captured)), patch.object(mc, "previous_qualification_problems", return_value=["the earlier result is stale"]):
            status, result = self.rollback("y", **options)
        return status, result, captured


class ChangeTests(MachineSourceWorld):
    def test_machine_flags_reach_the_requalification_request(self) -> None:
        status, result, captured = self.change(telemetry_machine=MACHINE[0], machine_service=MACHINE[1])
        self.assertEqual(1, status)
        self.assertEqual("APPLIED_NOT_QUALIFIED", result["status"])
        self.assertEqual([(None, MACHINE[0], MACHINE[1])], [(r.service_unit, r.telemetry_machine, r.machine_service) for r in captured])

    def test_the_resume_text_names_the_machine_flags(self) -> None:
        _status, result, _ = self.change(telemetry_machine=MACHINE[0], machine_service=MACHINE[1])
        text = " ".join(result["next"])
        self.assertIn("--resume", text)
        self.assertIn("--telemetry-machine example-machine --machine-service model-a", text)
        self.assertNotIn("--service-unit", text)

    def test_a_configured_machine_source_is_used_when_no_flag_is_given(self) -> None:
        with patch.object(Settings, "telemetry_source", return_value=MachineServiceSource(*MACHINE)):
            _status, result, captured = self.change()
        self.assertEqual("APPLIED_NOT_QUALIFIED", result["status"])
        self.assertEqual([(None, MACHINE[0], MACHINE[1])], [(r.service_unit, r.telemetry_machine, r.machine_service) for r in captured])
        self.assertIn("--telemetry-machine example-machine --machine-service model-a", " ".join(result["next"]))

    def test_a_configured_local_unit_is_unchanged_in_kind(self) -> None:
        with patch.object(Settings, "telemetry_source", return_value=LocalUnitSource("model-server.service", True)):
            _status, _result, captured = self.change()
        self.assertEqual([("model-server.service", True, None, None)], [(r.service_unit, r.system_service, r.telemetry_machine, r.machine_service) for r in captured])

    def test_an_explicit_unit_beats_the_configured_source(self) -> None:
        with patch.object(Settings, "telemetry_source", return_value=MachineServiceSource(*MACHINE)):
            _status, _result, captured = self.change(service_unit="chosen.service")
        self.assertEqual([("chosen.service", None, None)], [(r.service_unit, r.telemetry_machine, r.machine_service) for r in captured])

    def test_nothing_given_and_nothing_configured_is_still_refused_in_words(self) -> None:
        self.change_server()
        plan, _ = self.plan(service_unit=None)
        with patch.object(Settings, "telemetry_source", return_value=None), self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.run_change(plan, self.mcs("y"), service_unit=None)
        self.assertEqual("SERVICE_UNIT_REQUIRED", caught.exception.code)
        self.assertIn("--telemetry-machine", str(caught.exception))
        self.assertIn("--service-unit", str(caught.exception))
        self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))

    def test_a_half_mixed_or_invalid_machine_source_is_refused_before_anything_changes(self) -> None:
        for options in (dict(telemetry_machine=MACHINE[0]), dict(machine_service=MACHINE[1]),
                        dict(service_unit="model.service", telemetry_machine=MACHINE[0], machine_service=MACHINE[1]),
                        dict(telemetry_machine="Bad Name", machine_service=MACHINE[1])):
            with self.subTest(options=options):
                self.change_server()
                plan, _ = self.plan(service_unit=None)
                values = dict(service_unit=None)
                values.update(options)
                with self.assertRaises(mc.ModelChangeRefusal) as caught:
                    self.run_change(plan, self.mcs("y"), **values)
                self.assertEqual("RESTART_TELEMETRY_UNKNOWN", caught.exception.code)
                self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))


class RollbackTests(MachineSourceWorld):
    def test_machine_flags_reach_the_rollback_requalification_request(self) -> None:
        _status, result, captured = self.rollback_requalify(telemetry_machine=MACHINE[0], machine_service=MACHINE[1])
        self.assertEqual("RESTORED_NOT_ACTIVATED", result["status"])
        self.assertEqual([(None, MACHINE[0], MACHINE[1])], [(r.service_unit, r.telemetry_machine, r.machine_service) for r in captured])

    def test_a_configured_machine_source_reaches_the_rollback_request(self) -> None:
        with patch.object(Settings, "telemetry_source", return_value=MachineServiceSource(*MACHINE)):
            _status, _result, captured = self.rollback_requalify()
        self.assertEqual([(None, MACHINE[0], MACHINE[1])], [(r.service_unit, r.telemetry_machine, r.machine_service) for r in captured])

    def test_the_next_step_text_offers_both_options_when_no_source_is_known(self) -> None:
        self.changed_without_a_stored_unit()
        with patch.object(Settings, "telemetry_source", return_value=None), patch.object(mc, "previous_qualification_problems", return_value=["stale"]):
            status, facts = self.rollback("y")
        self.assertEqual((1, "NEEDS_REQUALIFICATION"), (status, facts["status"]))
        self.assertIn("restart-telemetry source", facts["next"][0])
        self.assertIn("--service-unit", facts["next"][0])


class CliTests(MachineSourceWorld):
    def argv_for(self, command: str, *extra: str) -> list[str]:
        return self.argv("model", command, "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r", *extra)

    def test_a_unit_together_with_a_machine_service_is_refused_for_both_commands(self) -> None:
        for command in ("change", "rollback"):
            status, out, _ = self.invoke(self.argv_for(command, "--service-unit", "u.service", "--telemetry-machine", MACHINE[0], "--machine-service", MACHINE[1]), tty=True, answers=("y",))
            self.assertEqual(1, status)
            self.assertIn("SERVICE_UNIT_AND_MACHINE", out)
            self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))

    def test_change_without_any_source_is_refused_before_observing(self) -> None:
        with patch.object(Settings, "telemetry_source", return_value=None), patch.object(mc, "observe", side_effect=AssertionError("must not observe")):
            status, out, _ = self.invoke(self.argv_for("change"), tty=True, answers=("y",))
        self.assertEqual(1, status)
        self.assertIn("SERVICE_UNIT_REQUIRED", out)

    def test_change_with_machine_flags_passes_the_precheck_and_reaches_run_change(self) -> None:
        self.change_server()
        seen: dict = {}

        def fake_run_change(settings, plan, **kwargs):
            seen.update(kwargs)
            return 0, {"status": "PLANNED"}

        with patch.object(Settings, "telemetry_source", return_value=None), patch.object(mc, "run_change", fake_run_change):
            status, _out, _ = self.invoke(self.argv_for("change", "--telemetry-machine", MACHINE[0], "--machine-service", MACHINE[1]), tty=True, answers=("y",))
        self.assertEqual(0, status)
        self.assertEqual((None, MACHINE[0], MACHINE[1]), (seen["service_unit"], seen["telemetry_machine"], seen["machine_service"]))
