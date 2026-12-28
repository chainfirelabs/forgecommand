"""FC-46e2: the printed commands, the status text and the timeline follow an endpoint's telemetry binding (a local unit, an enrolled machine's service, or none)."""
from __future__ import annotations

import unittest

from forgecommand import operator_commands as oc, timeline
from forgecommand.config import LocalUnitSource, MachineServiceSource


class FakeSettings:
    def __init__(self, source) -> None:
        self.source = source

    def telemetry_source(self, endpoint_id: str):
        return self.source


class BrokenSettings:
    def telemetry_source(self, endpoint_id: str):
        raise RuntimeError("unreadable")


LOCAL = FakeSettings(LocalUnitSource("model-server.service", False))
MACHINE = FakeSettings(MachineServiceSource("example-machine", "model-a"))
NONE = FakeSettings(None)


class PrintedCommandTests(unittest.TestCase):
    def test_local_source_prints_the_service_unit(self) -> None:
        for command in (oc.qualification_run_command(LOCAL, "ep-1"), oc.model_change_command(LOCAL, "ep-1")):
            self.assertIn("--service-unit model-server.service", command)
            self.assertNotIn("--telemetry-machine", command)

    def test_machine_source_prints_the_machine_form(self) -> None:
        for command in (oc.qualification_run_command(MACHINE, "ep-1"), oc.model_change_command(MACHINE, "ep-1")):
            self.assertIn("--telemetry-machine example-machine --machine-service model-a", command)
            self.assertNotIn("--service-unit", command)

    def test_no_source_and_unreadable_settings_print_the_labelled_example(self) -> None:
        for settings in (NONE, BrokenSettings(), None):
            command = oc.qualification_run_command(settings, "ep-1")
            self.assertIn("--service-unit", command)
            self.assertIn(oc.EXAMPLE_UNIT_NOTE, command)
            self.assertNotIn("--telemetry-machine", command)

    def test_status_text(self) -> None:
        self.assertEqual("systemctl --user status model-server.service", oc.service_status_command(LOCAL, "ep-1"))
        text = oc.service_status_command(MACHINE, "ep-1")
        self.assertEqual("check service model-a on machine example-machine (its worker reports it)", text)
        self.assertNotIn("systemctl", text)
        self.assertIn("systemctl", oc.service_status_command(NONE, "ep-1"))


class TimelineWordingTests(unittest.TestCase):
    def test_the_three_machine_telemetry_events_have_plain_rows(self) -> None:
        expected = {"MACHINE_TELEMETRY_GRANTED": "configuration", "MACHINE_TELEMETRY_REVOKED": "configuration", "MACHINE_TELEMETRY_ENDED": "failure"}
        for event_type, category in expected.items():
            row = timeline._EVENTS[event_type]
            self.assertEqual(category, row[0])
            self.assertIn("machine", row[1])


if __name__ == "__main__":
    unittest.main()
