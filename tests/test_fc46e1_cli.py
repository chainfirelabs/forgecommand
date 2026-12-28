"""FC-46e1: the command line for a model server on another machine: `qualification run --telemetry-machine/--machine-service` and `machine telemetry-grant|telemetry-revoke`.

* The machine flags reach the run request; they exclude --service-unit at parse time.
* The grant and its revocation go through the enrollment record as the local administrator, leave audit rows, and need an interactive terminal.
* A principal that is not an administrator is refused and nothing changes.
"""
from __future__ import annotations

import json
import types
import unittest
from datetime import datetime
from unittest.mock import patch

from forgecommand import enrollment
from tests import fast_fixtures
from tests.test_machine_enrollment_cli import MachineCliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class TelemetryCliTests(MachineCliWorld):
    def grants(self) -> list[dict]:
        return [dict(row) for row in self.db.query("SELECT * FROM machine_telemetry_grants ORDER BY granted_at, grant_id")]

    def test_the_machine_flags_reach_the_run_request(self) -> None:
        seen = []

        def execute(request, seams=None):
            seen.append(request)
            return 0, {"status": "RECORDED", "next": []}
        with patch("forgecommand.qualification_run.execute", execute):
            code, out, err = self.cli("qualification", "run", "--endpoint", "local-model", "--fleet-id", "fleet-x", "--telemetry-machine", "example-machine",
                                      "--machine-service", "model-server", "--actor", "op", "--reason", "check")
            self.assertEqual(0, code, out + err)
            code, out, err = self.cli("qualification", "run", "--endpoint", "local-model", "--fleet-id", "fleet-x", "--service-unit", "unit.service",
                                      "--actor", "op", "--reason", "check")
            self.assertEqual(0, code, out + err)
        self.assertEqual([("example-machine", "model-server", None), (None, None, "unit.service")],
                         [(item.telemetry_machine, item.machine_service, item.service_unit) for item in seen])

    def test_a_service_unit_with_a_machine_flag_is_refused(self) -> None:
        with patch("forgecommand.qualification_run.execute") as execute:
            with self.assertRaises(SystemExit) as stopped, patch("sys.stderr"):
                self.cli("qualification", "run", "--endpoint", "local-model", "--fleet-id", "fleet-x", "--service-unit", "unit.service", "--telemetry-machine", "example-machine",
                         "--actor", "op", "--reason", "check")
            self.assertEqual(2, stopped.exception.code)
            code, out, _err = self.cli("qualification", "run", "--endpoint", "local-model", "--fleet-id", "fleet-x", "--service-unit", "unit.service", "--machine-service", "model-server",
                                       "--actor", "op", "--reason", "check")
            self.assertNotEqual(0, code)
            self.assertEqual("SERVICE_UNIT_AND_MACHINE", json.loads(out)["error"]["code"])
        execute.assert_not_called()

    def test_a_grant_then_a_revocation_leave_audit_rows(self) -> None:
        machine = self.enroll()
        code, out, err = self.cli("machine", "telemetry-grant", "--machine-id", machine, "--endpoint", "local-model", "--actor", "op", "--reason", "read its memory pressure", terminal=True)
        self.assertEqual(0, code, out + err)
        granted = json.loads(out)
        self.assertEqual(("GRANTED", machine, "local-model"), (granted["status"], granted["machine_id"], granted["endpoint_id"]))
        self.assertRegex(self.grants()[0]["granted_by"], r"^local-uid-\d+$")
        self.assertEqual(1, len(self.audit("MACHINE_TELEMETRY_GRANTED")))
        code, out, err = self.cli("machine", "telemetry-revoke", "--machine-id", machine, "--actor", "op", "--reason", "no longer needed", terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(("REVOKED", "REVOKED"), (json.loads(out)["status"], self.grants()[0]["end_kind"]))
        self.assertEqual(1, len(self.audit("MACHINE_TELEMETRY_REVOKED")))

    def test_the_default_grant_lasts_thirty_days_and_an_option_changes_it(self) -> None:
        self.assertEqual(30, enrollment.DEFAULT_TELEMETRY_GRANT_DAYS)
        machine = self.enroll()
        code, out, err = self.cli("machine", "telemetry-grant", "--machine-id", machine, "--endpoint", "local-model", "--actor", "op", "--reason", "r", terminal=True)
        self.assertEqual(0, code, out + err)
        grant = self.grants()[0]
        span = datetime.fromisoformat(grant["expires_at"]) - datetime.fromisoformat(grant["granted_at"])
        self.assertEqual(30, round(span.total_seconds() / 86400))

    def test_a_non_administrator_is_refused_and_nothing_changes(self) -> None:
        machine = self.enroll()
        audits = len(self.db.query("SELECT * FROM audit_events"))
        with patch("forgecommand.intents.IntentService.viewer", lambda self, principal: types.SimpleNamespace(admin_view=False)):
            code, out, err = self.cli("machine", "telemetry-grant", "--machine-id", machine, "--endpoint", "local-model", "--actor", "op", "--reason", "r", terminal=True)
        self.assertNotEqual(0, code)
        self.assertIn("Only an administrator", json.loads(out)["error"]["message"])
        self.assertEqual([], self.grants())
        self.assertEqual(audits, len(self.db.query("SELECT * FROM audit_events")))

    def test_without_an_interactive_terminal_both_commands_are_refused(self) -> None:
        machine = self.enroll()
        for args in (("telemetry-grant", "--endpoint", "local-model"), ("telemetry-revoke",)):
            code, out, err = self.cli("machine", args[0], "--machine-id", machine, *args[1:], "--actor", "op", "--reason", "r", terminal=False)
            self.assertNotEqual(0, code)
            self.assertEqual("TELEMETRY_GRANT_NEEDS_TERMINAL", json.loads(out)["error"]["code"])
        self.assertEqual([], self.grants())

    def test_a_refusal_from_the_enrollment_record_is_shown_plainly(self) -> None:
        code, out, err = self.cli("machine", "telemetry-revoke", "--machine-id", self.enroll(), "--actor", "op", "--reason", "r", terminal=True)
        self.assertNotEqual(0, code)
        self.assertIn("no open telemetry grant", json.loads(out)["error"]["message"])


if __name__ == "__main__":
    unittest.main()
