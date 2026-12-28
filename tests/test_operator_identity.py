"""FR-20 and FR-08 at the command line: the recorded actor is the authenticated local principal, and human-only
decisions are bound to the state read just before they are sent."""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand.cli import build_parser, main
from forgecommand.config import Settings
from forgecommand.database import Database
from forgecommand.environment_contracts import payload_sha256
from tests.intent_world import IntentWorld
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def endpoint_manifest(path: Path) -> None:
    payload = {"kind": "EndpointManifest", "manifest_id": "endpoint-set", "endpoints": [{"endpoint_id": "local-model", "target": "http://127.0.0.1:11434/v1", "adapter": "openai-compatible-v1"}]}
    path.write_text(json.dumps({"schema_version": "1.0", "object_id": "endpoint-set", "payload": payload, "payload_sha256": payload_sha256(payload)}))


class DirectAuthorityActorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.manifest = Path(self.temp.name) / "endpoint.json"
        endpoint_manifest(self.manifest)
        self.principal = f"local:uid:{os.geteuid()}"
        self.recorded = f"local-uid-{os.geteuid()}"  # ledger actor columns take stable IDs, so the principal is recorded in that form

    def run_cli(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = main(["--root", str(self.root), *arguments])
        return status, out.getvalue(), err.getvalue()

    def test_a_free_text_actor_becomes_a_separate_label_and_the_principal_is_recorded(self) -> None:
        status, out, err = self.run_cli("endpoint", "import", "--manifest", str(self.manifest), "--actor", "somebody-else", "--reason", "catalog")
        self.assertEqual(0, status, out + err)
        database = Database(Settings.from_root(self.root).database)
        self.assertEqual(self.recorded, database.query("SELECT imported_by FROM endpoint_manifest_imports")[0]["imported_by"])
        (label,) = database.query("SELECT actor,details_json,reason FROM audit_events WHERE event_type='OPERATOR_LABEL_RECORDED'")
        self.assertEqual(self.principal, label["actor"])
        self.assertEqual({"actor_label": "somebody-else", "recorded_actor": self.recorded, "command": "endpoint", "subcommand": "import"}, json.loads(label["details_json"]))
        self.assertNotIn("somebody-else", json.dumps([dict(row) for row in database.query("SELECT * FROM endpoint_manifest_imports")]))

    def test_the_flags_stay_backward_compatible_and_naming_yourself_adds_no_label(self) -> None:
        parsed = build_parser().parse_args(["endpoint", "import", "--manifest", "m.json", "--actor", "operator", "--reason", "r"])
        self.assertEqual("operator", parsed.actor)
        status, out, err = self.run_cli("endpoint", "import", "--manifest", str(self.manifest), "--actor", self.recorded, "--reason", "catalog")
        self.assertEqual(0, status, out + err)
        database = Database(Settings.from_root(self.root).database)
        self.assertEqual([], database.query("SELECT 1 FROM audit_events WHERE event_type='OPERATOR_LABEL_RECORDED'"))

    def test_a_caller_that_does_not_own_the_state_cannot_act_under_any_label(self) -> None:
        self.run_cli("endpoint", "import", "--manifest", str(self.manifest), "--actor", "first", "--reason", "catalog")
        payload = {"kind": "EndpointManifest", "manifest_id": "second-set", "endpoints": [{"endpoint_id": "x", "target": "http://127.0.0.1:11435/v1", "adapter": "openai-compatible-v1"}]}
        second = Path(self.temp.name) / "second.json"
        second.write_text(json.dumps({"schema_version": "1.0", "object_id": "second-set", "payload": payload, "payload_sha256": payload_sha256(payload)}))
        with patch("forgecommand.intents.os.geteuid", return_value=os.geteuid() + 1):
            status, out, _err = self.run_cli("endpoint", "import", "--manifest", str(second), "--actor", "someone", "--reason", "catalog")
        self.assertEqual(1, status)
        self.assertIn("owned by uid", json.loads(out)["error"]["message"])
        database = Database(Settings.from_root(self.root).database)
        self.assertEqual(["endpoint-set"], [row["manifest_id"] for row in database.query("SELECT manifest_id FROM endpoint_manifest_imports")])


class CommandLineBindingTests(IntentWorld):
    def run_cli(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False), redirect_stdout(out), redirect_stderr(err):
            status = main(["--root", str(self.root), *arguments])
        return status, out.getvalue(), err.getvalue()

    def test_a_human_decision_is_one_command_and_is_bound_to_the_state_it_read(self) -> None:
        self.ready_for_review("T1")
        status, out, _err = self.run_cli("task", "approve", "T1", "--reason", "reviewed")
        self.assertEqual((0, {"approve": "T1"}), (status, json.loads(out)))
        (row,) = [item for item in self.intent_rows() if item["intent_type"] == "task.approve"]
        self.assertRegex(row["precondition_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(f"local:uid:{os.geteuid()}", self.audit("TASK_APPROVED")[-1]["actor"])

    def test_clear_emergency_stop_over_the_command_line_is_bound_and_audited(self) -> None:
        self.assertEqual(0, self.run_cli("emergency-stop")[0])
        status, out, _err = self.run_cli("clear-emergency-stop", "--reason", "recovery verified")
        self.assertEqual((0, False), (status, json.loads(out)["emergency_stop"]))
        cleared = [item for item in self.intent_rows() if item["intent_type"] == "controller.clear_emergency_stop"]
        self.assertTrue(cleared[0]["precondition_digest"])

    def test_the_command_line_refuses_a_human_decision_under_the_herdr_tui_transport(self) -> None:
        configuration = self.root / "config" / "controller.json"
        body = json.loads(configuration.read_text())
        body["omp_execution"]["transport"] = "herdr-tui"
        configuration.write_text(json.dumps(body))
        self.ready_for_review("T1")
        status, out, _err = self.run_cli("task", "approve", "T1", "--reason", "reviewed")
        self.assertEqual(1, status)
        self.assertIn("herdr-tui", json.loads(out)["error"]["message"])
        self.assertEqual([], self.audit("TASK_APPROVED"))
        # Decisions that are not human-only keep working from the same terminal.
        self.assertEqual(0, self.run_cli("pause")[0])


if __name__ == "__main__":
    unittest.main()
