"""F-027 remainder: selection-time exclusions, richer trace, manifest re-activation, provider hints, machine readiness adapter."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgecommand.cli import main
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.failure_hints import CLASS_REMEDIATION, load_hints, parse_hints, remediation_for
from forgecommand.machines import MachineManifest, effective_manifest_row, load_machine_snapshot
from forgecommand.trace import trace_task
from tests import fast_fixtures
from tests.fake_machine_adapter import manifest_object
from tests.test_machine_dispatch import MachineFixture


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _manifest(**overrides: object) -> MachineManifest:
    return MachineManifest.from_object(manifest_object("remote-one", **overrides))


class SelectionExclusionAndTraceTests(MachineFixture):
    def read(self, sql: str, params: tuple = ()):
        return self.controller.db.query(sql, params)

    def trace(self, task_id: str) -> dict:
        with sqlite3.connect(f"{Path(self.controller.db.path).as_uri()}?mode=ro", uri=True) as connection:
            return trace_task(connection, task_id, settings=self.controller.settings)

    def test_unchosen_machine_reasons_are_recorded_once_and_shown_in_trace(self) -> None:
        self.onboard(observe=False)  # imported, never observed: unknown readiness is excluded
        task_id = self.plan_task()
        receipt = self.controller.dispatch_task(task_id)
        events = self.read("SELECT details_json,outcome_class FROM audit_events WHERE task_id=? AND event_type='DISPATCH_CAPABILITY_EXCLUDED'", (task_id,))
        self.assertEqual(1, len(events))
        details = json.loads(events[0]["details_json"])
        self.assertIn("machine_readiness_stale", details["excluded"]["remote-runner@remote-one"])
        self.assertNotEqual("remote-runner@remote-one", details["selected"])
        shown = self.trace(task_id)["selection_exclusions"]
        self.assertIn("machine_readiness_stale", shown["excluded"]["remote-runner@remote-one"])
        self.assertEqual(details["selected"], shown["selected"])
        # identical evidence is not re-recorded
        self.controller._record_selection_exclusions(task_id, {key: tuple(value) for key, value in details["excluded"].items()}, chosen=details["selected"])
        self.assertEqual(1, len(self.read("SELECT 1 FROM audit_events WHERE task_id=? AND event_type='DISPATCH_CAPABILITY_EXCLUDED'", (task_id,))))
        self.assertTrue(receipt["attempt_id"])

    def test_selection_evidence_is_bounded(self) -> None:
        self.onboard()
        task_id = self.plan_task()
        many = {f"cap-{index:03d}": tuple(f"reason-{n}" for n in range(40)) for index in range(80)}
        self.controller._record_selection_exclusions(task_id, many, chosen=None)
        details = json.loads(self.read("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='DISPATCH_CAPABILITY_EXCLUDED'", (task_id,))[0]["details_json"])
        self.assertEqual(25, len(details["excluded"]))
        self.assertEqual(80, details["excluded_count"])
        self.assertTrue(all(len(value) == 12 for value in details["excluded"].values()))

    def test_trace_shows_runtime_provider_model_and_changed_files_bounded(self) -> None:
        self.onboard()
        task_id = self.plan_task()
        receipt = self.controller.dispatch_task(task_id)
        attempt_id = receipt["attempt_id"]
        packet = {"changed_files": [f"f{n}.txt" for n in range(150)] + [7]}
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=?,verification_json=? WHERE attempt_id=?",
                               (json.dumps(packet), json.dumps({"changed_files": ["feature.txt"]}), attempt_id))
        execution = {item["attempt_id"]: item for item in self.trace(task_id)["execution"]}[attempt_id]
        self.assertEqual("remote-runner@remote-one", execution["capability"]["capability_id"])
        self.assertEqual("remote-one", execution["capability"]["machine_id"])
        self.assertTrue(execution["capability"]["model_identity"])
        self.assertTrue(execution["capability"]["runtime_adapter"])
        self.assertEqual(100, len(execution["changed_files"]["worker_reported"]))
        self.assertTrue(execution["changed_files"]["worker_reported_truncated"])
        self.assertEqual(["feature.txt"], execution["changed_files"]["controller_verified"])
        self.assertIn("runtime_run", execution)

    def test_trace_survives_unreadable_changed_file_evidence(self) -> None:
        self.onboard()
        task_id = self.plan_task()
        receipt = self.controller.dispatch_task(task_id)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json='not json',verification_json='[1]' WHERE attempt_id=?", (receipt["attempt_id"],))
        execution = self.trace(task_id)["execution"][0]
        self.assertEqual([], execution["changed_files"]["worker_reported"])
        self.assertEqual([], execution["changed_files"]["controller_verified"])

    def test_trace_failure_remediation_uses_configured_hint_for_the_attempts_endpoint(self) -> None:
        self.onboard()
        task_id = self.plan_task()
        receipt = self.controller.dispatch_task(task_id)
        with self.controller.db.transaction() as connection:
            connection.execute(
                "INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,approval_required,status,created_at) "
                "VALUES('d1','1.0',?,?,?,?,?,'p',0,0,'APPLIED','2026-01-01T00:00:00+00:00')",
                (task_id, receipt["attempt_id"], "AUTHENTICATION_UNAVAILABLE", "FAIL", "x"))
        first = self.trace(task_id)
        self.assertEqual(CLASS_REMEDIATION["AUTHENTICATION_UNAVAILABLE"], first["failure_remediation"][0]["general"])
        self.assertEqual([], first["failure_remediation"][0]["provider_specific"])
        endpoint_id = first["failure_remediation"][0]["endpoint_id"]
        self.assertEqual("local-primary", endpoint_id)
        (self.root / "config" / "provider-hints.json").write_text(json.dumps({"schema_version": "1.0", "hints": [
            {"endpoint_id": endpoint_id, "failure_classes": ["AUTHENTICATION_UNAVAILABLE"], "hint": "Sign in again on the inference host."},
            {"endpoint_id": "other-endpoint", "hint": "must not appear"}]}))
        shown = self.trace(task_id)["failure_remediation"][0]
        self.assertEqual(["Sign in again on the inference host."], shown["provider_specific"])
        (self.root / "config" / "provider-hints.json").write_text("{broken")
        damaged = self.trace(task_id)
        self.assertEqual([], damaged["failure_remediation"][0]["provider_specific"])
        self.assertIn("ignored", damaged["failure_remediation_notice"])


class ProviderHintTests(unittest.TestCase):
    def test_parse_and_match(self) -> None:
        hints = parse_hints({"schema_version": "1.0", "hints": [
            {"provider": "acme", "failure_classes": ["AUTHENTICATION_UNAVAILABLE"], "hint": "rotate the key"},
            {"endpoint_id": "e1", "provider": "acme", "hint": "both must match"}]})
        both = remediation_for("AUTHENTICATION_UNAVAILABLE", hints, endpoint_id="e1", provider="acme")
        self.assertEqual(["rotate the key", "both must match"], both["provider_specific"])
        self.assertEqual(["rotate the key"], remediation_for("AUTHENTICATION_UNAVAILABLE", hints, endpoint_id="e2", provider="acme")["provider_specific"])
        self.assertEqual([], remediation_for("TIMEOUT", hints, endpoint_id="e2", provider="acme")["provider_specific"])
        self.assertEqual([], remediation_for("AUTHENTICATION_UNAVAILABLE", hints, endpoint_id="e1", provider=None)["provider_specific"])

    def test_malformed_hints_fail_closed(self) -> None:
        for bad in ({}, {"schema_version": "2", "hints": []}, {"schema_version": "1.0", "hints": [{"hint": "no target"}]},
                    {"schema_version": "1.0", "hints": [{"provider": "a", "hint": "x", "extra": 1}]},
                    {"schema_version": "1.0", "hints": [{"provider": "a", "hint": "x", "failure_classes": ["NOPE"]}]},
                    {"schema_version": "1.0", "hints": [{"provider": "a", "hint": "x" * 501}]}):
            with self.assertRaises(ConfigurationError):
                parse_hints(bad)

    def test_missing_file_is_no_hints_and_no_problem(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(((), None), load_hints(temp))
            self.assertEqual(((), None), load_hints(None))


class ReactivationTests(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.first = _manifest()
        self.second = _manifest(display_name="Second version")
        self.controller.machines.import_manifest(self.first, actor="operator", reason="v1")
        self.controller.machines.import_manifest(self.second, actor="operator", reason="v2")
        self.registry = self.controller.machines

    def current(self) -> str:
        return self.registry.show_machine("remote-one")["manifest"]["payload_sha256"]

    def test_reimporting_the_older_manifest_is_still_a_noop(self) -> None:
        self.assertTrue(self.registry.import_manifest(self.first, actor="operator", reason="again")["idempotent"])
        self.assertEqual(self.second.digest, self.current())

    def test_reactivation_is_explicit_audited_and_reversible_by_import(self) -> None:
        result = self.registry.reactivate_manifest("remote-one", self.first.digest, actor="operator", reason="v2 was wrong")
        self.assertTrue(result["reactivated"])
        self.assertEqual(self.first.digest, self.current())
        self.assertEqual(self.first.digest, [item["manifest_digest"] for item in self.registry.list_machines() if item["machine_id"] == "remote-one"][0])
        self.assertEqual(2, self.registry.show_machine("remote-one")["manifest_versions"], "the import ledger is unchanged")
        audit = self.controller.db.query("SELECT actor,reason,machine_id,details_json FROM audit_events WHERE event_type='MACHINE_MANIFEST_REACTIVATED'")
        self.assertEqual(1, len(audit))
        self.assertEqual(("operator", "v2 was wrong", "remote-one"), (audit[0]["actor"], audit[0]["reason"], audit[0]["machine_id"]))
        snapshot = self.registry.snapshot("remote-one")
        self.assertEqual("Remote One", snapshot.machine.display_name)
        # repeating is a no-op; going forward again is another explicit reactivation
        self.assertFalse(self.registry.reactivate_manifest("remote-one", self.first.digest, actor="operator", reason="again")["reactivated"])
        self.registry.reactivate_manifest("remote-one", self.second.digest, actor="operator", reason="roll forward")
        self.assertEqual(self.second.digest, self.current())

    def test_a_newer_import_supersedes_a_rollback(self) -> None:
        self.registry.reactivate_manifest("remote-one", self.first.digest, actor="operator", reason="roll back")
        third = _manifest(display_name="Third version")
        self.registry.import_manifest(third, actor="operator", reason="v3")
        self.assertEqual(third.digest, self.current())

    def test_unknown_digest_unknown_machine_local_and_bad_input_are_refused(self) -> None:
        for machine, digest, pattern in (("remote-one", "a" * 64, "never imported"), ("ghost", self.first.digest, "never been imported"),
                                         ("local", self.first.digest, "imported remote machine"), ("remote-one", "xyz", "64-character")):
            with self.assertRaisesRegex(ConductorError, pattern):
                self.registry.reactivate_manifest(machine, digest, actor="operator", reason="r")
        with self.assertRaises(ConductorError):
            self.registry.reactivate_manifest("remote-one", self.first.digest, actor="", reason="r")
        self.assertEqual(self.second.digest, self.current())

    def test_a_damaged_reactivation_record_makes_the_machine_unknown_not_silently_newest(self) -> None:
        self.registry.reactivate_manifest("remote-one", self.first.digest, actor="operator", reason="roll back")
        raw = sqlite3.connect(self.controller.db.path)
        self.addCleanup(raw.close)
        raw.row_factory = sqlite3.Row
        raw.execute("DROP TRIGGER audit_events_immutable_update")
        raw.execute("UPDATE audit_events SET details_json='{}' WHERE event_type='MACHINE_MANIFEST_REACTIVATED'")
        raw.commit()
        with self.assertRaises(ConfigurationError):
            effective_manifest_row(raw, "remote-one")
        self.assertIsNone(load_machine_snapshot(raw, "remote-one"))

    def test_rolled_back_manifest_uses_its_own_readiness_evidence_only(self) -> None:
        self.controller.refresh_machine_readiness("remote-one")  # evidence for the second manifest
        self.registry.reactivate_manifest("remote-one", self.first.digest, actor="operator", reason="roll back")
        self.assertEqual({}, dict(self.registry.snapshot("remote-one").readiness))


class MachineCliAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.manifest_path = Path(self.temp.name) / "machine.json"
        self.manifest_path.write_text(json.dumps(manifest_object()))

    def run_cli(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = main(["--root", str(self.root), *argv])
        return status, out.getvalue()

    def test_readiness_resolves_the_installed_adapter_like_the_controller(self) -> None:
        from unittest.mock import patch
        self.assertEqual(0, self.run_cli("machine", "import", "--manifest", str(self.manifest_path), "--actor", "operator", "--reason", "x")[0])
        status, out = self.run_cli("machine", "readiness", "--machine-id", "remote-one", "--json")
        report = json.loads(out)
        self.assertIn("no remote runtime adapter is installed", json.dumps(report))
        with patch("forgecommand.cli._installed_machine_adapter", return_value=object()) as resolver:
            status, out = self.run_cli("machine", "readiness", "--machine-id", "remote-one", "--json")
        resolver.assert_called_once()
        self.assertEqual(0, status)
        self.assertNotIn("no remote runtime adapter is installed", out)

    def test_reactivate_cli(self) -> None:
        first = MachineManifest.from_object(manifest_object())
        second_path = Path(self.temp.name) / "machine2.json"
        second_path.write_text(json.dumps(manifest_object(display_name="Second version")))
        for path in (self.manifest_path, second_path):
            self.assertEqual(0, self.run_cli("machine", "import", "--manifest", str(path), "--actor", "operator", "--reason", "x")[0])
        status, out = self.run_cli("machine", "reactivate", "--machine-id", "remote-one", "--manifest-digest", first.digest, "--actor", "operator", "--reason", "roll back")
        self.assertEqual(0, status, out)
        self.assertTrue(json.loads(out)["reactivated"])
        status, out = self.run_cli("machine", "show", "--machine-id", "remote-one")
        self.assertEqual(first.digest, json.loads(out)["manifest"]["payload_sha256"])
        status, out = self.run_cli("machine", "reactivate", "--machine-id", "remote-one", "--manifest-digest", "b" * 64, "--actor", "operator", "--reason", "x")
        self.assertEqual(1, status)
        self.assertNotIn("Traceback", out)


if __name__ == "__main__":
    unittest.main()
