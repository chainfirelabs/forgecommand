"""Machine registry: contract, append-only ledger, readiness evidence, pure eligibility, CLI."""
from __future__ import annotations

import contextlib
import io
from unittest.mock import patch
import os
import json
import shutil
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand.cli import main
from tests import fast_fixtures
from forgecommand.database import Database
from forgecommand.environment_contracts import payload_sha256
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.machines import (
    LOCAL_MACHINE, MachineManifest, MachineRegistry, MachineSnapshot, Machine, ReadinessFact,
    InspectResult, InspectState, build_readiness_report, machine_exclusion_reasons, machine_requirement,
)
from tests.fake_machine_adapter import manifest_object

NOW = datetime(2026, 10, 4, 12, 0, tzinfo=UTC)


def _manifest(machine_id: str = "remote-one", **overrides: object) -> MachineManifest:
    return MachineManifest.from_object(manifest_object(machine_id, **overrides))


def _fresh(outcome: str = "READY") -> ReadinessFact:
    return ReadinessFact(outcome, NOW - timedelta(minutes=1), NOW + timedelta(minutes=5))


def _snapshot(*, active: int = 0, readiness: dict | None = None, **overrides: object) -> MachineSnapshot:
    machine = Machine.from_manifest(_manifest(**overrides))
    ready = readiness if readiness is not None else {c: _fresh() for c in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL")}
    return MachineSnapshot(machine, ready, active)


def _requirement(**overrides: object):
    values = {"repository_id": "example/forgecommand", "runtime_adapter_id": "omp-acp"}
    values.update(overrides)
    return machine_requirement(**values)


class MachineManifestContractTests(unittest.TestCase):
    def test_valid_manifest_is_digest_addressed_and_stable(self) -> None:
        first = _manifest(); second = _manifest()
        self.assertEqual(first.digest, second.digest)
        self.assertEqual("remote-one", first.machine_id)

    def test_exact_fields_vocabularies_and_names_are_enforced(self) -> None:
        bad = {
            "unknown field": {"extra": 1},
            "os vocabulary": {"os": "plan9"},
            "arch vocabulary": {"arch": "mips"},
            "trust vocabulary": {"trust_zone": "friendly"},
            "network vocabulary": {"network_zone": "moon"},
            "egress vocabulary": {"egress_policy": "anything"},
            "transport vocabulary": {"runtime_profile": {"transport": "carrier-pigeon", "endpoint_ref": None}},
            "runtime profile extra": {"runtime_profile": {"transport": "remote-adapter", "endpoint_ref": None, "password": "x"}},
            "no adapters": {"runtime_adapter_ids": []},
            "zero concurrency": {"configured_concurrency": 0},
            "provider name in tag": {"capability_tags": ["gpt-fast"]},
            "model name in adapter": {"runtime_adapter_ids": ["claude-runner"]},
            "model name in toolchain": {"toolchains": [{"name": "qwen", "version": "1"}]},
            "secret-looking credential value": {"credential_profiles": ["Password123!"]},
            "duplicate tag": {"capability_tags": ["a", "a"]},
            "repeated toolchain": {"toolchains": [{"name": "python", "version": "3"}, {"name": "python", "version": "4"}]},
            "unsafe display name": {"display_name": "bad\nname"},
        }
        for label, override in bad.items():
            with self.subTest(label), self.assertRaises(ConfigurationError):
                payload_obj = manifest_object("remote-one", **override)
                MachineManifest.from_object(payload_obj)

    def test_reserved_mismatched_and_tampered_identity_is_rejected(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "reserved"):
            MachineManifest.from_object(manifest_object("local"))
        mismatched = manifest_object("remote-one"); mismatched["object_id"] = "other"
        with self.assertRaises(ConfigurationError):
            MachineManifest.from_object(mismatched)
        tampered = manifest_object("remote-one"); tampered["payload"]["cpu_cores"] = 99
        with self.assertRaisesRegex(ConfigurationError, "payload_sha256"):
            MachineManifest.from_object(tampered)
        missing = manifest_object("remote-one"); del missing["payload"]["gpu_count"]
        with self.assertRaises(ConfigurationError):
            MachineManifest.from_object(missing)


class MachineLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "state.sqlite3"); self.db.migrate()
        self.registry = MachineRegistry(self.db)

    def test_import_is_idempotent_append_only_and_versioned(self) -> None:
        first = self.registry.import_manifest(_manifest(), actor="operator", reason="onboard")
        self.assertFalse(first["idempotent"])
        self.assertTrue(self.registry.import_manifest(_manifest(), actor="operator", reason="again")["idempotent"])
        self.registry.import_manifest(_manifest(configured_concurrency=4), actor="operator", reason="resize")
        shown = self.registry.show_machine("remote-one")
        self.assertEqual(2, shown["manifest_versions"])
        self.assertEqual(4, shown["manifest"]["payload"]["configured_concurrency"])
        self.assertEqual(["local", "remote-one"], [item["machine_id"] for item in self.registry.list_machines()])
        events = [json.loads(row["details_json"]) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='MACHINE_MANIFEST_IMPORTED' ORDER BY audit_id")]
        self.assertEqual([False, True, False], [item["idempotent"] for item in events], "every import request is audited, a replay included")
        self.assertEqual({"remote-one"}, {item["machine_id"] for item in events})
        self.assertEqual(first["manifest_digest"], events[0]["manifest_digest"])
        self.assertNotIn("payload", json.dumps(events), "the audit row holds ids and the digest, not the manifest")
        for statement in ("UPDATE machine_manifest_imports SET reason='x'", "DELETE FROM machine_manifest_imports"):
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                with self.db.transaction() as connection:
                    connection.execute(statement)

    def test_local_machine_exists_without_a_manifest(self) -> None:
        snapshot = self.registry.snapshot("local")
        self.assertIsNotNone(snapshot); self.assertTrue(snapshot.machine.is_local)
        self.assertEqual((), machine_exclusion_reasons(snapshot, _requirement(repository_id="any/repo", runtime_adapter_id="whatever"), NOW))
        self.assertIsNone(self.registry.snapshot("never-imported"))
        with self.assertRaisesRegex(ConductorError, "not imported"):
            self.registry.show_machine("never-imported")

    def test_readiness_observations_are_bounded_untrusted_and_bound_to_the_manifest_version(self) -> None:
        with self.assertRaisesRegex(ConductorError, "not imported"):
            self.registry.record_observation("remote-one", "REACHABILITY", "READY", observed_at=NOW, stale_after=NOW + timedelta(minutes=5), actor="controller")
        self.registry.import_manifest(_manifest(), actor="operator", reason="onboard")
        recorded = self.registry.record_observation("remote-one", "REACHABILITY", "READY", observed_at=NOW, stale_after=NOW + timedelta(minutes=5), actor="controller", observation_id="obs-1")
        self.assertEqual(recorded, self.registry.record_observation("remote-one", "REACHABILITY", "READY", observed_at=NOW, stale_after=NOW + timedelta(minutes=5), actor="controller", observation_id="obs-1") | {"idempotent": False})
        with self.assertRaisesRegex(ConductorError, "different readiness evidence"):
            self.registry.record_observation("remote-one", "REACHABILITY", "NOT_READY", observed_at=NOW, stale_after=NOW + timedelta(minutes=5), actor="controller", observation_id="obs-1")
        for label, kwargs in {
            "category": {"category": "SPEED"}, "outcome": {"outcome": "GREAT"},
            "window": {"stale_after": NOW + timedelta(days=2)}, "inverted": {"stale_after": NOW - timedelta(minutes=1)},
            "secret field": {"evidence": {"api_token": "x"}}, "huge": {"evidence": {"blob": "x" * 5000}},
            "local": {"machine_id": "local"},
        }.items():
            args = {"machine_id": "remote-one", "category": "REACHABILITY", "outcome": "READY", "observed_at": NOW, "stale_after": NOW + timedelta(minutes=5), "actor": "controller"}
            args.update(kwargs)
            with self.subTest(label), self.assertRaises((ConfigurationError, ConductorError)):
                self.registry.record_observation(args.pop("machine_id"), args.pop("category"), args.pop("outcome"), **args)
        # A new manifest version starts with no fresh readiness: old evidence described old intent.
        with self.db.transaction(immediate=False) as connection:
            from forgecommand.machines import load_machine_snapshot
            self.assertIn("REACHABILITY", load_machine_snapshot(connection, "remote-one").readiness)
        self.registry.import_manifest(_manifest(display_name="Remote One v2"), actor="operator", reason="edit")
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual({}, dict(load_machine_snapshot(connection, "remote-one").readiness))
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            with self.db.transaction() as connection:
                connection.execute("DELETE FROM machine_readiness_observations")


class MachineEligibilityTests(unittest.TestCase):
    def reasons(self, snapshot, **requirement) -> tuple[str, ...]:
        return machine_exclusion_reasons(snapshot, _requirement(**requirement), NOW)

    def test_ready_machine_is_eligible(self) -> None:
        self.assertEqual((), self.reasons(_snapshot()))

    def test_unknown_machine_is_ineligible(self) -> None:
        self.assertEqual(("machine_unknown",), self.reasons(None))

    def test_each_contract_reason_code(self) -> None:
        stale = {c: ReadinessFact("READY", NOW - timedelta(hours=1), NOW - timedelta(minutes=1)) for c in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL")}
        def ready_except(category: str, outcome: str) -> dict:
            facts = {c: _fresh() for c in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL")}
            facts[category] = _fresh(outcome)
            return facts
        cases = {
            "machine_disabled": (_snapshot(enabled=False), {}),
            "machine_unreachable": (_snapshot(readiness=ready_except("REACHABILITY", "NOT_READY")), {}),
            "machine_readiness_stale": (_snapshot(readiness=stale), {}),
            "machine_readiness_stale ": (_snapshot(readiness={}), {}),
            "runtime_adapter_missing": (_snapshot(), {"runtime_adapter_id": "other-adapter"}),
            "repository_unavailable": (_snapshot(), {"repository_id": "someone/else"}),
            "toolchain_missing:rustc": (_snapshot(), {"toolchains": ("rustc",)}),
            "network_zone_denied": (_snapshot(), {"network_zones": ("loopback",)}),
            "egress_denied": (_snapshot(), {"egress_policies": ("none",)}),
            "credential_not_ready": (_snapshot(), {"credential_profile": "deploy-profile"}),
            "trust_below_required": (_snapshot(), {"minimum_trust": "trusted"}),
            "machine_capacity_exhausted": (_snapshot(active=2), {}),
        }
        for expected, (snapshot, requirement) in cases.items():
            with self.subTest(expected):
                self.assertIn(expected.strip(), self.reasons(snapshot, **requirement))
        self.assertIn("runtime_adapter_missing", self.reasons(_snapshot(readiness=ready_except("RUNTIME_ADAPTER", "NOT_READY"))))
        self.assertIn("repository_unavailable", self.reasons(_snapshot(readiness=ready_except("REPOSITORY_ACCESS", "NOT_READY"))))
        declared_but_unready = _snapshot(credential_profiles=["deploy-profile"], readiness=ready_except("CREDENTIAL", "NOT_READY"))
        self.assertIn("credential_not_ready", self.reasons(declared_but_unready, credential_profile="deploy-profile"))
        self.assertEqual((), self.reasons(_snapshot(credential_profiles=["deploy-profile"]), credential_profile="deploy-profile"))

    def test_unknown_outcome_future_observation_and_unknown_vocabulary_fail_closed(self) -> None:
        unknown = {c: _fresh("UNKNOWN") for c in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL")}
        self.assertIn("machine_readiness_stale", self.reasons(_snapshot(readiness=unknown)))
        future = {c: ReadinessFact("READY", NOW + timedelta(hours=1), NOW + timedelta(hours=2)) for c in ("REACHABILITY", "RUNTIME_ADAPTER", "REPOSITORY_ACCESS", "CREDENTIAL")}
        self.assertIn("machine_readiness_stale", self.reasons(_snapshot(readiness=future)))
        self.assertIn("trust_below_required", self.reasons(_snapshot(), minimum_trust="not-a-zone"))

    def test_adapter_output_is_untrusted_and_normalized(self) -> None:
        self.assertEqual(InspectState.UNKNOWN, InspectResult(InspectState.EXITED, "short").normalized().state)
        self.assertEqual(InspectState.UNKNOWN, InspectResult(InspectState.ABSENT, None, "  ").normalized().state)
        self.assertEqual(InspectState.UNKNOWN, InspectResult("garbage").normalized().state)  # type: ignore[arg-type]
        self.assertEqual(InspectState.ABSENT, InspectResult(InspectState.ABSENT, None, "gone").normalized().state)
        self.assertEqual(InspectState.EXITED, InspectResult(InspectState.EXITED, "a" * 64).normalized().state)


class MachineReadinessMessageTests(unittest.TestCase):
    def test_every_line_has_one_remediation_and_no_adapter_is_called_out(self) -> None:
        report = build_readiness_report(_snapshot(), "remote-one", adapter_installed=False, now=NOW)
        self.assertFalse(report["ready"])
        self.assertEqual("not ready: no remote runtime adapter is installed", report["summary"])
        for line in report["lines"]:
            self.assertTrue(line["remediation"].strip(), line)
        categories = {line["category"] for line in report["lines"]}
        self.assertTrue({"reachable", "runtime adapter", "repository access", "credentials", "policy restrictions", "capacity"} <= categories)

    def test_ready_unknown_and_not_ready_machines_are_distinguished(self) -> None:
        self.assertTrue(build_readiness_report(_snapshot(), "remote-one", adapter_installed=True, now=NOW)["ready"])
        stale = build_readiness_report(_snapshot(readiness={}), "remote-one", adapter_installed=True, now=NOW)
        self.assertEqual("not ready: reachable, runtime adapter, repository access", stale["summary"])
        full = build_readiness_report(_snapshot(active=2), "remote-one", adapter_installed=True, now=NOW)
        self.assertIn("capacity", full["summary"])
        disabled = build_readiness_report(_snapshot(enabled=False), "remote-one", adapter_installed=True, now=NOW)
        self.assertIn("enabled", disabled["summary"])
        unknown = build_readiness_report(None, "ghost", adapter_installed=True, now=NOW)
        self.assertEqual("not ready: machine is unknown", unknown["summary"])
        local = build_readiness_report(MachineSnapshot(LOCAL_MACHINE), "local", adapter_installed=False, now=NOW)
        self.assertTrue(local["ready"])


class MachineCliTests(unittest.TestCase):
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

    def test_validate_touches_no_database(self) -> None:
        status, out = self.run_cli("machine", "validate", "--manifest", str(self.manifest_path))
        self.assertEqual(0, status); self.assertEqual("VALID", json.loads(out)["status"])
        self.assertFalse((self.root / ".runtime").exists())
        bad = Path(self.temp.name) / "bad.json"; bad.write_text(json.dumps(manifest_object(os="plan9")))
        status, out = self.run_cli("machine", "validate", "--manifest", str(bad))
        self.assertEqual(1, status); self.assertEqual("MACHINE_REGISTRY_FAILURE", json.loads(out)["error"]["code"])
        self.assertNotIn("Traceback", out)

    def test_import_list_show_and_readiness(self) -> None:
        status, out = self.run_cli("machine", "import", "--manifest", str(self.manifest_path), "--actor", "operator", "--reason", "onboard")
        self.assertEqual(0, status, out)
        status, out = self.run_cli("machine", "list")
        self.assertEqual(["local", "remote-one"], [item["machine_id"] for item in json.loads(out)])
        status, out = self.run_cli("machine", "show", "--machine-id", "remote-one")
        self.assertEqual("MachineManifest", json.loads(out)["manifest"]["payload"]["kind"])
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}):
            status, out = self.run_cli("machine", "readiness", "--machine-id", "remote-one")
        self.assertEqual(0, status)
        self.assertIn("not ready: no remote runtime adapter is installed", out)
        self.assertEqual(out.count("    next: "), len([line for line in out.splitlines() if line.startswith("  ") and not line.startswith("    ")]))
        status, out = self.run_cli("machine", "readiness", "--machine-id", "remote-one", "--json")
        self.assertFalse(json.loads(out)["ready"])
        status, out = self.run_cli("machine", "readiness", "--machine-id", "ghost")
        self.assertIn("machine is unknown", out)
        status, out = self.run_cli("machine", "show", "--machine-id", "ghost")
        self.assertEqual(1, status); self.assertIn("forgecommand machine import", out)

    def test_readers_never_write_and_missing_database_is_plain(self) -> None:
        status, out = self.run_cli("machine", "list")
        self.assertEqual(1, status); self.assertNotIn("Traceback", out)
        self.assertFalse((self.root / ".runtime").exists())


if __name__ == "__main__":
    unittest.main()
