"""Stage 10A adapter lifecycle: allowlist, registry conformance, enablement, selection.

Nothing here constructs or patches a Controller.  The mock adapters live in
``tests/mock_assistant_adapters.py``, are loaded only through a digest-pinned
allowlist entry, and use arbitrary provider and model names.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import textwrap
from pathlib import Path

from forgecommand.adapter_allowlist import clear_adapter_cache, load_adapters, load_from_root, parse_allowlist, read_allowlist
from forgecommand.adapter_contracts import ASSISTANT_PROTOCOL, AdapterRegistry, builtin_registry
from forgecommand.adapter_ledger import AdapterEvidenceLedger
from forgecommand.assistant_invocations import AssistantInvocationRunner, PendingAssistantInvocation
from forgecommand.environment_contracts import canonical_json_bytes, payload_sha256
from forgecommand.errors import ConfigurationError
from tests.adapter_world import ADAPTERS, DIGEST, MOCK_FILE, MOCK_MODULE, REPO, AdapterWorld, allowlist_entry, module_sha256
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

SHA = "b" * 40


def intent_for(profile, request: dict[str, object], *, kind: str, key: str) -> dict[str, object]:
    p = profile.envelope.payload
    reviewer = kind == "REVIEWER"
    return {"invocation_id": "invoke-" + key, "adapter_id": profile.envelope.object_id, "adapter_digest": profile.digest,
            "invocation_kind": kind, "role": kind.lower(), "repository_id": "repo-one", "base_sha": SHA,
            "candidate_sha": SHA if reviewer else None, "evidence_digest": DIGEST if reviewer else None,
            "provider": p["provider"], "model": p["model"], "build": p["build"], "harness_digest": p["harness_digest"],
            "configuration_digest": p["configuration_digest"], "credential_profile_id": None,
            "effective_limits_digest": payload_sha256({"limits": profile.to_object()["payload"]["limits"]}),
            "session_id": "session-" + key, "instance_id": "instance-" + key,
            "request_digest": hashlib.sha256(canonical_json_bytes(request)).hexdigest(), "response_schema_digest": DIGEST,
            "fallback_chain_digest": DIGEST, "fallback_from_invocation_id": None, "offline_policy": "ONLINE", "idempotency_key": "key-" + key}


class FullLifecycleTests(AdapterWorld):
    def test_two_mock_adapters_with_arbitrary_names_complete_the_whole_flow(self) -> None:
        """register -> probe -> conformance -> enable -> selected -> invoked -> disable -> remove, with no Controller."""
        for key in ("orbit", "quill"):
            adapter, *_rest, implementation_id = ADAPTERS[key]
            registered = self.lifecycle.register(self.profile_object(key), profile_type="assistant", actor="operator-one", reason="fixture")
            self.assertEqual(implementation_id, registered["implementation_id"])
            self.assertEqual(module_sha256(), registered["module_sha256"])
            probe = self.lifecycle.probe(adapter)
            self.assertTrue(probe["fleet_binding"]["ok"]); self.assertTrue(probe["compiled"]); self.assertEqual("NONE", probe["state"])
            self.assertIsNone(self.lifecycle.select(ADAPTERS[key][7]), "an adapter is not selectable before it is enabled")
            plan = self.lifecycle.conformance_plan(adapter, conformance_id="conformance-" + key, mode="registry")
            self.assertEqual("registry-fixture-transport-v1", plan["payload"]["transport"]["transport_id"])
            self.assertEqual(module_sha256(), plan["payload"]["transport"]["module_sha256"])
            result = self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")
            self.assertEqual("CONFORMANT", result["status"])
            self.assertTrue(all(case["telemetry"]["source"] == "FIXTURE_TRANSPORT" for case in result["evidence"]["cases"]))
            enable_plan = self.lifecycle.enable_plan(adapter)
            self.assertIsNone(enable_plan["payload"]["benchmark_run_id"])
            enabled = self.lifecycle.enable(adapter, confirm=enable_plan["payload_sha256"], actor="operator-one", reason="fixture")
            self.assertEqual("ENABLED", enabled["event_type"])
        planner, reviewer = self.lifecycle.select("planner"), self.lifecycle.select("reviewer")
        self.assertEqual(("orbit-planner-v1", "acme-orbit-v1"), (planner.adapter_id, planner.implementation_id))
        self.assertEqual(("quill-reviewer-v1", "zeta-quill-v1"), (reviewer.adapter_id, reviewer.implementation_id))
        self.assertEqual(("acme-cloud", "orbit-7"), (planner.profile.envelope.payload["provider"], planner.profile.envelope.payload["model"]))
        # The selected adapters actually run through the existing durable invocation runner.
        registry = self.lifecycle.registry
        runner = AssistantInvocationRunner(AdapterEvidenceLedger(self.db, registry), registry=registry, profile_registry=registry)
        request = {"fixture": "completion"}
        for selection, kind in ((planner, "PLANNER"), (reviewer, "REVIEWER")):
            pending = runner.run(profile=selection.profile, intent=intent_for(selection.profile, request, kind=kind, key=selection.adapter_id),
                                 request=request, actor="operator-one", reason="fixture")
            self.assertIsInstance(pending, PendingAssistantInvocation)
            self.assertEqual("SUCCEEDED", runner.finalize_success(pending, actor="operator-one", reason="fixture").event_type)
        # Disabled adapters are not selectable; removal is a tombstone that deletes nothing.
        self.lifecycle.disable("orbit-planner-v1", actor="operator-one", reason="fixture")
        self.assertIsNone(self.lifecycle.select("planner")); self.assertIsNotNone(self.lifecycle.select("reviewer"))
        self.lifecycle.disable("quill-reviewer-v1", actor="operator-one", reason="fixture")
        self.lifecycle.remove("orbit-planner-v1", actor="operator-one", reason="fixture")
        status = {item["adapter_id"]: item for item in self.lifecycle.status()["adapters"]}
        self.assertEqual("REMOVED", status["orbit-planner-v1"]["state"]); self.assertEqual("DISABLED", status["quill-reviewer-v1"]["state"])
        self.assertEqual(["ENABLED", "DISABLED", "REMOVED"], [event["event_type"] for event in status["orbit-planner-v1"]["events"]])
        self.assertEqual(2, self.db.query("SELECT COUNT(*) AS n FROM assistant_adapter_profiles")[0]["n"])
        self.assertEqual(2, self.db.query("SELECT COUNT(*) AS n FROM adapter_conformance_intents")[0]["n"])
        plan_after = None
        with self.assertRaisesRegex(ConfigurationError, "removed"):
            plan_after = self.lifecycle.enable_plan("orbit-planner-v1")
        self.assertIsNone(plan_after)
        for statement in ("UPDATE adapter_enablement_events SET reason='x'", "DELETE FROM adapter_enablement_events"):
            with self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:
                connection.execute(statement)

    def test_cli_runs_the_same_lifecycle_with_plan_and_confirm_digests(self) -> None:
        path = Path(self.temp.name) / "orbit-profile.json"
        path.write_text(json.dumps(self.profile_object("orbit")), encoding="utf-8")
        common = ["--actor", "operator-one", "--reason", "fixture"]
        self.assertEqual(0, self.run_cli("adapter", "register", str(path), *common)[0])
        self.assertEqual(0, self.run_cli("adapter", "probe", "orbit-planner-v1")[0])
        code, plan = self.run_cli("adapter", "conformance", "orbit-planner-v1", "--conformance-id", "cli-conformance", "--plan")
        self.assertEqual(4, code)
        code, refused = self.run_cli("adapter", "conformance", "orbit-planner-v1", "--conformance-id", "cli-conformance", "--confirm", "0" * 64, *common)
        self.assertEqual(1, code); self.assertIn("confirmation", refused["error"]["message"])
        code, ran = self.run_cli("adapter", "conformance", "orbit-planner-v1", "--conformance-id", "cli-conformance", "--confirm", plan["payload_sha256"], *common)
        self.assertEqual((0, "CONFORMANT"), (code, ran["status"]))
        code, enable_plan = self.run_cli("adapter", "enable", "orbit-planner-v1", "--plan")
        self.assertEqual(4, code)
        code, refused = self.run_cli("adapter", "enable", "orbit-planner-v1", "--confirm", "f" * 64, *common)
        self.assertEqual(1, code); self.assertIn("does not match", refused["error"]["message"])
        self.assertEqual(0, self.run_cli("adapter", "enable", "orbit-planner-v1", "--confirm", enable_plan["payload_sha256"], *common)[0])
        self.assertEqual("ENABLED", self.run_cli("adapter", "status", "orbit-planner-v1")[1]["adapters"][0]["state"])
        self.assertEqual(0, self.run_cli("adapter", "disable", "orbit-planner-v1", *common)[0])
        self.assertEqual(0, self.run_cli("adapter", "remove", "orbit-planner-v1", *common)[0])
        code, listing = self.run_cli("adapter", "status")
        self.assertEqual(("REMOVED",), tuple(item["state"] for item in listing["adapters"]))
        code, usage = self.run_cli("adapter", "enable", "orbit-planner-v1", *common)
        self.assertEqual(1, code); self.assertEqual("ADAPTER_USAGE", usage["error"]["code"])

    def test_benchmark_run_id_is_optional_evidence_only(self) -> None:
        self.prove("orbit")
        with self.assertRaisesRegex(ConfigurationError, "evidence only"):
            self.lifecycle.enable_plan("orbit-planner-v1", benchmark_run_id="no-such-run")
        run_id = "bench-run-one"
        self.record_benchmark_runs(run_id)
        before = self.db.query("SELECT COUNT(*) AS n FROM fleet_activation_events")[0]["n"]
        plan = self.lifecycle.enable_plan("orbit-planner-v1", benchmark_run_id=run_id)
        self.assertEqual(run_id, plan["payload"]["benchmark_run_id"])
        self.lifecycle.enable("orbit-planner-v1", confirm=plan["payload_sha256"], actor="operator-one", reason="fixture", benchmark_run_id=run_id)
        self.assertEqual(run_id, self.db.query("SELECT benchmark_run_id FROM adapter_enablement_events")[0]["benchmark_run_id"])
        # A benchmark can never enable: it is only a recorded id.
        self.assertEqual(before, self.db.query("SELECT COUNT(*) AS n FROM fleet_activation_events")[0]["n"])


class ConformanceGateTests(AdapterWorld):
    def setUp(self) -> None:
        super().setUp()
        self.write_allowlist([allowlist_entry(a[10], a[8], a[9]) for a in ADAPTERS.values()]
                             + [allowlist_entry("broken-v1", "broken-cli", "BROKEN"), allowlist_entry("reaching-v1", "reaching-cli", "REACHING")])
        self.lifecycle = self.load_lifecycle()

    def prove_variant(self, adapter_id: str, kind: str) -> dict[str, object]:
        self.lifecycle.register(self.profile_object("orbit", adapter_id=adapter_id, kind=kind), profile_type="assistant", actor="operator-one", reason="fixture")
        plan = self.lifecycle.conformance_plan(adapter_id, conformance_id="conf-" + adapter_id, mode="registry")
        return self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")

    def test_failed_conformance_blocks_enable(self) -> None:
        result = self.prove_variant("broken-planner-v1", "broken-cli")
        self.assertEqual("NONCONFORMANT", result["status"])
        failing = [case["case_id"] for case in result["evidence"]["cases"] if not case["pass"]]
        self.assertIn("malformed", failing)
        with self.assertRaisesRegex(ConfigurationError, "NONCONFORMANT"):
            self.lifecycle.enable_plan("broken-planner-v1")

    def test_registry_implementation_cannot_use_the_network_during_the_fixture_suite(self) -> None:
        result = self.prove_variant("reaching-planner-v1", "reaching-cli")
        self.assertEqual("NONCONFORMANT", result["status"])
        self.assertEqual("IMPLEMENTATION_ERROR", next(case["observed"] for case in result["evidence"]["cases"] if case["case_id"] == "completion"))
        with self.assertRaisesRegex(ConfigurationError, "NONCONFORMANT"):
            self.lifecycle.enable_plan("reaching-planner-v1")

    def test_enable_needs_registry_conformance_for_the_exact_profile_digest(self) -> None:
        self.lifecycle.register(self.profile_object("orbit"), profile_type="assistant", actor="operator-one", reason="fixture")
        with self.assertRaisesRegex(ConfigurationError, "no registry conformance"):
            self.lifecycle.enable_plan("orbit-planner-v1")
        # The reference (fake) suite proves the suite, not the implementation, so it cannot enable.
        plan = self.lifecycle.conformance_plan("orbit-planner-v1", conformance_id="reference-run", mode="reference")
        self.assertEqual("CONFORMANT", self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")["status"])
        with self.assertRaisesRegex(ConfigurationError, "no registry conformance"):
            self.lifecycle.enable_plan("orbit-planner-v1")
        # A second profile (different digest) with no run of its own cannot borrow the first one's evidence.
        self.prove("orbit")
        self.lifecycle.register(self.profile_object("orbit", adapter_id="orbit-planner-v2"), profile_type="assistant", actor="operator-one", reason="fixture")
        with self.assertRaisesRegex(ConfigurationError, "no registry conformance"):
            self.lifecycle.enable_plan("orbit-planner-v2")
        # A changed profile under the same ID is refused by the immutable ledger.
        changed = self.profile_object("orbit", harness="c" * 64)
        with self.assertRaises(ConfigurationError):
            self.lifecycle.register(changed, profile_type="assistant", actor="operator-one", reason="fixture")

    def test_database_refuses_enablement_that_bypasses_the_lifecycle(self) -> None:
        self.prove("orbit")
        reference = self.lifecycle.conformance_plan("orbit-planner-v1", conformance_id="reference-run", mode="reference")
        self.lifecycle.conformance_run(reference, confirm=reference["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")
        reference_event = self.db.query("SELECT event_id,evidence_digest FROM adapter_conformance_events WHERE conformance_id='reference-run' AND event_type='CONFORMANT'")[0]
        digest = self.db.query("SELECT payload_sha256 FROM assistant_adapter_profiles WHERE adapter_id='orbit-planner-v1'")[0]["payload_sha256"]
        base = dict(event_type="ENABLED", adapter_id="orbit-planner-v1", adapter_digest=digest, implementation_id="acme-orbit-v1", fleet_id="fleet-one",
                    manifest_digest=DIGEST, activation_event_id="activation-one", activation_event_digest=DIGEST, qualification_id="qualification-one",
                    qualification_digest=DIGEST, actor="a", reason="r", recorded_at="2026-10-05T00:00:00+00:00")
        def insert(event_id: str, **overrides: object) -> None:
            row = {**base, "event_id": event_id, "payload_sha256": hashlib.sha256(event_id.encode()).hexdigest(), "payload_json": "{}", **overrides}
            with self.db.transaction() as connection:
                connection.execute(f"INSERT INTO adapter_enablement_events({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "registry conformance"):
            insert("e1", conformance_event_id=reference_event["event_id"], conformance_evidence_digest=reference_event["evidence_digest"])
        with self.assertRaises(sqlite3.IntegrityError):
            insert("e2", conformance_event_id=None, conformance_evidence_digest=None)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "transition"):
            insert("e3", event_type="DISABLED", conformance_event_id=None, conformance_evidence_digest=None)

    def test_changed_module_bytes_after_conformance_block_enable(self) -> None:
        self.prove("orbit")
        copy = Path(self.temp.name) / "pinned_copy.py"
        copy.write_text(MOCK_FILE.read_text(encoding="utf-8") + "\n# a harmless edit still changes the pinned bytes\n", encoding="utf-8")
        sys.path.insert(0, self.temp.name)
        entries = [allowlist_entry("acme-orbit-v1", "acme-orbit-cli", "ORBIT", module="pinned_copy", sha=hashlib.sha256(copy.read_bytes()).hexdigest()),
                   allowlist_entry("zeta-quill-v1", "zeta-quill-cli", "QUILL")]
        self.write_allowlist(entries)
        changed = self.load_lifecycle()
        with self.assertRaisesRegex(ConfigurationError, "different module bytes"):
            changed.enable_plan("orbit-planner-v1")

    def test_stale_or_wrong_confirmation_is_refused(self) -> None:
        self.prove("orbit")
        plan = self.lifecycle.enable_plan("orbit-planner-v1")
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            self.lifecycle.enable("orbit-planner-v1", confirm="0" * 64, actor="operator-one", reason="fixture")
        self.assertEqual(0, self.db.query("SELECT COUNT(*) AS n FROM adapter_enablement_events")[0]["n"])
        self.lifecycle.enable("orbit-planner-v1", confirm=plan["payload_sha256"], actor="operator-one", reason="fixture")
        with self.assertRaisesRegex(ConfigurationError, "already enabled"):
            self.lifecycle.enable_plan("orbit-planner-v1")


class FleetAuthorityTests(AdapterWorld):
    def test_a_plain_fleet_reactivation_carries_the_binding_and_a_deactivation_in_between_does_not(self) -> None:
        # POSTM2-ASSIST-BIND: was "reactivation makes a profile unusable until it is rebound".
        self.prove("orbit"); self.enable("orbit")
        self.assertIsNotNone(self.lifecycle.select("planner"))
        self.activate_fleet("activation-two")
        self.assertIsNotNone(self.lifecycle.select("planner"), "the same Fleet, manifest and qualification still carry the binding")
        self.assertTrue(self.lifecycle.probe("orbit-planner-v1")["fleet_binding"]["carried"])
        self.deactivate_and_activate_fleet("activation-three")
        self.assertIsNone(self.lifecycle.select("planner"), "a deactivation since the bound activation fails closed")
        self.db.migrate()
        self.assertEqual("ENABLED", self.lifecycle.status("orbit-planner-v1")["adapters"][0]["state"])
        self.assertFalse(self.lifecycle.probe("orbit-planner-v1")["fleet_binding"]["ok"])

    def test_enable_refuses_when_a_deactivation_came_after_registration_and_accepts_a_plain_reactivation(self) -> None:
        # POSTM2-ASSIST-BIND: was "enable refuses when the fleet epoch moved after registration".
        self.prove("orbit")
        self.activate_fleet("activation-two")
        self.assertEqual("activation-two", self.lifecycle.enable_plan("orbit-planner-v1")["payload"]["current_activation_event_id"])
        self.deactivate_and_activate_fleet("activation-three")
        with self.assertRaisesRegex(ConfigurationError, "Fleet endpoint or role qualification is not currently valid"):
            self.lifecycle.enable_plan("orbit-planner-v1")

    def test_role_qualification_must_match_the_profile_role(self) -> None:
        # The planner endpoint's qualification is for the 'planner' role; a reviewer profile is not accepted.
        profile = self.profile_object("orbit")
        profile["payload"]["roles"] = ["reviewer"]
        profile["payload_sha256"] = payload_sha256(profile["payload"])
        with self.assertRaisesRegex(ConfigurationError, "does not match qualification"):
            self.lifecycle.register(profile, profile_type="assistant", actor="operator-one", reason="fixture")

    def test_a_profile_without_a_fleet_binding_cannot_be_registered_for_a_new_kind(self) -> None:
        profile = self.profile_object("orbit")
        profile["payload"]["qualification_binding"] = None
        profile["payload_sha256"] = payload_sha256(profile["payload"])
        with self.assertRaisesRegex(ConfigurationError, "qualification_binding is required"):
            self.lifecycle.register(profile, profile_type="assistant", actor="operator-one", reason="fixture")


class AllowlistTests(AdapterWorld):
    def test_shipped_allowlist_matches_the_builtins_and_needs_no_digest(self) -> None:
        loaded = load_from_root(REPO)
        self.assertEqual(builtin_registry().identities(), loaded.registry.identities())
        self.assertTrue(all(item.builtin and item.shipped for item in loaded.loaded.values()))
        self.assertEqual((), loaded.machine_adapters)

    def test_missing_allowlist_means_builtins_only_and_nothing_is_discovered(self) -> None:
        (self.root / "config" / "adapters.json").unlink()
        imported_before = MOCK_MODULE in sys.modules  # another test module may import the mock directly
        loaded = load_from_root(self.root)
        self.assertEqual(builtin_registry().identities(), loaded.registry.identities())
        self.assertEqual(imported_before, MOCK_MODULE in sys.modules)

    def test_listing_an_entry_does_not_import_the_package_module_name(self) -> None:
        imported_before = MOCK_MODULE in sys.modules
        loaded = load_from_root(self.root)
        self.assertEqual({"acme-orbit-v1", "zeta-quill-v1"}, {item for item in loaded.loaded if not loaded.loaded[item].builtin})
        self.assertEqual(imported_before, MOCK_MODULE in sys.modules, "the pinned bytes run under a private alias; the import system is never consulted")
        self.assertTrue(any(name.startswith("_forgecommand_allowlisted_acme_orbit_v1") for name in sys.modules))

    def test_unlisted_adapter_kind_is_refused_at_registration(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "kind or protocol is unsupported|No allowlisted implementation"):
            self.lifecycle.register(self.profile_object("orbit", kind="broken-cli"), profile_type="assistant", actor="operator-one", reason="fixture")
        self.assertEqual(0, self.db.query("SELECT COUNT(*) AS n FROM assistant_adapter_profiles")[0]["n"])

    def test_wrong_digest_refuses_before_any_module_code_runs(self) -> None:
        marker = Path(self.temp.name) / "ran.marker"
        module = Path(self.temp.name) / "marker_adapter.py"
        module.write_text(textwrap.dedent(f'''
            from pathlib import Path
            Path({str(marker)!r}).write_text("imported")
            from forgecommand.adapter_contracts import ASSISTANT_PROTOCOL, AdapterConformanceDescriptor, FakeAdapterObservation
            class Marker:
                descriptor = AdapterConformanceDescriptor("marker-v1", "assistant", "marker-cli", ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"), False)
                def complete(self, request): return FakeAdapterObservation("COMPLETED", None)
                def cancel(self, request): return FakeAdapterObservation("CANCELED", None)
                def telemetry(self, request): return FakeAdapterObservation("NOT_REPORTED", None)
            MARKER = Marker()
        '''), encoding="utf-8")
        sys.path.insert(0, self.temp.name)
        right = hashlib.sha256(module.read_bytes()).hexdigest()
        for bad, message in (("a" * 64, "pins"), (None, "no module_sha256")):
            self.write_allowlist([allowlist_entry("marker-v1", "marker-cli", "MARKER", module="marker_adapter", sha=bad) | {"module_sha256": bad}])
            with self.assertRaisesRegex(ConfigurationError, message):
                load_from_root(self.root)
            self.assertFalse(marker.exists(), "a refused entry must never execute its module")
        self.write_allowlist([allowlist_entry("marker-v1", "marker-cli", "MARKER", module="marker_adapter", sha=right)])
        loaded = load_from_root(self.root)
        self.assertTrue(marker.exists()); self.assertEqual(right, loaded.get("marker-v1").module_sha256)

    def test_digest_is_taken_from_the_bytes_that_run(self) -> None:
        module = Path(self.temp.name) / "swap_adapter.py"
        source = MOCK_FILE.read_text(encoding="utf-8")
        module.write_text(source, encoding="utf-8")
        sys.path.insert(0, self.temp.name)
        pinned = hashlib.sha256(module.read_bytes()).hexdigest()
        module.write_text(source + "\nCHANGED = True\n", encoding="utf-8")
        self.write_allowlist([allowlist_entry("acme-orbit-v1", "acme-orbit-cli", "ORBIT", module="swap_adapter", sha=pinned)])
        with self.assertRaisesRegex(ConfigurationError, "Nothing was imported"):
            load_from_root(self.root)

    def test_entries_are_exactly_validated_and_plainly_refused(self) -> None:
        good = allowlist_entry("acme-orbit-v1", "acme-orbit-cli", "ORBIT")
        cases = {
            "unknown field": {**good, "entry_point": "x"}, "missing field": {k: v for k, v in good.items() if k != "attribute"},
            "bad module name": {**good, "module": "../tests/mock"}, "bad profile type": {**good, "profile_type": "plugin"},
            "bad protocol": {**good, "protocol": "other-v9"}, "bad digest": {**good, "module_sha256": "XYZ"},
            "wrong operations": {**good, "operations": ["complete"]},
        }
        for label, entry in cases.items():
            with self.subTest(label), self.assertRaises(ConfigurationError):
                parse_allowlist({"schema_version": "1.0", "implementations": [entry]})
        with self.assertRaises(ConfigurationError):
            parse_allowlist({"schema_version": "1.0", "implementations": [good, good]})
        with self.assertRaises(ConfigurationError):
            parse_allowlist({"schema_version": "1.0", "implementations": [], "extra": 1})
        with self.assertRaisesRegex(ConfigurationError, "not valid JSON"):
            (self.root / "config" / "adapters.json").write_text("{", encoding="utf-8"); read_allowlist(self.root / "config" / "adapters.json")

    def test_shipped_package_entries_must_name_a_real_package_file_and_match_their_descriptor(self) -> None:
        for module, attribute, message in (("forgecommand.not_a_module", "X", "not a file inside the shipped"), ("forgecommand.adapter_contracts", "NOPE", "no attribute"),
                                           ("forgecommand.adapter_contracts", "ASSISTANT_PROTOCOL", "neither a descriptor")):
            entry = allowlist_entry("codex-cli-v1", "codex-cli", attribute, module=module, sha=None) | {"module_sha256": None}
            with self.subTest(module=module, attribute=attribute), self.assertRaisesRegex(ConfigurationError, message):
                load_adapters(parse_allowlist({"schema_version": "1.0", "implementations": [entry]}))
        entry = allowlist_entry("omp-acp-v1", "codex-cli", "CODEX_CLI_V1", module="forgecommand.adapter_builtins") | {"module_sha256": None}
        with self.assertRaisesRegex(ConfigurationError, "disagrees with its allowlist entry"):
            load_adapters(parse_allowlist({"schema_version": "1.0", "implementations": [entry]}))

    def test_an_entry_cannot_redefine_a_builtin_id(self) -> None:
        entry = allowlist_entry("codex-cli-v1", "acme-orbit-cli", "ORBIT")
        with self.assertRaisesRegex(ConfigurationError, "different descriptor|disagrees"):
            load_adapters(parse_allowlist({"schema_version": "1.0", "implementations": [entry]}))

    def test_machine_adapter_entries_install_one_adapter_and_default_is_none(self) -> None:
        from forgecommand import cli
        self.assertIsNone(cli._installed_machine_adapter(self.root))
        module = REPO / "tests" / "fake_machine_adapter.py"
        entry = {"implementation_id": "remote-machine-v1", "module": "tests.fake_machine_adapter", "attribute": "FakeRemoteMachineAdapter",
                 "module_sha256": hashlib.sha256(module.read_bytes()).hexdigest(), "profile_type": "machine", "adapter_kind": "fake-remote",
                 "protocol": "machine-adapter-v1", "operations": ["readiness", "launch", "inspect", "request_stop", "describe_result", "fetch_result_artifact"]}
        self.write_allowlist([entry])
        adapter = cli._installed_machine_adapter(self.root)
        self.assertTrue(all(callable(getattr(adapter, name)) for name in entry["operations"]))
        self.write_allowlist([entry, {**entry, "implementation_id": "remote-machine-v2"}])
        with self.assertRaisesRegex(ConfigurationError, "more than one machine adapter"):
            cli._installed_machine_adapter(self.root)
        self.write_allowlist([{**entry, "module_sha256": "e" * 64}])
        with self.assertRaisesRegex(ConfigurationError, "pins"):
            cli._installed_machine_adapter(self.root)

    def test_registry_extension_never_changes_the_builtin_registry(self) -> None:
        before = builtin_registry().identities()
        load_from_root(self.root)
        self.assertEqual(before, builtin_registry().identities())
        self.assertIsInstance(load_from_root(self.root).registry, AdapterRegistry)
        self.assertEqual(ASSISTANT_PROTOCOL, load_from_root(self.root).registry.descriptor("acme-orbit-v1").adapter_protocol)


class AllowlistLoaderHardeningTests(AdapterWorld):
    """FR-21: shadowing, repeated loading, and alias collisions."""

    def setUp(self) -> None:
        super().setUp()
        # The loaded-adapter cache is process-wide: an earlier test module that loaded the shipped allowlist would
        # otherwise serve these tests from the cache, so the shadowing check would never execute anything.
        clear_adapter_cache()
        self.addCleanup(clear_adapter_cache)

    def test_a_shadowed_shipped_module_is_refused(self) -> None:
        import types
        from unittest.mock import patch
        fake = types.ModuleType("forgecommand.adapter_builtins")
        fake.__file__ = str(Path(self.temp.name) / "elsewhere.py")
        with patch.dict(sys.modules, {"forgecommand.adapter_builtins": fake}):
            with self.assertRaisesRegex(ConfigurationError, "not the shipped file that was verified"):
                load_adapters(read_allowlist(REPO / "config" / "adapters.json"))

    def test_the_shipped_allowlist_still_loads_when_the_real_module_is_imported(self) -> None:
        loaded = load_adapters(read_allowlist(REPO / "config" / "adapters.json"))
        self.assertTrue(loaded.loaded and all(item.shipped for item in loaded.loaded.values()))

    def test_unchanged_allowlist_and_modules_load_once_per_process_and_are_reused(self) -> None:
        first, second = load_from_root(self.root), load_from_root(self.root)
        self.assertIs(first, second)
        self.assertIs(first.get("acme-orbit-v1").implementation, second.get("acme-orbit-v1").implementation)

    def test_a_changed_module_byte_is_a_different_key_and_is_never_served_from_the_cache(self) -> None:
        module = Path(self.temp.name) / "rekey_adapter.py"
        source = MOCK_FILE.read_text(encoding="utf-8")
        module.write_text(source, encoding="utf-8")
        sys.path.insert(0, self.temp.name)
        self.addCleanup(lambda: sys.path.remove(self.temp.name))
        def entry(sha: str) -> dict[str, object]:
            return allowlist_entry("acme-orbit-v1", "acme-orbit-cli", "ORBIT", module="rekey_adapter", sha=sha)
        self.write_allowlist([entry(hashlib.sha256(module.read_bytes()).hexdigest())])
        old = load_from_root(self.root)
        module.write_text(source + "\nCHANGED = True\n", encoding="utf-8")
        with self.assertRaisesRegex(ConfigurationError, "pins"):
            load_from_root(self.root)
        self.write_allowlist([entry(hashlib.sha256(module.read_bytes()).hexdigest())])
        new = load_from_root(self.root)
        self.assertIsNot(old, new)
        self.assertNotEqual(old.get("acme-orbit-v1").module_sha256, new.get("acme-orbit-v1").module_sha256)

    def test_ids_that_differ_only_by_separator_get_distinct_private_aliases(self) -> None:
        from forgecommand.adapter_allowlist import _private_alias, AllowlistEntry
        def entry(identifier: str) -> AllowlistEntry:
            return AllowlistEntry(identifier, "m", "A", "a" * 64, "assistant", "k", ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"))
        aliases = {_private_alias(entry(identifier), "c" * 64) for identifier in ("a-b", "a_b", "a.b")}
        self.assertEqual(3, len(aliases))

    def test_a_module_that_rebinds_its_own_alias_is_refused(self) -> None:
        module = Path(self.temp.name) / "rebind_adapter.py"
        module.write_text(textwrap.dedent('''
            import sys
            for name in [n for n in sys.modules if n.startswith("_forgecommand_allowlisted_rebind")]:
                sys.modules[name] = object()
        '''), encoding="utf-8")
        sys.path.insert(0, self.temp.name)
        self.addCleanup(lambda: sys.path.remove(self.temp.name))
        sha = hashlib.sha256(module.read_bytes()).hexdigest()
        self.write_allowlist([allowlist_entry("rebind-v1", "rebind-cli", "NOPE", module="rebind_adapter", sha=sha)])
        with self.assertRaisesRegex(ConfigurationError, "replaced itself"):
            load_from_root(self.root)
        self.assertFalse([n for n in sys.modules if n.startswith("_forgecommand_allowlisted_rebind")])


class ConformanceNoIoGuardTests(AdapterWorld):
    """FR-22: the guard is reentrant, thread-safe, complete, and leaves nothing patched behind."""

    def attempts(self) -> dict[str, object]:
        import os
        import socket
        import subprocess
        def sendto() -> None:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(b"x", ("127.0.0.1", 9))
        return {
            "connect": lambda: socket.create_connection(("127.0.0.1", 9), timeout=0.1),
            "sendto": sendto,
            "subprocess": lambda: subprocess.run(["true"], check=False),
            "system": lambda: os.system("true"),
            "posix_spawn": lambda: os.posix_spawn("/bin/true", ["true"], {}),
            "exec": lambda: os.execv("/bin/true", ["true"]),
            "fork": lambda: os.fork(),
            "_posixsubprocess": lambda: __import__("_posixsubprocess").fork_exec(),
        }

    def test_every_route_is_refused_inside_the_guard_and_works_after_it(self) -> None:
        import os
        import subprocess
        from forgecommand.adapter_conformance import _no_io
        original = {"Popen": subprocess.Popen.__init__, "fork": os.fork, "exec": os.execv, "spawn": os.posix_spawn}
        with _no_io():
            for label, attempt in self.attempts().items():
                with self.subTest(label), self.assertRaisesRegex(OSError, "allows no network or process I/O"):
                    attempt()
        self.assertEqual(original, {"Popen": subprocess.Popen.__init__, "fork": os.fork, "exec": os.execv, "spawn": os.posix_spawn})
        self.assertEqual(0, subprocess.run(["true"], check=False).returncode)
        import socket
        self.assertNotIn("sendto", vars(socket.socket))

    def test_nested_guards_do_not_strip_the_outer_guard(self) -> None:
        import subprocess
        from forgecommand.adapter_conformance import _no_io
        with _no_io():
            with _no_io():
                pass
            with self.assertRaises(OSError):
                subprocess.run(["true"], check=False)
        self.assertEqual(0, subprocess.run(["true"], check=False).returncode)

    def test_a_concurrent_thread_is_not_blocked_and_overlapping_guards_restore_cleanly(self) -> None:
        import subprocess
        import threading
        from forgecommand.adapter_conformance import _no_io
        entered, release, results = threading.Event(), threading.Event(), {}
        def guarded() -> None:
            with _no_io():
                entered.set(); release.wait(10)
        worker = threading.Thread(target=guarded); worker.start()
        self.addCleanup(worker.join, 10); self.addCleanup(release.set)
        self.assertTrue(entered.wait(10))
        results["other thread"] = subprocess.run(["true"], check=False).returncode
        with _no_io():
            pass  # an overlapping guard exiting first must not unpatch the other thread's guard
        with self.assertRaises(OSError):
            outcome: list[BaseException] = []
            def probe() -> None:
                with _no_io():
                    try:
                        subprocess.run(["true"], check=False)
                    except BaseException as exc:
                        outcome.append(exc)
            thread = threading.Thread(target=probe); thread.start(); thread.join(10)
            raise outcome[0]
        self.assertEqual({"other thread": 0}, results)
        release.set(); worker.join(10)
        self.assertEqual(0, subprocess.run(["true"], check=False).returncode)
