"""Shared fixture for the adapter lifecycle tests.

Builds a temporary controller root with the shipped controller configuration,
a migrated database, one activated Fleet with two Fleet-qualified endpoints
that use arbitrary provider and model names, and an allowlist that pins the
digest of ``tests/mock_assistant_adapters.py``.  No Controller is constructed
and nothing is patched: the lifecycle code under test sees only configuration
and durable state.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from tests import fast_fixtures
from forgecommand import __version__, cli
from forgecommand.adapter_allowlist import load_from_root
from forgecommand.adapter_contracts import ASSISTANT_PROTOCOL
from forgecommand.adapter_lifecycle import AdapterLifecycle
from forgecommand.config import Settings
from forgecommand.contract_ledger import ContractLedger
from forgecommand.database import Database
from forgecommand.environment_contracts import FleetManifest, QualificationRecord, payload_sha256
from tests.agent_tool_seam import accepts_any_record
from forgecommand.fleet_lifecycle import FleetLifecycle, _digest
from tests.test_environment_contracts import DIGEST, fleet_body, qualification_body

REPO = Path(__file__).resolve().parents[1]
MOCK_MODULE = "tests.mock_assistant_adapters"
MOCK_FILE = REPO / "tests" / "mock_assistant_adapters.py"
FLEET_TIME = datetime(2026, 9, 28, tzinfo=UTC)

# (adapter id, capability id, endpoint id, qualification id, provider, model, build, role, kind, attribute, implementation id)
ADAPTERS = {
    "orbit": ("orbit-planner-v1", "capability-one", "endpoint-one", "qualification-one", "acme-cloud", "orbit-7", "orbit-build-1", "planner", "acme-orbit-cli", "ORBIT", "acme-orbit-v1"),
    "quill": ("quill-reviewer-v1", "capability-two", "endpoint-two", "qualification-two", "zeta-labs", "quill-2", "quill-build-1", "reviewer", "zeta-quill-cli", "QUILL", "zeta-quill-v1"),
}


def module_sha256(path: Path = MOCK_FILE) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def allowlist_entry(implementation_id: str, kind: str, attribute: str, *, module: str = MOCK_MODULE, sha: str | None = None) -> dict[str, object]:
    return {"implementation_id": implementation_id, "module": module, "attribute": attribute,
            "module_sha256": module_sha256() if sha is None else sha, "profile_type": "assistant", "adapter_kind": kind,
            "protocol": ASSISTANT_PROTOCOL, "operations": ["complete", "cancel", "telemetry"]}


class AdapterWorld(unittest.TestCase):
    """Base class: a configured root, an activated Fleet, and the pinned mock allowlist."""

    extra_entries: tuple[dict[str, object], ...] = ()
    adapters = ADAPTERS
    limits = {"timeout_seconds": 5, "input_bytes": 4096, "output_bytes": 4096, "stderr_bytes": 4096, "max_concurrency": 1}

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        (self.root / "config").mkdir(parents=True)
        shutil.copy(REPO / "examples" / "config" / "controller.json", self.root / "config" / "controller.json")
        fast_fixtures.fill_agent_paths(self.root / "config")
        # The allowlisted module lives outside the shipped package; make it importable by name.
        saved = list(sys.path)
        sys.path.insert(0, str(REPO))
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), saved))
        self.write_allowlist([allowlist_entry(a[10], a[8], a[9]) for a in self.adapters.values()])
        self.settings = Settings.from_root(self.root)
        self.db = Database(self.settings.database)
        self.db.migrate()
        self.build_fleet()
        self.lifecycle = self.load_lifecycle()

    # ---------------------------------------------------------------- allowlist
    def write_allowlist(self, entries: list[dict[str, object]]) -> None:
        (self.root / "config" / "adapters.json").write_text(json.dumps({"schema_version": "1.0", "implementations": entries}, indent=2), encoding="utf-8")

    def load_lifecycle(self) -> AdapterLifecycle:
        return AdapterLifecycle(self.db, load_from_root(self.root))

    # -------------------------------------------------------------------- Fleet
    def build_fleet(self) -> None:
        contracts = ContractLedger(self.db, audit=self.db.audit, controller_version=__version__, policy_version="test")
        fleet = copy.deepcopy(fleet_body())
        base = fleet["payload"]["endpoints"][0]
        endpoints, suites = [], []
        for index, (_adapter, capability, endpoint, _qid, provider, model, build, role, *_rest) in enumerate(self.adapters.values()):
            item = copy.deepcopy(base)
            item.update(endpoint_id=endpoint, capability_id=capability, provider=provider, model=model, build=build, roles=[role])
            endpoints.append(item)
            suites.append({"capability_id": capability, "role": role, "suite_id": "quick-suite", "suite_version": "1"})
        fleet["payload"]["endpoints"] = endpoints
        fleet["payload"]["activation_policy"]["required_suites"] = suites
        fleet["payload"]["activation_policy"]["confirmation_required"] = False
        fleet["payload_sha256"] = payload_sha256(fleet["payload"])
        manifest = contracts.append_fleet(FleetManifest.from_object(fleet), actor="operator-one", reason="fixture")
        self.manifest = manifest
        self.qualifications = {}
        for key, (_adapter, capability, endpoint, qid, provider, model, build, role, *_rest) in self.adapters.items():
            body = copy.deepcopy(qualification_body(manifest.digest))
            body["object_id"] = qid
            body["payload"].update(qualification_id=qid, capability_id=capability, endpoint_id=endpoint, provider=provider, model=model,
                                   build=build, roles=[role], observed_at="2026-09-27T00:00:00+00:00", expires_at="2999-01-01T00:00:00+00:00")
            body["payload_sha256"] = payload_sha256(body["payload"])
            self.qualifications[key] = contracts.append_qualification(QualificationRecord.from_object(body), actor="operator-one", reason="fixture")
        self.fleet = FleetLifecycle(self.db, contracts, audit=self.db.audit, controller_version=__version__, policy_version="test", clock=lambda: FLEET_TIME, dispatch_grade=accepts_any_record)
        self.activate_fleet("activation-one")

    def activate_fleet(self, event_id: str) -> None:
        plan = self.fleet.plan_activation(fleet_id="fleet-one", confirmation_ids=["fixture-confirmation-" + event_id], now=FLEET_TIME)
        self.fleet.record_confirmation(confirmation_id="fixture-confirmation-" + event_id, confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one",
                                       plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"],
                                       network_posture_digest=_digest(plan["network_posture"]), expires_at="2999-01-01T00:00:00+00:00",
                                       actor="operator-one", reason="fixture")
        self.activation_event_id = event_id
        self.activation = self.fleet.activate(event_id=event_id, plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="fixture", now=FLEET_TIME)

    def deactivate_and_activate_fleet(self, event_id: str) -> None:
        """Deactivate the Fleet and activate it again: a binding made before this no longer carries (POSTM2-ASSIST-BIND R2b)."""
        self.fleet.deactivate(event_id="deactivated-before-" + event_id, fleet_id="fleet-one", actor="operator-one", reason="fixture", now=FLEET_TIME)
        self.activate_fleet(event_id)

    # ----------------------------------------------------------------- profiles
    def profile_object(self, key: str, *, adapter_id: str | None = None, kind: str | None = None, harness: str | None = None) -> dict[str, object]:
        adapter, capability, _endpoint, qid, provider, model, build, role, own_kind, *_ = self.adapters[key]
        epoch = self.db.query("SELECT sequence_id FROM fleet_activation_events WHERE event_id=?", (self.activation_event_id,))[0]["sequence_id"]
        record = self.qualifications[key]
        payload = {
            "adapter_id": adapter_id or adapter, "adapter_kind": kind or own_kind, "adapter_protocol": ASSISTANT_PROTOCOL,
            "executable": "/opt/mock/" + (kind or own_kind), "endpoint_binding": None, "provider": provider, "model": model, "build": build,
            "harness_digest": harness or DIGEST, "configuration_digest": DIGEST, "roles": [role],
            "capabilities": {"structured_output": True, "tools_disabled": True, "read_only": True, "cancellation": True, "offline": False, "usage_reporting": False},
            "limits": dict(self.limits),
            "network_policy": "PROVIDER_REQUIRED", "credential_profile_id": None,
            "qualification_binding": {"fleet_id": "fleet-one", "manifest_digest": self.manifest.digest, "capability_id": capability,
                                      "activation_event_id": self.activation_event_id, "activation_event_digest": self.activation["payload_sha256"],
                                      "activation_epoch": epoch, "qualification_id": qid, "qualification_digest": record.digest,
                                      "expires_at": record.envelope.payload["expires_at"]},
        }
        return {"schema_version": "1.0", "object_id": payload["adapter_id"], "payload": payload, "payload_sha256": payload_sha256(payload)}

    # ------------------------------------------------------------------- driver
    def prove(self, key: str, *, conformance_id: str | None = None) -> dict[str, object]:
        """Register, run registry conformance (plan then exact confirm), and return the run result."""
        adapter = self.adapters[key][0]
        self.lifecycle.register(self.profile_object(key), profile_type="assistant", actor="operator-one", reason="fixture")
        plan = self.lifecycle.conformance_plan(adapter, conformance_id=conformance_id or "conformance-" + key, mode="registry")
        return self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")

    def enable(self, key: str, **kwargs: object) -> dict[str, object]:
        adapter = self.adapters[key][0]
        plan = self.lifecycle.enable_plan(adapter, **{k: v for k, v in kwargs.items() if k == "benchmark_run_id"})
        return self.lifecycle.enable(adapter, confirm=plan["payload_sha256"], actor="operator-one", reason="fixture", **{k: v for k, v in kwargs.items() if k == "benchmark_run_id"})

    def record_benchmark_runs(self, *run_ids: str) -> None:
        """Run the quick benchmark pack once for each id, through the benchmark ledger, against a fixture transport.  Call once in a test.
        Each run gets its own target: the ledger refuses a second run of one target, whose model-free case would be stored byte for byte again."""
        from forgecommand.benchmarks import BenchmarkLedger, BenchmarkTarget
        from forgecommand.endpoints import EndpointCatalog
        from tests.test_platform_benchmark_ledger import BenchmarkLedgerTests, endpoint_manifest
        catalog = EndpointCatalog(self.db)
        catalog.import_manifest(endpoint_manifest(), actor="operator", reason="catalog")
        catalog.probe("endpoint-set", "local", actor="operator", reason="probe", observation_id="catalog-one", fetch=lambda *_: b'{"data":[{"id":"model-a"}]}')
        digest = self.db.query("SELECT payload_sha256 FROM endpoint_catalog_observations WHERE observation_id='catalog-one'")[0]["payload_sha256"]
        holder = type("Holder", (), {"observation_digest": digest})()
        ledger = BenchmarkLedger(self.db)
        base = BenchmarkLedgerTests.make_target(holder).body["payload"]

        def passing(_url, model, case):
            return {"content": case["fixture"]["required_output"], "model_id": model, "response_sha256": hashlib.sha256(case["case_id"].encode()).hexdigest()}
        for run_id in run_ids:
            body = {**base, "target_id": "target-" + run_id}
            ledger.import_target(BenchmarkTarget.from_object({"schema_version": "1.0", "object_id": body["target_id"], "payload": body, "payload_sha256": payload_sha256(body)}),
                                 actor="operator", reason="benchmark")
            plan = ledger.plan(body["target_id"], run_id)
            ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=passing)

    def run_cli(self, *argv: str) -> tuple[int, dict[str, object]]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["--root", str(self.root), *argv])
        return code, json.loads(out.getvalue())
