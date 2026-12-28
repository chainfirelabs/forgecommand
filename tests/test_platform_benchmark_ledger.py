import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.benchmarks import BenchmarkLedger, BenchmarkTarget, pack
from forgecommand.database import Database
from forgecommand.endpoints import EndpointCatalog
from forgecommand.environment_contracts import EndpointManifest, payload_sha256
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def endpoint_manifest():
    payload = {"kind": "EndpointManifest", "manifest_id": "endpoint-set", "endpoints": [{"endpoint_id": "local", "target": "http://127.0.0.1:11434/v1", "adapter": "openai-compatible-v1"}]}
    return EndpointManifest.from_object({"schema_version": "1.0", "object_id": "endpoint-set", "payload": payload, "payload_sha256": payload_sha256(payload)})


class BenchmarkLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(Path(self.temp.name) / "controller.sqlite3")
        self.database.migrate()
        catalog = EndpointCatalog(self.database)
        manifest = endpoint_manifest()
        catalog.import_manifest(manifest, actor="operator", reason="catalog")
        self.observation = catalog.probe("endpoint-set", "local", actor="operator", reason="probe", observation_id="catalog-one", fetch=lambda *_: b'{"data":[{"id":"model-a"}]}')
        self.observation_digest = self.database.query("SELECT payload_sha256 FROM endpoint_catalog_observations WHERE observation_id='catalog-one'")[0]["payload_sha256"]
        self.target = self.make_target()
        self.ledger = BenchmarkLedger(self.database)
        self.ledger.import_target(self.target, actor="operator", reason="benchmark")

    def tearDown(self):
        self.temp.cleanup()

    def make_target(self):
        target_sha = hashlib.sha256(b"http://127.0.0.1:11434/v1").hexdigest()
        zero = "0" * 64
        payload = {"kind": "BenchmarkTarget", "target_id": "target-one", "manifest_id": "endpoint-set", "manifest_digest": endpoint_manifest().digest, "endpoint_id": "local", "target_sha256": target_sha, "catalog_observation_id": "catalog-one", "catalog_observation_digest": self.observation_digest, "model_id": "model-a", "runtime_family": "openai-compatible", "build_digest": None, "artifact_digest": zero, "harness_digest": zero, "config_digest": None, "hardware_digest": None, "resource_digest": None, "provenance": {"build": "UNKNOWN", "artifact": "ATTESTED", "harness": "OBSERVED", "config": "UNKNOWN", "hardware": "UNKNOWN", "resource": "UNKNOWN"}, "context_tokens": 4096, "max_output_tokens": 512, "parallelism": 1, "runtime_instance_ids": ["one"], "isolation": "process-isolated-v1"}
        return BenchmarkTarget.from_object({"schema_version": "1.0", "object_id": "target-one", "payload": payload, "payload_sha256": payload_sha256(payload)})

    def passing_transport(self, _url, _model, case):
        raw = json.dumps({"case": case["case_id"]}, sort_keys=True).encode()
        return {"content": case["fixture"]["required_output"], "model_id": _model, "response_sha256": hashlib.sha256(raw).hexdigest()}

    def test_pack_and_run_are_immutable_advisory_and_restart_missing_cases(self):
        packaged = pack()
        self.assertEqual(packaged["pack_id"], "platform-quick-v1")
        self.assertEqual(len(packaged["cases"]), 12)
        plan = self.ledger.plan("target-one", "run-one")
        calls = 0
        def interrupted(*args):
            nonlocal calls
            calls += 1
            if calls == 2: raise KeyboardInterrupt()
            return self.passing_transport(*args)
        with self.assertRaises(KeyboardInterrupt):
            self.ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=interrupted)
        self.assertEqual(self.ledger.status("run-one")["status"], "INTERRUPTED")
        result = self.ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=self.passing_transport)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertFalse(result["dispatch_eligible"])
        self.assertEqual(len(self.ledger.recommendations("run-one")), 6)
        review = next(item for item in self.ledger.recommendations("run-one") if item["role"] == "review")
        self.assertEqual(review["recommendation"], "UNKNOWN")
        self.assertEqual(review["capacity"], 1)
        recommendations = self.ledger.recommendations("run-one")
        self.assertTrue(self.ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=self.passing_transport)["idempotent"])
        self.assertEqual(self.ledger.recommendations("run-one"), recommendations)

    def test_physical_foreign_keys_bind_full_observation_and_target_digest(self):
        target = self.target.body["payload"]
        with self.assertRaises(Exception):
            with self.database.transaction() as connection:
                connection.execute("INSERT INTO benchmark_targets(target_id,manifest_id,manifest_digest,endpoint_id,target_sha256,catalog_observation_id,catalog_observation_digest,model_id,payload_sha256,payload_json,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", ("forged", target["manifest_id"], target["manifest_digest"], target["endpoint_id"], target["target_sha256"], "not-the-observation", target["catalog_observation_digest"], target["model_id"], "f" * 64, "{}", "2026-09-27T00:00:00+00:00", "operator", "forged"))
        with self.assertRaises(Exception):
            with self.database.transaction() as connection:
                connection.execute("INSERT INTO benchmark_runs(run_id,target_id,target_digest,plan_digest,pack_id,status,payload_sha256,payload_json,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?)", ("bad-run", "target-one", "f" * 64, "f" * 64, "platform-quick-v1", "PLANNED", "e" * 64, "{}", "2026-09-27T00:00:00+00:00", "operator", "forged"))

    def test_only_endpoint_and_benchmark_tables_change_and_reader_is_no_write(self):
        with self.database.connect() as connection:
            names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            before = {name: json.dumps([dict(row) for row in connection.execute(f"SELECT * FROM {name}")], sort_keys=True) for name in names}
        plan = self.ledger.plan("target-one", "run-two")
        with patch("forgecommand.controller.Controller.from_root", side_effect=AssertionError("controller")), patch("forgecommand.service.serve", side_effect=AssertionError("service")):
            self.ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=self.passing_transport)
        with self.database.connect() as connection:
            after = {name: json.dumps([dict(row) for row in connection.execute(f"SELECT * FROM {name}")], sort_keys=True) for name in names}
        changed = {name for name in names if before[name] != after[name]}
        self.assertEqual(changed, {"benchmark_runs", "benchmark_case_observations", "benchmark_outcomes", "role_recommendations"})
        files = [self.database.path, self.database.path.with_name(self.database.path.name + "-wal")]
        before_files = {path: path.read_bytes() if path.exists() else None for path in files}
        reader = BenchmarkLedger.read_only(self.database.path)
        reader.status("run-two"); reader.recommendations("run-two")
        self.assertEqual(before_files, {path: path.read_bytes() if path.exists() else None for path in files})

    def test_supervised_post_requires_exact_response_model(self):
        from forgecommand.benchmarks import _post_completion, _PostFailure
        class Response:
            def __enter__(self): return self
            def __exit__(self, *_): return False
            def read(self, _): return b'{"model":"other","choices":[{"message":{"content":"PASS:x"}}]}'
        class Opener:
            def open(self, *_args, **_kwargs): return Response()
        with patch("forgecommand.benchmarks.urllib.request.build_opener", return_value=Opener()):
            with self.assertRaises(_PostFailure): _post_completion("http://127.0.0.1:1/v1/chat/completions", "model-a", {"case_id": "x", "fixture": {"prompt": "x", "required_output": "PASS:x"}}, 1, 1000)

    def test_role_specific_negative_evidence_does_not_recommend_that_role(self):
        plan = self.ledger.plan("target-one", "run-negative")
        def review_failure(url, model, case):
            item = self.passing_transport(url, model, case)
            if case["case_id"] == "seeded-defect-review": item["content"] = "SAFE"
            return item
        self.ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=review_failure)
        states = {item["role"]: item["recommendation"] for item in self.ledger.recommendations("run-negative")}
        self.assertEqual(states["review"], "UNKNOWN")
        self.assertEqual(states["documentation"], "UNKNOWN")

    def test_second_run_on_same_target_stores_its_own_observations_and_recommendations(self):
        for run_id in ("run-first", "run-second"):
            plan = self.ledger.plan("target-one", run_id)
            result = self.ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=self.passing_transport)
            self.assertEqual(result["status"], "COMPLETED")
        for run_id in ("run-first", "run-second"):
            rows = self.database.query("SELECT observation_id,payload_json FROM benchmark_case_observations WHERE run_id=?", (run_id,))
            self.assertEqual(len(rows), len(pack()["cases"]))
            self.assertTrue(all(json.loads(row["payload_json"])["run_id"] == run_id for row in rows))
            self.assertEqual(len(self.ledger.recommendations(run_id)), 6)
        digests = self.database.query("SELECT payload_sha256 FROM benchmark_case_observations UNION SELECT payload_sha256 FROM role_recommendations")
        self.assertEqual(len(digests), 2 * (len(pack()["cases"]) + 6))

    def test_observation_stored_under_legacy_body_still_replays_exactly(self):
        plan = self.ledger.plan("target-one", "run-legacy")
        def stop_at_once(*_args):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=stop_at_once)
        case = pack()["cases"][0]
        legacy = {"case_id": case["case_id"], "outcome": "PASS", "failure_class": None, "response_digest": self.passing_transport("", "model-a", case)["response_sha256"], "target_digest": self.target.digest, "pack_digest": plan["pack_digest"], "scorer": "exact-output-v1", "qualification_state": "UNQUALIFIED", "dispatch_eligible": False}
        encoded = json.dumps(legacy, sort_keys=True, separators=(",", ":"))
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO benchmark_case_observations(observation_id,run_id,case_id,outcome,payload_sha256,payload_json,recorded_at) VALUES(?,?,?,?,?,?,?)", (f"run-legacy-{case['case_id']}", "run-legacy", case["case_id"], "PASS", payload_sha256(legacy), encoded, "2026-01-01T00:00:00+00:00"))
        before = self.database.query("SELECT payload_sha256,payload_json FROM benchmark_case_observations WHERE run_id='run-legacy'")
        result = self.ledger.run(plan, confirm=plan["confirmation"], actor="operator", reason="run", transport=self.passing_transport)
        self.assertEqual(result["status"], "COMPLETED")
        getattr(self.ledger, "_append_case")("run-legacy", self.target, plan, case, "http://127.0.0.1:11434/v1", self.passing_transport)
        stored = self.database.query("SELECT payload_sha256,payload_json FROM benchmark_case_observations WHERE run_id='run-legacy' AND case_id=?", (case["case_id"],))
        self.assertEqual([tuple(row) for row in stored], [tuple(before[0])])
