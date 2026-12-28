import hashlib
import json
import socket
import tempfile
import time
import unittest
import urllib.error
from datetime import UTC, datetime
from pathlib import Path

from forgecommand.database import Database
from forgecommand.endpoints import EndpointCatalog, _fetch_catalog_with_deadline, probe_manifest, validate_manifest_targets
from forgecommand.environment_contracts import EndpointManifest, payload_sha256
from forgecommand.errors import ConfigurationError, ConductorError
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def manifest_body(*, target: str = "http://127.0.0.1:11434/v1", endpoint_id: str = "local-model") -> dict[str, object]:
    payload = {
        "kind": "EndpointManifest", "manifest_id": "endpoint-set",
        "endpoints": [{"endpoint_id": endpoint_id, "target": target, "adapter": "openai-compatible-v1"}],
    }
    return {"schema_version": "1.0", "object_id": "endpoint-set", "payload": payload, "payload_sha256": payload_sha256(payload)}


class EndpointManifestTests(unittest.TestCase):
    def test_manifest_is_explicit_ip_only_and_has_no_credential_field(self):
        manifest = EndpointManifest.from_object(manifest_body())
        self.assertEqual(manifest.envelope.object_id, "endpoint-set")
        for target in ("http://localhost:11434", "https://models.example.test:443", "http://8.8.8.8:8000", "http://[fe80::1]:8000", "http://127.0.0.1:11434/v1?token=no"):
            body = manifest_body(target=target)
            with self.subTest(target=target), self.assertRaises(ConfigurationError):
                EndpointManifest.from_object(body)
        forged = manifest_body()
        forged["payload"]["credential"] = "not-permitted"  # type: ignore[index]
        forged["payload_sha256"] = payload_sha256(forged["payload"])  # type: ignore[arg-type,index]
        with self.assertRaises(ConfigurationError):
            EndpointManifest.from_object(forged)

    def test_private_target_requires_allowlist_outside_manifest(self):
        manifest = EndpointManifest.from_object(manifest_body(target="http://10.33.0.4:8000"))
        with self.assertRaises(ConductorError):
            validate_manifest_targets(manifest)
        validate_manifest_targets(manifest, private_cidrs=("10.33.0.0/24",))


class EndpointCatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(Path(self.temp.name) / "state.sqlite3")
        self.database.migrate()
        self.catalog = EndpointCatalog(self.database)
        self.manifest = EndpointManifest.from_object(manifest_body())

    def tearDown(self):
        self.temp.cleanup()

    def test_import_is_unqualified_and_probe_normalizes_only_model_identity(self):
        imported = self.catalog.import_manifest(self.manifest, actor="operator", reason="catalog")
        self.assertEqual(imported["status"], "UNQUALIFIED")
        calls: list[tuple[str, float, int]] = []
        def fetch(url, timeout, maximum):
            calls.append((url, timeout, maximum))
            return b'{"data":[{"id":"example-model-a:7b","owner":"secret-ignored"},{"id":"example-model-a:7b"}]}'
        observed = self.catalog.probe("endpoint-set", "local-model", actor="operator", reason="catalog probe", fetch=fetch, now=lambda: datetime(2026, 9, 27, tzinfo=UTC), observation_id="observation-one")
        self.assertEqual(calls, [("http://127.0.0.1:11434/v1/models", 2.0, 65536)])
        self.assertEqual(observed["outcome"], "OBSERVED")
        self.assertEqual(observed["qualification_state"], "UNQUALIFIED")
        self.assertFalse(observed["dispatch_eligible"])
        self.assertEqual((observed["actor"], observed["reason"]), ("operator", "catalog probe"))
        self.assertEqual(observed["catalog"], {"model_ids": ["example-model-a:7b"], "catalog_sha256": hashlib.sha256(b'{"model_ids":["example-model-a:7b"]}').hexdigest()})
        self.assertIsNone(observed["server_build"])
        self.assertEqual(self.catalog.list_manifests()[0]["status"], "UNQUALIFIED")
        stored = self.database.query("SELECT payload_json FROM endpoint_catalog_observations")[0]["payload_json"]
        self.assertNotIn("secret-ignored", stored)
        with self.assertRaises(Exception):
            with self.database.transaction() as connection:
                connection.execute("UPDATE endpoint_manifest_imports SET status='QUALIFIED'")

    def test_failure_is_immutable_and_sanitized(self):
        self.catalog.import_manifest(self.manifest, actor="operator", reason="catalog")
        def timeout(*_args):
            raise urllib.error.URLError(socket.timeout("private details"))
        observed = self.catalog.probe("endpoint-set", "local-model", actor="operator", reason="timeout", fetch=timeout, observation_id="observation-timeout")
        self.assertEqual(observed["outcome"], "UNAVAILABLE")
        self.assertEqual(observed["failure_class"], "TIMEOUT")
        self.assertNotIn("private details", json.dumps(observed))
        self.assertIsNone(observed["catalog"])

    def test_exact_observation_id_replay_is_idempotent_without_reprobe(self):
        self.catalog.import_manifest(self.manifest, actor="operator", reason="catalog")
        calls = 0
        def fetch(*_args):
            nonlocal calls; calls += 1
            return b'{"data":[{"id":"model"}]}'
        first = self.catalog.probe("endpoint-set", "local-model", actor="operator", reason="probe", fetch=fetch, observation_id="replay-one")
        replay = self.catalog.probe("endpoint-set", "local-model", actor="operator", reason="probe", fetch=fetch, observation_id="replay-one")
        self.assertFalse(first["idempotent"]); self.assertTrue(replay["idempotent"]); self.assertEqual(calls, 1)
        with self.assertRaises(ConductorError):
            self.catalog.probe("endpoint-set", "local-model", actor="operator", reason="different", fetch=fetch, observation_id="replay-one")

    def test_catalog_changes_only_its_immutable_tables_and_read_queries_do_not_write(self):
        from unittest.mock import patch
        config = Path(self.temp.name) / "controller.json"; config.write_bytes(b'{"rollout_mode":"SHADOW"}')
        with self.database.connect() as connection:
            names = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            before = {name: json.dumps([dict(row) for row in connection.execute(f"SELECT * FROM {name}")], sort_keys=True, default=str) for name in names}
        with patch("forgecommand.controller.Controller.from_root", side_effect=AssertionError("controller")), patch("forgecommand.service.serve", side_effect=AssertionError("service")), patch("forgecommand.endpoints.multiprocessing.Process", side_effect=AssertionError("process")):
            self.catalog.import_manifest(self.manifest, actor="operator", reason="catalog")
            self.catalog.probe("endpoint-set", "local-model", actor="operator", reason="probe", fetch=lambda *_: b'{"data":[{"id":"model"}]}', observation_id="snapshot-one")
        with self.database.connect() as connection:
            after = {name: json.dumps([dict(row) for row in connection.execute(f"SELECT * FROM {name}")], sort_keys=True, default=str) for name in names}
        changed = {name for name in names if before[name] != after[name]}
        self.assertEqual(changed, {"endpoint_manifest_imports", "endpoint_manifest_entries", "endpoint_catalog_observations"})
        self.assertEqual(config.read_bytes(), b'{"rollout_mode":"SHADOW"}')
        files = [self.database.path, self.database.path.with_name(self.database.path.name + "-wal")]
        before_files = {path: path.read_bytes() if path.exists() else None for path in files}
        self.catalog.list_manifests(); self.catalog.show_manifest("endpoint-set")
        self.assertEqual(before_files, {path: path.read_bytes() if path.exists() else None for path in files})

    def test_observation_manifest_digest_is_physically_bound_to_import(self):
        self.catalog.import_manifest(self.manifest, actor="operator", reason="catalog")
        target = hashlib.sha256(b"http://127.0.0.1:11434/v1").hexdigest()
        with self.assertRaises(Exception):
            with self.database.transaction() as connection:
                connection.execute(
                    "INSERT INTO endpoint_catalog_observations(observation_id,manifest_id,manifest_digest,endpoint_id,target_sha256,schema_version,payload_json,payload_sha256,outcome,failure_class,observed_at,recorded_at,recorded_by,reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    ("bad-digest", "endpoint-set", "0" * 64, "local-model", target, "1.0", "{}", hashlib.sha256(b"{}").hexdigest(), "UNAVAILABLE", "NETWORK_ERROR", "2026-09-27T00:00:00+00:00", "2026-09-27T00:00:00+00:00", "operator", "probe"),
                )

    def test_actual_probe_deadline_reaps_child(self):
        # The forked child receives this deterministic local fake; no network
        # endpoint is contacted.
        from unittest.mock import patch
        def stalled(*_args):
            time.sleep(1); return b"{}"
        before = {child.pid for child in __import__("multiprocessing").active_children()}
        with patch("forgecommand.endpoints._fetch_catalog", side_effect=stalled):
            started = time.monotonic()
            with self.assertRaisesRegex(Exception, "TIMEOUT"):
                _fetch_catalog_with_deadline("http://127.0.0.1:1/v1/models", 0.05, 32)
            self.assertLess(time.monotonic() - started, 0.7)
        self.assertEqual(before, {child.pid for child in __import__("multiprocessing").active_children()})

    def test_probe_cannot_use_unimported_or_unallowlisted_private_endpoint(self):
        private = EndpointManifest.from_object(manifest_body(target="http://10.33.0.4:8000"))
        with self.assertRaises(ConductorError):
            self.catalog.import_manifest(private, actor="operator", reason="catalog")
        self.catalog.import_manifest(private, actor="operator", reason="catalog", private_cidrs=("10.33.0.0/24",))
        with self.assertRaises(ConductorError):
            self.catalog.probe("endpoint-set", "local-model", actor="operator", reason="probe", fetch=lambda *_: b'{"data":[{"id":"x"}]}')

    def test_probe_helper_never_guesses_native_vendor_protocols(self):
        with self.assertRaises(ConductorError):
            probe_manifest(self.manifest, "missing", actor="operator", reason="probe", fetch=lambda *_: b"{}")
