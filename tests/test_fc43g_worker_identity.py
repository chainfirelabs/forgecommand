"""FC-43g1: a worker shows which model server it serves (names and digests only) in its report and in its finish."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from forgecommand import worker_protocol
from forgecommand.errors import ConfigurationError
from forgecommand.model_change import Seams
from forgecommand.worker.config import WorkerConfig, WorkerEndpoint
from forgecommand.worker.model_identity import CACHE_SECONDS, IdentityObserver
from forgecommand.worker.selftest import endpoint_reports

SECRET = "SECRET-FILE-CONTENT-DO-NOT-SEND"
CATALOG = json.dumps({"data": [{"id": "example-model"}]}).encode()


def endpoint_body(**changes: object) -> dict:
    body = {"name": "main", "url": "http://127.0.0.1:8791/v1", "model_identity": "example/model", "served_model_id": "example-model"}
    body.update(changes)
    return body


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class WorkerIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.config_file = Path(self.temp.name) / "server.yaml"
        self.config_file.write_text(SECRET, encoding="utf-8")
        self.clock = Clock()
        self.reads: list[str] = []
        self.catalog = CATALOG
        real = Seams().hash_file

        def counting_hash(path: str, limit: int) -> str:
            self.reads.append(path)
            return real(path, limit)
        self.seams = Seams(fetch=lambda url, timeout, limit, **kw: self.catalog, hash_file=counting_hash)
        self.observer = IdentityObserver(clock=self.clock, seams=self.seams)

    def worker(self, **changes: object) -> tuple[WorkerConfig, WorkerEndpoint]:
        sources = {"configuration": {"kind": "files", "paths": [str(self.config_file)]}}
        endpoint = WorkerEndpoint.from_object(endpoint_body(identity_sources=sources, **changes))
        return WorkerConfig(root=Path(self.temp.name), endpoints=(endpoint,)), endpoint

    def test_sources_are_validated_like_the_controllers(self) -> None:
        for bad in ({}, {"harness": {"kind": "file", "path": "relative"}}, {"configuration": {"kind": "files", "paths": []}}, {"other": 1}):
            with self.assertRaises(ConfigurationError):
                WorkerEndpoint.from_object(endpoint_body(identity_sources=bad))
        good = WorkerEndpoint.from_object(endpoint_body(identity_sources={"harness": {"kind": "container-image", "engine": "podman", "container": "example-server"}}))
        self.assertEqual("podman", good.identity_sources["harness"]["engine"])
        self.assertIn("identity_sources", good.public())
        self.assertNotIn("identity_sources", WorkerEndpoint.from_object(endpoint_body()).public())

    def test_report_carries_digests_only_and_validates(self) -> None:
        config, endpoint = self.worker()
        identity = self.observer.observe(config, endpoint)
        self.assertEqual("example-model", identity["served_model_id"])
        self.assertEqual(sha(json.dumps([{"path": str(self.config_file), "sha256": sha(SECRET.encode())}], sort_keys=True, separators=(",", ":")).encode()), identity["config_digest"])
        self.assertNotIn(SECRET, json.dumps(identity))
        self.assertNotIn("could_not_read", identity)
        report = {"name": "main", "model_identity": "example/model", "served_model_id": "example-model", "healthy": True, "identity": identity}
        worker_protocol.validate("endpoint", report)

    def test_report_endpoints_include_identity(self) -> None:
        from unittest.mock import patch
        config, _ = self.worker()
        with patch("forgecommand.worker.selftest.endpoint_healthy", return_value=True):
            reports = endpoint_reports(config, observer=self.observer)
        self.assertEqual("example-model", reports[0]["identity"]["served_model_id"])
        worker_protocol.validate("endpoint", reports[0])

    def test_a_value_over_the_protocol_bound_is_left_out_not_sent(self) -> None:
        from unittest.mock import patch
        config, endpoint = self.worker()
        long = MagicMock(identity={"served_model_id": "x" * 201, "catalog_digest": "c" * 64, "build": "b" * 513}, problems=[])
        with patch("forgecommand.worker.model_identity.observe", return_value=long):
            identity = self.observer.observe(config, endpoint)
        self.assertEqual({"catalog_digest": "c" * 64}, identity)
        worker_protocol.validate("modelIdentity", identity)

    def test_unreadable_source_is_named_and_nothing_raises(self) -> None:
        config, endpoint = self.worker()
        self.config_file.unlink()
        identity = self.observer.observe(config, endpoint)
        self.assertEqual({"could_not_read": ["configuration"]}, identity)
        worker_protocol.validate("modelIdentity", identity)
        self.seams.fetch = lambda *a, **k: (_ for _ in ()).throw(OSError("down"))
        down = IdentityObserver(clock=self.clock, seams=self.seams).observe(config, endpoint)
        self.assertIn("catalog", down["could_not_read"])

    def test_finish_carries_end_identity_and_a_failure_never_blocks_it(self) -> None:
        from forgecommand.worker import executor
        config, endpoint = self.worker()
        job = MagicMock()
        job.config, job.grant = config, {"endpoint": "main"}
        original = executor.default_observer
        try:
            executor.default_observer = lambda: self.observer
            got = executor.JobExecution._end_identity(job)
            self.assertEqual("example-model", got["served_model_id"])
            worker_protocol.validate("modelIdentity", got)
            broken = MagicMock()
            broken.observe.side_effect = RuntimeError("boom")
            executor.default_observer = lambda: broken
            self.assertIsNone(executor.JobExecution._end_identity(job))
        finally:
            executor.default_observer = original

    def test_old_shape_bodies_stay_valid_and_new_ones_are_closed(self) -> None:
        worker_protocol.validate("endpoint", {"name": "main", "model_identity": "example/model", "served_model_id": "example-model", "healthy": True})
        finish = {"dispatch_id": "d1", "source_runner_id": "r1", "source_worktree_id": "w1", "packet_sha256": "a" * 64, "packet_bytes": 5, "base_sha": "b" * 40, "object_format": "sha1",
                  "bundle_sha256": None, "bundle_bytes": None, "candidate_sha": None, "tree_sha": None}
        worker_protocol.validate("finishRequest", finish)
        worker_protocol.validate("finishRequest", {**finish, "end_identity": {"catalog_digest": "c" * 64, "could_not_read": ["harness"]}})
        for bad in ({"catalog_digest": "xyz"}, {"unknown": "x"}, {"could_not_read": ["/etc/passwd"]}):
            with self.assertRaises(worker_protocol.ProtocolError):
                worker_protocol.validate("finishRequest", {**finish, "end_identity": bad})

    def test_file_digest_cache(self) -> None:
        config, endpoint = self.worker()
        self.observer.observe(config, endpoint)
        self.observer.observe(config, endpoint)
        self.assertEqual(1, len(self.reads), "reused while unchanged")
        self.clock.now += CACHE_SECONDS - 1
        self.observer.observe(config, endpoint)
        self.assertEqual(1, len(self.reads), "still inside the window")
        self.clock.now += 2
        self.observer.observe(config, endpoint)
        self.assertEqual(2, len(self.reads), "read again after the window")
        status = os.stat(self.config_file)
        os.utime(self.config_file, ns=(status.st_atime_ns, status.st_mtime_ns + 5_000_000_000))
        self.observer.observe(config, endpoint)
        self.assertEqual(3, len(self.reads), "mtime change invalidates")
        self.config_file.write_text(SECRET + "more", encoding="utf-8")
        before = len(self.reads)
        self.observer.observe(config, endpoint)
        self.assertEqual(before + 1, len(self.reads), "size change invalidates")


if __name__ == "__main__":
    unittest.main()
