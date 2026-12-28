"""a worker can read its restartable-services list from its own path under /etc/forgecommand-worker/machines."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand.errors import ConfigurationError
from forgecommand.worker import main as worker_main
from forgecommand.worker.config import WorkerConfig, load_config
from forgecommand.worker.services import SERVICES_PATH, ServicesError, machine_services_path

GOOD = "/etc/forgecommand-worker/machines/model-host-1/services.json"
# worker.json exactly as saved before this change (no services_file key)
LEGACY = """{
  "agent_executable": null,
  "concurrency": 1,
  "controller": "worker.example.test:9443",
  "endpoints": [],
  "inference_network_policy": null,
  "machine_id": "m1",
  "retention_days": 14,
  "schema_version": "1.0",
  "server_name": null
}
"""


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "w"

    def write(self, **extra: object) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        body = json.loads(LEGACY)
        body.update(extra)
        (self.root / "worker.json").write_text(json.dumps(body), encoding="utf-8")


class ConfigTests(Base):
    def test_without_the_key_the_file_is_byte_identical(self) -> None:
        (self.root).mkdir(parents=True)
        (self.root / "worker.json").write_text(LEGACY, encoding="utf-8")
        config = load_config(self.root)
        self.assertIsNone(config.services_file)
        config.save()
        self.assertEqual(LEGACY, (self.root / "worker.json").read_text(encoding="utf-8"))

    def test_with_the_key_it_round_trips(self) -> None:
        config = WorkerConfig(root=self.root, controller="worker.example.test:9443", machine_id="m1", services_file=GOOD)
        config.save()
        self.assertEqual(GOOD, json.loads((self.root / "worker.json").read_text())["services_file"])
        self.assertEqual(GOOD, load_config(self.root).services_file)

    def test_each_wrong_form_is_refused_in_plain_words(self) -> None:
        bad = ["machines/a/services.json", "/etc/forgecommand-worker/machines/../machines/a/services.json", "/etc/forgecommand-worker/machines/a/../a/services.json",
               "/etc/forgecommand-worker/machines/./a/services.json", "/etc/forgecommand-worker/machines/a/services.json/", "/etc/forgecommand-worker/machines//a/services.json",
               "/etc/forgecommand-worker//machines/a/services.json", "/srv/machines/a/services.json", "/etc/forgecommand-worker/services.json",
               "/etc/forgecommand-worker/machines/Bad Name/services.json", "/etc/forgecommand-worker/machines/-a/services.json", "/etc/forgecommand-worker/machines/a/b/services.json",
               "/etc/forgecommand-worker/machines/a/other.json", "/etc/forgecommand-worker/machines//services.json", 5, None, ["x"], ""]
        for value in bad:
            with self.subTest(value=value):
                self.write(services_file=value)
                with self.assertRaises(ConfigurationError) as caught:
                    load_config(self.root)
                self.assertIn("remove the setting", str(caught.exception))

    def test_machine_services_path(self) -> None:
        self.assertEqual(GOOD, machine_services_path("model-host-1"))
        for name in ("", "A", "a/b", "..", "-a", 3):
            with self.assertRaises(ServicesError):
                machine_services_path(name)  # type: ignore[arg-type]


class WorkerServicesTests(Base):
    def test_the_configured_path_reaches_the_first_load_and_the_loader(self) -> None:
        calls: list[object] = []
        with patch.object(worker_main, "load_services", lambda path=None: calls.append(path) or ()):
            runner = worker_main.worker_services(WorkerConfig(root=self.root, services_file=GOOD))
            runner._loader()
            self.assertEqual([GOOD, GOOD], calls)
            calls.clear()
            runner = worker_main.worker_services(WorkerConfig(root=self.root))
            runner._loader()
            self.assertEqual([SERVICES_PATH, SERVICES_PATH], calls)


class ServiceRulesTests(Base):
    def run_rules(self, *extra: str) -> list[object]:
        seen: list[object] = []
        with patch.object(worker_main, "load_services", lambda path: seen.append(str(path)) or ()), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(0, worker_main.main(["--root", str(self.root), "service-rules", "--print", *extra]))
        return seen

    def test_precedence(self) -> None:
        self.write(services_file=GOOD)
        self.assertEqual([GOOD], self.run_rules())
        self.assertEqual(["/tmp/explicit.json"], self.run_rules("--services-file", "/tmp/explicit.json"))

    def test_no_configured_path_means_the_default(self) -> None:
        self.write()
        self.assertEqual([SERVICES_PATH], self.run_rules())
        other = Path(self.temp.name) / "none"
        with patch.object(worker_main, "load_services", lambda path: self.assertEqual(SERVICES_PATH, str(path)) or ()), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(0, worker_main.main(["--root", str(other), "service-rules", "--print"]))


if __name__ == "__main__":
    unittest.main()
