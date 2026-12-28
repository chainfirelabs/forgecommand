"""NF3d3a: ``forgecommand-worker front`` plans, then sets or clears the TLS front address with a verified backup and a rollback."""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from forgecommand.worker.config import ConfigurationError, WorkerConfig, WorkerEndpoint, load_config
from forgecommand.worker.front import RECORDS_FOLDER, run_front

FRONT = "192.168.1.20"


def free(_address: str, _port: int) -> None:
    return None


def held(_address: str, _port: int) -> None:
    raise OSError(errno.EADDRINUSE, "Address already in use")


class FrontCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        endpoint = WorkerEndpoint(name="local", url="http://127.0.0.1:8123/v1", model_identity="m", served_model_id="m")
        WorkerConfig(root=self.root, machine_id="example-machine", endpoints=(endpoint,)).save()
        self.path = self.root / "worker.json"
        self.said: list[str] = []

    def run_front(self, *, set_address: str | None = FRONT, confirm: str | None = None, pair=free, verify=load_config) -> int:
        args = argparse.Namespace(root=str(self.root), json=False, set_address=set_address, clear=set_address is None, confirm=confirm)
        return run_front(args, pair=pair, verify=verify, say=self.said.append)

    def digest(self, **kw) -> str:
        self.run_front(**kw)
        line = next(item for item in self.said if "--confirm" in item)
        self.said.clear()
        return line.rsplit(" ", 1)[1]

    def put_body(self, **changes) -> None:
        body = json.loads(self.path.read_text())
        body.update(changes)
        self.path.write_text(json.dumps(body))

    def records(self) -> list[Path]:
        return sorted((self.root / RECORDS_FOLDER).glob("*")) if (self.root / RECORDS_FOLDER).exists() else []


class FrontTests(FrontCase):
    def test_plan_prints_and_writes_nothing(self) -> None:
        before = self.path.read_bytes()
        self.assertEqual(0, self.run_front())
        self.assertEqual(before, self.path.read_bytes())
        self.assertEqual([], self.records())
        self.assertTrue(any("Nothing was written" in line for line in self.said))

    def test_confirm_round_trip_and_backup_matches_before_hash(self) -> None:
        before = self.path.read_bytes()
        mode = os.stat(self.path).st_mode
        digest = self.digest()
        self.assertEqual(0, self.run_front(confirm=digest))
        self.assertEqual(FRONT, load_config(self.root).front_address)
        self.assertEqual(mode, os.stat(self.path).st_mode)
        (folder,) = self.records()
        record = json.loads((folder / "record.json").read_text())
        self.assertEqual(hashlib.sha256(before).hexdigest(), record["before_sha256"])
        self.assertEqual(before, (folder / "worker.json").read_bytes())
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(), record["after_sha256"])
        self.assertRegex(record["time"], r"[+-]\d\d:\d\d$")
        self.assertTrue(any("restart the worker service" in line.lower() for line in self.said))

    def test_stale_digest_is_refused(self) -> None:
        digest = self.digest()
        self.put_body(concurrency=2)
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ConfigurationError, "not for the present plan"):
            self.run_front(confirm=digest)
        self.assertEqual(before, self.path.read_bytes())

    def test_an_invalid_existing_front_address_is_replaced(self) -> None:
        self.put_body(front_address="0.0.0.0")
        with self.assertRaises(ConfigurationError):
            load_config(self.root)
        self.assertEqual(0, self.run_front(confirm=self.digest()))
        self.assertEqual(FRONT, load_config(self.root).front_address)

    def test_another_invalid_field_refuses_plainly(self) -> None:
        self.put_body(front_address="0.0.0.0", concurrency=0)
        with self.assertRaisesRegex(ConfigurationError, "concurrency"):
            self.run_front()
        self.assertNotIn("edit", str(self.said).lower())

    def test_clear_removes_the_key_and_no_change_writes_nothing(self) -> None:
        self.put_body(front_address=FRONT)
        self.assertEqual(0, self.run_front(set_address=None, confirm=self.digest(set_address=None)))
        self.assertNotIn("front_address", json.loads(self.path.read_text()))
        self.said.clear()
        self.assertEqual(0, self.run_front(set_address=None))
        self.assertTrue(any("nothing was written" in line for line in self.said))
        self.assertEqual(1, len(self.records()))

    def test_a_held_pair_is_refused(self) -> None:
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ConfigurationError, "cannot be used"):
            self.run_front(pair=held)
        self.assertEqual(before, self.path.read_bytes())
        self.assertEqual([], self.records())

    def test_no_endpoint_refuses(self) -> None:
        WorkerConfig(root=self.root, machine_id="example-machine").save()
        with self.assertRaisesRegex(ConfigurationError, "needs a model endpoint"):
            self.run_front()

    def test_missing_configuration_says_run_setup(self) -> None:
        self.path.unlink()
        with self.assertRaisesRegex(ConfigurationError, "forgecommand-worker setup"):
            self.run_front()

    def test_a_failed_check_after_the_write_puts_the_backup_back(self) -> None:
        digest = self.digest()
        before = self.path.read_bytes()

        def failing(_root):
            raise ConfigurationError("simulated failure")
        with self.assertRaisesRegex(ConfigurationError, "previous one was put back"):
            self.run_front(confirm=digest, verify=failing)
        self.assertEqual(before, self.path.read_bytes())

    def test_refusals_in_the_validator_name_the_command(self) -> None:
        from forgecommand.worker.config import validate_front_address
        for bad in ("example.test", "8.8.8.8"):
            with self.assertRaisesRegex(ConfigurationError, "forgecommand-worker front --set ADDRESS"):
                validate_front_address(bad)


if __name__ == "__main__":
    unittest.main()
