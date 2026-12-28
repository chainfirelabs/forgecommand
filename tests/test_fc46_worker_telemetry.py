"""FC-46a: the worker's report carries read-only telemetry (boot id, memory-kill and swap counters) and a unit's restart count; unreadable values are left out and named."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import worker_protocol
from forgecommand.worker import selftest
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.services import ServiceEntry, read_unit_state
from tests.worker_world import AuthorityWorld, good_report

BOOT = "0a1b2c3d-1111-2222-3333-444455556666"
ENTRY = ServiceEntry(name="model-a", unit="model-a.service", scope="system", endpoint="local-model")


def shown(restarts: str) -> SimpleNamespace:
    text = f"ActiveState=active\nMainPID=42\nActiveEnterTimestamp=Thu 2026-10-01 00:00:00 UTC\nNRestarts={restarts}\n"
    return SimpleNamespace(stdout=text, returncode=0)


class TelemetryReadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.boot, self.vmstat, self.meminfo = self.root / "boot_id", self.root / "vmstat", self.root / "meminfo"
        self.boot.write_text(BOOT + "\n")
        self.vmstat.write_text("nr_free_pages 5\npswpout 100\noom_kill 3\n")
        self.meminfo.write_text("MemTotal:  1000 kB\nSwapTotal:  2000 kB\nSwapFree:  500 kB\n")

    def read(self) -> dict:
        return selftest.telemetry(boot_id_path=self.boot, vmstat_path=self.vmstat, meminfo_path=self.meminfo, page_size=lambda: 4096)

    def test_numbers_are_read_from_the_files(self) -> None:
        self.assertEqual({"boot_id": BOOT, "oom_kill": 3, "swap_used_bytes": 1500 * 1024, "swap_out_bytes": 100 * 4096, "could_not_read": []}, self.read())

    def test_each_unreadable_value_is_absent_and_named(self) -> None:
        self.boot.unlink()
        got = self.read()
        self.assertEqual(["boot_id"], got["could_not_read"])
        self.assertNotIn("boot_id", got)
        self.vmstat.write_text("nr_free_pages 5\n")
        got = self.read()
        self.assertEqual(["boot_id", "oom_kill", "swap_out_bytes"], got["could_not_read"])
        self.assertNotIn("oom_kill", got)
        self.assertNotIn("swap_out_bytes", got)
        self.meminfo.write_text("SwapTotal: junk kB\n")
        got = self.read()
        self.assertEqual(["boot_id", "oom_kill", "swap_used_bytes", "swap_out_bytes"], got["could_not_read"])
        self.assertEqual({"could_not_read"}, set(got))
        worker_protocol.validate("facts", {**good_report()["facts"], "telemetry": got})

    def test_junk_counters_are_not_zero(self) -> None:
        self.vmstat.write_text("pswpout abc\noom_kill -\n")
        got = self.read()
        self.assertEqual(["oom_kill", "swap_out_bytes"], got["could_not_read"])
        self.assertNotIn("oom_kill", got)

    def test_facts_carries_telemetry_that_validates(self) -> None:
        worker_protocol.validate("facts", selftest.facts())


class RestartsTests(unittest.TestCase):
    def test_restarts_are_read_with_the_state(self) -> None:
        state = read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda *a, **k: shown("7"))
        self.assertEqual(7, state["restarts"])
        self.assertEqual("active", state["active"])

    def test_junk_or_missing_restarts_are_absent(self) -> None:
        for value in ("[not set]", "", "-1", "1.5"):
            state = read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda *a, _v=value, **k: shown(_v))
            self.assertNotIn("restarts", state, value)
        missing = SimpleNamespace(stdout="ActiveState=active\nMainPID=1\n", returncode=0)
        self.assertNotIn("restarts", read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda *a, **k: missing))

    def test_the_command_asks_for_nrestarts_once(self) -> None:
        seen = []
        read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda command, **k: seen.append(command) or shown("0"))
        self.assertEqual(1, seen[0].count("NRestarts"))
        self.assertEqual(0, read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda *a, **k: shown("0"))["restarts"])


class ReportTests(AuthorityWorld):
    def test_old_shape_report_still_validates(self) -> None:
        old = good_report()
        old["services"] = [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model", "active": "active", "main_pid": 1, "since": None}]
        worker_protocol.validate("report", old)

    def test_new_report_validates_and_is_stored(self) -> None:
        telemetry = {"boot_id": BOOT, "oom_kill": 2, "swap_used_bytes": 0, "could_not_read": ["swap_out_bytes"]}
        report = good_report()
        report["facts"]["telemetry"] = telemetry
        report["services"] = [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model", "active": "active", "main_pid": 1, "since": None, "restarts": 4}]
        worker_protocol.validate("report", report)
        self.enroll("example-machine")
        self.enrollment.record_report("example-machine", report)
        row = self.db.query("SELECT facts_json,services_json FROM machine_identities WHERE machine_id=?", ("example-machine",))[0]
        self.assertEqual(telemetry, json.loads(row["facts_json"])["telemetry"])
        self.assertEqual(4, json.loads(row["services_json"])[0]["restarts"])

    def test_bad_telemetry_is_refused(self) -> None:
        facts = good_report()["facts"]
        for bad in ({"could_not_read": ["/etc/passwd"]}, {"could_not_read": [], "pids": [1]}, {"could_not_read": [], "oom_kill": -1}, {"oom_kill": 1}):
            with self.assertRaises(worker_protocol.ProtocolError):
                worker_protocol.validate("facts", {**facts, "telemetry": bad})


CHALLENGE = "ab" * 32
NEWER = "cd" * 32


class Answer:
    status = 200

    def __init__(self, body: dict) -> None:
        self.body = body

    def json(self) -> dict:
        return self.body


class ChallengeEchoTests(unittest.TestCase):
    """FC-46a2b: the worker echoes the newest controller challenge in the telemetry of its next report."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        config = WorkerConfig(root=Path(self.temp.name), controller="worker.example.test:9443", machine_id="example-machine")
        self.runner = WorkerRunner(config, stop_guard_enabled=True)      # (the guard is off by default: its field, absent when qualified, is what this report test expects)
        self.runner._self_test = {name: {"ok": True, "detail": "x"} for name in ("sandbox", "network", "read_only_root")}
        self.runner._self_test_at = time.monotonic()
        self.sent: list[dict] = []
        self.answers: list[dict] = []
        outer = self

        class Client:
            def post_json(self_inner, path, body, timeout=None):
                outer.sent.append(body)
                return Answer(outer.answers.pop(0))

        self.runner.client = lambda: Client()  # type: ignore[method-assign]

    def report(self, answer: dict) -> dict:
        self.answers.append(answer)
        self.runner.report_once()
        return self.sent[-1]

    def test_the_challenge_is_stored_and_echoed_in_the_next_report(self) -> None:
        first = self.report({"commands": [], "telemetry_challenge": CHALLENGE})
        self.assertNotIn("challenge", first["facts"]["telemetry"])
        second = self.report({"commands": []})
        self.assertEqual(CHALLENGE, second["facts"]["telemetry"]["challenge"])
        worker_protocol.validate("report", second)

    def test_a_malformed_challenge_is_dropped_and_keeps_the_good_one(self) -> None:
        self.report({"commands": [], "telemetry_challenge": CHALLENGE})
        for bad in (7, None, ["x"], "short", "AB" * 32, "zz" * 32, CHALLENGE + "0"):
            self.runner.keep_challenge({"telemetry_challenge": bad})
            self.assertEqual(CHALLENGE, self.runner.telemetry_challenge(), repr(bad))

    def test_no_challenge_means_no_challenge_key(self) -> None:
        report = self.report({"commands": []})
        self.assertNotIn("challenge", report["facts"]["telemetry"])
        self.runner.keep_challenge({"telemetry_challenge": "nope"})
        self.assertIsNone(self.runner.telemetry_challenge())
        self.assertNotIn("challenge", selftest.facts()["telemetry"])

    def test_a_newer_challenge_replaces_an_older_one(self) -> None:
        self.report({"commands": [], "telemetry_challenge": CHALLENGE})
        self.report({"commands": [], "telemetry_challenge": NEWER})
        third = self.report({"commands": []})
        self.assertEqual(NEWER, third["facts"]["telemetry"]["challenge"])

    def test_the_poll_answer_challenge_is_kept_too(self) -> None:
        self.runner.keep_challenge({"commands": [], "telemetry_challenge": NEWER})
        self.assertEqual(NEWER, selftest.facts(self.runner.telemetry_challenge())["telemetry"]["challenge"])


class ChallengeSchemaTests(unittest.TestCase):
    def facts_with(self, **extra: object) -> dict:
        return {**good_report()["facts"], "telemetry": {"could_not_read": [], **extra}}

    def test_challenge_is_optional_and_checked(self) -> None:
        worker_protocol.validate("facts", self.facts_with())
        worker_protocol.validate("facts", self.facts_with(challenge=CHALLENGE))
        for bad in ("short", "AB" * 32, CHALLENGE + "0", 5):
            with self.assertRaises(worker_protocol.ProtocolError):
                worker_protocol.validate("facts", self.facts_with(challenge=bad))


if __name__ == "__main__":
    unittest.main()
