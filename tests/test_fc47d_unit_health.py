"""FC-47d: the health rule judges the model server's OWN memory (its unit's cgroup), not the machine's.

* The worker reads the unit's ``memory.swap.current`` and the ``oom_kill`` line of ``memory.events`` (path checked, numbers bounded); anything unreadable is left out, never 0.
* The controller judges unit numbers when both readings carry them; machine-wide numbers stay in the detail as context only.
* A local reading without them (a container client, cgroup v1, a missing file) is unknown: FC-49r4c r4c2a removed the host-wide fallback from the remote path and r4c2b from the local path
  (tests/test_fc49r4c2a_controller_health.py and tests/test_fc49r4c2b_local_container.py hold the full contract).
* A present but malformed wire value is never read as healthy: the reading is refused.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import qualification_run as run
from forgecommand import worker_protocol
from forgecommand.errors import ConductorError
from forgecommand.qualification_run import QualificationRefusal, telemetry_violations
from forgecommand.remote_telemetry import CODE, derive_remote_telemetry
from forgecommand.worker.services import ServiceEntry, read_unit_state
from tests import test_fc46d_remote_telemetry as remote
from tests.worker_world import good_report

NOTE = "the model server's own memory was not read, so this machine's counters judged it"
CGROUP = "/system.slice/model-a.service"
ENTRY = ServiceEntry(name="model-a", unit="model-a.service", scope="system", endpoint="local-model")
POLICY = remote.POLICY


def shown(group: str = CGROUP, restarts: str = "0") -> SimpleNamespace:
    text = f"LoadState=loaded\nActiveState=active\nMainPID=42\nActiveEnterTimestamp=Thu 2026-10-01 00:00:00 UTC\nNRestarts={restarts}\nControlGroup={group}\n"
    return SimpleNamespace(stdout=text, returncode=0)


class CgroupWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "cgroup"
        self.unit_dir = self.root / CGROUP.lstrip("/")
        self.unit_dir.mkdir(parents=True)
        (self.root / "cgroup.controllers").write_text("cpu memory io\n")      # FC-49r4c: the unified (v2) hierarchy; the unit's swap-out counter is read from memory.stat
        (self.unit_dir / "memory.stat").write_text("anon 1\npswpout 10\n")
        self.put(swap="1234\n", events="low 0\nhigh 0\nmax 0\noom 2\noom_kill 7\noom_group_kill 0\n")

    def put(self, *, swap: str | None = None, events: str | None = None) -> None:
        if swap is not None:
            (self.unit_dir / "memory.swap.current").write_text(swap)
        if events is not None:
            (self.unit_dir / "memory.events").write_text(events)

    def worker(self, group: str = CGROUP) -> dict:
        return read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda *a, **k: shown(group), cgroup_root=self.root)


class WorkerReadTests(CgroupWorld):
    def test_the_units_own_numbers_are_reported(self) -> None:
        state = self.worker()
        self.assertEqual((1234, 7), (state["unit_swap_bytes"], state["unit_oom_kills"]))
        self.assertEqual(0, state["restarts"])

    def test_a_container_backed_service_reports_no_unit_numbers_even_with_a_readable_cgroup(self) -> None:
        # its processes live in the container runtime's cgroup, so the unit's own numbers would read healthy while the container swaps (fail open)
        entry = ServiceEntry(name="model-a", unit="model-a.service", scope="system", endpoint="local-model", container="model-a-ctr")
        state = read_unit_state(entry, systemctl="/bin/systemctl", docker="/bin/docker", run=lambda *a, **k: shown(), cgroup_root=self.root)
        self.assertNotIn("unit_swap_bytes", state)
        self.assertNotIn("unit_oom_kills", state)
        self.assertEqual(0, state["restarts"])
        self.assertIn("container", state)

    def test_the_command_asks_for_the_control_group_once(self) -> None:
        seen: list[list[str]] = []
        read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda command, **k: seen.append(command) or shown(), cgroup_root=self.root)
        self.assertEqual(1, seen[0].count("ControlGroup"))
        self.assertEqual("--", seen[0][-2])

    def test_a_missing_file_leaves_only_that_field_out_never_zero(self) -> None:
        (self.unit_dir / "memory.swap.current").unlink()
        state = self.worker()
        self.assertNotIn("unit_swap_bytes", state)
        self.assertEqual(7, state["unit_oom_kills"])
        (self.unit_dir / "memory.events").unlink()
        state = self.worker()
        self.assertFalse({"unit_swap_bytes", "unit_oom_kills"} & set(state))

    def test_junk_numbers_are_left_out(self) -> None:
        for text in ("", "max\n", "abc\n", "-1\n", "1.5\n", " \n", str(2**63) + "\n", "9" * 40 + "\n", "١٢٣\n"):
            with self.subTest(text):
                self.put(swap=text)
                self.assertNotIn("unit_swap_bytes", self.worker())
        self.put(swap=str(2**63 - 1) + "\n")
        self.assertEqual(2**63 - 1, self.worker()["unit_swap_bytes"])
        self.put(swap="0\n")
        self.assertEqual(0, self.worker()["unit_swap_bytes"])      # a real zero is reported as zero

    def test_events_without_exactly_one_oom_kill_line_leaves_it_out(self) -> None:
        for text in ("low 0\nhigh 0\n", "oom_kill abc\n", "oom_kill -3\n", "oom_kill 1\noom_kill 2\n", "oom_kill\n", "oom_kill 1 2\n"):
            with self.subTest(text):
                self.put(events=text)
                self.assertNotIn("unit_oom_kills", self.worker())
        self.put(events="oom_kill 0\n")
        self.assertEqual(0, self.worker()["unit_oom_kills"])

    def test_an_unsafe_or_unreadable_control_group_reports_nothing(self) -> None:
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (outside / "memory.swap.current").write_text("5\n")
        (outside / "memory.events").write_text("oom_kill 5\n")
        link = self.root / "link"
        link.symlink_to(outside)
        for group in ("", "/", "relative/path", "/system.slice/../../outside", "/a/./b", "/" + "a" * 600, "/system.slice/\x00x", "/link", "//system.slice//model-a.service/..", "/missing.service"):
            with self.subTest(group):
                state = self.worker(group)
                self.assertFalse({"unit_swap_bytes", "unit_oom_kills"} & set(state), group)
                self.assertEqual(0, state["restarts"])          # the rest of the state is still reported

    def test_a_systemctl_without_a_control_group_reports_nothing(self) -> None:
        text = SimpleNamespace(stdout="ActiveState=active\nMainPID=42\nNRestarts=0\n", returncode=0)
        state = read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda *a, **k: text, cgroup_root=self.root)
        self.assertFalse({"unit_swap_bytes", "unit_oom_kills"} & set(state))

    def test_a_root_that_is_not_there_reports_nothing(self) -> None:
        state = read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda *a, **k: shown(), cgroup_root=Path(self.temp.name) / "no-cgroup-here")
        self.assertFalse({"unit_swap_bytes", "unit_oom_kills"} & set(state))


class WireTests(unittest.TestCase):
    def report(self, **fields) -> dict:
        report = good_report()
        report["services"] = [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model", "active": "active", "main_pid": 1, "since": None, "restarts": 0, **fields}]
        return report

    def test_the_new_optional_fields_validate_and_old_reports_still_do(self) -> None:
        worker_protocol.validate("report", self.report())
        worker_protocol.validate("report", self.report(unit_swap_bytes=0, unit_oom_kills=0))
        worker_protocol.validate("report", self.report(unit_swap_bytes=2**63 - 1, unit_oom_kills=2**63 - 1))

    def test_a_malformed_value_is_refused_by_the_protocol(self) -> None:
        for name in ("unit_swap_bytes", "unit_oom_kills"):
            for value in (-1, 2**63, 1.5, "5", True, None, [1]):
                with self.subTest((name, value)), self.assertRaises(ConductorError):
                    worker_protocol.validate("report", self.report(**{name: value}))


def with_unit(body: dict, swap=None, oom=None, **raw) -> dict:
    entry = body["services"][0]
    if swap is not None:
        entry["unit_swap_bytes"] = swap
    if oom is not None:
        entry["unit_oom_kills"] = oom
    entry.update(raw)
    return body


class RemoteWorld(remote.World):
    def send(self, uswap=None, uoom=None, **changes) -> None:
        """uswap/uoom are the model server's own swap-out and oom-kill counters (FC-49r4c wire: unit_swap_out_bytes, unit_oom_kills); neither given = a worker too old to send them,
        one given = the other counter is missing from the entry."""
        body = remote.report(own=uswap is not None or uoom is not None, **changes)
        entry = body["services"][0]
        for wire, value in (("unit_swap_out_bytes", uswap), ("unit_oom_kills", uoom)):
            if value is None:
                entry.pop(wire, None)
            else:
                entry[wire] = value
        self.enrollment.record_report(remote.MACHINE, body)

    def tamper(self, **fields) -> None:
        """Write a malformed service entry straight into the stored report (the protocol would have refused it on the way in)."""
        row = self.db.query("SELECT services_json FROM machine_identities WHERE machine_id=?", (remote.MACHINE,))[0][0]
        services = json.loads(row)
        services[0].update(fields)
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET services_json=? WHERE machine_id=?", (json.dumps(services), remote.MACHINE))

    def window(self, before: dict, after: dict) -> tuple[dict, dict]:
        self.send(**before)
        first = self.read()
        self.advance(seconds=60)
        self.send(**after)
        return derive_remote_telemetry(first, self.read(), 1200)


class RemoteUnitJudgeTests(RemoteWorld):
    def test_the_reading_carries_the_units_numbers(self) -> None:
        self.send(uswap=300, uoom=4)
        unit = self.read()
        self.assertEqual((300, 4), (unit["memory"]["swap_out_bytes"], unit["memory"]["oom_kills"]))

    def test_a_reading_without_them_has_no_such_keys(self) -> None:
        self.send()
        self.assertFalse({"UnitSwapBytes", "UnitOomKill"} & set(self.read()["unit"]))

    def test_unit_swap_growth_over_the_bound_is_the_verdict_even_when_the_host_is_quiet(self) -> None:
        telemetry, detail = self.window({"uswap": 100, "uoom": 0}, {"uswap": 100 + 1001, "uoom": 0})
        self.assertEqual((1001, False), (telemetry["swap_delta_bytes"], telemetry["oom"]))
        self.assertTrue(any("own swap-out (its unit's memory group) was 1001 bytes, above the bound of 1000" in reason for reason in telemetry_violations(telemetry, POLICY, detail)))
        self.assertIn("unit memory group", detail["caveat"])
        self.assertNotIn(NOTE, detail["caveat"])

    def test_host_wide_swap_and_oom_are_context_only_when_the_unit_is_judged(self) -> None:
        telemetry, detail = self.window({"uswap": 100, "uoom": 3, "swap_out": 500, "oom": 0}, {"uswap": 100, "uoom": 3, "swap_out": 500 + 10**9, "oom": 9})
        self.assertEqual({"oom": False, "restart_count": 0, "latency_ms": 1200, "swap_delta_bytes": 0}, telemetry)
        self.assertEqual([], telemetry_violations(telemetry, POLICY))
        self.assertEqual({"swap_out_bytes_delta": 10**9, "oom_kill_rose": True, "swap_used_bytes_delta": 0}, detail["host_context"])

    def test_a_unit_oom_kill_is_the_verdict_even_when_the_host_counter_is_flat(self) -> None:
        telemetry, _ = self.window({"uswap": 0, "uoom": 1}, {"uswap": 0, "uoom": 2})
        self.assertIs(True, telemetry["oom"])
        self.assertTrue(any("out-of-memory kill" in reason for reason in telemetry_violations(telemetry, POLICY)))

    def test_a_lower_unit_swap_out_or_oom_counter_is_unknown(self) -> None:
        """FC-49r4c R1: the swap-out figure is a cumulative counter, so a lower value is not "no growth" but unknown (the old gauge rule is gone)."""
        telemetry, detail = self.window({"uswap": 900, "uoom": 5}, {"uswap": 100, "uoom": 1})
        self.assertEqual((None, None), (telemetry["swap_delta_bytes"], telemetry["oom"]))
        self.assertTrue(any("lower than before" in note for note in detail["notes"]))
        self.assertTrue(any("out-of-memory counter could not be read" in reason for reason in telemetry_violations(telemetry, POLICY)))

    def test_a_reboot_still_makes_everything_unknown(self) -> None:
        telemetry, _ = self.window({"uswap": 0, "uoom": 0}, {"uswap": 0, "uoom": 0, "boot": "boot-b"})
        self.assertEqual((1, None, None), (telemetry["restart_count"], telemetry["oom"], telemetry["swap_delta_bytes"]))

    def test_a_container_oom_kill_still_counts_with_unit_numbers(self) -> None:
        box = {"name": "box-a", "restart_count": 0, "oom_killed": False}
        self.send(uswap=0, uoom=0, container=box)
        before = self.read()
        self.advance(seconds=60)
        self.send(uswap=0, uoom=0, container={**box, "restart_count": 1, "oom_killed": True})
        telemetry, _ = derive_remote_telemetry(before, self.read(), 5)
        self.assertIs(True, telemetry["oom"])


class RemoteFallbackTests(RemoteWorld):
    """FC-49r4c D5: the host-wide fallback for missing unit numbers is removed in the remote path: a missing number is unknown, and the machine's counters never judge."""

    def test_without_unit_numbers_the_verdict_is_unknown_and_the_host_wide_counters_do_not_judge(self) -> None:
        telemetry, detail = self.window({}, {"swap_out": 500 + 1001})
        self.assertEqual((None, None), (telemetry["swap_delta_bytes"], telemetry["oom"]))
        self.assertEqual(1001, detail["host_context"]["swap_out_bytes_delta"])
        self.assertIn("never judge", detail["caveat"])
        self.assertTrue(any("worker too old" in note for note in detail["notes"]))
        self.assertTrue(any("could not" in reason for reason in telemetry_violations(telemetry, POLICY)))

    def test_only_one_of_the_two_unit_fields_is_unknown_for_both(self) -> None:
        telemetry, detail = self.window({"uswap": 0}, {"uswap": 0, "uoom": 1})
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertTrue(any("unit_oom_kills" in note for note in detail["notes"]))

    def test_a_field_missing_from_one_reading_only_is_unknown_never_reads_zero(self) -> None:
        telemetry, detail = self.window({}, {"uswap": 5000, "uoom": 0})
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertTrue(any("worker too old" in note for note in detail["notes"]))


class RemoteMalformedTests(RemoteWorld):
    def test_a_present_but_malformed_value_refuses_the_reading(self) -> None:
        for field in ("unit_swap_bytes", "unit_oom_kills"):
            for value in (-1, 2**63, 1.5, "5", True, None, [1], {"a": 1}):
                with self.subTest((field, value)):
                    self.send(uswap=1, uoom=1)
                    self.tamper(**{field: value})
                    with self.assertRaises(QualificationRefusal) as caught:
                        self.read()
                    self.assertEqual(CODE, caught.exception.code)
                    self.assertIn(field, str(caught.exception))

    def test_a_malformed_value_never_reads_as_healthy_in_the_window(self) -> None:
        self.send(uswap=0, uoom=0)
        before = self.read()
        self.advance(seconds=60)
        self.send(uswap=0, uoom=0)
        self.tamper(unit_swap_bytes="0")
        with self.assertRaises(QualificationRefusal):
            self.read()
        self.assertEqual(0, before["memory"]["swap_out_bytes"])


class LocalPathTests(CgroupWorld):
    def setUp(self) -> None:
        super().setUp()
        self.proc = Path(self.temp.name) / "proc"
        self.main_process(b"/usr/bin/model-server\0--port\0" + b"8080\0")

    def main_process(self, cmdline: bytes | None, pid: int = 42) -> None:
        folder = self.proc / str(pid)
        folder.mkdir(parents=True, exist_ok=True)
        if cmdline is None:
            (folder / "cmdline").unlink(missing_ok=True)
        else:
            (folder / "cmdline").write_bytes(cmdline)

    def read(self, group: str = CGROUP) -> dict:
        with mock.patch.object(run.subprocess, "run", lambda *a, **k: shown(group)):
            return run.read_unit_state("model-a.service", True, cgroup_root=self.root, proc_root=self.proc)

    def test_the_local_reader_asks_for_the_control_group_and_reads_the_same_numbers(self) -> None:
        seen: list[list[str]] = []
        with mock.patch.object(run.subprocess, "run", lambda command, **k: seen.append(command) or shown()):
            state = run.read_unit_state("model-a.service", True, cgroup_root=self.root, proc_root=self.proc)
        self.assertEqual(1, seen[0].count("ControlGroup"))
        memory = state["Memory"]      # FC-49r4c r4c2b: the worker's reading shape (cumulative swap-out, oom kills, generation), not the swap.current gauge
        self.assertEqual(("unit", 7, 10 * os.sysconf("SC_PAGE_SIZE"), 1234), (memory["memory_source"], memory["unit_oom_kills"], memory["unit_swap_out_bytes"], memory["unit_swap_bytes"]))
        self.assertRegex(memory["memory_generation"], "^[0-9a-f]{16}$")
        self.assertFalse({"UnitSwapBytes", "UnitOomKill"} & set(state))
        self.assertEqual(0, state["NRestarts"])

    def test_unreadable_unit_memory_is_left_out_of_the_local_reading(self) -> None:
        (self.unit_dir / "memory.events").unlink()
        self.put(swap="junk\n")
        self.assertEqual("cgroup_unreadable", self.read()["Memory"]["memory_problem"])
        self.assertEqual("cgroup_unreadable", self.read("/a/../b")["Memory"]["memory_problem"])
        self.assertNotIn("unit_swap_out_bytes", self.read("/a/../b")["Memory"])

    def test_a_unit_that_runs_a_container_client_reports_no_unit_numbers(self) -> None:
        """FC-HYG2b: `docker run` in the foreground under the unit leaves the server in the runtime's cgroup; the unit's numbers would read healthy."""
        for program in (b"/usr/bin/docker", b"docker", b"/usr/local/bin/podman", b"nerdctl"):
            with self.subTest(program=program):
                self.main_process(program + b"\0run\0--name\0model-a\0image\0")
                state = self.read()
                self.assertNotIn("Memory", state)
                self.assertIs(True, state["ContainerClient"])
                self.assertEqual(0, state["NRestarts"])

    def test_a_main_process_that_cannot_be_read_reports_no_unit_numbers(self) -> None:
        for cmdline in (None, b"", b"\0"):
            with self.subTest(cmdline=cmdline):
                self.main_process(cmdline)
                self.assertEqual({"memory_source": "unit", "memory_problem": "cgroup_unreadable"}, self.read()["Memory"])

    def test_a_container_client_unit_with_no_container_named_is_unknown_and_the_machine_only_gives_context(self) -> None:
        self.main_process(b"/usr/bin/docker\0run\0image\0")
        before = {"at": "t", "unit": self.read(), "oom_kill": 0, "swap_used_bytes": 0}
        self.put(swap="99999999\n")
        after = {"at": "t", "unit": self.read(), "oom_kill": 3, "swap_used_bytes": 10**9}
        for shot in (before, after):
            shot["memory"] = run.local_memory(run.Seams(), SimpleNamespace(container=None, service_unit="model-a.service"), shot["unit"])
        telemetry, detail = run.derive_telemetry(before, after, 10)
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertIn(run.NO_CONTAINER_NAMED, detail["notes"])
        self.assertEqual({"oom_kill_rose": True, "swap_used_bytes_delta": 10**9, "swap_out_bytes_delta": None}, detail["host_context"])

    def shot(self, *, swap=None, oom=None, host_swap_used=1000, host_oom=0) -> dict:
        unit = {"ActiveState": "active", "NRestarts": 0, "MainPID": 42, "ActiveEnterTimestamp": "x"}
        shot = {"at": "t", "unit": unit, "oom_kill": host_oom, "swap_used_bytes": host_swap_used}
        if swap is not None and oom is not None:
            shot["memory"] = {"state": "numbers", "source": "unit", "generation": "0123456789abcdef", "swap_out_bytes": swap, "oom_kills": oom}
        return shot

    def test_unit_numbers_judge_the_local_window(self) -> None:
        telemetry, detail = run.derive_telemetry(self.shot(swap=0, oom=0), self.shot(swap=2000, oom=0, host_swap_used=1000, host_oom=0), 10)
        self.assertEqual((2000, False), (telemetry["swap_delta_bytes"], telemetry["oom"]))
        self.assertIn("unit memory group", detail["caveat"])
        telemetry, detail = run.derive_telemetry(self.shot(swap=5, oom=0, host_swap_used=1000, host_oom=0), self.shot(swap=5, oom=0, host_swap_used=10**9, host_oom=4), 10)
        self.assertEqual((0, False), (telemetry["swap_delta_bytes"], telemetry["oom"]))
        self.assertEqual([], run.telemetry_violations(telemetry, POLICY))
        self.assertEqual({"swap_used_bytes_delta": 10**9 - 1000, "oom_kill_rose": True, "swap_out_bytes_delta": None}, detail["host_context"])
        telemetry, _ = run.derive_telemetry(self.shot(swap=0, oom=2), self.shot(swap=0, oom=3), 10)
        self.assertIs(True, telemetry["oom"])

    def test_without_unit_numbers_the_local_window_is_unknown_and_the_machine_never_judges(self) -> None:
        """FC-49r4c r4c2b: the host-wide fallback is gone; a local reading with no own numbers is unknown even when the machine's counters look bad."""
        telemetry, detail = run.derive_telemetry(self.shot(), self.shot(host_swap_used=1000 + 5000, host_oom=1), 10)
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertIn("never judge", detail["caveat"])
        self.assertEqual({"oom_kill_rose": True, "swap_used_bytes_delta": 5000, "swap_out_bytes_delta": None}, detail["host_context"])

    def test_malformed_unit_numbers_in_a_local_reading_are_unknown_never_healthy(self) -> None:
        for bad in (-1, "5", True, 1.5, 2**63, None):
            with self.subTest(bad):
                for wire in ("unit_swap_out_bytes", "unit_oom_kills"):
                    entry = {"memory_source": "unit", "memory_generation": "0123456789abcdef", "unit_swap_out_bytes": 0, "unit_oom_kills": 0, wire: bad}
                    memory = run.local_memory(run.Seams(), SimpleNamespace(container=None, service_unit="model-a.service"), {"Memory": entry})
                    telemetry, _ = run.derive_telemetry(self.shot(swap=0, oom=0), {**self.shot(), "memory": memory}, 10)
                    self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
                    self.assertEqual(2, len([r for r in run.telemetry_violations(telemetry, POLICY) if "could not" in r]))


if __name__ == "__main__":
    unittest.main()
