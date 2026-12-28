"""FC-49r4c r4c1a: the worker reads a cgroup's swap-out as a cumulative counter (``pswpout`` x page size), never from the ``memory.swap.current`` gauge.

* R1: swap-out followed by swap-in between two readings is still counted; ``memory.swap.current`` is context only.
* R2: a unit's generation is stable for the same ControlGroup and MainPID, changes with a new MainPID, and never contains the path.
* A problem is a fixed code and carries no numbers; unknown is absent, never 0.
"""
from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import worker_protocol
from forgecommand.worker.services import ServiceEntry, read_cgroup_memory, read_machine_swap_out, read_unit_state, unit_memory_generation

GROUP = "/system.slice/model-server-1.service"
ENTRY = ServiceEntry(name="model-server-1", unit="model-server-1.service", scope="system", endpoint="local-model")
EVENTS = "low 0\nhigh 0\nmax 0\noom 2\noom_kill 7\noom_group_kill 0\n"
PRESSURE = "some avg10=0.00 avg60=0.00 avg300=0.00 total=111\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=4242\n"
PROBLEMS = {"cgroup_unreadable", "cgroup_v1", "no_swap_counter"}


def shown(group: str = GROUP, pid: int = 42) -> SimpleNamespace:
    return SimpleNamespace(stdout=f"ActiveState=active\nMainPID={pid}\nActiveEnterTimestamp=Thu 2026-10-01 00:00:00 UTC\nNRestarts=0\nControlGroup={group}\n", returncode=0)


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "cgroup"
        self.folder = self.root / GROUP.lstrip("/")
        self.folder.mkdir(parents=True)
        (self.root / "cgroup.controllers").write_text("cpu memory io\n")
        self.put(stat="anon 1\nfile 2\npswpout 2304\npswpin 0\n", events=EVENTS, swap="0\n", pressure=PRESSURE)

    def put(self, **files: str) -> None:
        names = {"stat": "memory.stat", "events": "memory.events", "swap": "memory.swap.current", "pressure": "memory.pressure"}
        for key, text in files.items():
            (self.folder / names[key]).write_text(text)

    def read(self, group: str = GROUP, **kwargs) -> dict:
        return read_cgroup_memory(group, self.root, page_size=kwargs.pop("page_size", 4096), **kwargs)

    def assert_problem(self, code: str, result: dict) -> None:
        self.assertEqual({"memory_problem": code}, result)      # exactly the code, no number at all


class CounterTests(World):
    def test_the_numbers_are_pages_times_page_size(self) -> None:
        result = self.read()
        self.assertEqual({"unit_swap_out_bytes": 2304 * 4096, "unit_oom_kills": 7, "memory_full_stall_us": 4242, "unit_swap_bytes": 0}, result)
        self.assertEqual(2304 * 65536, self.read(page_size=65536)["unit_swap_out_bytes"])

    def test_the_default_page_size_is_the_machines(self) -> None:
        self.assertEqual(2304 * os.sysconf("SC_PAGE_SIZE"), read_cgroup_memory(GROUP, self.root)["unit_swap_out_bytes"])

    def test_r1_swap_out_then_swap_in_is_still_counted(self) -> None:
        first = self.read()
        self.put(stat="pswpout 2304\n", swap="0\n")
        self.put(stat="pswpout 4608\n", swap="9437184\n")           # 2304 more pages go out, the gauge goes up ...
        peak = self.read()
        self.put(swap="0\n")                                        # ... and swap-in brings the gauge back to where it began
        after = self.read()
        self.assertEqual(0, after["unit_swap_bytes"])
        self.assertEqual(2304 * 4096, after["unit_swap_out_bytes"] - first["unit_swap_out_bytes"])
        self.assertEqual(after["unit_swap_out_bytes"], peak["unit_swap_out_bytes"])
        self.assertEqual(9437184, peak["unit_swap_bytes"])

    def test_the_gauge_alone_is_never_a_swap_out_number(self) -> None:
        self.put(stat="anon 1\n", swap="5000000\n")
        self.assert_problem("no_swap_counter", self.read())

    def test_context_numbers_are_optional_and_never_zero_when_unreadable(self) -> None:
        for name in ("memory.pressure", "memory.swap.current"):
            (self.folder / name).unlink()
        self.assertEqual({"unit_swap_out_bytes": 2304 * 4096, "unit_oom_kills": 7}, self.read())
        for text in ("", "some total=5\n", "full total=abc\n", "full total=1\nfull total=2\n", "full avg10=0\n", "full total=-1\n"):
            with self.subTest(text):
                self.put(pressure=text)
                self.assertNotIn("memory_full_stall_us", self.read())
        for text in ("max\n", "abc\n", "1\n2\n", ""):
            with self.subTest(text):
                self.put(swap=text)
                self.assertNotIn("unit_swap_bytes", self.read())

    def test_a_real_zero_is_a_zero(self) -> None:
        self.put(stat="pswpout 0\n", events="oom_kill 0\n")
        self.assertEqual((0, 0), tuple(self.read()[k] for k in ("unit_swap_out_bytes", "unit_oom_kills")))


class ProblemTests(World):
    def test_malformed_or_repeated_pswpout_lines_are_unreadable(self) -> None:
        for text in ("pswpout abc\n", "pswpout -3\n", "pswpout 1 2\n", "pswpout\n", "pswpout 1\npswpout 2\n", "pswpout " + "9" * 30 + "\n", "pswpout ١٢٣\n", "pswpout 1.5\n"):
            with self.subTest(text):
                self.put(stat=text)
                self.assert_problem("cgroup_unreadable", self.read())

    def test_malformed_missing_or_repeated_oom_kill_lines_are_unreadable(self) -> None:
        for text in ("low 0\nhigh 0\n", "oom_kill abc\n", "oom_kill -3\n", "oom_kill 1\noom_kill 2\n", "oom_kill\n", "oom_kill 1 2\n", ""):
            with self.subTest(text):
                self.put(events=text)
                self.assert_problem("cgroup_unreadable", self.read())

    def test_a_page_count_that_overflows_with_the_page_size_is_unreadable(self) -> None:
        self.put(stat=f"pswpout {2**63 - 1}\n")
        self.assert_problem("cgroup_unreadable", self.read())

    def test_an_unknown_page_size_is_unreadable(self) -> None:
        for size in (0, -1, True, 2**40):
            with self.subTest(size):
                self.assert_problem("cgroup_unreadable", self.read(page_size=size))

    def test_missing_files_are_unreadable(self) -> None:
        for name in ("memory.stat", "memory.events"):
            self.setUp()
            (self.folder / name).unlink()
            with self.subTest(name):
                self.assert_problem("cgroup_unreadable", self.read())

    def test_a_file_that_is_a_symlink_is_not_followed(self) -> None:
        outside = Path(self.temp.name) / "elsewhere"
        outside.write_text("pswpout 5\n")
        (self.folder / "memory.stat").unlink()
        (self.folder / "memory.stat").symlink_to(outside)
        self.assert_problem("cgroup_unreadable", self.read())

    def test_non_ascii_junk_is_unreadable(self) -> None:
        (self.folder / "memory.stat").write_bytes(b"pswpout \xff\xfe\n")
        self.assert_problem("cgroup_unreadable", self.read())

    def test_cgroup_v1_has_no_controllers_file_at_the_root(self) -> None:
        (self.root / "cgroup.controllers").unlink()
        self.assert_problem("cgroup_v1", self.read())

    def test_no_pswpout_line_is_no_swap_counter(self) -> None:
        self.put(stat="anon 1\nfile 2\n")
        self.assert_problem("no_swap_counter", self.read())

    def test_unsafe_paths_are_unreadable(self) -> None:
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        for name, text in (("memory.stat", "pswpout 5\n"), ("memory.events", "oom_kill 5\n")):
            (outside / name).write_text(text)
        (self.root / "link").symlink_to(outside)                    # a symbolic link under the root that leaves it
        (self.root / "rootlink").symlink_to(self.root)              # one that resolves to the root itself
        for group in (None, 5, "", "/", "relative/path", "/system.slice/../../outside", "/a/./b", "/" + "a" * 600, "/system.slice/\x00x",
                      "//system.slice//model-server-1.service", "/link", "/rootlink", "/missing.service", "/system.slice/model-server-1.service/../.."):
            with self.subTest(group):
                self.assert_problem("cgroup_unreadable", self.read(group))

    def test_a_missing_root_is_unreadable_and_a_problem_never_carries_text_or_numbers(self) -> None:
        self.assert_problem("cgroup_unreadable", read_cgroup_memory(GROUP, Path(self.temp.name) / "none", page_size=4096))
        for edit in (lambda: self.put(stat="x\n"), lambda: (self.root / "cgroup.controllers").unlink()):
            edit()
            result = self.read()
            self.assertEqual(["memory_problem"], list(result))
            self.assertIn(result["memory_problem"], PROBLEMS)


class UnitStateTests(World):
    def state(self, group: str = GROUP, pid: int = 42, entry: ServiceEntry = ENTRY) -> dict:
        return read_unit_state(entry, systemctl="/bin/systemctl", run=lambda *a, **k: shown(group, pid), cgroup_root=self.root)

    def test_a_unit_entry_reports_source_generation_and_numbers(self) -> None:
        state = self.state()
        self.assertEqual("unit", state["memory_source"])
        self.assertEqual(2304 * os.sysconf("SC_PAGE_SIZE"), state["unit_swap_out_bytes"])
        self.assertEqual((7, 0, 4242), (state["unit_oom_kills"], state["unit_swap_bytes"], state["memory_full_stall_us"]))
        self.assertNotIn("memory_problem", state)

    def test_r2_same_group_and_pid_give_the_same_generation_and_a_new_pid_a_different_one(self) -> None:
        first = self.state()["memory_generation"]
        self.assertEqual(first, self.state()["memory_generation"])
        self.assertNotEqual(first, self.state(pid=43)["memory_generation"])
        self.assertRegex(first, r"^[0-9a-f]{16}$")
        self.assertEqual(hashlib.sha256(f"unit:{GROUP}:42".encode()).hexdigest()[:16], first)

    def test_the_generation_never_contains_the_path_or_the_pid(self) -> None:
        state = self.state()
        for value in map(str, state.values()):
            self.assertNotIn("model-server-1", value)
            self.assertNotIn("system.slice", value)
        self.assertNotEqual(unit_memory_generation("/a.slice/b.service", 1), unit_memory_generation("/a.slice/b.service", 2))
        self.assertNotEqual(unit_memory_generation("/a.slice/b.service", 1), unit_memory_generation("/a.slice/c.service", 1))

    def test_an_unknown_group_or_main_pid_is_a_problem_with_no_numbers(self) -> None:
        for group, pid in (("", 42), (GROUP, 0), (GROUP, -1)):
            with self.subTest((group, pid)):
                state = self.state(group, pid)
                self.assertEqual("cgroup_unreadable", state["memory_problem"])
                self.assertEqual("unit", state["memory_source"])
                self.assertFalse({"memory_generation", "unit_swap_out_bytes", "unit_oom_kills", "unit_swap_bytes", "memory_full_stall_us"} & set(state))
        text = SimpleNamespace(stdout="ActiveState=active\nMainPID=abc\nControlGroup=" + GROUP + "\n", returncode=0)
        state = read_unit_state(ENTRY, systemctl="/bin/systemctl", run=lambda *a, **k: text, cgroup_root=self.root)
        self.assertEqual("cgroup_unreadable", state["memory_problem"])
        self.assertNotIn("memory_generation", state)

    def test_a_cgroup_problem_keeps_the_generation_and_the_rest_of_the_state(self) -> None:
        self.put(stat="anon 1\n")
        state = self.state()
        self.assertEqual("no_swap_counter", state["memory_problem"])
        self.assertIn("memory_generation", state)
        self.assertEqual(42, state["main_pid"])
        self.assertFalse({"unit_swap_out_bytes", "unit_oom_kills", "unit_swap_bytes"} & set(state))

    def test_a_container_entry_never_reports_the_units_own_numbers(self) -> None:      # r4c1b: it reports the container's own cgroup (tests/test_fc49r4c1b_container_memory.py), or one problem
        entry = ServiceEntry(name="model-server-1", unit="model-server-1.service", scope="system", endpoint="local-model", container="model-server-1-ctr")
        state = read_unit_state(entry, systemctl="/bin/systemctl", docker="/bin/docker", run=lambda *a, **k: shown(), cgroup_root=self.root, environ={})
        self.assertEqual(("container", "docker_refused"), (state["memory_source"], state["memory_problem"]))      # docker's answer here is not an inspect document
        self.assertFalse({"unit_swap_out_bytes", "unit_oom_kills", "unit_swap_bytes", "memory_full_stall_us"} & set(state))


class MachineSwapOutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "vmstat"

    def test_pages_times_page_size(self) -> None:
        self.path.write_text("pgpgin 5\npswpin 3\npswpout 2304\noom_kill 0\n")
        self.assertEqual(2304 * 4096, read_machine_swap_out(self.path, page_size=4096))
        self.assertEqual(2304 * os.sysconf("SC_PAGE_SIZE"), read_machine_swap_out(self.path))

    def test_zero_is_zero_and_anything_unreadable_is_none(self) -> None:
        self.path.write_text("pswpout 0\n")
        self.assertEqual(0, read_machine_swap_out(self.path, page_size=4096))
        for text in ("", "pgpgin 5\n", "pswpout abc\n", "pswpout -1\n", "pswpout 1\npswpout 2\n", "pswpout\n", f"pswpout {2**63 - 1}\n"):
            with self.subTest(text):
                self.path.write_text(text)
                self.assertIsNone(read_machine_swap_out(self.path, page_size=4096))
        self.assertIsNone(read_machine_swap_out(Path(self.temp.name) / "missing", page_size=4096))
        self.path.write_bytes(b"pswpout \xff\n")
        self.assertIsNone(read_machine_swap_out(self.path, page_size=4096))
        self.path.write_text("pswpout 1\n")
        self.assertIsNone(read_machine_swap_out(self.path, page_size=0))


class WireTests(World):
    def report(self, state: dict) -> dict:
        from tests.worker_world import good_report
        report = good_report()
        report["services"] = [{"name": "model-server-1", "unit": "model-server-1.service", "scope": "system", "endpoint": "local-model", **state}]
        return report

    def test_what_the_worker_sends_validates_and_bad_values_do_not(self) -> None:
        worker_protocol.validate("report", self.report(UnitStateTests.state(self)))             # numbers
        self.put(stat="anon 1\n")
        worker_protocol.validate("report", self.report(UnitStateTests.state(self)))             # a problem code
        for bad in ({"memory_source": "host"}, {"memory_generation": "/system.slice/x"}, {"memory_generation": "ABCDEF0123456789"}, {"memory_problem": "the path /x was unreadable"},
                    {"unit_swap_out_bytes": -1}, {"unit_swap_out_bytes": "5"}, {"memory_full_stall_us": 1.5}):
            with self.subTest(bad), self.assertRaises(Exception):
                worker_protocol.validate("report", self.report({"active": "active", **bad}))


if __name__ == "__main__":
    unittest.main()
