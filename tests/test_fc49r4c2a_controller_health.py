"""FC-49r4c r4c2a: the controller judges health from the model server's OWN cgroup numbers the worker sends; the machine-wide numbers are context only; anything missing or incoherent is unknown.

* Success shape: memory_source (unit | container, matching whether the entry names a container), memory_generation, unit_swap_out_bytes and unit_oom_kills, and no memory_problem.
* Problem shape: memory_source and exactly one known memory_problem code, no number.  Every other mix is unknown, with its own words.  No new field at all: "worker too old".
* Verdict: the server's oom counter must not rise; its swap-out growth must stay within max_swap_delta_bytes.  Unknown stays None.  A different generation or source across the window is unknown.
* Machine-wide oom_kill, swap_out_bytes and swap_used_bytes deltas go only in host_context (remote and local) and never judge.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from forgecommand import qualification_run as run
from forgecommand.qualification_run import QualificationRefusal, health_next, telemetry_violations
from forgecommand.remote_telemetry import CODE, MEMORY_PROBLEMS, WORKER_TOO_OLD, derive_remote_telemetry, judge_own_memory, parse_memory
from forgecommand.worker.services import read_machine_swap_out
from tests import test_fc46d_remote_telemetry as remote

BOUND = 268435456
POLICY = {"max_restarts": 0, "max_latency_ms": 60000, "max_swap_delta_bytes": BOUND}
GEN_A, GEN_B = "0123456789abcdef", "fedcba9876543210"
BOX = {"name": "box-a", "restart_count": 0, "oom_killed": False}


def numbers(source="unit", generation=GEN_A, swap=1000, oom=0, **more) -> dict:
    return {"memory_source": source, "memory_generation": generation, "unit_swap_out_bytes": swap, "unit_oom_kills": oom, **more}


def container(swap=1000, oom=0, generation=GEN_A, **more) -> dict:
    return {**numbers("container", generation, swap, oom, **more), "container": dict(BOX)}


class World(remote.World):
    def send(self, own=None, drop=(), **changes) -> None:
        body = remote.report(own=False, **changes)       # (the memory fields are exactly what the test passes)
        entry = body["services"][0]
        entry.update(own or {})
        for name in drop:
            entry.pop(name, None)
        self.enrollment.record_report(remote.MACHINE, body)

    def tamper(self, **fields) -> None:
        """Write a service entry straight into the stored report (the protocol would have refused some of these on the way in)."""
        row = self.db.query("SELECT services_json FROM machine_identities WHERE machine_id=?", (remote.MACHINE,))[0][0]
        services = json.loads(row)
        services[0].update(fields)
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET services_json=? WHERE machine_id=?", (json.dumps(services), remote.MACHINE))

    def window(self, before: dict | None, after: dict | None, *, host_before: dict | None = None, host_after: dict | None = None) -> tuple[dict, dict]:
        self.send(before, **(host_before or {}))
        first = self.read()
        self.advance(seconds=60)
        self.send(after, **(host_after or {}))
        return derive_remote_telemetry(first, self.read(), 1200)

    def assert_unknown(self, telemetry: dict, detail: dict, words: str) -> None:
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertTrue(any(words in note for note in detail["notes"]), (words, detail["notes"]))
        self.assertEqual(2, len([reason for reason in telemetry_violations(telemetry, POLICY) if "could not" in reason]))


class Run4Tests(World):
    def test_the_run_4_numbers_pass(self) -> None:
        """Other programs swapped out 826642432 bytes machine-wide; the server's container swapped out 9 MB."""
        telemetry, detail = self.window(container(swap=50_000_000), container(swap=50_000_000 + 9 * 1024 * 1024),
                                        host_before={"swap_out": 100}, host_after={"swap_out": 100 + 826642432})
        self.assertEqual({"oom": False, "restart_count": 0, "latency_ms": 1200, "swap_delta_bytes": 9 * 1024 * 1024}, telemetry)
        self.assertEqual([], telemetry_violations(telemetry, POLICY))
        self.assertEqual(826642432, detail["host_context"]["swap_out_bytes_delta"])
        self.assertIn("container memory group", detail["caveat"])
        self.assertIn("context only", detail["caveat"])

    def test_the_containers_own_swap_out_of_300_mb_fails(self) -> None:
        telemetry, detail = self.window(container(swap=0), container(swap=300 * 1024 * 1024), host_before={"swap_out": 100}, host_after={"swap_out": 100})
        self.assertEqual(300 * 1024 * 1024, telemetry["swap_delta_bytes"])
        self.assertIn(f"the model server's own swap-out (its container's memory group) was {300 * 1024 * 1024} bytes, above the bound of {BOUND}", telemetry_violations(telemetry, POLICY, detail))

    def test_the_swap_bound_is_inclusive(self) -> None:
        telemetry, _ = self.window(container(swap=0), container(swap=BOUND))
        self.assertEqual([], telemetry_violations(telemetry, POLICY))
        telemetry, _ = self.window(container(swap=0), container(swap=BOUND + 1))
        self.assertEqual(1, len(telemetry_violations(telemetry, POLICY)))

    def test_a_rise_of_the_servers_own_oom_kills_fails_even_when_the_machine_counter_is_flat(self) -> None:
        for kind, make in (("container", container), ("unit", lambda **k: numbers(**k))):
            with self.subTest(kind):
                telemetry, _ = self.window(make(oom=2), make(oom=3), host_before={"oom": 7}, host_after={"oom": 7})
                self.assertIs(True, telemetry["oom"])
                self.assertTrue(any("out-of-memory kill" in reason for reason in telemetry_violations(telemetry, POLICY)))
                self.advance(seconds=60)

    def test_a_flat_oom_counter_is_clean_however_much_the_machine_killed(self) -> None:
        telemetry, detail = self.window(container(oom=2), container(oom=2), host_before={"oom": 0}, host_after={"oom": 50})
        self.assertIs(False, telemetry["oom"])
        self.assertIs(True, detail["host_context"]["oom_kill_rose"])

    def test_a_unit_without_a_container_is_judged_the_same_way(self) -> None:
        telemetry, detail = self.window(numbers(swap=10), numbers(swap=10 + BOUND + 1))
        self.assertEqual(BOUND + 1, telemetry["swap_delta_bytes"])
        self.assertIn("unit memory group", detail["caveat"])

    def test_counters_that_went_down_are_unknown_never_zero(self) -> None:
        telemetry, detail = self.window(container(swap=900, oom=5), container(swap=100, oom=1))
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertEqual(2, len([note for note in detail["notes"] if "lower than before" in note]))


class HostContextTests(World):
    def test_machine_wide_deltas_only_ever_go_to_host_context(self) -> None:
        telemetry, detail = self.window(container(), container(), host_before={"oom": 1, "swap_used": 10, "swap_out": 500}, host_after={"oom": 9, "swap_used": 10**10, "swap_out": 500 + 10**10})
        self.assertEqual({"oom": False, "restart_count": 0, "latency_ms": 1200, "swap_delta_bytes": 0}, telemetry)
        self.assertEqual({"oom_kill_rose": True, "swap_out_bytes_delta": 10**10, "swap_used_bytes_delta": 10**10 - 10}, detail["host_context"])
        self.assertEqual([], telemetry_violations(telemetry, POLICY))

    def test_unknown_own_numbers_are_not_filled_in_from_the_machine(self) -> None:
        """The old fallback is gone: a worker that sends nothing about the server's memory is unknown, not judged by the machine's counters (here flat, so the old rule would have said healthy)."""
        telemetry, detail = self.window(None, None, host_before={"swap_out": 500}, host_after={"swap_out": 500})
        self.assert_unknown(telemetry, detail, WORKER_TOO_OLD)
        self.assertEqual(0, detail["host_context"]["swap_out_bytes_delta"])
        self.assertIn("never judge", detail["caveat"])

    def test_machine_counters_that_went_down_are_context_none_and_do_not_judge(self) -> None:
        telemetry, detail = self.window(container(), container(), host_before={"oom": 5, "swap_out": 900}, host_after={"oom": 1, "swap_out": 100})
        self.assertEqual((False, 0), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertEqual((None, None), (detail["host_context"]["oom_kill_rose"], detail["host_context"]["swap_out_bytes_delta"]))

    def test_a_reboot_makes_everything_unknown_including_the_context(self) -> None:
        telemetry, detail = self.window(container(), container(), host_after={"boot": "boot-b"})
        self.assertEqual((1, None, None), (telemetry["restart_count"], telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertEqual({None}, set(detail["host_context"].values()))

    def test_the_gauge_and_pressure_are_context_only(self) -> None:
        telemetry, detail = self.window(container(unit_swap_bytes=0, memory_full_stall_us=10), container(unit_swap_bytes=10**12, memory_full_stall_us=10**9))
        self.assertEqual([], telemetry_violations(telemetry, POLICY))
        self.assertEqual({"swap_current_bytes_delta": 10**12, "full_stall_us_delta": 10**9 - 10}, detail["own_memory_context"])

    def test_a_legacy_swap_gauge_alone_is_not_a_new_field(self) -> None:
        telemetry, detail = self.window({"unit_swap_bytes": 0, "unit_oom_kills": 0}, {"unit_swap_bytes": 9, "unit_oom_kills": 0})
        self.assert_unknown(telemetry, detail, WORKER_TOO_OLD)


class ParserTests(World):
    def parse(self, own: dict, named: bool | None = None) -> dict:
        return parse_memory(own, "container" in own if named is None else named, "model-a")

    def test_the_success_shape_in_both_sources(self) -> None:
        self.assertEqual({"state": "numbers", "source": "unit", "generation": GEN_A, "swap_out_bytes": 5, "oom_kills": 0}, self.parse(numbers(swap=5)))
        self.assertEqual({"state": "numbers", "source": "container", "generation": GEN_A, "swap_out_bytes": 0, "oom_kills": 2}, self.parse(container(swap=0, oom=2)))

    def test_every_known_problem_code_is_a_problem_with_its_words_and_no_numbers_are_kept(self) -> None:
        self.assertEqual(set(MEMORY_PROBLEMS), {"cgroup_v1", "cgroup_unreadable", "container_not_found", "container_not_running", "container_changed", "docker_refused", "docker_missing",
                                                 "cgroup_not_bound", "engine_not_local", "no_swap_counter"})
        for code in MEMORY_PROBLEMS:
            for source, extra in (("unit", {}), ("container", {"container": dict(BOX)})):
                with self.subTest((code, source)):
                    found = self.parse({"memory_source": source, "memory_problem": code, **extra})
                    self.assertEqual({"state": "problem", "source": source, "problem": code}, found)
                    self.assertEqual({"state": "problem", "source": source, "problem": code, "generation": GEN_A}, self.parse({"memory_source": source, "memory_problem": code, "memory_generation": GEN_A, **extra}))

    def test_every_mixed_or_contradictory_reading_is_unknown_with_its_own_words(self) -> None:
        problem = {"memory_source": "unit", "memory_problem": "cgroup_unreadable"}
        cases = (
            ("source says container but the entry names none", {**numbers("container")}, False, "does not match the service's entry"),
            ("source says unit but the entry names a container", {**numbers("unit")}, True, "does not match the service's entry"),
            ("a problem with a source that does not match", {"memory_source": "container", "memory_problem": "docker_refused"}, False, "does not match the service's entry"),
            ("problem and swap-out", {**problem, "unit_swap_out_bytes": 0}, False, "also memory numbers"),
            ("problem and oom kills", {**problem, "unit_oom_kills": 0}, False, "also memory numbers"),
            ("problem and every number", {**numbers("unit"), "memory_problem": "cgroup_v1"}, False, "also memory numbers"),
            ("problem and the gauge", {**problem, "unit_swap_bytes": 0}, False, "also memory numbers"),
            ("problem and pressure", {**problem, "memory_full_stall_us": 0}, False, "also memory numbers"),
            ("swap-out missing", {k: v for k, v in numbers().items() if k != "unit_swap_out_bytes"}, False, "unit_swap_out_bytes"),
            ("oom kills missing", {k: v for k, v in numbers().items() if k != "unit_oom_kills"}, False, "unit_oom_kills"),
            ("generation missing", {k: v for k, v in numbers().items() if k != "memory_generation"}, False, "memory_generation"),
            ("source only", {"memory_source": "unit"}, False, "incomplete"),
            ("no source with numbers", {k: v for k, v in numbers().items() if k != "memory_source"}, False, "no memory_source"),
            ("no source with a problem", {"memory_problem": "cgroup_v1"}, False, "no memory_source"),
            ("an unknown code", {"memory_source": "unit", "memory_problem": "mystery"}, False, "does not know"),
            ("an unknown source", {**numbers("pod")}, False, "does not know"),
            ("only the pressure", {"memory_full_stall_us": 5}, False, "no memory_source"),
        )
        for name, own, named, words in cases:
            with self.subTest(name):
                found = parse_memory(own, named, "model-a")
                self.assertEqual("unknown", found["state"], found)
                self.assertIn(words, found["words"])
                self.assertNotIn("mystery", found["words"])      # never echo what the worker said

    def test_no_new_field_at_all_is_a_worker_too_old(self) -> None:
        for own in ({}, {"unit_oom_kills": 3}, {"unit_swap_bytes": 3, "unit_oom_kills": 3}):
            with self.subTest(own):
                self.assertEqual({"state": "unknown", "words": WORKER_TOO_OLD}, self.parse(own, False))
        self.assertIn("upgrade the worker on that machine", WORKER_TOO_OLD)

    def test_a_value_of_the_wrong_kind_refuses_the_reading(self) -> None:
        for field, values in (("unit_swap_out_bytes", (-1, 2**63, 1.5, "5", True, None, [1])), ("unit_oom_kills", (-1, "0", True, None)), ("memory_full_stall_us", (-1, "0", None)),
                              ("unit_swap_bytes", (-1, "0", None)), ("memory_generation", ("short", "G" * 16, "0123456789ABCDEF", 5, None, "0123456789abcdef0")), ("memory_source", (5, None, ["unit"])),
                              ("memory_problem", (5, None, ["cgroup_v1"]))):
            for value in values:
                with self.subTest((field, value)):
                    self.send(container())
                    self.tamper(**{field: value})
                    with self.assertRaises(QualificationRefusal) as caught:
                        self.read()
                    self.assertEqual(CODE, caught.exception.code)
                    self.assertIn(field, str(caught.exception))

    def test_a_reading_that_is_read_carries_the_parsed_memory_and_no_unit_number_keys(self) -> None:
        self.send(container(unit_swap_bytes=7))
        shot = self.read()
        self.assertEqual({"state": "numbers", "source": "container", "generation": GEN_A, "swap_out_bytes": 1000, "oom_kills": 0, "swap_current_bytes": 7}, shot["memory"])
        self.assertFalse({"UnitSwapBytes", "UnitOomKill"} & set(shot["unit"]))


class WordsTests(World):
    """FC-49r4c D7: violations name the source, host-wide is one context line, and the Next names what to check."""

    def test_host_wide_swap_out_is_one_context_line_after_the_own_swap_violation(self) -> None:
        telemetry, detail = self.window(container(swap=0), container(swap=300 * 1024 * 1024), host_before={"swap_out": 100}, host_after={"swap_out": 100 + 826642432})
        reasons = telemetry_violations(telemetry, POLICY, detail, "machine-a")
        self.assertEqual(2, len(reasons), reasons)
        self.assertEqual("context, not judged: that machine's swap-out across all programs was 826642432 bytes", reasons[1])
        self.assertEqual("the model server itself swapped out: give it more memory headroom (free memory on machine machine-a, or raise the container's memory limit), then run again.",
                         health_next(telemetry, POLICY, detail, "machine-a"))

    def test_an_oom_names_the_servers_own_memory(self) -> None:
        telemetry, detail = self.window(container(oom=0), container(oom=1))
        self.assertEqual(["the model server's own out-of-memory kills (its container's memory group) rose during the window"], telemetry_violations(telemetry, POLICY, detail, "machine-a"))

    def test_every_problem_code_gives_one_sentence_with_its_words_and_its_fix_and_the_machine(self) -> None:
        for code, words in MEMORY_PROBLEMS.items():
            with self.subTest(code):
                telemetry, detail = self.window(container(), {"memory_source": "container", "memory_problem": code, "container": dict(BOX)})
                reasons = telemetry_violations(telemetry, POLICY, detail, "machine-a")
                self.assertEqual(1, len(reasons), reasons)
                self.assertTrue(reasons[0].startswith("the worker on machine machine-a could not read the model server's own memory (" + words + "): "), reasons[0])
                self.assertNotIn("that machine", reasons[0])
                self.assertTrue(health_next(telemetry, POLICY, detail, "machine-a").endswith(", then run again."))
                self.assertNotIn("edit", health_next(telemetry, POLICY, detail, "machine-a"))
                self.advance(seconds=60)

    def test_an_accepted_container_entry_with_a_memory_problem_and_no_restart_evidence_gets_the_right_words(self) -> None:
        refused = {"memory_source": "container", "memory_problem": "docker_refused", "container": {"name": "box-a"}}
        telemetry, detail = self.window(refused, refused)
        reasons = telemetry_violations(telemetry, POLICY, detail, "machine-a")
        self.assertEqual("the worker on machine machine-a could not read the model server's own memory (the container engine refused the worker's request): "
                         "allow the worker's user to use the container engine on machine machine-a", reasons[0])
        self.assertIsNone(telemetry["oom"])

    def test_a_worker_too_old_says_to_upgrade_it_on_the_machine(self) -> None:
        telemetry, detail = self.window({}, {})
        self.assertIn("upgrade the worker on machine machine-a", telemetry_violations(telemetry, POLICY, detail, "machine-a")[0])


class WindowTests(World):
    def test_every_problem_code_makes_the_window_unknown_with_that_codes_words(self) -> None:
        for code, words in MEMORY_PROBLEMS.items():
            with self.subTest(code):
                telemetry, detail = self.window(container(), {"memory_source": "container", "memory_problem": code, "container": dict(BOX)})
                self.assert_unknown(telemetry, detail, words)
                self.assertNotIn("upgrade", " ".join(detail["notes"]))
                self.advance(seconds=60)

    def test_a_problem_on_the_first_reading_alone_is_unknown_too(self) -> None:
        telemetry, detail = self.window({"memory_source": "unit", "memory_problem": "cgroup_v1"}, numbers())
        self.assert_unknown(telemetry, detail, MEMORY_PROBLEMS["cgroup_v1"])

    def test_a_worker_without_docker_access_is_a_memory_problem_not_a_restart_evidence_refusal(self) -> None:
        """The worker leaves the container's restart evidence out when the engine refuses it; with a memory_problem that reason is the one the run shows."""
        refused = {"memory_source": "container", "memory_problem": "docker_refused", "container": {"name": "box-a"}}
        telemetry, detail = self.window(refused, refused)
        self.assert_unknown(telemetry, detail, MEMORY_PROBLEMS["docker_refused"])
        self.assertIsNone(telemetry["oom"])

    def test_missing_container_evidence_without_a_problem_still_refuses(self) -> None:
        self.send({**numbers("container"), "container": {"name": "box-a"}})
        with self.assertRaises(QualificationRefusal):
            self.read()

    def test_a_replaced_container_is_unknown_with_one_plain_reason(self) -> None:
        telemetry, detail = self.window(container(generation=GEN_A, swap=0), container(generation=GEN_B, swap=0))
        self.assert_unknown(telemetry, detail, "the model server's container was replaced during the window")
        self.assertIn("could not be judged", detail["caveat"])

    def test_a_replaced_unit_process_is_unknown_too(self) -> None:
        telemetry, detail = self.window(numbers(generation=GEN_A), numbers(generation=GEN_B))
        self.assert_unknown(telemetry, detail, "the model server's service process was replaced during the window")

    def test_a_source_that_differs_across_the_window_is_unknown(self) -> None:
        telemetry, detail = self.window(numbers("unit"), container())
        self.assert_unknown(telemetry, detail, "differs between the two readings")

    def test_an_old_worker_in_either_reading_is_unknown(self) -> None:
        for before, after in ((None, numbers()), (numbers(), None)):
            with self.subTest((before, after)):
                telemetry, detail = self.window(before, after)
                self.assert_unknown(telemetry, detail, WORKER_TOO_OLD)
                self.advance(seconds=60)

    def test_an_incoherent_reading_in_the_window_is_unknown_and_its_words_are_in_the_notes(self) -> None:
        telemetry, detail = self.window(numbers(), {**numbers(), "memory_problem": "cgroup_v1"})
        self.assert_unknown(telemetry, detail, "also memory numbers")

    def test_a_container_oom_kill_still_counts_when_the_memory_group_is_unknown(self) -> None:
        self.send(container())
        before = self.read()
        self.advance(seconds=60)
        self.send({"memory_source": "container", "memory_problem": "container_changed", "container": {**BOX, "restart_count": 1, "oom_killed": True}})
        telemetry, _ = derive_remote_telemetry(before, self.read(), 5)
        self.assertIs(True, telemetry["oom"])
        self.assertIsNone(telemetry["swap_delta_bytes"])

    def test_a_snapshot_missing_memory_is_unknown(self) -> None:
        self.send(container())
        good = self.read()
        bare = {key: value for key, value in good.items() if key != "memory"}
        telemetry, detail = derive_remote_telemetry(bare, good, 5)
        self.assert_unknown(telemetry, detail, "no information about the model server's own memory")

    def test_judge_own_memory_directly(self) -> None:
        one = {"state": "numbers", "source": "unit", "generation": GEN_A, "swap_out_bytes": 5, "oom_kills": 1}
        self.assertEqual(({"oom": False, "swap": 0}, []), judge_own_memory(one, dict(one)))
        self.assertEqual(({"oom": True, "swap": 7}, []), judge_own_memory(one, {**one, "oom_kills": 2, "swap_out_bytes": 12}))
        for bad in (None, "x", {}, {"state": "weird"}):
            judged, notes = judge_own_memory(one, bad)
            self.assertEqual(({"oom": None, "swap": None}, 1), (judged, len(notes)))


class LocalContextTests(unittest.TestCase):
    def shot(self, *, swap_out=None, swap_used=1000, host_oom=0, swap=0, oom=0) -> dict:
        shot = {"at": "t", "unit": {"ActiveState": "active", "NRestarts": 0, "MainPID": 42, "ActiveEnterTimestamp": "x"}, "oom_kill": host_oom, "swap_used_bytes": swap_used,
                "memory": {"state": "numbers", "source": "unit", "generation": GEN_A, "swap_out_bytes": swap, "oom_kills": oom}}
        if swap_out is not None:
            shot["swap_out_bytes"] = swap_out
        return shot

    def test_the_local_snapshot_reads_the_machine_swap_out_through_the_shared_reader(self) -> None:
        readers = run.TelemetryReaders(lambda unit, system: {"ActiveState": "active"}, lambda: 1, lambda: 2, lambda: 3)
        shot = run.telemetry_snapshot(run.Seams(readers=readers, clock=lambda: run.datetime(2026, 11, 1, tzinfo=run.UTC)), mock.Mock(service_unit="u.service", system_service=False))
        self.assertEqual((1, 2, 3), (shot["oom_kill"], shot["swap_used_bytes"], shot["swap_out_bytes"]))
        with mock.patch.object(run, "read_machine_swap_out", return_value=826642432):
            self.assertEqual(826642432, run.read_swap_out_bytes())
        with mock.patch.object(run, "read_machine_swap_out", return_value=None), self.assertRaises(run.TelemetryUnavailable):
            run.read_swap_out_bytes()
        self.assertIs(read_machine_swap_out, run.read_machine_swap_out)
        self.assertIs(run.read_swap_out_bytes, run.Seams().readers.swap_out_bytes)

    def test_an_unreadable_machine_swap_out_is_unavailable_never_zero_and_a_reader_less_snapshot_has_no_key(self) -> None:
        def broken() -> int:
            raise run.TelemetryUnavailable("no vmstat")
        base = dict(unit_state=lambda unit, system: {"ActiveState": "active"}, oom_kill=lambda: 1, swap_used_bytes=lambda: 2)
        seams = run.Seams(readers=run.TelemetryReaders(swap_out_bytes=broken, **base), clock=lambda: run.datetime(2026, 11, 1, tzinfo=run.UTC))
        shot = run.telemetry_snapshot(seams, mock.Mock(service_unit="u.service", system_service=False))
        self.assertIsNone(shot["swap_out_bytes"])
        self.assertIn("swap_out_bytes", shot["unavailable"])
        shot = run.telemetry_snapshot(run.Seams(readers=run.TelemetryReaders(**base), clock=seams.clock), mock.Mock(service_unit="u.service", system_service=False))
        self.assertNotIn("swap_out_bytes", shot)

    def test_the_local_machine_swap_out_delta_is_context_only(self) -> None:
        telemetry, detail = run.derive_telemetry(self.shot(swap_out=100), self.shot(swap_out=100 + 826642432), 10)
        self.assertEqual({"oom": False, "restart_count": 0, "latency_ms": 10, "swap_delta_bytes": 0}, telemetry)
        self.assertEqual([], telemetry_violations(telemetry, POLICY))
        self.assertEqual(826642432, detail["host_context"]["swap_out_bytes_delta"])

    def test_a_lower_or_unread_local_swap_out_is_none_in_the_context(self) -> None:
        for before, after in ((self.shot(swap_out=900), self.shot(swap_out=100)), (self.shot(swap_out=900), self.shot())):
            _, detail = run.derive_telemetry(before, after, 10)
            self.assertIsNone(detail["host_context"]["swap_out_bytes_delta"])

    def test_without_the_reading_the_local_context_value_is_none(self) -> None:
        _, detail = run.derive_telemetry(self.shot(), self.shot(), 10)
        self.assertIsNone(detail["host_context"]["swap_out_bytes_delta"])

    def test_the_local_unknown_words_do_not_tell_anyone_to_upgrade_a_worker(self) -> None:
        self.assertNotIn("upgrade", run.LOCAL_MEMORY_NOT_READ)
        _, detail = run.derive_telemetry({**self.shot(), "memory": None}, {**self.shot(), "memory": None}, 10)
        self.assertNotIn("upgrade", detail["caveat"])


if __name__ == "__main__":
    unittest.main()
