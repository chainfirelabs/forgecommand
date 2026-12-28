"""FC-47i: the HTTP-only roles of a qualification run go side by side up to the endpoint's slot count; the agent roles run one at a time afterwards;
the evidence keeps the configured role order; an agent role counts down while it waits."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import qualification_run as run, qualification_suite as suite
from tests.test_qualification_run import RunWorld, setUpModule as _base_setup

HTTP_ROLES = [suite.ANSWER_ROLE, suite.VISION_ROLE, suite.PLANNER_ROLE]
WAIT = 5.0   # an upper bound for a test that would otherwise hang; passing tests never wait this long


def setUpModule() -> None:
    _base_setup()


def passing(role: str) -> dict:
    return {"id": "W-" + role, "name": role, "role": role, "result": "PASS", "details": {}}


class Harness:
    """Fake role cases behind ``run._run_roles``: every role records when it started and ended and can be told to wait for something."""

    def __init__(self, roles: list[str], slots) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.pre = SimpleNamespace(roles=roles, endpoint=SimpleNamespace(endpoint_id="ep-1", slots=slots))
        self.events: list[dict] = []
        self.lock = threading.Lock()
        self.active = 0
        self.peak = 0
        self.log: list[str] = []
        self.waits: dict[str, callable] = {}
        self.raises: dict[str, Exception] = {}
        self.cancel = False

    def seams(self, **overrides) -> run.Seams:
        values = dict(on_progress=self.events.append, should_cancel=lambda: self.cancel, worker_timeout=900.0)
        values.update(overrides)
        return run.Seams(**values)

    def fake(self, role: str):
        def case(*_args, **_kwargs) -> dict:
            with self.lock:
                self.active += 1
                self.peak = max(self.peak, self.active)
                self.log.append("start " + role)
            try:
                if role in self.waits:
                    self.waits[role]()
                if role in self.raises:
                    raise self.raises[role]
                return passing(role)
            finally:
                with self.lock:
                    self.active -= 1
                    self.log.append("end " + role)
        return case

    def execute(self, protocol_ok: bool = True, **overrides) -> list[dict]:
        with patch.object(run, "run_answer_case", self.fake(suite.ANSWER_ROLE)), patch.object(run, "run_vision_case", self.fake(suite.VISION_ROLE)), \
                patch.object(run, "run_job_role_case", lambda pre, seams, run_dir, role: self.fake(role)()), \
                patch.object(run, "run_worker_case", lambda pre, case, role, seams, run_dir: self.fake(role)()):
            return run._run_roles(self.pre, self.seams(**overrides), Path(self.dir.name), protocol_ok)


class ParallelRolesTests(unittest.TestCase):
    def harness(self, roles, slots) -> Harness:
        item = Harness(list(roles), slots)
        self.addCleanup(item.dir.cleanup)
        return item

    def test_three_http_roles_overlap_with_three_slots(self) -> None:
        item = self.harness(HTTP_ROLES, 3)
        barrier = threading.Barrier(3, timeout=WAIT)   # passes only when all three are inside their case at the same moment
        for role in HTTP_ROLES:
            item.waits[role] = barrier.wait
        cases = item.execute()
        self.assertEqual(HTTP_ROLES, [case["role"] for case in cases])
        self.assertEqual(["PASS"] * 3, [case["result"] for case in cases])
        self.assertEqual(3, item.peak)

    def test_the_pool_is_no_larger_than_the_slot_count(self) -> None:
        item = self.harness(HTTP_ROLES + [suite.REVIEWER_ROLE, suite.ADVISOR_ROLE], 2)
        gate = threading.Barrier(2, timeout=WAIT)
        item.waits[suite.ANSWER_ROLE] = item.waits[suite.VISION_ROLE] = gate.wait
        item.execute()
        self.assertEqual(2, item.peak)

    def test_one_slot_runs_every_role_one_at_a_time_in_the_old_order(self) -> None:
        roles = ["implementation", suite.ANSWER_ROLE, "test", suite.VISION_ROLE, suite.PLANNER_ROLE]
        item = self.harness(roles, 1)
        with patch.object(run.threading, "Thread", side_effect=AssertionError("no thread with one slot")):
            cases = item.execute()
        self.assertEqual(roles, [case["role"] for case in cases])
        self.assertEqual(1, item.peak)
        self.assertEqual([f"{kind} {role}" for role in roles for kind in ("start", "end")], item.log)
        events = [(event["event"], event["role"], event["index"]) for event in item.events]
        self.assertEqual([(kind, role, index) for index, role in enumerate(roles, start=1) for kind in ("role_started", "role_finished")], events)

    def test_a_missing_or_small_slot_count_means_one_at_a_time(self) -> None:
        for slots in (None, 0, -2, True, "3"):
            with self.subTest(slots=slots):
                item = self.harness(HTTP_ROLES, slots)
                with patch.object(run.threading, "Thread", side_effect=AssertionError("no thread")):
                    item.execute()
                self.assertEqual(1, item.peak)

    def test_agent_roles_run_after_the_http_roles_and_never_beside_each_other(self) -> None:
        roles = ["implementation", suite.ANSWER_ROLE, "test", suite.VISION_ROLE, "refactor"]
        item = self.harness(roles, 4)
        cases = item.execute()
        self.assertEqual(roles, [case["role"] for case in cases])
        agent_starts = [index for index, line in enumerate(item.log) if line in {"start implementation", "start test", "start refactor"}]
        http_ends = [index for index, line in enumerate(item.log) if line in {"end answer", "end vision"}]
        self.assertGreater(min(agent_starts), max(http_ends))
        for role in ("implementation", "test"):   # one agent role has ended before the next starts
            self.assertLess(item.log.index("end " + role), item.log.index("start " + {"implementation": "test", "test": "refactor"}[role]))

    def test_the_case_order_and_files_keep_the_configured_order_when_the_finish_order_is_reversed(self) -> None:
        item = self.harness(HTTP_ROLES, 3)
        done = {role: threading.Event() for role in HTTP_ROLES}

        def after(next_role):
            return lambda: done[next_role].wait(WAIT)
        item.waits[HTTP_ROLES[0]], item.waits[HTTP_ROLES[1]] = after(HTTP_ROLES[1]), after(HTTP_ROLES[2])
        original = item.fake

        def marking(role):
            case = original(role)

            def wrapped(*args, **kwargs):
                try:
                    return case(*args, **kwargs)
                finally:
                    done[role].set()
            return wrapped
        item.fake = marking
        cases = item.execute()
        self.assertEqual(["end " + role for role in reversed(HTTP_ROLES)], [line for line in item.log if line.startswith("end")])
        self.assertEqual(HTTP_ROLES, [case["role"] for case in cases])
        for role in HTTP_ROLES:
            self.assertEqual(role, json.loads((Path(item.dir.name) / f"case-{role}.json").read_text())["role"])

    def test_one_role_that_raises_fails_alone_and_the_others_are_kept(self) -> None:
        item = self.harness(HTTP_ROLES + ["implementation"], 3)
        item.raises[suite.VISION_ROLE] = ValueError("picture decoder exploded " + "x" * 2000)
        cases = item.execute()
        self.assertEqual(["PASS", "FAIL", "PASS", "PASS"], [case["result"] for case in cases])
        self.assertIn("ValueError", cases[1]["reason"])
        self.assertLessEqual(len(cases[1]["reason"]), 600)
        self.assertTrue((Path(item.dir.name) / "case-vision.json").exists())
        self.assertEqual(sorted(f"case-{role}.json" for role in HTTP_ROLES + ["implementation"]), sorted(path.name for path in Path(item.dir.name).iterdir()))
        finished = {event["role"]: event["result"] for event in item.events if event["event"] == "role_finished"}
        self.assertEqual("FAIL", finished[suite.VISION_ROLE])

    def test_a_cancel_stops_new_roles_and_fails_the_run_closed(self) -> None:
        roles = HTTP_ROLES + [suite.REVIEWER_ROLE, suite.ADVISOR_ROLE, "implementation"]
        item = self.harness(roles, 2)

        def cancel_now() -> None:
            item.cancel = True
        item.waits[suite.ANSWER_ROLE] = cancel_now
        with self.assertRaises(run.RunCanceled):
            item.execute()
        started = [line for line in item.log if line.startswith("start")]
        self.assertLessEqual(len(started), 2)
        self.assertNotIn("start implementation", item.log)
        self.assertEqual(item.active, 0)   # the running roles were allowed to end

    def test_a_failed_protocol_check_skips_every_role_without_a_thread(self) -> None:
        item = self.harness(HTTP_ROLES + ["implementation"], 4)
        with patch.object(run.threading, "Thread", side_effect=AssertionError("no thread")):
            cases = item.execute(protocol_ok=False)
        self.assertEqual(["FAIL"] * 4, [case["result"] for case in cases])
        self.assertTrue(all(case["reason"].startswith("skipped") for case in cases))
        self.assertEqual([], item.log)

    def test_progress_lines_never_interleave(self) -> None:
        item = self.harness(HTTP_ROLES + [suite.REVIEWER_ROLE, suite.ADVISOR_ROLE], 5)
        inside, overlaps, lines = [0], [], []
        lock = threading.Lock()

        def callback(event: dict) -> None:
            with lock:
                inside[0] += 1
                if inside[0] > 1:
                    overlaps.append(event)
            lines.append("<" + str(event["event"]))
            time.sleep(0.002)   # long enough for a second thread to arrive when nothing serializes the callback
            lines.append(str(event["role"]) + ">")
            with lock:
                inside[0] -= 1
        item.execute(on_progress=callback)
        self.assertEqual([], overlaps)
        self.assertEqual(20, len(lines))
        for first, second in zip(lines[0::2], lines[1::2]):
            self.assertTrue(first.startswith("<") and second.endswith(">"))
        self.assertTrue(all(first[1:] in ("role_started", "role_finished") for first in lines[0::2]))


class ProgressWordsTests(unittest.TestCase):
    def test_agent_roles_say_their_limit_and_the_countdown_line_is_plain(self) -> None:
        lines: list[str] = []
        handle = run.terminal_progress(lines.append)
        handle({"event": "role_started", "role": "implementation", "limit_seconds": 900.0})
        handle({"event": "role_started", "role": "answer"})
        handle({"event": "role_progress", "role": "implementation", "seconds_left": 712.0})
        handle({"event": "role_progress", "role": "implementation", "seconds_left": 45.0})
        handle({"event": "role_progress", "role": "implementation", "seconds_left": "soon"})
        handle({"event": "something_new", "role": "implementation"})
        self.assertEqual(["implementation: running (up to 15 min)…", "answer: running…", "implementation: still working; at most 12 min left",
                          "implementation: still working; at most 45 s left"], lines)


class CountdownTests(RunWorld):
    def test_a_waiting_agent_role_reports_its_time_left_about_every_minute(self) -> None:
        self.import_fleet()
        events: list[dict] = []
        reads = iter(range(0, 10_000_000, 10))
        status, summary = self.run_quick(request={"roles": ["implementation"]}, worker_seam=lambda controller, context: None, maintenance=lambda controller: None,
                                         monotonic=lambda: float(next(reads)), worker_timeout=400.0, on_progress=events.append)
        self.assertEqual(1, status)
        self.assertIn("timed out after 400 s", summary["roles"]["failed"]["implementation"])
        started = [event for event in events if event["event"] == "role_started"]
        self.assertEqual([400.0], [event["limit_seconds"] for event in started])
        ticks = [event for event in events if event["event"] == "role_progress"]
        self.assertTrue(ticks)
        self.assertTrue(all(event["role"] == "implementation" for event in ticks))
        left = [event["seconds_left"] for event in ticks]
        self.assertEqual(sorted(left, reverse=True), left)
        gaps = [earlier - later for earlier, later in zip(left, left[1:])]
        self.assertTrue(all(60.0 <= gap <= 90.0 for gap in gaps), gaps)
        self.assertLessEqual(len(ticks), 6)


if __name__ == "__main__":
    unittest.main()
