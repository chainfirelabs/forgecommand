"""FC-QUAL-FAST QF-5b: the qualification case poll backs off from a small first sleep up to the configured cap; no case, limit or judging changes."""

from __future__ import annotations

import unittest

from forgecommand import qualification_run as run
from forgecommand import qualification_suite as suite
from tests.test_qualification_run import FakeWorker, RunWorld

FIRST = suite.FIRST_POLL_INTERVAL_SECONDS


class FakeClock:
    """A monotonic clock that moves with every sleep and reading."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        self.now += 0.0001      # every reading moves time a little, so a zero-length sleep still reaches the deadline
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class NextIntervalTests(unittest.TestCase):
    def test_doubles_from_first_up_to_cap(self) -> None:
        values, current = [], 0.0
        for _ in range(7):
            current = run._next_poll_interval(current, 1.0)
            values.append(current)
        self.assertEqual(values, [0.05, 0.1, 0.2, 0.4, 0.8, 1.0, 1.0])

    def test_zero_cap_stays_zero_and_small_cap_wins(self) -> None:
        self.assertEqual(run._next_poll_interval(0.0, 0.0), 0.0)
        self.assertEqual(run._next_poll_interval(0.0, 0.01), 0.01)

    def test_cap_stays_one_second_by_default(self) -> None:
        self.assertEqual(suite.POLL_INTERVAL_SECONDS, 1.0)


class PollLoopTests(RunWorld):
    def setUp(self) -> None:
        super().setUp()
        self.roles = ["implementation"]
        self.write_config(self.edit_config)
        self.import_fleet()
        self.clock = FakeClock()

    def go(self, **overrides):
        kw = dict(sleep=self.clock.sleep, monotonic=self.clock.monotonic, poll_interval=1.0)
        kw.update(overrides)
        return self.run_quick(FakeWorker(), request={"roles": ["implementation"]}, **kw)

    def test_sleeps_grow_then_clip_to_the_deadline(self) -> None:
        self.go(worker_seam=lambda controller, context: None, worker_timeout=0.3)
        sleeps = [round(s, 6) for s in self.clock.sleeps if s < 5 and s > 0]
        self.assertEqual(sleeps[1:3], [0.05, 0.1])      # the first poll sees the task's first state, the second its next one: both start small
        self.assertLessEqual(sum(sleeps), 0.3 + 1e-6)      # the last sleep is clipped: the loop never sleeps past the deadline
        self.assertGreater(sum(sleeps), 0.29)
        self.assertLess(sleeps[-1], 0.2)

    def test_grows_to_the_cap_when_nothing_changes(self) -> None:
        self.go(worker_seam=lambda controller, context: None, worker_timeout=6.0)
        sleeps = [round(s, 6) for s in self.clock.sleeps]
        self.assertEqual(sleeps[1:7], [0.05, 0.1, 0.2, 0.4, 0.8, 1.0])
        self.assertLessEqual(max(sleeps), 1.0)

    def test_zero_poll_interval_sleeps_zero(self) -> None:
        self.go(worker_seam=lambda controller, context: None, worker_timeout=0.02, poll_interval=0.0, sleep=self.clock.sleep)
        self.assertTrue(self.clock.sleeps)
        self.assertTrue(all(s == 0 for s in self.clock.sleeps))

    def test_cancel_stops_the_loop(self) -> None:
        calls = []

        def cancel() -> bool:
            calls.append(1)
            return len(self.clock.sleeps) >= 2

        with self.assertRaises(run.RunCanceled):
            self.go(worker_seam=lambda controller, context: None, worker_timeout=50.0, should_cancel=cancel)
        self.assertLessEqual(len(self.clock.sleeps), 3)

    def test_resets_on_state_change(self) -> None:
        polls = []
        real = FakeWorker()

        def worker(controller, context):
            polls.append(1)
            if len(polls) >= 5:
                real(controller, context)

        self.go(worker_seam=worker, worker_timeout=60.0)
        sleeps = [round(s, 6) for s in self.clock.sleeps]
        self.assertEqual(sleeps[1:5], [0.05, 0.1, 0.2, 0.4])
        self.assertIn(0.05, sleeps[5:])      # the task moved after the worker played, so the back-off restarted small


if __name__ == "__main__":
    unittest.main()
