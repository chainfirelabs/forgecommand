"""FC-37.7d: the worker's wait before asking for work again is jittered, so machines that lost the controller together do not return together."""
from __future__ import annotations

import random
import unittest
from unittest.mock import patch

from forgecommand.worker import runner


class ReconnectDelayTests(unittest.TestCase):
    def test_the_wait_doubles_to_the_cap_and_is_drawn_from_its_upper_half(self) -> None:
        for attempt, ceiling in ((1, 2), (2, 4), (4, 16), (5, 30), (6, 30)):
            with patch.object(runner.random, "uniform", side_effect=lambda low, high: low):
                self.assertEqual(runner._reconnect_delay(attempt), ceiling * 0.5)
            with patch.object(runner.random, "uniform", side_effect=lambda low, high: high):
                self.assertEqual(runner._reconnect_delay(attempt), ceiling)

    def test_machines_failing_together_do_not_all_wait_the_same_time(self) -> None:
        random.seed(37)
        waits = [runner._reconnect_delay(6) for _ in range(64)]
        self.assertTrue(all(15 <= wait <= 30 for wait in waits))
        self.assertGreater(len({round(wait, 3) for wait in waits}), 32)
        self.assertGreater(max(waits) - min(waits), 5)

    def test_the_poll_loop_waits_the_jittered_delay_when_the_controller_cannot_be_reached(self) -> None:
        source = open(runner.__file__, encoding="utf-8").read()
        self.assertNotIn("min(2 ** delay, 30)", source)
        self.assertEqual(source.count("self.stopping.wait(_reconnect_delay(delay))"), 2)


if __name__ == "__main__":
    unittest.main()
