"""PX11-W3 R3, S2 (ECO-D-162, C7(e)): the forget queue carries fairly.  The batch is two; the order is durable-row based (never carried first, then carried-but-unsettled by latest
activity, oldest first), so two requests that are always answered ``failed`` cannot hold back a later one, and a failing request is still retried while new ones keep arriving."""

from __future__ import annotations

import unittest

from forgecommand.project_forget import COMMAND, MAX_BATCH, ProjectForgets
from tests.test_px11_w3_controller import MACHINE, World, setUpModule  # noqa: F401


def failed(item: dict) -> dict:
    ids = item["params"]["repository_ids"]
    return {"command_id": item["command_id"], "command": COMMAND, "outcome": "failed", "detail": "still held", "forgotten": [], "remaining": ids}


class S2FairQueue(World):
    def forgets_(self) -> ProjectForgets:
        return ProjectForgets(self.db, project_cache=self.cache)

    def test_s2_failing_oldest_two_do_not_starve_a_later_request(self) -> None:
        forgets = self.forgets_()
        made = [forgets.request(MACHINE, [f"example/repo-{i}"], requested_by="alex")["command_id"] for i in range(5)]
        failing = set(made[:2])
        carried: set[int] = set()
        for _ in range(8):
            batch = forgets.pending_for(MACHINE)
            carried.update(item["command_id"] for item in batch)
            forgets.accept_results(MACHINE, [failed(item) if item["command_id"] in failing else
                                             {"command_id": item["command_id"], "command": COMMAND, "outcome": "forgotten", "detail": "ok", "forgotten": item["params"]["repository_ids"], "remaining": []}
                                             for item in batch])
        self.assertEqual(set(made), carried, "every request was carried within a bounded number of calls")
        self.assertEqual(sorted(failing), sorted(item["command_id"] for item in forgets.pending(MACHINE)), "only the failing two stay pending")

    def test_s2_failed_requests_are_retried_while_new_ones_keep_arriving(self) -> None:
        forgets = self.forgets_()
        always = [forgets.request(MACHINE, [f"example/fail-{i}"], requested_by="alex")["command_id"] for i in range(3)]
        counts = {command: 0 for command in always}
        for round_ in range(12):
            new = forgets.request(MACHINE, [f"example/new-{round_}"], requested_by="alex")["command_id"]
            batch = forgets.pending_for(MACHINE)
            self.assertLessEqual(len(batch), MAX_BATCH)
            for item in batch:
                if item["command_id"] in counts:
                    counts[item["command_id"]] += 1
            forgets.accept_results(MACHINE, [failed(item) if item["command_id"] in counts else
                                             {"command_id": item["command_id"], "command": COMMAND, "outcome": "forgotten", "detail": "ok", "forgotten": item["params"]["repository_ids"], "remaining": []}
                                             for item in batch])
            self.assertIn(new, {item["command_id"] for item in forgets.pending(MACHINE)} | {item["command_id"] for item in batch}, "a new request is carried or still pending")
        self.assertTrue(all(count >= 1 for count in counts.values()), f"every failing request was retried at least once: {counts}")
        self.assertEqual([], [command for command in counts if command not in {item["command_id"] for item in forgets.pending(MACHINE)}], "none was dropped")

    def test_s2_delivered_never_answered_requests_do_not_starve_a_failed_one(self) -> None:
        forgets = self.forgets_()
        silent_a, silent_b, failing = (forgets.request(MACHINE, [f"example/repo-{i}"], requested_by="alex")["command_id"] for i in range(3))
        first = forgets.pending_for(MACHINE)      # (the machine never answers these two)
        self.assertEqual([silent_a, silent_b], [item["command_id"] for item in first])
        second = forgets.pending_for(MACHINE)      # (the never-carried failing request goes first, with the older silent one behind it)
        self.assertEqual(failing, second[0]["command_id"])
        forgets.accept_results(MACHINE, [failed(second[0])])
        carried: list[int] = []
        for _ in range(6):
            carried.extend(item["command_id"] for item in forgets.pending_for(MACHINE))
        self.assertIn(failing, carried, "the failed request is carried again within a bounded number of calls")
        self.assertIn(silent_a, carried)
        self.assertIn(silent_b, carried)

    def test_s2_the_order_is_read_from_durable_rows_not_memory(self) -> None:
        forgets = self.forgets_()
        made = [forgets.request(MACHINE, [f"example/repo-{i}"], requested_by="alex")["command_id"] for i in range(3)]
        first = forgets.pending_for(MACHINE)
        forgets.accept_results(MACHINE, [failed(item) for item in first])
        restarted = self.forgets_()      # (a restart: nothing in memory)
        self.assertEqual([made[2]] + [made[0]], [item["command_id"] for item in restarted.pending_for(MACHINE)], "the never-carried request goes first, then the oldest-answered")


def load_tests(loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None) -> unittest.TestSuite:
    suite = unittest.TestSuite()
    for name in loader.getTestCaseNames(S2FairQueue):
        if name.startswith("test_s2_"):
            suite.addTest(S2FairQueue(name))
    return suite


if __name__ == "__main__":
    unittest.main()
