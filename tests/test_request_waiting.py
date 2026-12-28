"""FC-31.8a: ``GET /api/v1/requests?waiting=review`` (the filter comes before the bound; the derived state is the request view's own)."""
from __future__ import annotations

import copy
import unittest
from datetime import timedelta

from forgecommand.request_flow import MAX_LISTED
from tests import fast_fixtures
from tests.account_world import LevelWorld, SECOND

WAITING = "/api/v1/requests?waiting=review"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WaitingForReviewTests(LevelWorld):
    def setUp(self) -> None:
        super().setUp()
        self.set_state(self.tasks[0], "HUMAN_APPROVAL_REQUIRED")
        self.flow = self.service._requests()
        self.base = self.flow._load(self.running["request_id"])
        self.count = 0

    def clone(self, **changes: object) -> str:
        """A copy of the waiting request under a new id, created later than every request so far (it shares the waiting task)."""
        self.count += 1
        record = copy.deepcopy(self.base)
        stamp = (self.clock() + timedelta(hours=1, seconds=self.count)).isoformat()
        record.update({"request_id": f"rq-{self.count:016x}", "created_at": stamp, "state_at": stamp, **changes})
        for key in [key for key, value in changes.items() if value is None]:
            record.pop(key)
        self.flow._save(record)
        return record["request_id"]

    def ids(self, device: str = "alice-phone", path: str = WAITING) -> list[str]:
        return self.request_ids(device, path)

    def test_the_only_waiter_being_the_oldest_of_more_than_the_bound_is_listed(self) -> None:
        for _ in range(MAX_LISTED + 1):
            self.clone(state="ANSWERED", kind="QUESTION", objective_plan_id=None, plan_id=None, outcome=None, set_id=None)
        self.assertNotIn(self.running["request_id"], self.ids(path="/api/v1/requests"))   # (the plain list bounds first, so it misses it)
        status, body = self.read("alice-phone", WAITING)
        self.assertEqual(200, status)
        self.assertEqual([self.running["request_id"]], [view["request_id"] for view in body["requests"]])
        self.assertEqual(("review", False, False), (body["waiting"], body["more"], body["cleared"]))
        self.assertEqual("READY_FOR_REVIEW", body["requests"][0]["state"])

    def test_more_is_true_only_when_more_than_the_bound_matched(self) -> None:
        for _ in range(MAX_LISTED - 1):
            self.clone()
        body = self.read("alice-phone", WAITING)[1]
        self.assertEqual((MAX_LISTED, False), (len(body["requests"]), body["more"]))
        self.clone()
        body = self.read("alice-phone", WAITING)[1]
        self.assertEqual((MAX_LISTED, True), (len(body["requests"]), body["more"]))
        self.assertNotIn(self.running["request_id"], [view["request_id"] for view in body["requests"]])   # (newest first: the oldest falls off)

    def test_a_waiter_the_reader_may_not_read_is_absent(self) -> None:
        other = self.clone(repository_id=SECOND, principal_id="bob-phone")
        self.assertEqual([self.running["request_id"]], self.ids())
        self.assertEqual([], self.ids("dana-phone"))
        self.assertNotIn(other, self.ids())

    def test_one_readable_waiter_among_more_unreadable_waiters_than_the_bound_is_the_only_answer(self) -> None:
        for _ in range(MAX_LISTED + 1):
            self.clone(repository_id=SECOND, principal_id="bob-phone")
        body = self.read("alice-phone", WAITING)[1]
        self.assertEqual(([self.running["request_id"]], False), ([view["request_id"] for view in body["requests"]], body["more"]))

    def test_a_cleared_waiter_is_absent_and_more_cleared_waiters_than_the_bound_do_not_hide_the_readable_one(self) -> None:
        for _ in range(MAX_LISTED + 1):
            self.clone(cleared_at="2026-11-01T00:00:00+00:00", cleared_by="alice-phone")
        body = self.read("alice-phone", WAITING)[1]
        self.assertEqual(([self.running["request_id"]], False), ([view["request_id"] for view in body["requests"]], body["more"]))

    def test_an_unsynchronised_planning_request_whose_confirmed_plan_awaits_approval_is_listed(self) -> None:
        stale = self.clone(state="PLANNING", objective_plan_id=None, outcome=None, set_id=None)
        self.assertEqual("PLANNING", self.flow._load(stale)["state"])
        self.assertIn(stale, self.ids())
        self.assertEqual("CONFIRMED", self.flow._load(stale)["state"] if not self.flow._load(stale).get("cleared_at") else "")   # (the listing synchronised it)

    def test_the_waiting_read_opens_a_few_connections_however_many_requests_wait(self) -> None:
        """FC-31.8a2: the views share one connection (one per view made a 2,002-request read take seconds)."""
        from unittest.mock import patch
        from forgecommand.database import Database
        real, counts = Database.connect, []

        def spy(self_: Database, *, verify: bool = True):
            counts[-1] += 1
            return real(self_, verify=verify)

        for _ in range(2):
            for _ in range(10):
                self.clone()
            self.ids()                                    # (settles anything a first read settles)
            counts.append(0)
            with patch.object(Database, "connect", spy):
                status, body = self.read("alice-phone", WAITING)
            self.assertEqual(200, status)
        self.assertEqual(21, len(body["requests"]))
        self.assertEqual(counts[0], counts[1], counts)     # ten more waiters cost no more connections
        self.assertLessEqual(counts[1], 8, counts)

    def test_waiting_accepts_only_review_and_not_with_cleared(self) -> None:
        for path, words in (("/api/v1/requests?waiting=review&cleared=1", "cannot be combined"), ("/api/v1/requests?waiting=other", "accepts only review"),
                            ("/api/v1/requests?waiting=", "accepts only review")):
            with self.subTest(path):
                status, body = self.read("alice-phone", path)
                self.assertEqual(422, status, body)
                self.assertIn(words, body["message"])
        self.assertEqual(200, self.read("alice-phone", "/api/v1/requests?waiting=review&cleared=0")[0])
        self.assertNotIn("more", self.read("alice-phone", "/api/v1/requests")[1])
        self.assertNotIn("waiting", self.read("alice-phone", "/api/v1/requests?cleared=0")[1])


if __name__ == "__main__":
    unittest.main()
