"""P12-R1b (ECO-D-130, C8): the controller's release of a double cache miss is uncharged only UNCHARGED_LIMIT times for one step, a counter shared with the prerequisite and space releases; from the
fourth release on it is charged like any other failure, with a plain reason.  An access-removal release stays uncharged however often it happens."""

from __future__ import annotations

import unittest

from forgecommand.project_cache import ACCESS_RELEASE_PREFIX, CACHE_RELEASE_PREFIX, SPACE_PREFIX, UNCHARGED_ATTEMPT_STATUS, UNCHARGED_LIMIT
from tests import test_machine_dispatch
from tests import test_px11_controller_seams as seams
from tests.test_machine_dispatch import MachineFixture, setUpModule  # noqa: F401  (the module-level scratch-database setup)

CACHE = CACHE_RELEASE_PREFIX + "the machine's project copy did not hold what it reported, twice"
SPACE = SPACE_PREFIX + "the machine had no free space"
ACCESS = ACCESS_RELEASE_PREFIX + "the machine's access was removed"


class CacheReleaseLimit(MachineFixture):
    suspended = test_machine_dispatch.RemoteLifecycleTests.suspended
    absent = seams.UnchargedReleaseTests.absent
    job_row = seams.UnchargedReleaseTests.job_row

    def release(self, task_id: str, kind: str, proof: str) -> None:
        """Stop the step's latest job with ``kind`` and ``proof``, reconcile it, and (when it is not the last) bring the step back for the next attempt."""
        self.job_row("STOPPED", kind, proof)
        self.controller.reconcile_runtime()

    def next_attempt(self, task_id: str) -> None:
        self.assertEqual(1, len(self.controller.apply_due_retries()))
        self.controller.refresh_ready()
        self.controller.dispatch_task(task_id)
        runner = self.one("SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1")["runner_id"]
        self.adapter.runners[("remote-one", runner)].state = "ABSENT"

    def latest_status(self, task_id: str) -> str:
        return str(self.one("SELECT status FROM attempts WHERE task_id=? ORDER BY rowid DESC LIMIT 1", (task_id,))["status"])

    def run_releases(self, task_id: str, releases: list[tuple[str, str]]) -> None:
        for index, (kind, proof) in enumerate(releases):
            if index:
                self.next_attempt(task_id)
            self.release(task_id, kind, proof)

    def test_three_cache_releases_are_uncharged_and_the_fourth_is_charged(self) -> None:
        task_id = self.absent()
        self.run_releases(task_id, [("never-accepted", CACHE)] * UNCHARGED_LIMIT)
        self.assertEqual(UNCHARGED_ATTEMPT_STATUS, self.latest_status(task_id))
        self.assertEqual(0, self.used(task_id), "three released double-misses spend no attempt")
        self.next_attempt(task_id)
        self.release(task_id, "never-accepted", CACHE)
        self.assertEqual("MISSING_RESULT", self.latest_status(task_id))
        self.assertEqual(1, self.used(task_id), "the fourth is charged")
        reason = self.one("SELECT reason FROM audit_events WHERE event_type='MISSING_RESULT' ORDER BY audit_id DESC LIMIT 1")["reason"]
        self.assertIn("project copy missed twice too often", str(reason))

    def used(self, task_id: str) -> int:
        return seams.attempts_spent(self, task_id)

    def test_a_space_refusal_and_cache_releases_share_the_counter(self) -> None:
        task_id = self.absent()
        self.run_releases(task_id, [("failed", SPACE), ("never-accepted", CACHE), ("never-accepted", CACHE)])
        self.assertEqual(0, self.used(task_id), "one space refusal and two cache releases are uncharged")
        self.next_attempt(task_id)
        self.release(task_id, "never-accepted", CACHE)
        self.assertEqual("MISSING_RESULT", self.latest_status(task_id), "the counter is shared: the fourth release is charged")
        self.assertEqual(1, self.used(task_id))

    def test_an_access_removal_release_stays_uncharged_past_the_limit(self) -> None:
        task_id = self.absent()
        self.run_releases(task_id, [("never-accepted", ACCESS)] * (UNCHARGED_LIMIT + 2))
        self.assertEqual(UNCHARGED_ATTEMPT_STATUS, self.latest_status(task_id))
        self.assertEqual(0, self.used(task_id), "an access removal is a person's act: never charged")


if __name__ == "__main__":
    unittest.main()
