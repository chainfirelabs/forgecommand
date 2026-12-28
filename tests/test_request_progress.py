"""F-072: a confirmed request says what is happening, from the controller's own task records (never the planner), and the stored state is unchanged."""
from __future__ import annotations

import sqlite3
import unittest
from datetime import UTC, datetime, timedelta

from tests import fast_fixtures
from tests.test_request_flow import RequestWorld
from tests.zone_pin import exact_words


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RequestProgressTests(RequestWorld):
    def start_run(self, task_id: str, *, started_ago: int, heartbeat_ago: int | None) -> None:
        now = datetime.now(UTC)
        started = (now - timedelta(seconds=started_ago)).isoformat(timespec="seconds")
        beat = started if heartbeat_ago is None else (now - timedelta(seconds=heartbeat_ago)).isoformat(timespec="seconds")
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute(
            "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", ("att-1", task_id, 1, "disp-1", "a" * 40, "/nonexistent", "{}", "t", "t", "t", "LEASED", started))
        raw.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES(?,?,?,?,?,?,?,?,?)",
                    ("lease-1", "w1", task_id, "att-1", "wt-1", started, started, beat, "ACTIVE"))
        raw.commit()
        self.set_state(task_id, "RUNNING")

    def test_a_paused_controller_is_named_on_the_card_not_called_working(self) -> None:
        request_id, view = self.confirmed_request()
        task_id = view["tasks"][0]["task_id"]
        self.set_state(task_id, "QUEUED")
        self.controller.set_switch("paused", True, actor="human", reason="maintenance")
        view = self.view(request_id)
        self.assertEqual("WORKING", view["state"])   # the stored and derived state values are unchanged
        self.assertEqual("Waiting to start: new work is paused", view["state_label"])
        self.assertEqual("0 of 1 step done", view["steps_done"])
        self.assertIn("starts by itself when new work is resumed", view["state_detail"])
        self.assertEqual(view["tasks"][0]["waiting"]["sentence_time"], view["state_detail_time"])      # FC-31.6g3: the time of the very reason the words came from
        self.assertIn(view["state_detail_time"]["text"], view["state_detail"])
        self.assertEqual(exact_words(view["state_detail_time"]["at"]), view["state_detail_time"]["text"])
        waiting = view["tasks"][0]["waiting"]
        self.assertEqual(("NEW_WORK_PAUSED", False), (waiting["code"], waiting["forever"]))
        self.assertEqual("controller.resume", waiting["action"]["intent"])
        self.assertNotIn("Waits for", waiting["words"])   # this task has no dependencies, so none are claimed
        self.assertEqual((1, 1, False, None), (view["tasks"][0]["step"], view["tasks"][0]["step_count"], view["tasks"][0]["running"], view["tasks"][0]["liveness"]))
        self.controller.set_switch("paused", False, actor="human", reason="done")
        view = self.view(request_id)
        self.assertEqual("NEXT_SCHEDULING_PASS", view["tasks"][0]["waiting"]["code"])
        self.assertNotIn("state_detail_time", view)      # a reason with no since: no key at all
        self.assertEqual("Starting: the next step begins on the controller's next pass", view["state_label"])

    def test_a_running_step_is_named_and_shows_it_is_alive(self) -> None:
        request_id, view = self.confirmed_request()
        task_id = view["tasks"][0]["task_id"]
        self.start_run(task_id, started_ago=300, heartbeat_ago=20)
        view = self.view(request_id)
        self.assertEqual("WORKING", view["state"])
        self.assertTrue(view["state_label"].startswith("Working on step 1 of 1: "), view["state_label"])
        task = view["tasks"][0]
        self.assertTrue(task["running"])
        self.assertIsNone(task["waiting"])
        live = task["liveness"]
        self.assertIn("Attempt 1 of", live["words"])
        self.assertIn("Started 5 min ago.", live["words"])
        self.assertIn("The worker last checked in under a minute ago", live["words"])
        self.assertFalse(live["stale"])
        status, _h, review = self.get(f"/api/v1/requests/{request_id}/review")
        self.assertEqual(200, status, review)
        self.assertEqual(live["attempt"], review["tasks"][0]["liveness"]["attempt"])

    def test_a_running_step_with_no_recent_activity_may_be_stuck(self) -> None:
        request_id, view = self.confirmed_request()
        self.start_run(view["tasks"][0]["task_id"], started_ago=1500, heartbeat_ago=15 * 60)
        live = self.view(request_id)["tasks"][0]["liveness"]
        self.assertTrue(live["stale"])
        self.assertIn("No activity for 15 min, so it may be stuck", live["advice"])


if __name__ == "__main__":
    import unittest
    unittest.main()


class HeadlineDetailTimeTests(unittest.TestCase):
    """FC-31.6g3 (D-129): ``_headline`` gives the time of the reason whose words it picked, never another reason's."""

    @staticmethod
    def task(task_id: str, waiting: dict) -> dict:
        return {"task_id": task_id, "title": task_id, "state": "QUEUED", "step": 1, "step_count": 2, "waiting": waiting}

    @staticmethod
    def field(stamp: str) -> dict:
        return {"at": f"2026-10-12T{stamp}:00+00:00", "text": f"2026-10-12 {stamp} UTC"}

    def headline(self, *waits: dict) -> dict:
        from forgecommand.request_flow import RequestFlow
        return RequestFlow._headline("WORKING", [self.task(f"T-{index}", wait) for index, wait in enumerate(waits)])

    def test_a_switch_wait_wins_and_brings_its_own_time_not_an_earlier_reason(self) -> None:
        held = {"code": "HELD", "forever": True, "words": "held since 2026-10-12 09:00 UTC", "sentence_time": self.field("09:00")}
        paused = {"code": "NEW_WORK_PAUSED", "forever": False, "words": "paused since 2026-10-12 14:18 UTC", "sentence_time": self.field("14:18")}
        out = self.headline(held, paused)
        self.assertEqual(("paused since 2026-10-12 14:18 UTC", self.field("14:18")), (out["detail"], out["detail_time"]))

    def test_the_picked_reason_without_a_since_has_no_time_even_when_another_reason_has_one(self) -> None:
        slot = {"code": "WAITING_FOR_WORKER_SLOT", "forever": False, "words": "no free worker"}
        held = {"code": "HELD", "forever": True, "words": "held since 2026-10-12 09:00 UTC", "sentence_time": self.field("09:00")}
        out = self.headline(slot, held)
        self.assertEqual(("no free worker", None), (out["detail"], out["detail_time"]))

    def test_with_a_step_running_the_switch_wait_of_another_step_brings_its_own_time(self) -> None:
        held = {"code": "HELD", "forever": True, "words": "held since 2026-10-12 09:00 UTC", "sentence_time": self.field("09:00")}
        paused = {"code": "NEW_WORK_PAUSED", "forever": False, "words": "paused since 2026-10-12 14:18 UTC", "sentence_time": self.field("14:18")}
        from forgecommand.request_flow import RequestFlow
        running = {"task_id": "T-r", "title": "Run", "state": "RUNNING", "step": 1, "step_count": 3, "waiting": None}
        tasks = [running, self.task("T-h", held), self.task("T-p", paused)]
        out = RequestFlow._headline("WORKING", tasks)
        self.assertEqual(("paused since 2026-10-12 14:18 UTC", self.field("14:18")), (out["detail"], out["detail_time"]))
        out = RequestFlow._headline("WORKING", [running, self.task("T-h", held)])      # no switch: no detail, so no time
        self.assertEqual((None, None), (out["detail"], out["detail_time"]))

    def test_every_return_has_the_key(self) -> None:
        from forgecommand.request_flow import RequestFlow
        self.assertIn("detail_time", RequestFlow._headline("APPROVED", []))
        self.assertIn("detail_time", self.headline())
