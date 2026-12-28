"""FC-43c2a: the watch.  While work runs on a local endpoint, a maintenance phase reads that endpoint's server at most every ``model_watch_seconds`` and holds the endpoint when it is no
longer the one the active Fleet qualified.  Running work is never touched.  An unreadable server sets no hold and is reported by source name and endpoint count.
Everything runs in a throwaway tree over a fake model server; no live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import json
import threading
import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import attention, model_watch, service
from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError
from forgecommand.qualification_run import endpoint_run_lock
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID as PANE_ADAPTER_ID
from tests import test_fc43_dispatch_observe as observe
from tests.test_model_change import ENDPOINT, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)


class WatchWorld(observe.DispatchObserveWorld):
    def setUp(self) -> None:
        super().setUp()
        self.now = 1000.0
        patcher = patch.object(model_watch, "_clock", lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.set_interval(300)

    def set_interval(self, seconds: int) -> None:
        self.controller.settings = replace(self.controller.settings, model_watch_seconds=seconds)

    def tick(self) -> None:
        service.run_maintenance_cycle(self.controller)

    def watch(self) -> list[str]:
        return model_watch.watch_models(self.controller)

    def running_work(self) -> dict[str, list[dict]]:
        receipt = self.dispatch("D")
        self.controller.refresh_capabilities()      # (the capability row a claim points at)
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,machine_id,dimension_vector_json,capacity_policy_digest) "
                               "VALUES(?,?,?,?,1,'ACTIVE','2026-11-05T12:00:00+00:00','local',?,?)",
                               ("claim-D", PANE_ADAPTER_ID + ":" + ENDPOINT, "D", receipt["attempt_id"], "{}", "0" * 64))
        self.reads.clear()      # (dispatch read the server once itself; the tests count the watch's reads)
        return self.running_rows()

    def running_rows(self) -> dict[str, list[dict]]:
        return {table: [dict(row) for row in self.controller.db.query(f"SELECT * FROM {table} ORDER BY 1")] for table in ("attempts", "leases", "capability_claims", "tasks")}

    def metadata(self) -> dict:
        rows = self.controller.db.query("SELECT value FROM controller_metadata WHERE key='model_watch_unreadable'")
        return json.loads(rows[0]["value"]) if rows else {}

    def watch_items(self) -> list[attention.AttentionItem]:
        with self.controller.db.transaction(immediate=False) as connection:
            return attention.model_watch_items(connection)


class WatchTests(WatchWorld):
    def test_a_changed_server_under_running_work_sets_the_hold_and_touches_nothing_that_runs(self) -> None:
        self.running_work()
        before = self.running_rows()
        self.change_server()
        self.assertEqual([ENDPOINT], self.watch())
        active = self.active()
        self.assertEqual(("MODEL_CHANGE_DETECTED", "watch", "controller"), (active["reason_code"], active["source"], active["set_by"]))
        (event,) = self.hold_events()
        detail = json.loads(event["detail_json"])
        self.assertEqual(("watch", "fleet-quick"), (detail["observed_by"], detail["compared_against_fleet"]))
        self.assertEqual(["served_model_id", "catalog_digest", "harness_digest", "config_digest", "build"], detail["differs_in"])
        self.assertNotIn(self.server.models[0], json.dumps(detail))
        self.assertEqual(before, self.running_rows())
        self.assertEqual([True], self.reads)      # the server was read once, with no write transaction open
        (item,) = self.watch_items()
        self.assertIn("no longer matches the active Fleet; new work for it is held, and any work already running continues", dict(item.facts)["State"])
        self.assertEqual({}, self.metadata())

    def test_a_matching_server_is_left_alone(self) -> None:
        self.running_work()
        self.assertEqual(([], None, [], [True]), (self.watch(), self.active(), self.hold_events(), self.reads))

    def test_the_maintenance_cycle_runs_the_watch(self) -> None:
        self.running_work()
        self.change_server()
        self.tick()
        self.assertEqual("watch", self.active()["source"])

    def test_an_endpoint_with_no_running_claim_is_not_observed(self) -> None:
        self.change_server()
        self.assertEqual(([], None, []), (self.watch(), self.active(), self.reads))

    def test_a_claim_on_another_machine_is_not_a_reason_to_observe(self) -> None:
        self.running_work()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE capability_claims SET machine_id='remote-one'")
        self.change_server()
        self.assertEqual(([], None, []), (self.watch(), self.active(), self.reads))

    def test_the_interval_is_respected(self) -> None:
        self.running_work()
        self.assertEqual([], self.watch())
        self.now += 299
        self.assertEqual([], self.watch())
        self.assertEqual([True], self.reads)
        self.now += 1
        self.watch()
        self.assertEqual([True, True], self.reads)

    def test_zero_turns_the_watch_off(self) -> None:
        self.running_work()
        self.set_interval(0)
        self.change_server()
        self.assertEqual(([], None, []), (self.watch(), self.active(), self.reads))

    def test_an_endpoint_that_is_already_held_is_not_observed(self) -> None:
        self.running_work()
        self.change_server()
        self.watch()
        self.now += 1000
        self.assertEqual([], self.watch())
        self.assertEqual(([True], 1), (self.reads, len(self.hold_events())))

    def test_an_endpoint_whose_run_lock_is_taken_is_skipped_without_a_hold_or_a_notice(self) -> None:
        self.running_work()
        self.change_server()
        taken, release = threading.Event(), threading.Event()

        def hold_lock() -> None:
            with endpoint_run_lock(self.controller.settings, ENDPOINT):
                taken.set()
                release.wait(10)
        thread = threading.Thread(target=hold_lock)
        thread.start()
        try:
            self.assertTrue(taken.wait(10))
            self.assertEqual(([], None, [], [], {}), (self.watch(), self.active(), self.hold_events(), self.reads, self.metadata()))
        finally:
            release.set()
            thread.join(10)
        self.assertEqual([ENDPOINT], self.watch())      # the lock is free again: the next tick observes it

    def test_an_unreadable_server_sets_no_hold_and_is_named_by_source_until_it_reads_again(self) -> None:
        before = self.running_work()
        self.write_engine("0" * 64, "ref", running=False)
        self.assertEqual([], self.watch())
        self.assertEqual((None, []), (self.active(), self.hold_events()))
        (entry,) = self.metadata().items()
        self.assertEqual(("harness", 1), (entry[0], entry[1]["endpoints"]))
        (item,) = self.watch_items()
        self.assertIn("harness", item.title)
        self.assertIn("1 endpoint could not be read", dict(item.facts)["State"])
        self.assertEqual(before, self.running_rows())
        self.write_engine("1" * 64, "ref")
        self.revert_server()
        self.now += 300
        self.assertEqual([], self.watch())
        self.assertEqual(({}, []), (self.metadata(), self.watch_items()))

    def test_two_endpoints_sharing_an_unreadable_source_are_one_item_with_the_count(self) -> None:
        state = {"ep-a": (1.0, ("harness",)), "ep-b": (1.0, ("harness", "catalog")), "ep-c": (1.0, ())}
        model_watch.record_unreadable(self.controller, state)
        self.assertEqual({"catalog": 1, "harness": 2}, {key: value["endpoints"] for key, value in self.metadata().items()})
        items = {item.subject: item for item in self.watch_items()}
        self.assertEqual(["model_watch_unreadable:catalog", "model_watch_unreadable:harness"], sorted(items))
        self.assertIn("of 2 endpoints could not be read", dict(items["model_watch_unreadable:harness"].facts)["State"])
        model_watch.record_unreadable(self.controller, {"ep-a": (2.0, ("harness",))})      # a source that reads again drops out; the others keep their "since"
        self.assertEqual({"harness": 1}, {key: value["endpoints"] for key, value in self.metadata().items()})


class WatchSettingTests(WatchWorld):
    def load(self, value: object) -> Settings:
        path = self.config_path
        original = path.read_text()
        body = json.loads(original)
        body["model_watch_seconds"] = value
        path.write_text(json.dumps(body))
        try:
            return Settings.from_root(self.root)
        finally:
            path.write_text(original)

    def test_the_default_is_five_minutes(self) -> None:
        self.assertEqual(300, Settings.from_root(self.root).model_watch_seconds)

    def test_zero_sixty_and_thirty_six_hundred_are_accepted(self) -> None:
        self.assertEqual([0, 60, 3600], [self.load(value).model_watch_seconds for value in (0, 60, 3600)])

    def test_values_outside_the_bounds_and_non_numbers_are_refused_in_plain_words(self) -> None:
        for value in (59, 3601, -1, "300", True):
            with self.subTest(value=value):
                with self.assertRaises(ConfigurationError) as refused:
                    self.load(value)
                self.assertIn("model_watch_seconds", str(refused.exception))
        with self.assertRaises(ConfigurationError) as refused:
            self.load(59)
        self.assertIn("0 (the watch is off) or between 60", str(refused.exception))


if __name__ == "__main__":
    unittest.main()
