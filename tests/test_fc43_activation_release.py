"""FC-43c2b: an activation releases an endpoint hold only on a fresh matching observation, taken under the endpoint run lock (the rule of ``fleet.release_hold``).

The lifecycle activation itself is replaced by a recorded event (the active Fleet is already the manifest the server is compared with), so the tests exercise the hook in
``Controller.activate_fleet``.  A throwaway tree over a fake model server; no live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import json
import threading
from unittest.mock import patch

from forgecommand import endpoint_hold as hold
from forgecommand import qualification_run as run
from tests.test_fc43_hold import HoldWorld
from tests.test_model_change import ENDPOINT, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

EVENT = {"event_id": "act-1", "event_type": "ACTIVATED", "fleet_id": "fleet-quick", "payload_sha256": "0" * 64}


class ActivationReleaseTests(HoldWorld):
    def activate(self) -> dict:
        self.controller.activation_release_seams = self.mcs()
        with patch.object(self.controller.fleet_lifecycle, "activate", return_value=EVENT):
            return self.controller.activate_fleet(event_id="act-1", actor="operator-two")

    def held(self) -> bool:
        with self.controller.db.transaction(immediate=False) as connection:
            return hold.active_hold(connection, ENDPOINT) is not None

    def test_a_fresh_match_releases_with_the_activation_actor_and_event(self) -> None:
        self.hold_endpoint()
        result = self.activate()
        self.assertEqual([{"endpoint_id": ENDPOINT, "released": True, "reason": "released: the server matches the newly active Fleet"}], result["holds"])
        self.assertFalse(self.held())
        self.assertEqual([("SET", "watch", "controller"), ("RELEASED", "person", "operator-two")], self.hold_events())
        with self.controller.db.transaction(immediate=False) as connection:
            detail = json.loads(connection.execute("SELECT detail_json FROM endpoint_hold_events WHERE event='RELEASED'").fetchone()[0])
        self.assertEqual("act-1", detail["activation_event_id"])
        self.assertEqual("fleet-quick", detail["fleet_id"])
        self.assertNotIn("holds", EVENT)      # the recorded event is never changed

    def test_a_person_hold_is_treated_the_same(self) -> None:
        self.hold_endpoint(reason="PREPARING_CHANGE", source="person")
        self.assertTrue(self.activate()["holds"][0]["released"])
        self.assertFalse(self.held())

    def test_a_mismatch_keeps_the_hold_and_says_why(self) -> None:
        self.hold_endpoint()
        self.change_server()
        result = self.activate()
        self.assertFalse(result["holds"][0]["released"])
        self.assertIn("differs in: served_model_id", result["holds"][0]["reason"])
        self.assertEqual(EVENT["event_id"], result["event_id"])      # the activation still completed
        self.assertTrue(self.held())
        self.assertEqual([("SET", "watch", "controller")], self.hold_events())

    def test_an_unreadable_server_keeps_the_hold(self) -> None:
        self.hold_endpoint()
        self.write_engine("0" * 64, "ref", running=False)
        result = self.activate()
        self.assertFalse(result["holds"][0]["released"])
        self.assertIn("could not be observed", result["holds"][0]["reason"])
        self.assertTrue(self.held())

    def test_a_run_lock_held_by_another_process_keeps_the_hold(self) -> None:
        self.hold_endpoint()
        taken, done = threading.Event(), threading.Event()

        def hold_lock() -> None:
            with run.endpoint_run_lock(self.controller.settings, ENDPOINT):
                taken.set()
                done.wait(30)

        thread = threading.Thread(target=hold_lock)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(done.set)
        self.assertTrue(taken.wait(30))
        result = self.activate()
        self.assertFalse(result["holds"][0]["released"])
        self.assertIn("busy", result["holds"][0]["reason"])
        self.assertIn(f"forgecommand fleet release-hold {ENDPOINT}", result["holds"][0]["reason"])
        self.assertTrue(self.held())

    def test_an_unopenable_run_lock_keeps_the_hold_and_the_activation(self) -> None:
        self.hold_endpoint()
        refusal = run.refusal("QUALIFICATION_LOCK_UNAVAILABLE", "The run lock could not be opened.", "why", "next")
        with patch("forgecommand.endpoint_release.endpoint_run_lock", side_effect=refusal):
            result = self.activate()
        self.assertEqual(EVENT["event_id"], result["event_id"])
        self.assertFalse(result["holds"][0]["released"])
        self.assertIn("could not be checked", result["holds"][0]["reason"])
        self.assertTrue(self.held())

    def test_an_endpoint_without_a_hold_is_untouched(self) -> None:
        result = self.activate()
        self.assertEqual(EVENT, result)
        self.assertEqual([], self.hold_events())
