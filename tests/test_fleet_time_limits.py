"""FC-QT-ADMIN QTA-b2a: ``fleet.change_time_limits`` raises the active Fleet's case time limits as a new Fleet version with carried records, activated at once.

Real controller, ledgers and lifecycle over a throwaway root; no model server, worker or network.  The pieces: a refusal matrix where each refusal leaves every table
as it was, a raise end to end (exact new digest, carried records, switches untouched, one audit event), a retry reusing the recorded version by digest, a raise from a
carried version, both orders of a raise against a requalification start (S4), the fail-closed maintenance check (S8), and the intent's wiring.
"""
from __future__ import annotations

import copy
import json
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from forgecommand import fleet_requalify as fr, fleet_time_limits as ftl
from forgecommand.environment_contracts import DEFAULT_TIME_LIMITS, FleetManifest, payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.intents import IntentInvalid, IntentService
from forgecommand.qualification_gate import load_active_fleet
from tests import fast_fixtures
from tests.test_fleet_requalify import FLEET, Clock, RequalifyWorld

ACTOR = "local-uid-1000"
PRINCIPAL = "local:uid:1000"
RAISED = {"completion_seconds": 240, "answer_case_seconds": 360, "job_case_seconds": 480, "worker_case_seconds": 1800}
TABLES = ("audit_events", "fleet_manifests", "qualification_records", "qualification_events", "fleet_activation_events", "fleet_confirmation_records",
          "fleet_confirmation_consumptions", "fleet_requalify_jobs", "controller_metadata")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class LimitsWorld(RequalifyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.activate({"expires": self.now + timedelta(days=30)})

    def state(self) -> dict[str, list]:
        return {table: [tuple(row) for row in self.controller.db.query(f"SELECT * FROM {table} ORDER BY 1,2")] for table in TABLES}

    def raise_to(self, limits: dict | None = None, **changes):
        arguments = dict(fleet_id=FLEET, activation_event_id="activation-one", time_limits=limits or RAISED, ledger_actor=ACTOR)
        arguments.update(changes)
        return ftl.change(self.controller, PRINCIPAL, **arguments)

    def refuses(self, code: str, limits: dict | None = None, **changes) -> str:
        before = self.state()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.raise_to(limits, **changes)
        self.assertEqual(code, caught.exception.code, str(caught.exception))
        self.assertEqual(before, self.state(), "a refusal wrote something")
        self.assertIn("Next:", str(caught.exception))
        return str(caught.exception)

    def active(self):
        with self.controller.db.transaction(immediate=False) as connection:
            fleet, reason = load_active_fleet(connection)
        self.assertIsNotNone(fleet, reason)
        return fleet

    def insert_job(self) -> None:
        now = datetime.now(UTC).isoformat(timespec="seconds")
        with self.controller.db.transaction() as connection:
            connection.execute("""INSERT INTO fleet_requalify_jobs(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,owner_pid,owner_start_ticks,dispatch_before_json,
                                  dispatch_changed_json,endpoints_json,message,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                               ("rj-0123456789abcdef", fr.PREPARING, FLEET, self.manifest.digest, "activation-one", "EXPIRED", PRINCIPAL, 1, 1, "{}", "[]", "[]", "Starting.", now, now))


class RefusalMatrixTests(LimitsWorld):
    def test_the_fixture_fleet_has_no_time_limits_key_so_its_limits_are_the_defaults(self) -> None:
        self.assertNotIn("time_limits", self.manifest.envelope.payload["activation_policy"]["health_policy"])

    def test_a_fleet_or_activation_that_is_no_longer_the_active_one(self) -> None:
        self.refuses("TIME_LIMITS_FLEET_CHANGED", fleet_id="fleet-other")
        self.refuses("TIME_LIMITS_FLEET_CHANGED", activation_event_id="activation-older")

    def test_a_draft_fleet_that_is_not_active_is_refused(self) -> None:
        draft = copy.deepcopy(self.manifest.envelope.payload)
        draft["fleet_id"] = "fleet-draft"
        self.controller.contract_ledger.append_fleet(FleetManifest.from_object({"schema_version": "1.0", "object_id": "fleet-draft", "payload": draft, "payload_sha256": payload_sha256(draft)}),
                                                     actor="operator-one", reason="draft")
        self.refuses("TIME_LIMITS_FLEET_CHANGED", fleet_id="fleet-draft")

    def test_no_active_fleet(self) -> None:
        self.controller.fleet_lifecycle.deactivate(event_id="deactivate-one", fleet_id=FLEET, actor="operator-one", reason="off")
        self.refuses("TIME_LIMITS_NO_ACTIVE_FLEET")

    def test_a_requalification_job_that_is_active(self) -> None:
        self.insert_job()
        self.refuses("REQUALIFY_ALREADY_RUNNING")

    def test_maintenance_running_and_every_unreadable_or_malformed_lock_fail_closed(self) -> None:
        with patch("forgecommand.controller_lock.lock_is_held", return_value=True), patch("forgecommand.controller_lock.read_lock_owner", return_value={"purpose": "upgrade"}):
            self.assertIn("upgrade", self.refuses("TIME_LIMITS_MAINTENANCE"))
        for name, held, owner in (("the lock cannot be tested", ConfigurationError("unreadable"), None), ("held, owner record missing", True, None),
                                  ("held, owner record malformed", True, {"pid": 1}), ("held, purpose not text", True, {"purpose": 7}), ("lock state unknown", None, None)):
            with self.subTest(name):
                held_patch = patch("forgecommand.controller_lock.lock_is_held", side_effect=held) if isinstance(held, Exception) else patch("forgecommand.controller_lock.lock_is_held", return_value=held)
                with held_patch, patch("forgecommand.controller_lock.read_lock_owner", return_value=owner):
                    self.assertIn("could not be read", self.refuses("TIME_LIMITS_MAINTENANCE"))

    def test_the_requalify_blocker_keeps_its_own_fail_open_behaviour(self) -> None:
        settings = self.controller.settings
        with patch("forgecommand.controller_lock.lock_is_held", return_value=True), patch("forgecommand.controller_lock.read_lock_owner", return_value=None):
            self.assertIsNone(fr._maintenance_blocker(settings))
            self.assertIsNotNone(fr.maintenance_blocker_strict(settings))

    def test_a_serving_controller_and_a_free_lock_do_not_block(self) -> None:
        settings = self.controller.settings
        with patch("forgecommand.controller_lock.lock_is_held", return_value=False):
            self.assertIsNone(fr.maintenance_blocker_strict(settings))
        with patch("forgecommand.controller_lock.lock_is_held", return_value=True), patch("forgecommand.controller_lock.read_lock_owner", return_value={"purpose": "serve"}):
            self.assertIsNone(fr.maintenance_blocker_strict(settings))

    def test_the_emergency_stop(self) -> None:
        with patch.object(fr, "read_switches", return_value={"paused": False, "workers_drain": False, "emergency_stop": True}):
            self.refuses("TIME_LIMITS_EMERGENCY_STOP")

    def test_an_assistant_fleet_is_always_refused(self) -> None:
        with patch.object(ftl, "_is_assistant_fleet", return_value=True):
            self.refuses("TIME_LIMITS_ASSISTANT_FLEET")

    def test_values_out_of_range_not_whole_or_not_four(self) -> None:
        for name, limits in (("zero", {**RAISED, "completion_seconds": 0}), ("huge", {**RAISED, "worker_case_seconds": 10 ** 9}), ("fraction", {**RAISED, "job_case_seconds": 480.5}),
                             ("bool", {**RAISED, "job_case_seconds": True}), ("text", {**RAISED, "job_case_seconds": "480"}), ("missing", {"completion_seconds": 240}),
                             ("extra", {**RAISED, "other": 1})):
            with self.subTest(name):
                self.refuses("TIME_LIMITS_INVALID", limits)

    def test_any_lower_value_needs_an_administrator(self) -> None:
        text = self.refuses("TIME_LIMITS_LOWER_REFUSED", {**RAISED, "worker_case_seconds": DEFAULT_TIME_LIMITS["worker_case_seconds"] - 1})
        self.assertIn("Lowering a time limit needs an administrator", text)

    def test_no_change(self) -> None:
        self.refuses("TIME_LIMITS_NO_CHANGE", dict(DEFAULT_TIME_LIMITS))

    def test_a_snapshot_record_that_is_no_longer_usable_routes_to_requalify(self) -> None:
        self.revoke()
        self.assertIn("Requalify", self.refuses("TIME_LIMITS_RECORD_UNUSABLE"))

    def test_a_plan_needing_a_confirmation_the_workstation_gives_routes_to_requalify(self) -> None:
        with patch.object(self.controller, "fleet_required_confirmation_types", return_value=["FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY"]):
            self.assertIn("Requalify", self.refuses("TIME_LIMITS_NEEDS_WORKSTATION"))


class RaiseTests(LimitsWorld):
    def test_a_raise_end_to_end_activates_the_exact_new_version_and_touches_no_switch(self) -> None:
        switches = fr.read_switches(self.controller.db)
        found = self.raise_to()
        expected = copy.deepcopy(self.manifest.envelope.payload)
        expected["fleet_id"] = "fleet-one-001"
        expected["activation_policy"]["health_policy"]["time_limits"] = RAISED
        self.assertEqual(payload_sha256(expected), found["manifest_digest"])
        fleet = self.active()
        self.assertEqual((found["manifest_digest"], "fleet-one-001"), (fleet.manifest.digest, fleet.manifest.envelope.object_id))
        self.assertEqual(RAISED, fleet.manifest.envelope.payload["activation_policy"]["health_policy"]["time_limits"])
        self.assertEqual(switches, fr.read_switches(self.controller.db))
        carried = [self.controller.contract_ledger.get_qualification(qid) for qid in fleet.snapshot]
        self.assertEqual(1, len(carried))
        payload = carried[0].envelope.payload
        self.assertEqual(("LIMITS_RAISED", "qualification-1", found["manifest_digest"]), (payload["carried_from"]["basis"], payload["carried_from"]["record_id"], payload["manifest_digest"]))
        self.assertEqual(ACTOR, payload["actor"])
        self.assertEqual(DEFAULT_TIME_LIMITS, payload["time_limits"])
        events = [row for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='FLEET_TIME_LIMITS_RAISED'")]
        self.assertEqual(1, len(events))
        details = json.loads(events[0]["details_json"])
        self.assertEqual((dict(DEFAULT_TIME_LIMITS), RAISED), (details["previous"], details["new"]))

    def test_a_retry_after_a_refused_activation_reuses_the_recorded_version_by_digest(self) -> None:
        real = self.controller.activate_fleet
        with patch.object(self.controller, "activate_fleet", side_effect=ConfigurationError("a simulated refusal")):
            with self.assertRaises(fr.RequalifyRefused) as caught:
                self.raise_to()
        self.assertEqual("TIME_LIMITS_ACTIVATION_REFUSED", caught.exception.code)
        self.assertIn("fleet-one-001", str(caught.exception))
        self.assertEqual(FLEET, self.active().manifest.envelope.object_id)             # the previous Fleet is still active
        manifests = len(self.controller.db.query("SELECT 1 FROM fleet_manifests"))
        records = len(self.controller.db.query("SELECT 1 FROM qualification_records"))
        with patch.object(self.controller, "activate_fleet", side_effect=real):
            found = self.raise_to()
        self.assertTrue(found["reused_version"])
        self.assertEqual("fleet-one-001", found["fleet_id"])
        self.assertEqual((manifests, records), (len(self.controller.db.query("SELECT 1 FROM fleet_manifests")), len(self.controller.db.query("SELECT 1 FROM qualification_records"))))
        self.assertEqual("fleet-one-001", self.active().manifest.envelope.object_id)

    def test_a_second_raise_carries_the_original_source_again_never_a_chain(self) -> None:
        first = self.raise_to()
        higher = {**RAISED, "worker_case_seconds": 3600}
        found = ftl.change(self.controller, PRINCIPAL, fleet_id=first["fleet_id"], activation_event_id=self.active().activation["event_id"], time_limits=higher, ledger_actor=ACTOR)
        self.assertEqual("fleet-one-002", found["fleet_id"])
        fleet = self.active()
        record = self.controller.contract_ledger.get_qualification(next(iter(fleet.snapshot)))
        self.assertEqual("qualification-1", record.envelope.payload["carried_from"]["record_id"])
        self.assertEqual(RAISED, found["previous_time_limits"])

    def test_the_default_written_out_is_a_raise_source_too(self) -> None:
        # S8: absent key (the fixture) above; here a Fleet whose manifest states the defaults
        class Explicit(LimitsWorld):
            def fleet_payload(self_inner) -> dict:
                body = super().fleet_payload()
                body["payload"]["activation_policy"]["health_policy"]["time_limits"] = dict(DEFAULT_TIME_LIMITS)
                body["payload_sha256"] = payload_sha256(body["payload"])
                return body
        world = Explicit("run")
        world.setUp()
        try:
            self.assertEqual(dict(DEFAULT_TIME_LIMITS), world.manifest.envelope.payload["activation_policy"]["health_policy"]["time_limits"])
            found = world.raise_to()
            self.assertEqual(RAISED, found["time_limits"])
        finally:
            world.doCleanups()


class ReservationTests(LimitsWorld):
    """S4: a raise and a requalification start share one decision taken inside each side's own write lock, in both orders."""

    def test_a_raise_that_lands_between_the_requalify_check_and_its_insert_refuses_the_start(self) -> None:
        clock = Clock(timedelta(days=40))                      # the record is expired by then, so the assessment is eligible
        landed: list = []

        def blocker(_settings) -> None:
            landed.append(ftl.change(self.controller, PRINCIPAL, fleet_id=FLEET, activation_event_id="activation-one", time_limits=RAISED, ledger_actor=ACTOR))
            return None
        requalifier = self.requalifier(clock=clock, maintenance_blocker=blocker)
        with patch.object(requalifier, "_running_claims", return_value=0), self.assertRaises(fr.RequalifyRefused) as caught:
            requalifier.start(PRINCIPAL)
        self.assertEqual(1, len(landed))
        self.assertEqual("REQUALIFY_FLEET_CHANGED", caught.exception.code)
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_requalify_jobs"))
        self.assertEqual("fleet-one-001", self.active().manifest.envelope.object_id)

    def test_a_job_that_starts_between_the_raise_checks_and_its_activation_refuses_the_raise(self) -> None:
        real = self.controller.activate_fleet

        def interleaved(**kwargs):
            self.insert_job()
            return real(**kwargs)
        before = len(self.controller.db.query("SELECT 1 FROM fleet_activation_events"))
        with patch.object(self.controller, "activate_fleet", side_effect=interleaved), self.assertRaises(fr.RequalifyRefused) as caught:
            self.raise_to()
        self.assertEqual("TIME_LIMITS_ACTIVATION_REFUSED", caught.exception.code)
        self.assertIn("in progress", str(caught.exception))
        self.assertEqual(before, len(self.controller.db.query("SELECT 1 FROM fleet_activation_events")))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='FLEET_TIME_LIMITS_RAISED'"))   # the audit rolled back with the activation
        self.assertEqual(FLEET, self.active().manifest.envelope.object_id)


class IntentTests(LimitsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")

    def test_the_intent_is_human_only_under_the_requalify_scope(self) -> None:
        spec = self.service.specs["fleet.change_time_limits"]
        self.assertEqual(("fleet:requalify", True), (spec.scope, spec.human_only))

    def test_the_body_is_checked_before_anything_runs(self) -> None:
        validate = self.service.specs["fleet.change_time_limits"].validate
        validate(FLEET, {"activation_event_id": "activation-one", "time_limits": RAISED})
        for target, params in (("Not A Fleet", {"activation_event_id": "activation-one", "time_limits": RAISED}), (FLEET, {"time_limits": RAISED}),
                               (FLEET, {"activation_event_id": "activation-one"}), (FLEET, {"activation_event_id": "activation-one", "time_limits": RAISED, "extra": 1}),
                               (FLEET, {"activation_event_id": "activation-one", "time_limits": "fast"})):
            with self.subTest(params=params), self.assertRaises(IntentInvalid):
                validate(target, params)

    def test_the_execute_step_raises_and_the_facts_name_what_the_yes_is_bound_to(self) -> None:
        spec = self.service.specs["fleet.change_time_limits"]
        facts = spec.facts(FLEET, {})
        self.assertEqual((True, "activation-one", dict(DEFAULT_TIME_LIMITS), None), (facts["active"], facts["activation_event_id"], facts["time_limits"], facts["active_job"]))
        from forgecommand.intents import local_principal
        found = spec.execute(local_principal(self.controller.settings.database.parent), FLEET, {"activation_event_id": "activation-one", "time_limits": RAISED})
        self.assertEqual(RAISED, found["time_limits"])
        self.assertNotEqual(facts["activation_event_id"], spec.facts(found["fleet_id"], {})["activation_event_id"])


class ListedLimitsTests(LimitsWorld):
    """QTA-b2b (A2.2, S8): ``GET /api/v1/fleet`` gives the ACTIVE Fleet its time limits and whose they are; an inactive Fleet gets neither."""

    def listed(self) -> dict:
        found = self.controller.fleet_list()
        return next(item for item in found["fleets"] if item["fleet_id"] == self.manifest.envelope.object_id)

    def listed_with_limits(self, limits: dict | None) -> dict:
        payload = copy.deepcopy(self.manifest.envelope.payload)
        if limits is not None:
            payload["activation_policy"]["health_policy"]["time_limits"] = limits
        manifest = FleetManifest.from_object({"schema_version": "1.0", "object_id": payload["fleet_id"], "payload": payload, "payload_sha256": payload_sha256(payload)})
        with patch.object(self.controller.fleet_lifecycle, "_fleet", return_value=manifest):
            return self.listed()

    def test_a_manifest_with_no_time_limits_key_lists_the_defaults_from_default(self) -> None:
        entry = self.listed()
        self.assertEqual("ACTIVE", entry["state"])
        self.assertEqual((DEFAULT_TIME_LIMITS, "default"), (entry["time_limits"], entry["time_limits_source"]))
        self.assertEqual(4, len(entry["time_limits"]))

    def test_an_explicit_default_is_the_fleets_own(self) -> None:
        entry = self.listed_with_limits(dict(DEFAULT_TIME_LIMITS))
        self.assertEqual((DEFAULT_TIME_LIMITS, "fleet"), (entry["time_limits"], entry["time_limits_source"]))

    def test_a_fleet_draft_manifest_lists_its_draft_values_from_fleet(self) -> None:
        entry = self.listed_with_limits(dict(RAISED))
        self.assertEqual((RAISED, "fleet"), (entry["time_limits"], entry["time_limits_source"]))

    def test_a_raise_is_listed_for_the_new_active_version(self) -> None:
        self.raise_to()
        entry = next(item for item in self.controller.fleet_list()["fleets"] if item["state"] == "ACTIVE")
        self.assertEqual((RAISED, "fleet"), (entry["time_limits"], entry["time_limits_source"]))

    def test_an_assistant_fleet_has_the_field_read_only(self) -> None:
        with patch.object(ftl, "_is_assistant_fleet", return_value=True):
            entry = self.listed()
        self.assertEqual((DEFAULT_TIME_LIMITS, "default"), (entry["time_limits"], entry["time_limits_source"]))

    def test_an_inactive_fleet_has_neither_field(self) -> None:
        draft = copy.deepcopy(self.manifest.envelope.payload)
        draft["fleet_id"] = "fleet-draft"
        self.controller.contract_ledger.append_fleet(FleetManifest.from_object({"schema_version": "1.0", "object_id": "fleet-draft", "payload": draft, "payload_sha256": payload_sha256(draft)}),
                                                     actor="operator-one", reason="draft")
        fleets = {item["fleet_id"]: item for item in self.controller.fleet_list()["fleets"]}
        self.assertEqual("INACTIVE", fleets["fleet-draft"]["state"])
        self.assertNotIn("time_limits", fleets["fleet-draft"])
        self.assertNotIn("time_limits_source", fleets["fleet-draft"])
        self.assertIn("time_limits", fleets[FLEET])
        self.controller.fleet_lifecycle.deactivate(event_id="deactivate-one", fleet_id=FLEET, actor="operator-one", reason="off")
        for item in self.controller.fleet_list()["fleets"]:
            self.assertNotIn("time_limits", item)
            self.assertNotIn("time_limits_source", item)


if __name__ == "__main__":
    unittest.main()


class HttpProjectionTests(LimitsWorld):
    """QTA-c (A2.2, S8): the route the Admin page reads (``GET /api/v1/fleet``) carries the active head's limits, whose they are, and whether it is an assistant Fleet."""

    def head(self, patch_assistant: bool = False) -> dict:
        import time
        from forgecommand.queries import _fleet_heads
        with patch.object(ftl, "_is_assistant_fleet", return_value=patch_assistant), self.controller.db.transaction(immediate=False) as connection:
            heads, _more = _fleet_heads(connection, limit=50, offset=0, deadline=time.monotonic() + 30)
        return heads[-1]      # the page reads the newest head, as renderFleet does

    def test_a_manifest_with_no_key_is_listed_as_the_defaults_from_default(self) -> None:
        head = self.head()
        self.assertEqual((DEFAULT_TIME_LIMITS, "default", False), (head["time_limits"], head["time_limits_source"], head["assistant_fleet"]))

    def test_a_raise_is_listed_as_the_fleets_own_and_names_the_activation_the_page_binds_to(self) -> None:
        self.raise_to()
        head = self.head()
        self.assertEqual((RAISED, "fleet"), (head["time_limits"], head["time_limits_source"]))
        self.assertEqual(self.active().activation["event_id"], head["event_id"])
