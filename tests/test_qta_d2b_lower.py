"""QTA-d2b (A2.4, S6): an administrator lowers the active Fleet's case time limits.

Real controller, ledgers, lifecycle and requalifier over a throwaway root, with real run-evidence files read through the controller's installed reader.  The pieces: a lower where every
case fits (WITHIN_NEW_LIMITS carries, activated at once, available through the gate and the lifecycle, the 10.9 s against 10 s boundary refusing to carry); a lower where some roles do not fit or
record no time (a candidate job runs only those roles, the fitting ones carried, the hold deadline stored); a refusal matrix where every refusal leaves every table as it was; a non-admin raise
still working; the S8 matrix of active Fleets; and both orders against a requalification start on the shared reservation.
"""
from __future__ import annotations

import hashlib
import json
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import fleet_requalify as fr, fleet_time_limits as ftl
from forgecommand.environment_contracts import DEFAULT_TIME_LIMITS, QualificationRecord, payload_sha256
from forgecommand.intents import IntentService, Principal, local_principal
from forgecommand.qualification_gate import record_usable_on_connection
from tests import fast_fixtures
from tests.test_fleet_requalify import FLEET, SECOND
from tests.test_fleet_requalify_candidate import CandidateWorld
from tests.test_qualified_dispatch import ENDPOINT

ACTOR = "local-uid-1000"
PRINCIPAL = "local:uid:1000"
LOWER = {**DEFAULT_TIME_LIMITS, "worker_case_seconds": 10}
DRAFT = {"completion_seconds": 240, "answer_case_seconds": 360, "job_case_seconds": 480, "worker_case_seconds": 1800}
SLOW = {ENDPOINT: 4200, SECOND: 10900}
DRAFT_LOWER = {**DRAFT, "worker_case_seconds": 10}
TABLES = ("audit_events", "fleet_manifests", "qualification_records", "qualification_events", "fleet_activation_events", "fleet_confirmation_records",
          "fleet_confirmation_consumptions", "fleet_requalify_jobs", "controller_metadata")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class LowerWorld(CandidateWorld):
    """Two models qualified in the active Fleet, each with a real evidence file whose worker case took ``worker_ms`` (None = no time recorded)."""

    worker_ms: dict = {ENDPOINT: 4200, SECOND: 4200}

    def record_for(self, endpoint_id, qid, **kwargs):
        record = super().record_for(endpoint_id, qid, **kwargs)
        if self.target is not None:                                   # a fresh run's record: not under test here
            return record
        details = {} if self.worker_ms[endpoint_id] is None else {"elapsed_seconds": self.worker_ms[endpoint_id] // 1000, "elapsed_ms": self.worker_ms[endpoint_id]}
        data = json.dumps({"schema": "forgecommand-qualification-evidence/1", "cases": [
            {"id": "C2", "name": "completion", "role": None, "result": "PASS", "details": {"latency_ms": 500}},
            {"id": "W-implementation", "name": "worker", "role": "implementation", "result": "PASS", "details": details}]}, sort_keys=True).encode()
        folder = Path(self.controller.settings.runtime_dir) / "qualification" / "ev"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{qid}.json").write_bytes(data)
        payload = dict(record.envelope.payload, evidence_location=f"local:qualification/ev/{qid}.json", evidence_digest=hashlib.sha256(data).hexdigest())
        return QualificationRecord.from_object({"schema_version": record.envelope.schema_version, "object_id": qid, "payload": payload, "payload_sha256": payload_sha256(payload)})

    # ---- the call under test
    def lower(self, limits: dict | None = None, *, admin: bool = True, waiting: bool = True, **changes):
        self.target = None
        arguments = dict(fleet_id=FLEET, activation_event_id="activation-both", time_limits=limits or LOWER, ledger_actor=ACTOR, is_administrator=admin,
                         requalifier=self.requalifier(start_thread=(lambda work: None) if waiting else (lambda work: work())))
        arguments.update(changes)
        return ftl.change(self.controller, PRINCIPAL, **arguments)

    def lower_refuses(self, code: str, limits: dict | None = None, **changes) -> str:
        before = self.state()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.lower(limits, **changes)
        self.assertEqual(code, caught.exception.code, str(caught.exception))
        self.assertEqual(before, self.state(), "a refusal wrote something")
        self.assertIn("Next:", str(caught.exception))
        return str(caught.exception)

    def audit(self, event_type: str) -> list:
        return [json.loads(row["details_json"]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))]

    def available(self, record, manifest) -> tuple[bool, bool]:
        with self.controller.db.connect() as connection:
            gate = record_usable_on_connection(connection, record, manifest, datetime.now(UTC))
        return gate, self.controller.fleet_lifecycle._record_usable(record, manifest, now=datetime.now(UTC))

    def active_fleet(self):
        from forgecommand.qualification_gate import load_active_fleet
        with self.controller.db.transaction(immediate=False) as connection:
            fleet, reason = load_active_fleet(connection)
        self.assertIsNotNone(fleet, reason)
        return fleet

    def lower_refuses_after_move(self) -> None:
        before_manifests = self.controller.db.query("SELECT fleet_id FROM fleet_manifests ORDER BY 1")
        before_records = self.controller.db.query("SELECT qualification_id FROM qualification_records ORDER BY 1")
        with self.assertRaises(fr.RequalifyRefused):
            self.lower()
        self.assertEqual(before_manifests, self.controller.db.query("SELECT fleet_id FROM fleet_manifests ORDER BY 1"))
        self.assertEqual(before_records, self.controller.db.query("SELECT qualification_id FROM qualification_records ORDER BY 1"))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_requalify_jobs"))
        self.assertEqual([], self.audit("FLEET_TIME_LIMITS_LOWERED"))

    def candidate_manifest(self, found):
        from forgecommand.environment_contracts import FleetManifest
        row = self.controller.db.query("SELECT schema_version,fleet_id,payload_json,payload_sha256 FROM fleet_manifests WHERE payload_sha256=?", (found["manifest_digest"],))[0]
        return FleetManifest.from_object({"schema_version": row["schema_version"], "object_id": row["fleet_id"], "payload": json.loads(row["payload_json"]), "payload_sha256": row["payload_sha256"]})


class LowerEverythingFitsTests(LowerWorld):
    def test_every_case_fits_so_the_new_version_is_active_at_once_with_within_new_limits_carries(self) -> None:
        switches = fr.read_switches(self.controller.db)
        found = self.lower()
        self.assertTrue(found["activated"])
        self.assertEqual((LOWER, DEFAULT_TIME_LIMITS), (found["time_limits"], found["previous_time_limits"]))
        fleet = self.active_fleet()
        self.assertEqual((found["fleet_id"], found["manifest_digest"]), (str(fleet.activation["fleet_id"]), fleet.manifest.digest))
        self.assertEqual(LOWER, ftl._limits_of(fleet.manifest))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_requalify_jobs"))                 # no run was needed
        self.assertEqual(switches, fr.read_switches(self.controller.db))
        records = [self.controller.contract_ledger.get_qualification(qid) for qid in sorted(fleet.snapshot)]
        self.assertEqual(2, len(records))
        for record in records:
            self.assertEqual("WITHIN_NEW_LIMITS", record.envelope.payload["carried_from"]["basis"])
            self.assertEqual((True, True), self.available(record, fleet.manifest))                           # through the gate and the lifecycle
        events = self.audit("FLEET_TIME_LIMITS_LOWERED")
        self.assertEqual(1, len(events))
        self.assertEqual((DEFAULT_TIME_LIMITS, LOWER), (events[0]["previous"], events[0]["new"]))
        self.assertEqual([], self.audit("FLEET_TIME_LIMITS_RAISED"))

    def test_a_mixed_raise_and_lower_by_an_administrator_is_a_lower(self) -> None:
        found = self.lower({**LOWER, "completion_seconds": 240})
        self.assertTrue(found["activated"])
        self.assertEqual(1, len(self.audit("FLEET_TIME_LIMITS_LOWERED")))


class LowerRequalifyTests(LowerWorld):
    worker_ms = SLOW

    def test_the_roles_that_do_not_fit_are_requalified_and_the_fitting_ones_carried(self) -> None:
        found = self.lower()
        self.assertFalse(found["activated"])
        self.assertEqual({SECOND: ["implementation"]}, found["requalify"])
        job = self.job(found["job_id"])
        self.assertEqual([SECOND], [entry["endpoint_id"] for entry in job["endpoints"]])
        self.assertEqual((found["fleet_id"], found["manifest_digest"], "activation-both", fr.LIMITS_CHANGED), (job["fleet_id"], job["manifest_digest"], job["activation_event_id"], job["cause"]))
        self.assertTrue(job["hold_deadline_at"])
        self.assertEqual(job["hold_deadline_at"], found["hold_deadline_at"])
        self.assertEqual(1, len(found["carried"]))
        carried = self.controller.contract_ledger.get_qualification(found["carried"][0])
        self.assertEqual(("WITHIN_NEW_LIMITS", ENDPOINT), (carried.envelope.payload["carried_from"]["basis"], carried.envelope.payload["endpoint_id"]))
        self.assertEqual(FLEET, self.head()["fleet_id"])                                                      # nothing active yet
        self.assertEqual(1, len(self.audit("FLEET_TIME_LIMITS_LOWERED")))
        self.assertEqual(1, len(self.audit("FLEET_REQUALIFY_STARTED")))

    def test_a_longer_hold_is_stored(self) -> None:
        found = self.lower(hold_seconds=3600 * 10)
        deadline = datetime.fromisoformat(self.job(found["job_id"])["hold_deadline_at"].replace("Z", "+00:00"))
        self.assertGreater(deadline - datetime.now(UTC), timedelta(hours=9))

    def test_the_hold_default_is_four_hours(self) -> None:
        deadline = datetime.fromisoformat(self.job(self.lower()["job_id"])["hold_deadline_at"].replace("Z", "+00:00"))
        self.assertLess(deadline - datetime.now(UTC), timedelta(hours=4, minutes=1))

class BoundaryTests(LowerWorld):
    worker_ms = {ENDPOINT: 4200, SECOND: 10900}

    def test_the_ten_point_nine_second_case_does_not_carry_under_ten_seconds(self) -> None:
        found = self.lower()
        self.assertFalse(found["activated"])
        self.assertEqual({SECOND: ["implementation"]}, found["requalify"])


class ExactTenSecondsTests(LowerWorld):
    worker_ms = {ENDPOINT: 10000, SECOND: 10000}

    def test_exactly_ten_seconds_fits_ten_seconds(self) -> None:
        self.assertTrue(self.lower()["activated"])


class UntimedTests(LowerWorld):
    worker_ms = {ENDPOINT: 4200, SECOND: None}

    def test_a_role_with_no_recorded_time_is_requalified(self) -> None:
        self.assertEqual({SECOND: ["implementation"]}, self.lower()["requalify"])


class BothSlowTests(LowerWorld):
    worker_ms = {ENDPOINT: 10900, SECOND: 10900}

    def test_both_roles_not_fitting_leaves_nothing_to_carry_and_both_requalified(self) -> None:
        found = self.lower()
        self.assertEqual({ENDPOINT: ["implementation"], SECOND: ["implementation"]}, found["requalify"])
        self.assertEqual([], found["carried"])


class LowerRefusalMatrixTests(LowerWorld):
    def test_a_non_administrator_holding_the_requalify_scope_cannot_lower(self) -> None:
        text = self.lower_refuses("TIME_LIMITS_LOWER_REFUSED", admin=False)
        for words in ("Lowering a time limit needs an administrator", "Nothing was changed", "ask an administrator"):
            self.assertIn(words, text)

    def test_a_mixed_raise_and_lower_by_a_non_administrator_is_refused(self) -> None:
        self.lower_refuses("TIME_LIMITS_LOWER_REFUSED", {**LOWER, "completion_seconds": 240}, admin=False)

    def test_a_stale_activation_or_fleet(self) -> None:
        self.lower_refuses("TIME_LIMITS_FLEET_CHANGED", activation_event_id="activation-older")
        self.lower_refuses("TIME_LIMITS_FLEET_CHANGED", fleet_id="fleet-other")

    def test_a_requalification_job_that_is_running(self) -> None:
        self.insert_job()
        self.lower_refuses("REQUALIFY_ALREADY_RUNNING")

    def test_maintenance_and_every_unreadable_or_malformed_lock(self) -> None:
        with patch("forgecommand.controller_lock.lock_is_held", return_value=True), patch("forgecommand.controller_lock.read_lock_owner", return_value={"purpose": "upgrade"}):
            self.assertIn("upgrade", self.lower_refuses("TIME_LIMITS_MAINTENANCE"))
        for name, owner in (("owner missing", None), ("owner malformed", {"pid": 1}), ("purpose not text", {"purpose": 7})):
            with self.subTest(name), patch("forgecommand.controller_lock.lock_is_held", return_value=True), patch("forgecommand.controller_lock.read_lock_owner", return_value=owner):
                self.assertIn("could not be read", self.lower_refuses("TIME_LIMITS_MAINTENANCE"))
        with patch("forgecommand.controller_lock.lock_is_held", side_effect=OSError("unreadable")):
            self.lower_refuses("TIME_LIMITS_MAINTENANCE")

    def test_the_emergency_stop(self) -> None:
        with patch.object(fr, "read_switches", return_value={"paused": False, "workers_drain": False, "emergency_stop": True}):
            self.lower_refuses("TIME_LIMITS_EMERGENCY_STOP")

    def test_an_assistant_fleet(self) -> None:
        with patch.object(ftl, "_is_assistant_fleet", return_value=True):
            self.lower_refuses("TIME_LIMITS_ASSISTANT_FLEET")

    def test_values_out_of_range_not_whole_or_not_four(self) -> None:
        for name, limits in (("below the minimum", {**LOWER, "worker_case_seconds": 9}), ("fraction", {**LOWER, "job_case_seconds": 100.5}), ("bool", {**LOWER, "job_case_seconds": True}),
                             ("missing", {"completion_seconds": 60})):
            with self.subTest(name):
                self.lower_refuses("TIME_LIMITS_INVALID", limits)

    def test_no_change(self) -> None:
        self.lower_refuses("TIME_LIMITS_NO_CHANGE", dict(DEFAULT_TIME_LIMITS))

    def test_a_bad_hold_is_refused_before_anything_is_written(self) -> None:
        self.lower_refuses("REQUALIFY_HOLD_TOO_LONG", hold_seconds=25 * 3600)
        for bad in (0, -5, True, "4h", float("nan")):
            with self.subTest(bad=bad):
                self.lower_refuses("REQUALIFY_HOLD_INVALID", hold_seconds=bad)

    def test_a_hold_with_no_requalifier_is_refused(self) -> None:
        self.lower_refuses("TIME_LIMITS_INVALID", hold_seconds=3600, requalifier=None)

class LowerRunRefusalTests(LowerWorld):
    worker_ms = SLOW

    def test_a_requalify_that_must_run_but_has_no_requalifier_writes_nothing(self) -> None:
        self.lower_refuses("TIME_LIMITS_NEEDS_REQUALIFY", requalifier=None)

    def test_a_fleet_that_moves_after_the_judgement_refuses_the_start_and_writes_nothing(self) -> None:
        with patch.object(fr.FleetRequalifier, "_start_switches", side_effect=lambda *a, **k: self.reactivate("activation-moved") or {"paused": False, "workers_drain": False, "emergency_stop": False}):
            self.lower_refuses_after_move()


class RaiseRegressionTests(LowerWorld):
    def test_a_non_administrator_raise_still_works_unchanged(self) -> None:
        found = ftl.change(self.controller, PRINCIPAL, fleet_id=FLEET, activation_event_id="activation-both", time_limits=DRAFT, ledger_actor=ACTOR, is_administrator=False)
        self.assertEqual(DRAFT, found["time_limits"])
        fleet = self.active_fleet()
        self.assertEqual(DRAFT, ftl._limits_of(fleet.manifest))
        for qid in fleet.snapshot:
            self.assertEqual("LIMITS_RAISED", self.controller.contract_ledger.get_qualification(qid).envelope.payload["carried_from"]["basis"])
        self.assertEqual(1, len(self.audit("FLEET_TIME_LIMITS_RAISED")))
        self.assertEqual([], self.audit("FLEET_TIME_LIMITS_LOWERED"))


class S8Matrix:
    """The whole lower over each shape of the active Fleet."""

    low: dict = LOWER

    def test_all_fit_lower(self) -> None:
        self.assertTrue(self.lower(self.low)["activated"])
        self.assertEqual(self.low, ftl._limits_of(self.active_fleet().manifest))


class S8RunMatrix:
    low: dict = LOWER
    worker_ms = SLOW

    def test_a_lower_with_a_role_to_requalify(self) -> None:
        found = self.lower(self.low)
        self.assertEqual(({SECOND: ["implementation"]}, False), (found["requalify"], found["activated"]))
        self.assertEqual(self.low, ftl._limits_of(found and self.candidate_manifest(found)))

class AbsentKeyTests(S8Matrix, LowerWorld):
    def test_the_fixture_has_no_time_limits_key(self) -> None:
        self.assertNotIn("time_limits", self.active_manifest.envelope.payload["activation_policy"]["health_policy"])


class DefaultsWrittenOutTests(S8Matrix, LowerWorld):
    active_limits = dict(DEFAULT_TIME_LIMITS)


class DraftLimitsTests(S8Matrix, LowerWorld):
    active_limits = DRAFT
    low = DRAFT_LOWER


class AbsentKeyRunTests(S8RunMatrix, LowerWorld):
    pass


class DefaultsWrittenOutRunTests(S8RunMatrix, LowerWorld):
    active_limits = dict(DEFAULT_TIME_LIMITS)


class DraftLimitsRunTests(S8RunMatrix, LowerWorld):
    active_limits = DRAFT
    low = DRAFT_LOWER


class ReservationFitTests(LowerWorld):
    """S4: a lower and a requalification start share one decision taken in each side's own write lock, in both orders."""

    def test_a_job_that_starts_between_the_all_fit_checks_and_the_activation_refuses_the_lower(self) -> None:
        real = self.controller.activate_fleet

        def interleaved(**kwargs):
            self.insert_job()
            return real(**kwargs)
        with patch.object(self.controller, "activate_fleet", side_effect=interleaved), self.assertRaises(fr.RequalifyRefused) as caught:
            self.lower()
        self.assertEqual("TIME_LIMITS_ACTIVATION_REFUSED", caught.exception.code)
        self.assertEqual([], self.audit("FLEET_TIME_LIMITS_LOWERED"))                                        # the audit rolled back with the activation
        self.assertEqual(FLEET, self.head()["fleet_id"])

    def test_a_fleet_that_moves_between_the_all_fit_checks_and_the_activation_refuses_the_lower(self) -> None:
        real = self.controller.activate_fleet

        def interleaved(**kwargs):
            self.reactivate("activation-moved")
            return real(**kwargs)
        with patch.object(self.controller, "activate_fleet", side_effect=interleaved), self.assertRaises(fr.RequalifyRefused):
            self.lower()
        self.assertEqual([], self.audit("FLEET_TIME_LIMITS_LOWERED"))
        self.assertEqual("activation-moved", self.head()["event_id"])

class ReservationRunTests(LowerWorld):
    worker_ms = SLOW

    def test_a_job_that_starts_before_a_candidate_lower_writes_refuses_it(self) -> None:
        manifests = self.controller.db.query("SELECT fleet_id FROM fleet_manifests ORDER BY 1")
        with patch.object(fr.FleetRequalifier, "_start_switches", side_effect=lambda *a, **k: self.insert_job() or {"paused": False, "workers_drain": False, "emergency_stop": False}), \
                self.assertRaises(fr.RequalifyRefused) as caught:
            self.lower()
        self.assertEqual("REQUALIFY_ALREADY_RUNNING", caught.exception.code)
        self.assertEqual(manifests, self.controller.db.query("SELECT fleet_id FROM fleet_manifests ORDER BY 1"))
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM fleet_requalify_jobs")))               # only the one that won
        self.assertEqual([], self.audit("FLEET_TIME_LIMITS_LOWERED"))

    def test_a_lower_job_that_is_running_refuses_a_requalification_start(self) -> None:
        self.lower()
        before = self.state()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier(start_thread=lambda work: None).start(PRINCIPAL)
        self.assertEqual("REQUALIFY_ALREADY_RUNNING", caught.exception.code)
        self.assertEqual(before, self.state())

    def test_a_second_lower_while_the_first_job_runs_is_refused(self) -> None:
        self.lower()
        self.lower_refuses("REQUALIFY_ALREADY_RUNNING")


class IntentTests(LowerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")
        self.spec = self.service.specs["fleet.change_time_limits"]
        self.body = {"activation_event_id": "activation-both", "time_limits": LOWER}

    def test_the_body_accepts_a_hold_and_nothing_else_extra(self) -> None:
        self.spec.validate(FLEET, {**self.body, "hold_seconds": 3600})
        from forgecommand.intents import IntentInvalid
        with self.assertRaises(IntentInvalid):
            self.spec.validate(FLEET, {**self.body, "other": 1})

    def test_a_device_with_the_requalify_scope_but_no_admin_session_cannot_lower_and_can_raise(self) -> None:
        device = Principal("device:phone", "human", frozenset({"fleet:requalify"}), "token", "t-1")
        before = self.state()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.spec.execute(device, FLEET, self.body)
        self.assertEqual("TIME_LIMITS_LOWER_REFUSED", caught.exception.code)
        self.assertEqual(before, self.state())
        found = self.spec.execute(device, FLEET, {"activation_event_id": "activation-both", "time_limits": DRAFT})
        self.assertEqual(DRAFT, found["time_limits"])

    def test_the_workstation_operator_is_an_administrator_and_lowers(self) -> None:
        found = self.spec.execute(local_principal(self.controller.settings.database.parent), FLEET, self.body)
        self.assertTrue(found["activated"])
        self.assertEqual(LOWER, found["time_limits"])

class IntentRunTests(LowerWorld):
    worker_ms = SLOW

    def setUp(self) -> None:
        super().setUp()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")
        self.spec = self.service.specs["fleet.change_time_limits"]
        self.body = {"activation_event_id": "activation-both", "time_limits": LOWER}

    def test_the_intent_hands_its_requalifier_and_the_hold_to_a_lower_that_needs_a_run(self) -> None:
        with patch.object(self.service.requalifier, "start", return_value={"job_id": "rj-1", "hold_deadline_at": "2030-01-01T00:00:00+00:00"}) as start:
            found = self.spec.execute(local_principal(self.controller.settings.database.parent), FLEET, {**self.body, "hold_seconds": 7200})
        self.assertFalse(found["activated"])
        arguments = start.call_args.kwargs
        self.assertEqual((7200, "activation-both", {SECOND: ["implementation"]}), (arguments["hold_seconds"], arguments["expected_activation_event_id"], arguments["candidate"]["roles"]))


if __name__ == "__main__":
    unittest.main()
