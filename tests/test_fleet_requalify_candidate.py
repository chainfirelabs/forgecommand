"""FC-QT-ADMIN QTA-d1a (A2.5, S3, S5): the requalify job qualifies a CANDIDATE Fleet version addressed by digest, and its activation re-checks the Fleet has not moved.

Real controller, ledgers, lifecycle and job code over a throwaway root; the qualification run is the same fake the requalify tests use.  The pieces: the end-to-end path (import ->
qualify the roles no carried record covers -> activate exactly that digest) over the S8 matrix of active Fleets (no ``time_limits`` key, the defaults written out, limits set by a
draft); a refusal at each check that writes nothing at all (S5); the activation re-check in both orders and under the write lock (S3); a raise and a candidate job refusing each other.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from forgecommand import fleet_requalify as fr, fleet_time_limits as ftl, qualification_run as qrun
from forgecommand.environment_contracts import DEFAULT_TIME_LIMITS, FleetManifest, payload_sha256
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests import test_fleet_requalify as base
from tests.test_fleet_requalify import FLEET, SECOND, Clock, FakeRun
from tests.test_qualified_dispatch import ENDPOINT, iso

ACTOR = "local-uid-1000"
PRINCIPAL = "local:uid:1000"
RAISED = {"completion_seconds": 240, "answer_case_seconds": 360, "job_case_seconds": 480, "worker_case_seconds": 1800}
HIGHER = {**RAISED, "worker_case_seconds": 3600}
CANDIDATE_ID = "fleet-one-cand"
TABLES = ("audit_events", "fleet_manifests", "qualification_records", "qualification_events", "fleet_activation_events", "fleet_confirmation_records",
          "fleet_confirmation_consumptions", "fleet_requalify_jobs", "controller_metadata")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class CandidateWorld(base.TwoModelWorld):
    """Two models, both qualified in the active Fleet (valid for ten more days).  SECOND's record is carried to the candidate; ENDPOINT is requalified."""

    active_limits: dict | None = None            # what the active manifest says about its case time limits: None = no key at all
    candidate_limits: dict = RAISED
    target: FleetManifest | None = None          # the manifest the fake run's records bind to (the candidate) while a job runs

    def fleet_payload(self) -> dict:
        body = super().fleet_payload()
        if self.active_limits is not None:
            body["payload"]["activation_policy"]["health_policy"]["time_limits"] = dict(self.active_limits)
            body["payload_sha256"] = payload_sha256(body["payload"])
        return body

    def setUp(self) -> None:
        super().setUp()
        self.activate_both(240)
        self.active_manifest = self.manifest

    def record_for(self, endpoint_id, qid, **kwargs):
        saved = self.manifest
        if self.target is not None:
            self.manifest = self.target
        try:
            return super().record_for(endpoint_id, qid, **kwargs)
        finally:
            self.manifest = saved

    # ---- the candidate and what it carries
    def candidate(self, *, limits: dict | None = None, fleet_id: str = CANDIDATE_ID, carry: tuple[str, ...] = ("qualification-2",), run: dict | None = None) -> dict:
        new = ftl._manifest_with(self.active_manifest, fleet_id, limits or self.candidate_limits)
        refs = []
        for qid in carry:
            refs.append({"qualification_id": qid, "payload_sha256": self.controller.db.query("SELECT payload_sha256 FROM qualification_records WHERE qualification_id=?", (qid,))[0]["payload_sha256"]})
        with self.controller.db.transaction(immediate=False) as connection:
            carried = [ftl._carry(connection, self.controller, ref, new, ACTOR, datetime.now(UTC)) for ref in refs]
        return {"manifest": new, "carried": carried, "roles": run if run is not None else {ENDPOINT: ["implementation"]}}

    def expected_digest(self, limits: dict | None = None, fleet_id: str = CANDIDATE_ID) -> str:
        payload = copy.deepcopy(self.active_manifest.envelope.payload)
        payload["fleet_id"] = fleet_id
        payload["activation_policy"]["health_policy"]["time_limits"] = dict(limits or self.candidate_limits)
        return payload_sha256(payload)

    def start(self, candidate: dict, **options) -> dict:
        self.target = candidate["manifest"]
        self.requalifier_in_use = self.requalifier(**options)
        return self.requalifier_in_use.start(PRINCIPAL, candidate=candidate)

    # ---- state and refusals
    def state(self) -> dict[str, list]:
        return {table: [tuple(row) for row in self.controller.db.query(f"SELECT * FROM {table} ORDER BY 1,2")] for table in TABLES}

    def refuses(self, candidate, code: str, *, requalifier: fr.FleetRequalifier | None = None, expect_state: dict | None = None) -> str:
        before = self.state() if expect_state is None else expect_state
        self.target = None if not isinstance(candidate, dict) else candidate.get("manifest")
        service = requalifier or self.requalifier()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            service.start(PRINCIPAL, candidate=candidate)
        self.assertEqual(code, caught.exception.code, str(caught.exception))
        self.assertEqual(before, self.state(), "a refusal wrote something")
        self.assertIn("Next:", str(caught.exception))
        self.assertEqual([], self.run.requests, "a model check ran")
        return str(caught.exception)

    def head(self) -> dict:
        return dict(self.controller.db.query("SELECT event_id,event_type,manifest_digest,fleet_id FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")[0])

    def reactivate(self, event_id: str) -> None:
        """Someone else activates the Fleet again (a new activation event for the same manifest)."""
        life = self.controller.fleet_lifecycle
        plan = life.plan_activation(fleet_id=FLEET, confirmation_ids=["confirm-" + event_id])
        life.record_confirmation(confirmation_id="confirm-" + event_id, confirmation_type="FLEET_ACTIVATION", fleet_id=FLEET, plan_digest=plan["plan_digest"],
                                 deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=hashlib.sha256(json.dumps(plan["network_posture"], sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                                 expires_at=iso(datetime.now(UTC) + timedelta(days=1)), actor="operator-two", reason="confirm")
        life.activate(event_id=event_id, plan=plan, confirmation=plan["plan_digest"], actor="operator-two", reason="activate again")

    def insert_job(self) -> None:
        now = datetime.now(UTC).isoformat(timespec="seconds")
        with self.controller.db.transaction() as connection:
            connection.execute("""INSERT INTO fleet_requalify_jobs(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,owner_pid,owner_start_ticks,dispatch_before_json,
                                  dispatch_changed_json,endpoints_json,message,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                               ("rj-0123456789abcdef", fr.PREPARING, FLEET, self.active_manifest.digest, "activation-both", "EXPIRED", PRINCIPAL, os.getpid(), fr.start_ticks(os.getpid()), "{}", "[]", "[]", "Starting.", now, now))


for _name in [name for name in dir(base.TwoModelWorld) if name.startswith("test_")]:
    setattr(CandidateWorld, _name, None)          # the two-model world's own tests are not repeated here


class EndToEnd:
    """The whole path, run once per shape of the active Fleet (S8)."""

    def test_import_qualify_activate_makes_exactly_the_candidate_digest_active(self) -> None:
        candidate = self.candidate()
        digest = self.expected_digest()
        self.assertEqual(digest, candidate["manifest"].digest)
        switches = fr.read_switches(self.controller.db)
        started = self.start(candidate)
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        self.assertEqual((CANDIDATE_ID, fr.LIMITS_CHANGED), (started["fleet_id"], started["cause"]))
        job = self.job(started["job_id"])
        self.assertEqual((digest, "activation-both", CANDIDATE_ID), (job["manifest_digest"], job["activation_event_id"], job["fleet_id"]))
        self.assertEqual([ENDPOINT], [request.endpoint_id for request in self.run.requests])                  # the carried model is not run again
        self.assertEqual((CANDIDATE_ID, ["implementation"]), (self.run.requests[0].fleet_id, self.run.requests[0].roles))
        self.assertEqual([ENDPOINT], [entry["endpoint_id"] for entry in job["endpoints"]])
        self.assertEqual(fr.LIMITS_CHANGED, job["endpoints"][0]["cause"])
        self.assertEqual(digest, self.controller.db.query("SELECT payload_sha256 FROM fleet_manifests WHERE fleet_id=?", (CANDIDATE_ID,))[0]["payload_sha256"])
        self.assertEqual(candidate["carried"][0].digest, self.controller.contract_ledger.get_qualification(candidate["carried"][0].envelope.object_id).digest)
        self.assertEqual(self.active_manifest.digest, self.head()["manifest_digest"])                       # nothing is active yet
        self.assertEqual(FLEET, self.head()["fleet_id"])
        found = self.requalifier_in_use.activate(PRINCIPAL, started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, found["state"])
        self.assertEqual({"event_id": f"activate-{started['job_id']}", "manifest_digest": digest, "fleet_id": CANDIDATE_ID, "event_type": "ACTIVATED"}, self.head())
        snapshot = {row["qualification_id"] for row in self.controller.db.query("SELECT qualification_id FROM qualification_records WHERE manifest_digest=?", (digest,))}
        self.assertEqual(2, len(snapshot))                                                                  # the carried record and the new pass, both bound to the candidate
        self.assertEqual(switches, fr.read_switches(self.controller.db))
        self.assertEqual("FLEET_REQUALIFY_STARTED", self.controller.db.query("SELECT event_type FROM audit_events WHERE event_type='FLEET_REQUALIFY_STARTED'")[0]["event_type"])

    def test_the_assistant_fleet_is_refused_and_nothing_is_written(self) -> None:
        with patch.object(fr, "is_assistant_fleet", return_value=True):
            self.assertIn("assistant", self.refuses(self.candidate(), "CANDIDATE_ASSISTANT_FLEET"))


class AbsentKeyTests(EndToEnd, CandidateWorld):
    """The active manifest has no ``time_limits`` key: its limits are the defaults."""

    def test_the_fixture_has_no_time_limits_key(self) -> None:
        self.assertNotIn("time_limits", self.active_manifest.envelope.payload["activation_policy"]["health_policy"])


class DefaultWrittenOutTests(EndToEnd, CandidateWorld):
    active_limits = dict(DEFAULT_TIME_LIMITS)

    def test_the_active_manifest_states_the_defaults(self) -> None:
        self.assertEqual(dict(DEFAULT_TIME_LIMITS), self.active_manifest.envelope.payload["activation_policy"]["health_policy"]["time_limits"])


class DraftSetLimitsTests(EndToEnd, CandidateWorld):
    active_limits = RAISED
    candidate_limits = HIGHER

    def test_the_active_manifest_states_limits_a_draft_set(self) -> None:
        self.assertEqual(RAISED, self.active_manifest.envelope.payload["activation_policy"]["health_policy"]["time_limits"])


class RefusalWritesNothingTests(CandidateWorld):
    """S5: a refusal at each check leaves the manifests, the qualification ledger, the jobs, the audit and the switches exactly as they were."""

    def test_an_incomplete_or_unreadable_candidate(self) -> None:
        good = self.candidate()
        for name, bad in (("not a mapping", "nope"), ("no roles", {"manifest": good["manifest"], "carried": good["carried"]}), ("extra key", {**good, "extra": 1}),
                          ("manifest not a manifest", {**good, "manifest": object()}), ("empty roles", {**good, "roles": {}}), ("empty role list", {**good, "roles": {ENDPOINT: []}}),
                          ("repeated role", {**good, "roles": {ENDPOINT: ["implementation", "implementation"]}}), ("role not text", {**good, "roles": {ENDPOINT: [1]}})):
            with self.subTest(name):
                self.refuses(bad, "CANDIDATE_INVALID")

    def test_a_candidate_that_is_the_active_version_or_changes_more_than_id_and_limits(self) -> None:
        good = self.candidate()
        self.refuses({**good, "manifest": self.active_manifest}, "CANDIDATE_NOT_NEW")
        payload = copy.deepcopy(good["manifest"].envelope.payload)
        payload["endpoints"][0]["url"] = "http://127.0.0.1:9999"
        other = FleetManifest.from_object({"schema_version": "1.0", "object_id": CANDIDATE_ID, "payload": payload, "payload_sha256": payload_sha256(payload)})
        self.assertIn("more than", self.refuses({**good, "manifest": other}, "CANDIDATE_DIFFERS"))

    def test_a_record_that_is_not_carried_or_belongs_to_another_actor_or_is_unusable(self) -> None:
        good = self.candidate()
        self.target = good["manifest"]
        fresh = self.record_for(SECOND, "fresh-pass", observed=datetime.now(UTC) - timedelta(minutes=1), expires=datetime.now(UTC) + timedelta(days=30))
        self.assertIn("not a carried record", self.refuses({**good, "carried": [fresh]}, "CANDIDATE_INVALID"))
        payload = copy.deepcopy(good["carried"][0].envelope.payload)
        payload["actor"] = "someone-else"
        from forgecommand.environment_contracts import QualificationRecord
        other = QualificationRecord.from_object({"schema_version": "1.0", "object_id": good["carried"][0].envelope.object_id, "payload": payload, "payload_sha256": payload_sha256(payload)})
        self.assertIn("another actor", self.refuses({**good, "carried": [other]}, "CANDIDATE_INVALID"))
        self.revoke("qualification-2")                                                                      # its source is withdrawn after it was carried
        self.assertIn("revoked", self.refuses(good, "CANDIDATE_RECORD_UNUSABLE"))

    def test_roles_that_are_unknown_already_carried_or_missing(self) -> None:
        good = self.candidate()
        self.refuses({**good, "roles": {"no-such-endpoint": ["implementation"]}}, "CANDIDATE_ENDPOINT_UNKNOWN")
        self.refuses({**good, "roles": {ENDPOINT: ["no-such-role"]}}, "CANDIDATE_ROLE_UNKNOWN")
        self.refuses({**good, "roles": {ENDPOINT: ["implementation"], SECOND: ["implementation"]}}, "CANDIDATE_ROLE_CARRIED")
        self.assertIn("capability-two", self.refuses(self.candidate(carry=()), "CANDIDATE_ROLES_UNCOVERED"))

    def test_no_active_fleet(self) -> None:
        good = self.candidate()
        self.controller.fleet_lifecycle.deactivate(event_id="deactivate-one", fleet_id=FLEET, actor="operator-one", reason="off")
        self.refuses(good, "CANDIDATE_NO_ACTIVE_FLEET")

    def test_a_model_whose_telemetry_source_is_not_configured(self) -> None:
        good = self.candidate()
        with patch("forgecommand.config.Settings.telemetry_source", return_value=None):
            self.refuses(good, "SERVICE_UNIT_UNKNOWN")

    def test_a_requalification_that_is_already_running(self) -> None:
        good = self.candidate()
        self.insert_job()
        self.refuses(good, "REQUALIFY_ALREADY_RUNNING")

    def test_a_hold_over_the_cap_is_refused_before_anything_is_recorded(self) -> None:
        good = self.candidate()
        before = self.state()
        self.target = good["manifest"]
        for hold in (24 * 3600.0 + 1, 100 * 3600.0):
            with self.subTest(hold=hold), self.assertRaises(fr.RequalifyRefused) as caught:
                self.requalifier().start(PRINCIPAL, candidate=good, hold_seconds=hold)
            self.assertEqual("REQUALIFY_HOLD_TOO_LONG", caught.exception.code)
            self.assertEqual(before, self.state(), "a refusal wrote something")
        self.assertEqual([], self.run.requests)

    def test_a_candidate_job_stores_the_default_four_hour_deadline_or_the_longer_hold_asked_for(self) -> None:
        started = self.start(self.candidate())
        job = fr.get_job(self.controller.db, started["job_id"])
        span = fr._time(job["hold_deadline_at"], "x") - fr._time(job["created_at"], "x")
        self.assertLessEqual(abs(span - timedelta(hours=4)), timedelta(seconds=5))
        self.assertEqual(job["hold_deadline_at"], started["hold_deadline_at"])

    def test_maintenance_and_the_emergency_stop(self) -> None:
        good = self.candidate()
        self.refuses(good, "REQUALIFY_MAINTENANCE_RUNNING", requalifier=self.requalifier(maintenance_blocker=lambda _settings: "An upgrade is running."))
        with patch.object(fr, "read_switches", return_value={"paused": False, "workers_drain": False, "emergency_stop": True}):
            self.refuses(good, "REQUALIFY_EMERGENCY_STOP")

    def test_an_unreadable_or_malformed_maintenance_lock_fails_closed(self) -> None:
        """S8: a candidate changes the Fleet, so it uses the fail-closed check; an ordinary requalify keeps the lenient one."""
        good = self.candidate()
        for name, held, owner in (("the lock cannot be tested", ConfigurationError("unreadable"), None), ("held, owner record missing", True, None),
                                  ("held, owner record malformed", True, {"purpose": 7})):
            with self.subTest(name):
                held_patch = (patch("forgecommand.controller_lock.lock_is_held", side_effect=held) if isinstance(held, Exception)
                              else patch("forgecommand.controller_lock.lock_is_held", return_value=held))
                with held_patch, patch("forgecommand.controller_lock.read_lock_owner", return_value=owner):
                    self.refuses(good, "REQUALIFY_MAINTENANCE_RUNNING")

    def test_a_fleet_that_moves_between_the_first_judgement_and_the_write_refuses_the_start(self) -> None:
        good = self.candidate()
        landed: dict = {}

        def blocker(_settings) -> None:
            ftl.change(self.controller, PRINCIPAL, fleet_id=FLEET, activation_event_id="activation-both", time_limits=RAISED, ledger_actor=ACTOR)     # a raise lands in between
            landed["state"] = self.state()
            return None
        service = self.requalifier(maintenance_blocker=blocker)
        self.target = good["manifest"]
        with self.assertRaises(fr.RequalifyRefused) as caught:
            service.start(PRINCIPAL, candidate=good)
        self.assertEqual("REQUALIFY_FLEET_CHANGED", caught.exception.code)
        self.assertEqual(landed["state"], self.state(), "the refused start wrote something after the raise landed")
        self.assertEqual("fleet-one-001", self.head()["fleet_id"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_manifests WHERE fleet_id=?", (CANDIDATE_ID,)))

    def test_a_failed_insert_halfway_rolls_back_the_manifest_and_every_record(self) -> None:
        good = self.candidate(carry=("qualification-2",))
        ledger = self.controller.contract_ledger
        real = ledger._append_on_connection
        calls: list[str] = []

        def second_fails(connection, **kwargs):
            calls.append(kwargs["table"])
            if kwargs["table"] == "qualification_records":
                raise ConfigurationError("a simulated refusal")
            return real(connection, **kwargs)
        before = self.state()
        self.target = good["manifest"]
        with patch.object(ledger, "_append_on_connection", side_effect=second_fails), self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start(PRINCIPAL, candidate=good)
        self.assertEqual("CANDIDATE_REFUSED", caught.exception.code)
        self.assertEqual(["fleet_manifests", "qualification_records"], calls)                              # the manifest WAS written inside the transaction, then rolled back with it
        self.assertEqual(before, self.state())
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_manifests WHERE fleet_id=?", (CANDIDATE_ID,)))


class ActivationRecheckTests(CandidateWorld):
    """S3: the head activation must still be the one the job started from, before the plan is prepared, before the yes is acted on, and inside the activation's write lock."""

    def switches_quiet(self) -> None:
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())

    def test_a_fleet_that_moves_before_the_plan_is_prepared_fails_the_job_and_restores_dispatch(self) -> None:
        candidate = self.candidate()
        self.target = candidate["manifest"]
        moved: list[str] = []

        class MovingRun(FakeRun):
            def __call__(inner, request, seams):          # noqa: N805
                found = super().__call__(request, seams)
                self.controller.fleet_lifecycle.deactivate(event_id="deactivate-mid-job", fleet_id=FLEET, actor="operator-two", reason="off during the job")
                moved.append(request.endpoint_id)
                return found
        started = self.requalifier(MovingRun(self)).start(PRINCIPAL, candidate=candidate)
        self.assertEqual([ENDPOINT], moved)
        self.assertEqual(fr.FAILED, started["state"], started)
        for words in ("The Fleet's activation changed while this requalification was running", "Nothing was activated by this job", "start a new requalification"):
            self.assertIn(words, started["message"])
        self.assertIsNone(self.job(started["job_id"])["plan_bundle"])
        self.assertEqual(("DEACTIVATED", "deactivate-mid-job"), (self.head()["event_type"], self.head()["event_id"]))      # no activation was written
        self.switches_quiet()
        self.assertNotIn("FLEET_REQUALIFY_READY", self.audit_types())

    def test_a_fleet_that_moves_between_ready_and_activate_is_refused_and_settles_the_job(self) -> None:
        started = self.start(self.candidate())
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.reactivate("activation-moved")
        before = self.state()["fleet_activation_events"]
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier_in_use.activate(PRINCIPAL, started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual("REQUALIFY_FLEET_MOVED", caught.exception.code)
        self.assertIn("Next:", str(caught.exception))
        self.assertEqual(fr.FAILED, self.job(started["job_id"])["state"])
        self.assertEqual(before, self.state()["fleet_activation_events"])
        self.assertEqual("activation-moved", self.head()["event_id"])
        self.switches_quiet()

    def test_a_fleet_that_moves_after_the_look_but_before_the_insert_is_caught_by_the_guard_in_the_write_lock(self) -> None:
        started = self.start(self.candidate())
        service = self.requalifier_in_use
        seen: list[str] = []
        before: list = []

        def activation_that_moves_first(controller, *, guard, **_kwargs):
            self.reactivate("activation-moved")                  # lands after the first look and before the activation's own lock
            before.extend(self.state()["fleet_activation_events"])
            seen.append("guard handed to the activation")
            with controller.db.transaction() as connection:     # the activation runs the caller's check inside its write lock, before its insert
                guard(connection)
            raise AssertionError("the guard let a moved Fleet through")
        with patch.object(qrun, "activate_plan", side_effect=activation_that_moves_first), self.assertRaises(fr.RequalifyRefused) as caught:
            service.activate(PRINCIPAL, started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(["guard handed to the activation"], seen)
        self.assertEqual("REQUALIFY_FLEET_MOVED", caught.exception.code)
        self.assertEqual(fr.FAILED, self.job(started["job_id"])["state"])
        self.assertEqual(before, self.state()["fleet_activation_events"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_activation_events WHERE event_id=?", (f"activate-{started['job_id']}",)))
        self.assertEqual("activation-moved", self.head()["event_id"])               # only the other person's activation is the head
        self.switches_quiet()

    def test_a_job_that_did_not_move_still_activates(self) -> None:
        started = self.start(self.candidate())
        found = self.requalifier_in_use.activate(PRINCIPAL, started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual(fr.ACTIVATED, found["state"])
        self.assertEqual(CANDIDATE_ID, self.head()["fleet_id"])

    def test_an_ordinary_requalify_job_is_held_to_the_same_recheck(self) -> None:
        clock = Clock(timedelta(days=300))                    # the records are expired by then, so the ordinary job is eligible
        service = self.requalifier(clock=clock)
        started = service.start(PRINCIPAL)
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        self.reactivate("activation-moved")
        with self.assertRaises(fr.RequalifyRefused) as caught:
            service.activate(PRINCIPAL, started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual("REQUALIFY_FLEET_MOVED", caught.exception.code)


class MutualRefusalTests(CandidateWorld):
    def test_a_time_limit_raise_during_a_candidate_job_is_refused(self) -> None:
        candidate = self.candidate()
        self.target = candidate["manifest"]
        service = self.requalifier(start_thread=lambda work: None)             # the job is recorded and waits
        started = service.start(PRINCIPAL, candidate=candidate)
        self.assertEqual(fr.PREPARING, started["state"])
        before = self.state()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            ftl.change(self.controller, PRINCIPAL, fleet_id=FLEET, activation_event_id="activation-both", time_limits=RAISED, ledger_actor=ACTOR)
        self.assertEqual("REQUALIFY_ALREADY_RUNNING", caught.exception.code)
        self.assertEqual(before, self.state())

    def test_a_candidate_started_after_a_raise_belongs_to_the_activation_the_raise_made(self) -> None:
        candidate = self.candidate()
        ftl.change(self.controller, PRINCIPAL, fleet_id=FLEET, activation_event_id="activation-both", time_limits=RAISED, ledger_actor=ACTOR)
        raised_head = self.head()
        self.assertEqual("fleet-one-001", raised_head["fleet_id"])
        started = self.start(candidate)                      # equal to the new active Fleet except id and limits, so it is judged against that activation
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        self.assertEqual(raised_head["event_id"], self.job(started["job_id"])["activation_event_id"])
        self.assertNotEqual("activation-both", self.job(started["job_id"])["activation_event_id"])


class WordsTests(unittest.TestCase):
    def test_the_cause_has_plain_words_naming_the_models_and_the_new_version(self) -> None:
        entries = [fr.endpoint_entry("local-primary", "capability-one", ["implementation"], fr.LIMITS_CHANGED)]
        words = fr._cause_words(fr.LIMITS_CHANGED, entries, fleet_id="fleet-one-001")
        self.assertIn("local-primary", words)
        self.assertIn("fleet-one-001", words)
        self.assertIn("Nothing switches until you have seen the results and said yes", words)


if __name__ == "__main__":
    unittest.main()
