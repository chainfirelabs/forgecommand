"""FC-QUAL-FAST QF-6d2: the unattended start path and the controller-enforced activation predicate (R5).

A job started by ``start_unattended`` activates itself, with no person, only when every clause of ``unattended_failure`` holds inside the activation's write lock.
Each clause is negated on its own here: the job then ends NEEDS_PERSON, dispatch is back as recorded, the Fleet is unchanged and the evidence stays."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import unittest
from contextlib import closing
from datetime import timedelta
from unittest.mock import patch

from forgecommand import fleet_requalify as fr, qualification_run as qrun
from forgecommand.settings_store import REMOTE_RESTARTS, UNATTENDED_RENEWAL, SettingsStore
from tests import fast_fixtures
from tests.test_fleet_requalify import ENDPOINT, FakeRun, RequalifyWorld
from tests.test_qualified_dispatch import iso

KEY = "d" * 64
ALL_OFF = {"paused": False, "workers_drain": False, "emergency_stop": False}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class UnattendedWorld(RequalifyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.store = SettingsStore(self.controller.db)

    def set_setting(self, value: str, actor: str = "admin-1", key: str = UNATTENDED_RENEWAL) -> int:
        return self.store.change({key: value}, based_on=self.store.current().version, actor=actor, reason="test", may_remove_lock=False)["version"]

    def run_unattended(self, before=None, clock=None, **options) -> dict:
        """Start an unattended job; ``before`` runs after the results are prepared and before the controller looks at the predicate."""
        requalifier = self.requalifier(clock=clock or self.active_expiring_in(1), **options)
        if before is not None:
            original = requalifier._activate_unattended

            def hooked(controller, job_id):
                before(controller, job_id)
                return original(controller, job_id)
            requalifier._activate_unattended = hooked
        self.requalifier_used = requalifier
        return requalifier.start_unattended(KEY)

    def assert_needs_person(self, started: dict, clause: str, head_before: str) -> dict:
        done = self.job(started["job_id"])
        self.assertEqual(fr.NEEDS_PERSON, done["state"], done["message"])
        self.assertIn(clause, done["message"])
        self.assertIn("Renew from the Status page", done["message"])
        self.assertEqual(head_before, self.head_event(), "the Fleet was not changed")
        self.assertEqual(ALL_OFF, self.switches(), "dispatch is back as recorded")
        self.assertIsNotNone(done["dispatch_restored_at"])
        self.assertIsNotNone(done["plan_bundle"], "the evidence stays")
        self.assertIn("FLEET_REQUALIFY_NEEDS_PERSON", self.audit_types())
        self.assertNotIn("FLEET_REQUALIFY_ACTIVATED", self.audit_types())
        return done

    def edit_job(self, job_id: str, **fields) -> None:
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            connection.execute(f"UPDATE fleet_requalify_jobs SET {','.join(f'{k}=?' for k in fields)} WHERE job_id=?", (*fields.values(), job_id))
            connection.commit()

    def job_json(self, job_id: str, column: str):
        return json.loads(self.controller.db.query(f"SELECT {column} c FROM fleet_requalify_jobs WHERE job_id=?", (job_id,))[0]["c"])


class StartTests(UnattendedWorld):
    def test_refused_while_the_setting_is_off_and_nothing_changes(self) -> None:
        clock = self.active_expiring_in(1)
        with self.assertRaisesRegex(fr.RequalifyRefused, "Unattended renewal is turned off"):
            self.requalifier(clock=clock).start_unattended(KEY)
        self.assertEqual([], self.controller.db.query("SELECT job_id FROM fleet_requalify_jobs"))
        self.assertEqual(ALL_OFF, self.switches())

    def test_the_job_records_the_trigger_the_setting_version_and_who_enabled_it(self) -> None:
        version = self.set_setting("on", "admin-1")
        started = self.run_unattended(before=lambda *_a: None)
        job = self.job(started["job_id"])
        self.assertEqual(("unattended", version, "admin-1", "controller (unattended renewal)"), (job["trigger"], job["renewal_setting_version"], job["renewal_enabled_by"], job["actor"]))
        self.assertEqual(fr.ACTIVATED, job["state"])

    def test_an_attended_job_is_unchanged_and_waits_for_a_person(self) -> None:
        self.set_setting("on")
        started = self.requalifier(clock=self.active_expiring_in(1)).start("local:uid:1000")
        job = self.job(started["job_id"])
        self.assertEqual((fr.READY_TO_ACTIVATE, "attended", None, None), (job["state"], job["trigger"], job["renewal_setting_version"], job["renewal_enabled_by"]))
        self.assertIsNone(job["owner_pid"], "an attended job still gives up its owner when it waits for a person")


class ActivationTests(UnattendedWorld):
    def test_every_clause_true_activates_without_a_person_and_ledgers_the_enabling_principal(self) -> None:
        version = self.set_setting("on", "admin-1")
        clock = self.active_expiring_in(1)
        before = self.head_event()
        started = self.run_unattended(clock=clock)
        job_id = started["job_id"]
        self.assertEqual(fr.ACTIVATED, started["state"], started)
        self.assertNotEqual(before, self.head_event())
        self.assertEqual(f"activate-{job_id}", self.head_event())
        self.assertEqual(ALL_OFF, self.switches())
        self.assertTrue(self.verdict().qualified)
        row = self.controller.db.query("SELECT recorded_by FROM fleet_activation_events WHERE event_id=?", (f"activate-{job_id}",))[0]
        self.assertEqual("controller--unattended-renewal-", row["recorded_by"])
        details = json.loads(self.controller.db.query("SELECT details_json d FROM audit_events WHERE event_type='FLEET_REQUALIFY_ACTIVATED'")[0]["d"])
        self.assertEqual((True, "admin-1", version), (details["unattended"], details["renewal_enabled_by"], details["renewal_setting_version"]))
        self.assertEqual(["FLEET_REQUALIFY_STARTED", "FLEET_REQUALIFY_READY", "FLEET_REQUALIFY_ACTIVATED"], self.audit_types())

    def test_the_setting_turned_off_before_activation(self) -> None:
        self.set_setting("on")
        started, head = self.run_with(lambda *_a: self.set_setting("off"))
        self.assert_needs_person(started, "turned off", head)

    def run_with(self, before, clock_hours: float = 1) -> tuple[dict, str]:
        clock = self.active_expiring_in(clock_hours)
        head = self.head_event()
        return self.run_unattended(before=before, clock=clock), head

    def test_off_then_on_again_is_a_new_version_and_needs_a_person(self) -> None:
        self.set_setting("on")

        def toggle(*_a) -> None:
            self.set_setting("off")
            self.set_setting("on")
        started, head = self.run_with(toggle)
        self.assert_needs_person(started, "settings changed after this job started", head)

    def test_the_setting_enabled_again_by_another_administrator_needs_a_person(self) -> None:
        self.set_setting("on", "admin-1")

        def other_admin(*_a) -> None:
            self.set_setting("off", "admin-1")
            self.set_setting("on", "admin-2")
        started, head = self.run_with(other_admin)
        self.assert_needs_person(started, "enabled by admin-1", head)

    def test_any_later_settings_version_fails_strictly_even_one_that_leaves_it_on(self) -> None:
        self.set_setting("on")
        started, head = self.run_with(lambda *_a: self.set_setting("on", key=REMOTE_RESTARTS))
        self.assert_needs_person(started, "settings changed after this job started", head)

    def move_head(self, *_a) -> None:
        """A person activates the Fleet again while the controller is between the end of the run and its activation."""
        life = self.controller.fleet_lifecycle
        plan = life.plan_activation(fleet_id="fleet-one", confirmation_ids=["confirm-moved"])
        life.record_confirmation(confirmation_id="confirm-moved", confirmation_type="FLEET_ACTIVATION", fleet_id="fleet-one", plan_digest=plan["plan_digest"],
                                 deployment_profile_id=plan["deployment_profile_id"], network_posture_digest=__import__("hashlib").sha256(json.dumps(plan["network_posture"], sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                                 expires_at=iso(self.now + timedelta(days=1)), actor="operator-one", reason="confirm")
        life.activate(event_id="activation-moved", plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="activate")

    def test_the_head_activation_moved(self) -> None:
        self.set_setting("on")
        clock = self.active_expiring_in(1)
        head = self.head_event()
        started = self.run_unattended(before=self.move_head, clock=clock)
        done = self.job(started["job_id"])
        self.assertEqual(fr.NEEDS_PERSON, done["state"], done["message"])
        self.assertIn("activated or changed after this job started", done["message"])
        self.assertEqual("activation-moved", self.head_event())
        self.assertNotEqual(head, self.head_event())
        self.assertEqual(ALL_OFF, self.switches())

    def test_a_role_that_did_not_pass(self) -> None:
        self.set_setting("on")

        def one_role_not_passed(_controller, job_id) -> None:
            entries = self.job_json(job_id, "endpoints_json")
            entries[0]["roles"][0]["result"] = "FAIL"
            self.edit_job(job_id, endpoints_json=json.dumps(entries))
        started, head = self.run_with(one_role_not_passed)
        self.assert_needs_person(started, "not every role", head)

    def test_a_plan_that_needs_a_workstation_confirmation(self) -> None:
        self.set_setting("on")

        def needs_more(_controller, job_id) -> None:
            bundle = self.job_json(job_id, "plan_json")
            bundle["required"] = ["FLEET_ACTIVATION", "PROFILE_CHANGE"]
            self.edit_job(job_id, plan_json=json.dumps(bundle, sort_keys=True))
        started, head = self.run_with(needs_more)
        self.assert_needs_person(started, "confirmation", head)

    def test_a_plan_that_does_not_carry_exactly_the_renewed_record(self) -> None:
        self.set_setting("on")

        def drops_the_renewed_record(_controller, job_id) -> None:
            bundle = self.job_json(job_id, "plan_json")
            bundle["plan"]["qualification_snapshot"] = bundle["plan"]["qualification_snapshot"][:0]
            self.edit_job(job_id, plan_json=json.dumps(bundle, sort_keys=True))
        started, head = self.run_with(drops_the_renewed_record)
        self.assert_needs_person(started, "more than the renewed records", head)


class KindAndIdentityTests(UnattendedWorld):
    def test_a_quick_renewal_of_a_standard_record_needs_a_person(self) -> None:
        self.set_setting("on")
        self.activate({"expires": self.now + timedelta(hours=1), "kind": "STANDARD"})
        clock = fr_clock(timedelta(hours=25))
        head = self.head_event()
        started = self.requalifier(clock=clock).start_unattended(KEY)
        self.assert_needs_person(started, "weaker kind", head)

    def test_a_renewal_made_for_another_controller_build_than_the_record_it_replaces_needs_a_person(self) -> None:
        """The earlier record was made by another controller build (an upgrade since): the renewed record is not the same identity, so a person decides."""
        self.set_setting("on")
        clock = self.active_other_build()
        head = self.head_event()
        started = self.requalifier(clock=clock).start_unattended(KEY)
        self.assert_needs_person(started, "does not replace exactly one earlier record", head)


def fr_clock(offset: timedelta):
    from tests.test_fleet_requalify import Clock
    return Clock(offset)


class AssistantFleetTests(UnattendedWorld):
    def test_a_fleet_with_assistant_endpoints_fails_the_predicate_for_now(self) -> None:
        self.set_setting("on")
        started, head = None, None
        clock = self.active_expiring_in(1)
        head = self.head_event()
        real = fr.unattended_failure

        def with_assistant(db, connection, job_id):
            row = connection.execute("SELECT fleet_id,manifest_digest FROM fleet_requalify_jobs WHERE job_id=?", (job_id,)).fetchone()
            manifest = connection.execute("SELECT payload_json FROM fleet_manifests WHERE payload_sha256=?", (row["manifest_digest"],)).fetchone()
            payload = json.loads(manifest["payload_json"])
            payload["endpoints"][0]["assistant_endpoint"] = {}
            wrapped = _Wrapped(connection, row["manifest_digest"], json.dumps(payload))
            return real(db, wrapped, job_id)
        with patch.object(fr, "unattended_failure", side_effect=with_assistant):
            started = self.requalifier(clock=clock).start_unattended(KEY)
        self.assert_needs_person(started, "assistant endpoints", head)


class _Wrapped:
    """A connection whose one manifest row reads as ``payload_json`` (the stored row is immutable)."""

    def __init__(self, connection, digest: str, payload_json: str) -> None:
        self.connection, self.digest, self.payload_json = connection, digest, payload_json

    def execute(self, sql, params=()):
        if sql.startswith("SELECT payload_json FROM fleet_manifests"):
            return _Row({"payload_json": self.payload_json})
        return self.connection.execute(sql, params)


class _Row:
    def __init__(self, row) -> None:
        self.row = row

    def fetchone(self):
        return self.row


class RecoveryTests(UnattendedWorld):
    def dead_pid(self) -> int:
        dead = subprocess.Popen(["true"])
        dead.wait()
        return dead.pid

    def waiting_job(self) -> tuple[fr.FleetRequalifier, dict]:
        self.set_setting("on")
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        with patch.object(requalifier, "_activate_unattended"):            # the controller died between the end of the run and the activation
            started = requalifier.start_unattended(KEY)
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        return requalifier, started

    def test_a_live_owner_is_never_taken_over_while_the_job_is_between_run_and_activation(self) -> None:
        requalifier, started = self.waiting_job()
        self.assertEqual([], requalifier.sweep())
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(started["job_id"])["state"])

    def test_ready_with_a_dead_owner_settles_needs_person_and_restores_dispatch(self) -> None:
        requalifier, started = self.waiting_job()
        self.edit_job(started["job_id"], owner_pid=self.dead_pid(), owner_start_ticks=1)
        head = self.head_event()
        self.assertEqual([started["job_id"]], fr.recover_jobs(self.controller))
        self.assert_needs_person(started, "stopped before it could activate", head)

    def test_activating_with_a_dead_owner_and_no_activation_event_settles_needs_person(self) -> None:
        requalifier, started = self.waiting_job()
        self.edit_job(started["job_id"], state="ACTIVATING", owner_pid=self.dead_pid(), owner_start_ticks=1)
        head = self.head_event()
        self.assertEqual([started["job_id"]], fr.recover_jobs(self.controller))
        self.assert_needs_person(started, "stopped while activating", head)

    def test_activating_with_a_dead_owner_and_the_activation_event_present_is_activated(self) -> None:
        self.set_setting("on")
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        with patch.object(fr, "_finish_row", return_value=True):          # the activation committed; the controller died before the job row was settled
            started = requalifier.start_unattended(KEY)
        job_id = started["job_id"]
        self.assertEqual(fr.ACTIVATING, self.job(job_id)["state"])
        self.edit_job(job_id, owner_pid=self.dead_pid(), owner_start_ticks=1)
        self.assertEqual([job_id], fr.recover_jobs(self.controller))
        self.assertEqual(fr.ACTIVATED, self.job(job_id)["state"])

    def test_an_attended_job_waiting_for_a_person_is_still_left_waiting_by_recovery(self) -> None:
        started = self.requalifier(clock=self.active_expiring_in(1)).start("local:uid:1000")
        self.assertEqual([], fr.recover_jobs(self.controller))
        self.assertEqual(fr.READY_TO_ACTIVATE, self.job(started["job_id"])["state"])

    def test_an_attended_activating_job_with_a_dead_owner_still_fails_as_before(self) -> None:
        started = self.requalifier(clock=self.active_expiring_in(1)).start("local:uid:1000")
        self.edit_job(started["job_id"], state="ACTIVATING", owner_pid=self.dead_pid(), owner_start_ticks=1)
        fr.recover_jobs(self.controller)
        self.assertEqual(fr.FAILED, self.job(started["job_id"])["state"])


class RecordedWordsTests(UnattendedWorld):
    def failing(self, summary: dict):
        def run(request, seams):
            return 1, summary
        return run

    def test_a_failure_that_could_not_be_recorded_says_the_earlier_qualification_still_counts(self) -> None:
        clock = self.active_expiring_in(1)
        summary = {"result": "FAIL", "roles": {"passed": [], "failed": {"implementation": "wrong answer"}}, "records": {"pass": None, "fail": None}, "record_error": "the disk is full"}
        started = self.requalifier(clock=clock, execute_fn=self.failing(summary)).start("local:uid:1000")
        message = self.job(started["job_id"])["message"]
        self.assertEqual(fr.FAILED, started["state"])
        self.assertIn("could not be recorded", message)
        self.assertIn("earlier qualification still counts", message)
        self.assertNotIn("recorded as evidence", message)

    def test_a_persisted_failure_still_says_it_was_recorded_as_evidence(self) -> None:
        clock = self.active_expiring_in(1)
        started = self.requalifier(FakeRun(self, fail={"implementation": "wrong answer"}), clock=clock).start("local:uid:1000")
        message = self.job(started["job_id"])["message"]
        self.assertIn("recorded as evidence", message)
        self.assertIn("no longer counts", message)


if __name__ == "__main__":
    unittest.main()
