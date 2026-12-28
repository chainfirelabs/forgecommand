"""FC-43d1c: the Fleet "Qualify and activate" button for a Fleet that was imported but never activated (migration 082).

Proved here:
  * an eligible first activation (one imported Fleet, no activation event) runs on the fake suite, ends READY_TO_ACTIVATE and activates, and the job row holds no activation event;
  * the three guided cases (no Fleet imported, FIRST_FLEET_AMBIGUOUS, FLEET_DEACTIVATED) and UNREADABLE stay guided, are refused with the steps, and pause nothing;
  * an unknown service unit, a configured model that no longer matches the manifest, and an unsupported suite stay guided for a first activation too;
  * the facts carry the manifest digest, so re-importing a newer version after the person looked makes the decision stale (412) and starts nothing;
  * every job message that would say "the previous Fleet is still active" says "No Fleet was activated, so nothing can run on these models yet" for a first activation, and a LAN plain-HTTP Fleet says up front that
    the end is finished at the workstation;
  * migration 082: the pin and the step, an upgrade from a schema-81 shape copies every row, the CHECK ties NULL to FIRST_ACTIVATION, indexes and triggers are exact, the verifier refuses a damaged shape;
  * a human without the requalify scope is refused.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import subprocess
import time
import unittest
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import database as database_module, fleet_requalify as fr
from forgecommand.controller import Controller
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.environment_contracts import FleetManifest, payload_sha256
from forgecommand.intents import IntentForbidden, IntentPreconditionFailed, IntentService, OperatorTokens, local_principal
from tests.schema_downgrade import drop_schema83_objects
from tests.test_fleet_requalify import FLEET, Clock, FakeRun, RequalifyWorld, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)
from tests.test_qualified_dispatch import ENDPOINT

SCRIPT = Path(database_module.__file__).parent / "migrations" / "082_first_activation_jobs.sql"
SCRIPT_045 = Path(database_module.__file__).parent / "migrations" / "045_fleet_requalify_jobs.sql"
FIRST_WORDS = "No Fleet was activated, so nothing can run on these models yet"


class FirstWorld(RequalifyWorld):
    """A controller with one Fleet imported and never activated."""

    def setUp(self) -> None:
        super().setUp()
        self.configure_pane_transport_on_disk()   # FC-48s5: assessments read the configuration from disk (ACP by default), which wants a record naming an agent program; these records name none

    def import_fleet(self, fleet_id: str = FLEET, *, suite_version: str | None = None, **endpoint_changes) -> FleetManifest:
        body = copy.deepcopy(self.fleet_payload())
        if suite_version is not None:
            body["payload"]["activation_policy"]["required_suites"][0].update(suite_id=fr.suite.SUITE_ID, suite_version=suite_version)
        body["object_id"] = fleet_id
        body["payload"]["fleet_id"] = fleet_id
        body["payload"]["endpoints"][0].update(endpoint_changes)
        body["payload_sha256"] = payload_sha256(body["payload"])
        manifest = self.controller.contract_ledger.append_fleet(FleetManifest.from_object(body), actor="operator-one", reason="fixture")
        if fleet_id == FLEET:
            self.manifest = manifest
        return manifest

    def jobs(self) -> list:
        return self.controller.db.query("SELECT * FROM fleet_requalify_jobs")


class EligibilityTests(FirstWorld):
    def test_one_imported_fleet_with_no_activation_event_is_a_first_activation(self) -> None:
        manifest = self.import_fleet()
        found = self.assessment()
        self.assertEqual((fr.FIRST_ACTIVATION, True, FLEET), (found["code"], found["eligible"], found["fleet_id"]), found)
        self.assertEqual((manifest.digest, None, None), (found["manifest_digest"], found["activation_event_id"], found["activation_event_digest"]))
        self.assertEqual([(ENDPOINT, fr.FIRST_ACTIVATION)], [(entry["endpoint_id"], entry["cause"]) for entry in found["endpoints"]])
        self.assertIn("never activated", found["reason"])
        self.assertNotIn("plain HTTP", found["reason"])

    def test_the_newest_version_of_the_one_fleet_is_the_candidate(self) -> None:
        self.import_fleet()
        newer = self.import_fleet(max_output=8192)
        self.assertEqual(newer.digest, self.assessment()["manifest_digest"])

    def test_no_fleet_imported_is_guided_with_the_import_words_and_the_setup_wizard(self) -> None:
        found = self.assessment()
        self.assertEqual((fr.NO_ACTIVE_FLEET, False), (found["code"], found["eligible"]))
        text = " ".join(found["steps"])
        self.assertIn("fleet draft", text)
        self.assertIn("setup wizard", text)

    def test_more_than_one_fleet_id_is_ambiguous_and_names_each_with_its_command(self) -> None:
        self.import_fleet()
        self.import_fleet("fleet-two")
        found = self.assessment()
        self.assertEqual((fr.FIRST_FLEET_AMBIGUOUS, False), (found["code"], found["eligible"]))
        self.assertIn("fleet-one", found["reason"])
        self.assertIn("fleet-two", found["reason"])
        steps = " ".join(found["steps"])
        for name in ("fleet-one", "fleet-two"):
            self.assertRegex(steps, rf"qualification run .*--fleet-id {name} .*--activate")

    def test_a_deactivated_fleet_is_never_restored_by_a_button(self) -> None:
        self.activate({"expires": self.now + timedelta(days=20)})
        self.controller.fleet_lifecycle.deactivate(event_id="deactivate-one", fleet_id=FLEET, actor="operator-one", reason="turn everything off")
        found = self.assessment()
        self.assertEqual((fr.FLEET_DEACTIVATED, False), (found["code"], found["eligible"]), found)
        self.assertIn("on purpose", found["reason"])
        self.assertTrue(any("qualification run" in step and "--activate" in step for step in found["steps"]))
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start("local:uid:1000")
        self.assertEqual("REQUALIFY_NOT_AVAILABLE", caught.exception.code)
        self.assertEqual([], self.run.requests)

    def test_unreadable_stays_unreadable(self) -> None:
        self.import_fleet()
        with patch.object(fr, "load_active_fleet", return_value=(None, "FLEET_MANIFEST_MISMATCH")):
            found = self.assessment()
        self.assertEqual((fr.UNREADABLE, False), (found["code"], found["eligible"]))
        self.assertIn("could not be read", found["reason"])

    def test_the_guided_cases_pause_nothing_and_start_nothing(self) -> None:
        self.import_fleet()
        self.import_fleet("fleet-two")
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start("local:uid:1000")
        self.assertEqual("REQUALIFY_NOT_AVAILABLE", caught.exception.code)
        self.assertEqual(([], {"paused": False, "workers_drain": False, "emergency_stop": False}), (self.jobs(), self.switches()))

    def test_the_per_endpoint_causes_stay_guided_for_a_first_activation(self) -> None:
        self.import_fleet(suite_version="2")
        path = self.root / "config" / "controller.json"
        original = path.read_text()
        body = json.loads(original)
        body.pop("qualification_service_units")
        path.write_text(json.dumps(body))
        found = self.assessment()
        self.assertEqual((fr.SERVICE_UNIT_UNKNOWN, False), (found["code"], found["eligible"]))
        body = json.loads(original)
        for endpoint in body["inference_endpoints"]["endpoints"]:
            if endpoint["endpoint_id"] == ENDPOINT:
                endpoint["build"] = "a-different-build"
        path.write_text(json.dumps(body))
        found = self.assessment()
        self.assertEqual((fr.IDENTITY_CHANGED, False), (found["code"], found["eligible"]))
        path.write_text(original)
        with patch.object(fr.suite, "SUPPORTED_SUITE_VERSIONS", ("3",)):
            found = self.assessment()
        self.assertEqual((fr.UNSUPPORTED_SUITE, False), (found["code"], found["eligible"]))

    def test_a_lan_plain_http_fleet_says_up_front_that_it_finishes_at_the_workstation(self) -> None:
        plain = SimpleNamespace(envelope=SimpleNamespace(payload={"network": "PRIVATE", "endpoints": [{"url": "http://192.0.2.10:8001"}]}))
        loopback = SimpleNamespace(envelope=SimpleNamespace(payload={"network": "LOOPBACK", "endpoints": [{"url": "http://localhost"}]}))
        secure = SimpleNamespace(envelope=SimpleNamespace(payload={"network": "PRIVATE", "endpoints": [{"url": "https://models.example.test"}]}))
        self.assertEqual((True, False, False), tuple(fr._plain_http_off_loopback(item) for item in (plain, loopback, secure)))
        entries = [{"endpoint_id": ENDPOINT, "cause": fr.FIRST_ACTIVATION}]
        self.assertIn("finished at the workstation", fr._cause_words(fr.FIRST_ACTIVATION, entries, fleet_id=FLEET, plain_http=True))
        self.assertNotIn("workstation", fr._cause_words(fr.FIRST_ACTIVATION, entries, fleet_id=FLEET, plain_http=False))

    def test_the_digest_covers_the_manifest_digest(self) -> None:
        self.import_fleet()
        first = self.assessment()
        self.assertEqual(first["digest"], self.assessment()["digest"])
        self.import_fleet(max_output=8192)
        second = self.assessment()
        self.assertNotEqual(first["manifest_digest"], second["manifest_digest"])
        self.assertNotEqual(first["digest"], second["digest"])


class RunTests(FirstWorld):
    def test_an_eligible_first_activation_runs_on_the_fake_suite_and_activates(self) -> None:
        self.import_fleet()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_activation_events"))
        requalifier = self.requalifier()
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started)
        self.assertEqual(fr.FIRST_ACTIVATION, started["cause"])
        self.assertEqual([{"paused": True, "workers_drain": True, "emergency_stop": False}], self.run.switches)
        self.assertEqual(FLEET, self.run.requests[0].fleet_id)
        row = self.job(started["job_id"])
        self.assertEqual((fr.FIRST_ACTIVATION, None, self.manifest.digest), (row["cause"], row["activation_event_id"], row["manifest_digest"]))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_activation_events"), "nothing is activated until the person says yes")
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())   # P8-02: back once the checks end
        self.assertIn(fr.NOTHING_ACTIVATED, started["message"])
        self.assertNotIn("current Fleet", started["message"])                     # there is none yet
        result = requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual((fr.ACTIVATED, f"activate-{started['job_id']}"), (result["state"], result["event_id"]), result)
        self.assertEqual(f"activate-{started['job_id']}", self.head_event())
        self.assertEqual({"paused": False, "workers_drain": False, "emergency_stop": False}, self.switches())
        self.assertTrue(self.verdict().qualified)
        self.assertEqual("ACTIVATED", self.controller.db.query("SELECT event_type FROM fleet_activation_events")[0]["event_type"])
        self.assertEqual(["FLEET_REQUALIFY_STARTED", "FLEET_REQUALIFY_READY", "FLEET_REQUALIFY_ACTIVATED"], self.audit_types())
        self.assertNotIn("previous Fleet", self.job(started["job_id"])["message"])
        after = self.assessment()
        self.assertEqual((fr.NOTHING_TO_DO, False), (after["code"], after["eligible"]), "an activated Fleet is an ordinary active Fleet")

    def test_a_job_for_a_fleet_that_is_not_the_candidate_is_refused(self) -> None:
        self.import_fleet()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start("local:uid:1000", fleet_id="fleet-elsewhere")
        self.assertEqual("REQUALIFY_FLEET_CHANGED", caught.exception.code)
        self.assertEqual([], self.jobs())


class MessageTests(FirstWorld):
    def assert_first_words(self, message: str) -> None:
        self.assertIn(FIRST_WORDS, message)
        self.assertNotIn("previous Fleet", message)

    def test_a_failed_model_says_no_fleet_was_activated(self) -> None:
        self.import_fleet()
        started = self.requalifier(FakeRun(self, fail={"implementation": "wrong answer"})).start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assert_first_words(started["message"])

    def test_a_refusal_an_unexpected_error_and_an_empty_end_say_it_too(self) -> None:
        self.import_fleet()
        requalifier = self.requalifier()
        with patch.object(requalifier, "_requalify_endpoint", side_effect=RuntimeError("boom")):
            started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assert_first_words(started["message"])

    def test_declining_and_expiry_say_it(self) -> None:
        self.import_fleet()
        requalifier = self.requalifier()
        started = requalifier.start("local:uid:1000")
        declined = requalifier.cancel("local:uid:1000", started["job_id"])
        self.assertEqual(fr.DECLINED, declined["state"])
        self.assert_first_words(declined["message"])
        self.assert_first_words(self.job(started["job_id"])["message"])
        clock = Clock()
        expiring = self.requalifier(clock=clock)
        again = expiring.start("local:uid:1000")
        clock.offset = timedelta(hours=3)         # past the two hours a passed result waits, inside the four hours a job may hold new work
        expiring.sweep()
        done = self.job(again["job_id"])
        self.assertEqual(fr.DECLINED, done["state"])
        self.assert_first_words(done["message"])

    def test_a_refused_activation_says_it(self) -> None:
        self.import_fleet()
        requalifier = self.requalifier()
        started = requalifier.start("local:uid:1000")
        with patch.object(fr.qrun, "activate_plan", side_effect=RuntimeError("the ledger said no")):
            with self.assertRaises(fr.RequalifyRefused) as caught:
                requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])
        self.assertEqual("REQUALIFY_ACTIVATION_REFUSED", caught.exception.code)
        self.assertIn(FIRST_WORDS, str(caught.exception))
        self.assertNotIn("previous Fleet", str(caught.exception))
        self.assert_first_words(self.job(started["job_id"])["message"])

    def test_a_cancel_while_waiting_for_running_work_says_it(self) -> None:
        self.import_fleet()
        requalifier = self.requalifier(start_thread=None, sleep=lambda _s: time.sleep(0.01))
        with patch.object(requalifier, "_running_claims", return_value=1):
            started = requalifier.start("local:uid:1000")
            deadline = time.time() + 10
            while self.job(started["job_id"])["state"] != fr.WAITING_FOR_WORK and time.time() < deadline:
                time.sleep(0.01)
            cancelling = requalifier.cancel("local:uid:1000", started["job_id"])
            self.assert_first_words(cancelling["message"])
            requalifier.wait(started["job_id"])
        done = self.job(started["job_id"])
        self.assertEqual(fr.CANCELED, done["state"])
        self.assert_first_words(done["message"])

    def test_a_restart_mid_job_says_it(self) -> None:
        self.import_fleet()
        requalifier = self.requalifier(FakeRun(self, hold=True), start_thread=None)
        started = requalifier.start("local:uid:1000")
        self.assertTrue(self.run.started.wait(10))
        dead = subprocess.Popen(["true"])
        dead.wait()
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            connection.execute("UPDATE fleet_requalify_jobs SET owner_pid=?,owner_start_ticks=1 WHERE job_id=?", (dead.pid, started["job_id"]))
            connection.commit()
        report = Controller.from_root(self.root).recover()
        self.assertEqual([started["job_id"]], report["requalify_jobs_settled"])
        done = self.job(started["job_id"])
        self.assertEqual(fr.INTERRUPTED, done["state"])
        self.assert_first_words(done["message"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM fleet_activation_events"))
        self.run.release.set()
        requalifier.wait(started["job_id"])

    def test_the_two_sentences_are_exact(self) -> None:
        self.assertEqual(f"{FIRST_WORDS};", fr._kept(fr.FIRST_ACTIVATION, ";"))
        self.assertEqual("The previous Fleet is still active and was not changed.", fr._kept(fr.EXPIRED))

    def test_an_ordinary_job_still_says_the_previous_fleet_is_active(self) -> None:
        self.activate({"expires": self.now + timedelta(hours=1)})
        clock = Clock(timedelta(hours=25))
        requalifier = self.requalifier(FakeRun(self, fail={"implementation": "wrong answer"}), clock=clock)
        started = requalifier.start("local:uid:1000")
        self.assertEqual(fr.FAILED, started["state"])
        self.assertIn("earlier qualification no longer counts", started["message"])
        self.assertNotIn(FIRST_WORDS, started["message"])
        self.assertEqual("The previous Fleet is still active and was not changed.", fr._kept(self.job(started["job_id"])["cause"]))


class IntentTests(FirstWorld):
    def setUp(self) -> None:
        super().setUp()
        self.clock = Clock()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, transport_provider=lambda: "acp")
        self.local = local_principal(Path(self.controller.settings.database).parent)
        self.service._requalifier_cache = self.requalifier(clock=self.clock)

    def bound(self, digest: str | None = None) -> dict:
        return self.service.new_envelope("fleet.requalify", FLEET, {}, precondition_digest=digest or self.service.precondition_digest("fleet.requalify", FLEET, {}))

    def test_the_whole_first_activation_goes_through_the_intents(self) -> None:
        self.import_fleet()
        started = self.service.submit(self.local, self.bound())
        self.assertEqual(("SUCCEEDED", fr.READY_TO_ACTIVATE), (started["outcome"], started["result"]["state"]), started)
        job_id = started["result"]["job_id"]
        envelope = self.service.new_envelope("fleet.activate_requalified", job_id, {"plan_digest": started["result"]["ready"]["plan_digest"]},
                                             precondition_digest=self.service.precondition_digest("fleet.activate_requalified", job_id, {"plan_digest": started["result"]["ready"]["plan_digest"]}))
        activated = self.service.submit(self.local, envelope)
        self.assertEqual(("SUCCEEDED", fr.ACTIVATED), (activated["outcome"], activated["result"]["state"]), activated)

    def test_re_importing_a_newer_version_after_the_person_looked_makes_the_decision_stale(self) -> None:
        self.import_fleet()
        digest = self.service.precondition_digest("fleet.requalify", FLEET, {})
        self.import_fleet(max_output=8192)
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.bound(digest))
        self.assertEqual(([], {"paused": False, "workers_drain": False, "emergency_stop": False}), (self.jobs(), self.switches()))
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.bound())["outcome"], "a fresh look is accepted")

    def test_a_human_without_the_requalify_scope_is_refused(self) -> None:
        self.import_fleet()
        tokens = OperatorTokens(self.controller.db)
        issued = tokens.issue(principal_id="phone", kind="human", scopes=["read", "work:submit"], expires_in_seconds=3600, actor="tester")
        principal = tokens.authenticate(f"Bearer {issued['token']}")
        with self.assertRaisesRegex(IntentForbidden, "fleet:requalify"):
            self.service.submit(principal, self.bound())
        self.assertEqual([], self.jobs())


# ---------------------------------------------------------------------------------------------- migration 082
def _table_045() -> str:
    text = SCRIPT_045.read_text(encoding="utf-8")
    return text[text.index("CREATE TABLE fleet_requalify_jobs"):text.index("-- A scope granted")]


class MigrationTests(unittest.TestCase):
    ROW = {"job_id": "rj-" + "1" * 16, "state": "FAILED", "fleet_id": "fleet-one", "manifest_digest": "a" * 64, "activation_event_id": "event-1", "cause": "EXPIRED", "actor": "x",
           "dispatch_before_json": "{}", "endpoints_json": "[]", "message": "kept", "created_at": "t1", "updated_at": "t2", "finished_at": "t2"}

    def setUp(self) -> None:
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        self.addCleanup(connection.close)
        return connection

    def insert(self, connection: sqlite3.Connection, **overrides) -> None:
        row = {**self.ROW, **overrides}
        connection.execute(f"INSERT INTO fleet_requalify_jobs({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))

    def test_the_pin_the_step_and_the_script(self) -> None:
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 82)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[82])
        self.assertTrue(MIGRATION_STEPS[82].atomic)
        self.assertEqual(("_verify_first_activation_jobs_shape",), MIGRATION_STEPS[82].verifiers)
        self.assertEqual(("_snapshot_requalify_jobs_82",), MIGRATION_STEPS[82].pre_hooks)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 82;"))
        with closing(self.connect()) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])

    def downgrade_to_81(self) -> list:
        """Put the table back as schema 45 made it (what a schema-81 file holds), with two rows in it."""
        connection = self.connect()
        drop_schema83_objects(connection)
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("DROP TABLE fleet_requalify_jobs")
        connection.executescript(_table_045())
        self.insert(connection)
        self.insert(connection, job_id="rj-" + "2" * 16, state="CANCELED", cause="MISSING", activation_event_id="event-2", created_at="t3", updated_at="t4", finished_at="t4", message="second")
        connection.execute("PRAGMA user_version=81")
        connection.commit()
        before = list(connection.execute("SELECT * FROM fleet_requalify_jobs ORDER BY rowid"))
        with self.assertRaises(sqlite3.IntegrityError):
            self.insert(connection, job_id="rj-" + "3" * 16, activation_event_id=None, state="CANCELED", cause="FIRST_ACTIVATION", created_at="t5", updated_at="t5", finished_at="t5")
        connection.rollback()
        return before

    def test_an_upgrade_from_a_schema_81_shape_copies_every_row_and_allows_a_first_activation(self) -> None:
        before = self.downgrade_to_81()
        self.assertEqual(2, len(before))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([tuple(row) + (None, "attended", None, None, None) for row in before], [tuple(row) for row in connection.execute("SELECT * FROM fleet_requalify_jobs ORDER BY rowid")])   # (schema 87 adds hold_deadline_at, 89 the trigger and two renewal columns, 90 the renewal key: NULL or attended here)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual(0, [row for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)") if row[1] == "activation_event_id"][0][3], "activation_event_id is nullable")
            self.insert(connection, job_id="rj-" + "3" * 16, activation_event_id=None, state="CANCELED", cause="FIRST_ACTIVATION", created_at="t5", updated_at="t5", finished_at="t5")
            self.assertIsNone(connection.execute("SELECT activation_event_id FROM fleet_requalify_jobs WHERE cause='FIRST_ACTIVATION'").fetchone()[0])
            Database._verify_requalify_renewal_key_shape(connection)

    def test_a_fresh_install_equals_the_upgrade(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            fresh = {(row[0], row[1]): row[2] for row in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'fleet_requalify_jobs%'")}
        self.downgrade_to_81()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            upgraded = {(row[0], row[1]): row[2] for row in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'fleet_requalify_jobs%'")}
        self.assertEqual(fresh, upgraded)
        self.assertEqual({"fleet_requalify_jobs", "fleet_requalify_jobs_one_active_idx", "fleet_requalify_jobs_created_idx", "fleet_requalify_jobs_immutable_fields",
                          "fleet_requalify_jobs_immutable_finished", "fleet_requalify_jobs_immutable_delete", "fleet_requalify_jobs_renewal_key_insert"}, {name for (_kind, name) in fresh})

    def test_the_check_ties_a_missing_activation_event_to_the_first_activation_cause(self) -> None:
        with closing(self.connect()) as connection:
            for label, overrides in (("expired job without an event", {"activation_event_id": None}),
                                     ("first activation naming an event", {"cause": "FIRST_ACTIVATION", "activation_event_id": "event-1"}),
                                     ("empty event id", {"activation_event_id": ""}), ("long event id", {"activation_event_id": "e" * 129})):
                with self.subTest(label=label), self.assertRaises(sqlite3.IntegrityError):
                    self.insert(connection, **overrides)
            self.insert(connection, cause="FIRST_ACTIVATION", activation_event_id=None)
            connection.commit()
            for statement in ("UPDATE fleet_requalify_jobs SET message='x'", "UPDATE fleet_requalify_jobs SET activation_event_id='e'", "DELETE FROM fleet_requalify_jobs"):
                with self.subTest(sql=statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)

    def test_the_one_active_job_rule_and_the_other_checks_are_kept(self) -> None:
        with closing(self.connect()) as connection:
            self.insert(connection, job_id="rj-" + "4" * 16, state="PREPARING", finished_at=None, cause="FIRST_ACTIVATION", activation_event_id=None)
            with self.assertRaises(sqlite3.IntegrityError):
                self.insert(connection, job_id="rj-" + "5" * 16, state="WAITING_FOR_WORK", finished_at=None, cause="FIRST_ACTIVATION", activation_event_id=None)
            connection.rollback()
            for overrides in ({"job_id": "bad"}, {"state": "UNKNOWN"}, {"manifest_digest": "short"}, {"state": "ACTIVATED"}, {"finished_at": None}):
                with self.subTest(overrides=overrides), self.assertRaises(sqlite3.IntegrityError):
                    self.insert(connection, **{"job_id": "rj-" + "6" * 16, **overrides})

    def test_the_verifier_refuses_a_damaged_shape(self) -> None:
        with closing(self.connect()) as connection:
            connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_finished")
            with self.assertRaisesRegex(Exception, "schema-82 Fleet requalification job .*incomplete"):
                Database._verify_first_activation_jobs_shape(connection)
        with closing(self.connect()) as connection:
            connection.execute("DROP TABLE fleet_requalify_jobs")
            connection.executescript(_table_045())
            with self.assertRaisesRegex(Exception, "schema-82 Fleet requalification job"):
                Database._verify_first_activation_jobs_shape(connection)


if __name__ == "__main__":
    unittest.main()
