"""FC-43g3: a remote machine's model identity is judged from the machine's own report at dispatch, at each report, and at release.

* Dispatch to a remote capability compares the machine's newest report (received within 300 s) with the Fleet's manifest endpoint; a different model holds only ``<endpoint>@<machine>`` and the task
  stays ready, while a missing, stale, unreadable or old-worker report defers with no hold.  Neither creates or burns an attempt.
* A report from a machine with running work is compared when it arrives; a mismatch holds that machine's endpoint and shows in attention.
* Releasing a machine's hold needs that machine's report received after the hold was set, within 300 s, matching the Fleet.
* A plain endpoint hold and the local path are unchanged.  Everything runs in a throwaway tree with a fake machine adapter; no server is read and nothing live is touched.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import attention, remote_identity
from forgecommand import endpoint_hold as hold
from forgecommand.endpoint_release import ReleaseRefused, release
from forgecommand.enrollment import Enrollment
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentInvalid, IntentService
from forgecommand.states import TaskState
from forgecommand.worker_service import WorkerService
from tests.test_machine_dispatch import MachineFixture, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)
from tests.worker_world import good_report

MACHINE, OTHER = "remote-one", "remote-two"
ENDPOINT = "local-primary"
KEY = f"{ENDPOINT}@{MACHINE}"
NAME = "worker-endpoint"
FLEET_ID, MANIFEST_DIGEST = "fleet-example", "d" * 64
SHOWN = {"served_model_id": "example-model", "catalog_digest": "1" * 64, "harness_digest": "2" * 64, "config_digest": "3" * 64, "build": "build-1"}
OLD_WORKER = "this machine's worker is too old to show which model it serves; upgrade it"
NEXT = "wait for the machine's next report, about a minute"


def now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def stamp(ago: int = 0) -> str:
    return (now() - timedelta(seconds=ago)).isoformat(timespec="seconds")


class RemoteWorld(MachineFixture):
    """A controller with an imported machine and a registered remote capability, an active Fleet that records ``SHOWN`` for the endpoint, and a machine report the test controls."""

    def setUp(self) -> None:
        super().setUp()
        self.model = self.controller.settings.endpoint(ENDPOINT).model_identity
        fleet = SimpleNamespace(endpoints={ENDPOINT: {"model": SHOWN["served_model_id"], "catalog_digest": SHOWN["catalog_digest"], "harness_digest": SHOWN["harness_digest"],
                                                      "config_digest": SHOWN["config_digest"], "build": SHOWN["build"]}},
                                activation={"fleet_id": FLEET_ID, "manifest_digest": MANIFEST_DIGEST})
        for target in ("forgecommand.dispatch.load_active_fleet", "forgecommand.endpoint_release.load_active_fleet", "forgecommand.qualification_gate.load_active_fleet"):
            patcher = patch(target, lambda connection, _fleet=fleet: (_fleet, None))
            patcher.start()
            self.addCleanup(patcher.stop)
        binding = patch.object(type(self.controller), "_active_fleet_binding", lambda controller, connection, endpoint_id: (FLEET_ID, MANIFEST_DIGEST))
        binding.start()
        self.addCleanup(binding.stop)
        self.enrollment = Enrollment(self.controller.db, None, clock=now)
        self.service = WorkerService(self.controller.db, self.enrollment, self.root / "runtime", settings=self.controller.settings)

    # ------------------------------------------------------------------ helpers
    def add_identity(self, machine_id: str) -> None:
        if self.controller.db.query("SELECT 1 FROM machine_identities WHERE machine_id=?", (machine_id,)):
            return
        token = f"t{len(machine_id):02d}{machine_id[-3:]}"[:6].lower().replace("-", "x")
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at,used_at) VALUES(?,?,?,?,'USED',?,?,?,?)",
                               (token, machine_id, "a" * 64, "b" * 64, stamp(), "admin", stamp(), stamp()))
            connection.execute("INSERT INTO machine_identities(machine_id,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,endpoints_json) VALUES(?,?,?,?,?,?,?,?,?)",
                               (machine_id, "APPROVED", "PASSED", token, stamp(), stamp(), "{}", "{}", "[]"))

    def endpoint_item(self, identity: dict | None | str = "shown", name: str = NAME) -> dict:
        item = {"name": name, "model_identity": self.model, "served_model_id": "example-model", "healthy": True}
        if identity == "shown":
            item["identity"] = dict(SHOWN)
        elif identity is not None:
            item["identity"] = identity
        return item

    def report(self, identity: dict | None | str = "shown", *, ago: int = 0, machine_id: str = MACHINE) -> None:
        """Make the machine's newest report one received ``ago`` seconds ago (stored as the controller stores it); ``None`` shows no identity at all (an older worker)."""
        self.add_identity(machine_id)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET endpoints_json=?,last_report_at=? WHERE machine_id=?", (json.dumps([self.endpoint_item(identity)]), stamp(ago), machine_id))

    def differs(self, **changes: str) -> dict:
        return {**SHOWN, **changes}

    def hold_rows(self) -> list[tuple[str, str, str]]:
        return [(row["endpoint_id"], row["reason_code"], row["source"]) for row in self.controller.db.query("SELECT * FROM endpoint_holds WHERE released_at IS NULL ORDER BY endpoint_id")]

    def hold_events(self) -> list[dict]:
        return [dict(row) for row in self.controller.db.query("SELECT * FROM endpoint_hold_events ORDER BY event_id")]

    def attempts(self) -> int:
        return int(self.controller.db.query("SELECT COUNT(*) FROM attempts")[0][0])

    def set_machine_hold(self, *, source: str = "end_check", ago: int = 0) -> None:
        with self.controller.db.transaction() as connection:
            self.assertTrue(hold.set_hold(connection, KEY, reason_code="MODEL_CHANGED_DURING_WORK", source=source, actor="controller", at=stamp(ago)))

    def ready_task(self, name: str = "remote-routing") -> str:
        self.onboard()
        task_id = self.plan_task(name)
        self.assertEqual(f"remote-runner@{MACHINE}", self.assigned(task_id))
        return task_id

    def assert_deferred(self, task_id: str, words: str) -> None:
        with self.assertRaises(ConductorError) as refused:
            self.controller.dispatch_task(task_id)
        self.assertNotIsInstance(refused.exception, hold.EndpointHeld)
        self.assertIn(words, str(refused.exception))
        self.assertIn("Nothing was started", str(refused.exception))
        self.assertEqual([], self.hold_rows(), "a deferral holds nothing")
        self.assertEqual((0, 0, TaskState.READY, []), (self.attempts(), self.one("SELECT current_attempt FROM tasks WHERE task_id=?", (task_id,))[0],
                                                       self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"], self.adapter.launches), "no attempt was created or burned")

    def running_remote(self) -> str:
        """Dispatch the task to the machine, so it has a running claim."""
        task_id = self.ready_task()
        self.report()
        self.assertEqual(MACHINE, self.controller.dispatch_task(task_id)["machine_id"])
        self.assertEqual(1, self.one("SELECT COUNT(*) FROM capability_claims WHERE machine_id=? AND state='ACTIVE'", (MACHINE,))[0])
        return task_id

    def arrive(self, identity: dict | None | str = "shown", machine_id: str = MACHINE) -> dict:
        """A report from the machine reaches the controller through the worker service (the whole path: validated, stored, then compared)."""
        self.add_identity(machine_id)
        body = good_report(endpoints=[self.endpoint_item(identity)])
        return self.service.report({"machine_id": machine_id, "state": "APPROVED"}, body)


class DispatchTests(RemoteWorld):
    def test_a_matching_report_lets_the_dispatch_proceed(self) -> None:
        task_id = self.ready_task()
        self.report()
        receipt = self.controller.dispatch_task(task_id)
        self.assertEqual(MACHINE, receipt["machine_id"])
        self.assertEqual(TaskState.RUNNING, self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"])
        self.assertEqual([], self.hold_rows())

    def test_a_report_a_minute_old_is_used_and_one_over_five_minutes_old_is_not(self) -> None:
        task_id = self.ready_task()
        self.report(ago=60)
        self.assertEqual(MACHINE, self.controller.dispatch_task(task_id)["machine_id"])
        second = self.plan_task("second-task")
        self.report(ago=remote_identity.REPORT_VALID_SECONDS + 5)
        self.assert_deferred_other(second, "more than 5 minutes old")

    def assert_deferred_other(self, task_id: str, words: str) -> None:
        before = self.attempts()
        with self.assertRaises(ConductorError) as refused:
            self.controller.dispatch_task(task_id)
        self.assertNotIsInstance(refused.exception, hold.EndpointHeld)
        self.assertIn(words, str(refused.exception))
        self.assertEqual((before, []), (self.attempts(), self.hold_rows()))

    def test_a_mismatch_holds_only_that_machine_and_the_task_stays_ready(self) -> None:
        task_id = self.ready_task()
        for field in ("served_model_id", "catalog_digest"):
            with self.subTest(field=field):
                self.report(self.differs(**{field: "swapped" if field == "served_model_id" else "9" * 64}))
                with self.assertRaises(hold.EndpointHeld) as refused:
                    self.controller.dispatch_task(task_id)
                self.assertEqual((ENDPOINT, "MODEL_CHANGE_DETECTED", MACHINE), (refused.exception.endpoint_id, refused.exception.reason_code, refused.exception.machine_id))
                self.assertEqual([(KEY, "MODEL_CHANGE_DETECTED", "watch")], self.hold_rows())
                event = self.hold_events()[-1]
                self.assertEqual(("SET", KEY, "controller"), (event["event"], event["endpoint_id"], event["actor"]))
                detail = json.loads(event["detail_json"])
                self.assertEqual(("dispatch", MACHINE, FLEET_ID, [field]), (detail["observed_by"], detail["machine_id"], detail["compared_against_fleet"], detail["differs_in"]))
                self.assertEqual((0, 0, TaskState.READY), (self.attempts(), self.one("SELECT current_attempt FROM tasks WHERE task_id=?", (task_id,))[0],
                                                           self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"]))
                self.assertEqual([], self.adapter.launches)
                with self.controller.db.transaction() as connection:
                    connection.execute("UPDATE endpoint_holds SET released_at=?,released_by='test'", (stamp(),))
        with self.controller.db.transaction(immediate=False) as connection:
            hold.refuse_if_held(connection, ENDPOINT)      # (the controller's own endpoint and the local path are not held)
            hold.refuse_if_held(connection, ENDPOINT, OTHER)      # (nor is another machine's)

    def test_a_machine_held_by_a_mismatch_is_refused_again_without_a_second_event(self) -> None:
        task_id = self.ready_task()
        self.report(self.differs(served_model_id="swapped"))
        with self.assertRaises(hold.EndpointHeld):
            self.controller.dispatch_task(task_id)
        events = len(self.hold_events())
        self.report()      # (a matching report does not lift the hold: only a release does)
        with self.assertRaises(hold.EndpointHeld) as refused:
            self.controller.dispatch_task(task_id)
        self.assertIn(f"machine '{MACHINE}'", str(refused.exception))
        self.assertEqual((events, 0), (len(self.hold_events()), self.attempts()))

    def test_without_a_baseline_only_the_model_and_the_catalog_are_compared_and_with_one_the_rest_are_too(self) -> None:
        task_id = self.ready_task()
        self.report(self.differs(harness_digest="8" * 64, config_digest="7" * 64, build="elsewhere"))
        self.assertEqual(MACHINE, self.controller.dispatch_task(task_id)["machine_id"])      # (no baseline: harness, configuration and build are not compared)
        with self.controller.db.transaction(immediate=False) as connection:
            verdict = remote_identity.check_machine(connection, machine_id=MACHINE, endpoint_id=ENDPOINT, model_identity=self.model, manifest_endpoint={"model": "example-model", "catalog_digest": SHOWN["catalog_digest"]}, now=now())
            self.assertEqual(remote_identity.MATCH, verdict.outcome)
        self.add_identity(MACHINE)
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,state,endpoint_name,base_sha,packet_sha256,dispatch_id,runner_id,offered_at,finished_at,manifest_json,manifest_digest) "
                               "VALUES('mt','MACHINE_TEST',?,'FINISHED',?,?,?,?,?,?,?,?,?)", (MACHINE, NAME, "a" * 40, "b" * 64, "mt", "runner-mt", stamp(), stamp(), "{}", "c" * 64))
            connection.execute("INSERT INTO machine_endpoint_baselines(machine_id,endpoint_name,controller_endpoint_id,served_model_id,catalog_digest,harness_digest,config_digest,build,job_id,recorded_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?)", (MACHINE, NAME, ENDPOINT, *[SHOWN[name] for name in ("served_model_id", "catalog_digest", "harness_digest", "config_digest", "build")], "mt", stamp()))
        second = self.plan_task("second-task")
        with self.assertRaises(hold.EndpointHeld):
            self.controller.dispatch_task(second)
        detail = json.loads(self.hold_events()[-1]["detail_json"])
        self.assertEqual(["harness_digest", "config_digest", "build"], detail["differs_in"], "names only, never values")

    def test_an_absent_report_and_a_stale_one_defer_with_no_hold_and_no_attempt_burned(self) -> None:
        task_id = self.ready_task()
        self.add_identity(MACHINE)
        self.assert_deferred(task_id, "has not sent a report yet")      # (never reported)
        self.report(ago=remote_identity.REPORT_VALID_SECONDS + 1)
        self.assert_deferred(task_id, f"more than {remote_identity.REPORT_VALID_SECONDS // 60} minutes old")
        self.report(ago=-3600)      # (a time far in the future is not believed either)
        self.assert_deferred(task_id, "cannot be read")
        self.report()      # a fresh matching report and the same task dispatches: its first and only attempt
        receipt = self.controller.dispatch_task(task_id)
        self.assertEqual((1, MACHINE), (self.one("SELECT current_attempt FROM tasks WHERE task_id=?", (task_id,))[0], receipt["machine_id"]))

    def test_a_machine_that_never_reported_at_all_defers(self) -> None:
        task_id = self.ready_task()
        self.assert_deferred(task_id, "is not known to this controller")

    def test_a_worker_that_shows_no_identity_gets_the_upgrade_words_and_no_new_work(self) -> None:
        task_id = self.ready_task()
        self.report(None)
        self.assert_deferred(task_id, OLD_WORKER)
        self.assertEqual(0, self.one("SELECT COUNT(*) FROM capability_claims")[0])

    def test_an_identity_that_could_not_be_read_or_is_incomplete_defers_naming_the_part(self) -> None:
        task_id = self.ready_task()
        self.report({"served_model_id": "example-model", "catalog_digest": SHOWN["catalog_digest"], "could_not_read": ["harness", "catalog"]})
        self.assert_deferred(task_id, "could not read its own harness, catalog")
        self.report({"served_model_id": "example-model"})
        self.assert_deferred(task_id, "did not show which model it serves")
        self.report({})
        self.assert_deferred(task_id, "did not show which model it serves")

    def test_a_report_that_lists_no_endpoint_for_the_model_defers(self) -> None:
        task_id = self.ready_task()
        self.report()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET endpoints_json=? WHERE machine_id=?", (json.dumps([{**self.endpoint_item(), "model_identity": "someone/else"}]), MACHINE))
        self.assert_deferred(task_id, "lists no endpoint serving this model")

    def test_the_hold_is_refused_for_a_registered_remote_capability_on_either_key_and_other_machines_are_not_held(self) -> None:
        task_id = self.ready_task()
        self.report()
        self.set_machine_hold()
        with self.assertRaises(hold.EndpointHeld) as refused:
            self.controller.dispatch_task(task_id)
        self.assertEqual(MACHINE, refused.exception.machine_id)
        self.assertEqual("MODEL_CHANGED_DURING_WORK", refused.exception.reason_code)
        self.assertEqual((0, TaskState.READY, []), (self.attempts(), self.one("SELECT state FROM tasks WHERE task_id=?", (task_id,))["state"], self.adapter.launches))
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE endpoint_holds SET released_at=?,released_by='test'", (stamp(),))
            hold.set_hold(connection, ENDPOINT, reason_code="PREPARING_CHANGE", source="person", actor="test", at=stamp())      # a plain hold covers every machine
        with self.assertRaises(hold.EndpointHeld) as plain:
            self.controller.dispatch_task(task_id)
        self.assertIsNone(plain.exception.machine_id)
        self.assertEqual((0, []), (self.attempts(), self.adapter.launches))

    def test_the_local_dispatch_is_unchanged(self) -> None:
        self.onboard(observe=False)      # (not ready: the task goes to the local runtime)
        task_id = self.plan_task()
        self.assertFalse(self.assigned(task_id).endswith(f"@{MACHINE}"))
        receipt = self.controller.dispatch_task(task_id)
        self.assertEqual("w1:p1", receipt["herdr_pane_id"])
        self.assertEqual([], self.hold_rows())


class ReportArrivalTests(RemoteWorld):
    def test_a_mismatching_report_from_a_machine_with_running_work_holds_that_machines_endpoint(self) -> None:
        self.running_remote()
        answer = self.arrive(self.differs(served_model_id="swapped"))
        self.assertTrue(answer["recorded"])
        self.assertEqual([(KEY, "MODEL_CHANGE_DETECTED", "watch")], self.hold_rows())
        detail = json.loads(self.hold_events()[-1]["detail_json"])
        self.assertEqual(("report", MACHINE, ["served_model_id"]), (detail["observed_by"], detail["machine_id"], detail["differs_in"]))
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"], "running work is not stopped")
        self.assertEqual("RUNNING", self.one("SELECT state FROM tasks")["state"])
        events = len(self.hold_events())
        self.arrive(self.differs(served_model_id="swapped-again"))
        self.assertEqual(events, len(self.hold_events()), "a repeat adds no event")

    def test_it_appears_in_attention_with_the_release_command(self) -> None:
        self.running_remote()
        self.arrive(self.differs(catalog_digest="9" * 64))
        with self.controller.db.transaction(immediate=False) as connection:
            items = attention.model_watch_items(connection)
        self.assertEqual([f"model_watch_hold:{KEY}"], [item.subject for item in items])
        self.assertEqual(f"forgecommand fleet release-hold {KEY}", items[0].command)
        text = " ".join(str(value) for item in items for value in (item.title, *[fact[1] for fact in item.facts]))
        self.assertIn(MACHINE, text)
        self.assertIn("next report", text)

    def test_a_matching_report_an_old_worker_and_an_unreadable_identity_hold_nothing(self) -> None:
        self.running_remote()
        for label, identity in (("matching", "shown"), ("old worker", None), ("could not read", {"served_model_id": "x", "catalog_digest": "1" * 64, "could_not_read": ["catalog"]}), ("empty", {})):
            with self.subTest(label=label):
                self.arrive(identity)
                self.assertEqual([], self.hold_rows())

    def test_a_machine_with_no_running_work_is_not_compared_at_arrival(self) -> None:
        self.add_identity(MACHINE)
        self.arrive(self.differs(served_model_id="swapped"))
        self.assertEqual([], self.hold_rows())
        self.assertEqual(self.differs(served_model_id="swapped"), json.loads(self.one("SELECT endpoints_json FROM machine_identities WHERE machine_id=?", (MACHINE,))[0])[0]["identity"],
                         "the report is still recorded")

    def test_another_machines_running_work_is_not_held_by_this_machines_report(self) -> None:
        self.running_remote()
        self.arrive(self.differs(served_model_id="swapped"), machine_id=OTHER)
        self.assertEqual([], self.hold_rows())

    def test_an_endpoint_already_held_is_not_held_again_and_a_service_without_settings_only_records(self) -> None:
        self.running_remote()
        with self.controller.db.transaction() as connection:
            hold.set_hold(connection, ENDPOINT, reason_code="PREPARING_CHANGE", source="person", actor="test", at=stamp())
        self.arrive(self.differs(served_model_id="swapped"))
        self.assertEqual([(ENDPOINT, "PREPARING_CHANGE", "person")], self.hold_rows())
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE endpoint_holds SET released_at=?,released_by='test'", (stamp(),))
        plain = WorkerService(self.controller.db, self.enrollment, self.root / "runtime")
        plain.report({"machine_id": MACHINE, "state": "APPROVED"}, good_report(endpoints=[self.endpoint_item(self.differs(served_model_id="swapped"))]))
        self.assertEqual([], self.hold_rows())


    def test_a_failed_comparison_is_logged_and_the_report_is_still_recorded(self) -> None:
        self.running_remote()
        with patch.object(remote_identity, "watch_report", side_effect=sqlite3.OperationalError("database is locked: secret-detail")), \
                self.assertLogs("forgecommand", level="WARNING") as logs:
            answer = self.arrive(self.differs(served_model_id="swapped"))
        self.assertTrue(answer["recorded"])
        self.assertEqual([], self.hold_rows())
        line = " ".join(logs.output)
        for words in (MACHINE, "OperationalError", "next report"):
            self.assertIn(words, line)
        self.assertNotIn("secret-detail", line, "only the kind of failure is logged, never its text")

class ReleaseTests(RemoteWorld):
    def release(self) -> dict:
        return release(self.controller.db, self.controller.settings, KEY, actor="person")

    def refused(self, *words: str) -> None:
        with self.assertRaises(ReleaseRefused) as refused:
            self.release()
        for word in words:
            self.assertIn(word, str(refused.exception))
        self.assertEqual([(KEY, "MODEL_CHANGED_DURING_WORK", "end_check")], self.hold_rows(), "the hold stays")
        self.assertEqual(1, len(self.hold_events()))

    def test_it_is_refused_without_a_report_received_after_the_hold_and_the_words_say_to_wait(self) -> None:
        self.set_machine_hold(ago=60)
        self.add_identity(MACHINE)
        self.refused("has not sent a report yet", NEXT)      # never reported
        self.report(ago=120)      # (matching, but older than the hold)
        self.refused("has not sent a report since this hold was set", NEXT)
        with self.controller.db.transaction() as connection:      # (the same second the hold was set: not after it)
            connection.execute("UPDATE machine_identities SET last_report_at=(SELECT set_at FROM endpoint_holds WHERE endpoint_id=?) WHERE machine_id=?", (KEY, MACHINE))
        self.refused("has not sent a report since this hold was set", NEXT)

    def test_it_is_refused_when_the_report_is_over_five_minutes_old(self) -> None:
        self.set_machine_hold(ago=1000)
        self.report(ago=remote_identity.REPORT_VALID_SECONDS + 5)
        self.refused("more than 5 minutes old", NEXT)

    def test_it_is_refused_for_an_old_worker_or_a_report_that_still_differs(self) -> None:
        self.set_machine_hold(ago=60)
        self.report(None, ago=10)
        self.refused(OLD_WORKER, NEXT)
        self.report(self.differs(served_model_id="swapped"), ago=10)
        self.refused("still does not match the active Fleet", "differs in: served_model_id", "endpoint test again")

    def test_a_fresh_matching_report_releases_it_with_an_event_and_nothing_else_changes(self) -> None:
        self.set_machine_hold(ago=120)
        with self.controller.db.transaction() as connection:
            hold.set_hold(connection, "other-endpoint@other-machine", reason_code="MODEL_CHANGE_DETECTED", source="watch", actor="controller", at=stamp(200))
        self.report(ago=30)
        result = self.release()
        self.assertEqual(("RELEASED", KEY), (result["status"], result["endpoint_id"]))
        self.assertEqual([("other-endpoint@other-machine", "MODEL_CHANGE_DETECTED", "watch")], self.hold_rows(), "only the named hold is released")
        event = self.hold_events()[-1]
        self.assertEqual(("RELEASED", KEY, "person"), (event["event"], event["endpoint_id"], event["actor"]))
        detail = json.loads(event["detail_json"])
        self.assertEqual((MACHINE, FLEET_ID, "report"), (detail["machine_id"], detail["fleet_id"], detail["observed_by"]))
        with self.assertRaisesRegex(ReleaseRefused, "is not on hold"):
            self.release()

    def test_the_release_needs_a_hold_and_a_configured_endpoint(self) -> None:
        self.report()
        with self.assertRaisesRegex(ReleaseRefused, "is not on hold"):
            self.release()
        with self.assertRaisesRegex(ReleaseRefused, "not configured here"):
            release(self.controller.db, self.controller.settings, f"missing-endpoint@{MACHINE}", actor="person")

    def test_a_plain_endpoint_hold_still_releases_through_the_local_path(self) -> None:
        with self.controller.db.transaction() as connection:
            hold.set_hold(connection, ENDPOINT, reason_code="PREPARING_CHANGE", source="person", actor="test", at=stamp())
        with self.assertRaises(ReleaseRefused) as refused:
            release(self.controller.db, self.controller.settings, ENDPOINT, actor="person", seams=SimpleNamespace())
        self.assertNotIn("report", str(refused.exception).lower().replace("could not be observed", ""))      # (it went to the server observation, not to a machine's report)

    def test_the_release_intent_accepts_a_machine_key_and_only_that_shape(self) -> None:
        check = IntentService._v_endpoint_release
        for good in (ENDPOINT, KEY, "a.b:c-d@m-1", "x" * 60 + "@" + "y" * 67):
            with self.subTest(good=good):
                check(good, {})
        for bad in ("a@b@c", "@m", "e@", "e@@m", "e @m", "x" * 120 + "@" + "y" * 20, "", "-e@m", "e@-m"):
            with self.subTest(bad=bad), self.assertRaises(IntentInvalid):
                check(bad, {})
        self.assertRegex(KEY, re.compile(r"^[^@]+@[^@]+$"))


class AttentionTests(RemoteWorld):
    def test_end_check_and_watch_machine_holds_show_with_the_right_command_and_other_holds_do_not(self) -> None:
        self.set_machine_hold(source="end_check")
        with self.controller.db.transaction() as connection:
            hold.set_hold(connection, f"watched@{OTHER}", reason_code="MODEL_CHANGE_DETECTED", source="watch", actor="controller", at=stamp())
            hold.set_hold(connection, "plain-watch", reason_code="MODEL_CHANGE_DETECTED", source="watch", actor="controller", at=stamp())
            hold.set_hold(connection, "plain-person", reason_code="PREPARING_CHANGE", source="person", actor="test", at=stamp())
            hold.set_hold(connection, "plain-end-check", reason_code="MODEL_CHANGED_DURING_WORK", source="end_check", actor="controller", at=stamp())
        with self.controller.db.transaction(immediate=False) as connection:
            items = {item.subject: item for item in attention.model_watch_items(connection)}
        self.assertEqual({f"model_watch_hold:{KEY}", f"model_watch_hold:watched@{OTHER}", "model_watch_hold:plain-watch"}, set(items))
        self.assertEqual(f"forgecommand fleet release-hold {KEY}", items[f"model_watch_hold:{KEY}"].command)
        self.assertEqual(f"forgecommand fleet release-hold watched@{OTHER}", items[f"model_watch_hold:watched@{OTHER}"].command)
        self.assertEqual("forgecommand fleet release-hold plain-watch", items["model_watch_hold:plain-watch"].command)
        machine_text = " ".join(fact[1] for fact in items[f"model_watch_hold:{KEY}"].facts)
        self.assertIn("other machines and the local server are not affected", machine_text.replace("\n", " "))
        self.assertNotIn("local server are not affected", " ".join(fact[1] for fact in items["model_watch_hold:plain-watch"].facts))
