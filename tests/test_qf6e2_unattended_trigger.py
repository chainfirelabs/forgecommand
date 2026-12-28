"""FC-QUAL-FAST QF-6e2: the controller starts an unattended Fleet requalify by itself (contract R4).

``FleetRequalifier.maybe_start_unattended`` starts only when the setting is on, every endpoint is EXPIRING or fine with at least one EXPIRING, nothing is queued or running, and the
once-per-window marker (R7) allows it.  It never raises."""
from __future__ import annotations

import sqlite3
import threading
import time
import unittest
from contextlib import closing
from datetime import timedelta
from unittest.mock import patch

from forgecommand import fleet_requalify as fr, service, timeline
from tests import fast_fixtures
from tests.test_fleet_requalify import ACP_TOOL, OTHER_BUILD, Clock, FakeRun
from tests.test_qf6d2_unattended_activation import UnattendedWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class TriggerWorld(UnattendedWorld):
    def due(self, days: float = 2, setting: bool = True) -> fr.FleetRequalifier:
        """An active Fleet whose one record expires in ``days`` days, and a requalifier whose clock is now."""
        if setting:
            self.set_setting("on")
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=days), "agent_tool": ACP_TOOL})
        return self.requalifier(clock=Clock())

    def rows(self) -> list[dict]:
        return self.controller.db.query("SELECT job_id, state, trigger, renewal_key, fleet_id FROM fleet_requalify_jobs ORDER BY rowid")

    def raw(self, sql: str, args: tuple = ()) -> None:
        with closing(sqlite3.connect(self.controller.db.path)) as connection:   # a raw connection does not enforce the foreign keys
            connection.execute(sql, args)
            connection.commit()

    def end_without_activation(self, requalifier: fr.FleetRequalifier) -> str:
        """Run the trigger once, with the setting turned off and on again before activation, so the job ends NEEDS_PERSON."""
        original = requalifier._activate_unattended

        def toggled(controller, job_id):
            self.set_setting("off")
            self.set_setting("on")
            return original(controller, job_id)
        requalifier._activate_unattended = toggled
        self.assertEqual("started", requalifier.maybe_start_unattended())
        (row,) = self.rows()
        self.assertEqual(fr.NEEDS_PERSON, row["state"])
        return str(row["job_id"])


class StartTests(TriggerWorld):
    def test_a_quiet_due_fleet_starts_once_and_renews_by_itself(self) -> None:
        requalifier = self.due()
        self.assertEqual("started", requalifier.maybe_start_unattended())
        (row,) = self.rows()
        self.assertEqual("unattended", row["trigger"])
        self.assertNotIn(row["state"], fr.ACTIVE_STATES, "the job ran to an end")
        # (this fixture's fake run records no agent tool, so the job ends NEEDS_PERSON here; the activation itself is QF-6d2's and is tested there)
        self.assertTrue(fr.is_renewal_key(row["renewal_key"]))
        self.assertEqual(1, len(self.rows()))

    def test_the_key_is_made_from_the_expiring_record(self) -> None:
        requalifier = self.due()
        requalifier.maybe_start_unattended()
        (row,) = self.rows()
        record = self.controller.db.query("SELECT qualification_id, payload_sha256, payload_json FROM qualification_records")[0]
        import json
        expires = json.loads(record["payload_json"])["expires_at"]
        self.assertEqual(fr.renewal_key([(record["qualification_id"], record["payload_sha256"], expires)]), row["renewal_key"])

    def test_the_setting_off_does_nothing(self) -> None:
        requalifier = self.due(setting=False)
        self.assertEqual("off", requalifier.maybe_start_unattended())
        self.assertEqual([], self.rows())

    def test_nothing_expiring_does_nothing(self) -> None:
        requalifier = self.due(days=20)
        self.assertEqual("not due", requalifier.maybe_start_unattended())
        self.assertEqual([], self.rows())

    def test_another_cause_keeps_it_attended(self) -> None:
        self.set_setting("on")
        self.activate_as_build(OTHER_BUILD, {"expires": self.now + timedelta(days=20)})
        requalifier = self.requalifier(clock=Clock())
        self.assertEqual(fr.BUILD_MISMATCH, self.assessment()["endpoints"][0]["cause"])
        self.assertEqual("not due", requalifier.maybe_start_unattended())
        self.assertEqual([], self.rows())

    def test_a_job_already_active_does_nothing(self) -> None:
        requalifier = self.due()
        attended = self.requalifier(clock=Clock(), start_thread=lambda work: None).start("local:uid:1000")
        self.assertEqual("busy", requalifier.maybe_start_unattended())
        self.assertEqual([attended["job_id"]], [row["job_id"] for row in self.rows()])

    def test_a_task_ready_for_dispatch_does_nothing(self) -> None:
        requalifier = self.due()
        self.raw("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) "
                 "VALUES('t1','r1','READY','x','LOW','none','[]','[]','2026-10-09T00:00:00+00:00','2026-10-09T00:00:00+00:00')")
        self.assertEqual("busy", requalifier.maybe_start_unattended())
        self.assertEqual([], self.rows())

    def test_a_running_claim_anywhere_does_nothing(self) -> None:
        requalifier = self.due()
        self.raw("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at) VALUES('c1','omp-acp:somewhere-else','t','a',1,'ACTIVE','2026-10-09T00:00:00+00:00')")
        self.assertEqual("busy", requalifier.maybe_start_unattended())
        self.assertEqual([], self.rows())

    def test_it_never_raises(self) -> None:
        requalifier = self.due()
        requalifier._settings = lambda controller: 1 / 0            # type: ignore[method-assign, assignment]
        self.assertEqual("refused", requalifier.maybe_start_unattended())


class SuppressionTests(TriggerWorld):
    def test_after_a_job_that_ended_without_activation_the_same_key_does_not_start_again(self) -> None:
        requalifier = self.due()
        self.end_without_activation(requalifier)
        for _ in range(3):
            self.assertEqual("suppressed", self.requalifier(clock=Clock()).maybe_start_unattended())
        self.assertEqual(1, len(self.rows()))

    def test_the_refusal_is_logged_once_per_outcome_and_key(self) -> None:
        requalifier = self.due()
        self.end_without_activation(requalifier)
        again = self.requalifier(clock=Clock())
        with self.assertLogs("forgecommand", level="INFO") as logs:
            for _ in range(4):
                again.maybe_start_unattended()
        self.assertEqual(1, len([line for line in logs.output if "suppressed" in line]), logs.output)

    def test_an_unrelated_attended_job_of_another_fleet_is_not_a_renewal_of_this_one(self) -> None:
        requalifier = self.due()
        self.end_without_activation(requalifier)
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            self.assertIsNotNone(fr.unattended_suppressed(connection, "fleet-one", self.rows()[0]["renewal_key"]))
            self.assertIsNone(fr.unattended_suppressed(connection, "fleet-elsewhere", self.rows()[0]["renewal_key"]))

    def test_an_attended_renewal_of_the_same_fleet_lifts_it(self) -> None:
        requalifier = self.due()
        self.end_without_activation(requalifier)
        attended = self.requalifier(clock=Clock()).start("local:uid:1000")
        self.requalifier(clock=Clock()).cancel("local:uid:1000", attended["job_id"])
        self.assertEqual("started", self.requalifier(clock=Clock()).maybe_start_unattended())

    def test_a_restart_with_a_new_requalifier_is_still_suppressed(self) -> None:
        requalifier = self.due()
        self.end_without_activation(requalifier)
        fresh = self.requalifier(clock=Clock())
        self.assertIsNone(fresh._unattended_logged)
        self.assertEqual("suppressed", fresh.maybe_start_unattended())
        self.assertEqual(1, len(self.rows()))

    def test_maintenance_and_a_manual_start_at_once_give_one_job(self) -> None:
        requalifier = self.due()
        manual = self.requalifier(clock=Clock())
        barrier = threading.Barrier(2)
        outcomes: list[object] = []

        def maintenance() -> None:
            barrier.wait()
            outcomes.append(requalifier.maybe_start_unattended())

        def person() -> None:
            barrier.wait()
            try:
                outcomes.append(manual.start("local:uid:1000", background=False))
            except Exception as exc:  # noqa: BLE001 - the loser is refused in one of several plain ways
                outcomes.append(exc)
        threads = [threading.Thread(target=maintenance), threading.Thread(target=person)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(2, len(outcomes), outcomes)
        active_or_done = [row for row in self.rows() if row["state"] in (*fr.ACTIVE_STATES, fr.ACTIVATED)]
        self.assertLessEqual(len([row for row in self.rows() if row["state"] in fr.ACTIVE_STATES]), 1)
        self.assertGreaterEqual(len(active_or_done), 1)


class ClockTests(TriggerWorld):
    def test_a_record_that_becomes_expiring_later_starts_then(self) -> None:
        self.set_setting("on")
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=10), "agent_tool": ACP_TOOL})
        clock = Clock()
        requalifier = self.requalifier(clock=clock)
        self.assertEqual("not due", requalifier.maybe_start_unattended())
        clock.offset = timedelta(days=4)
        self.assertEqual("started", requalifier.maybe_start_unattended())

    def test_past_expiry_the_cause_is_not_expiring_so_nothing_starts(self) -> None:
        self.set_setting("on")
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=10), "agent_tool": ACP_TOOL})
        requalifier = self.requalifier(clock=Clock(timedelta(days=11)))
        self.assertEqual(fr.EXPIRED, self.assessment(Clock(timedelta(days=11)))["endpoints"][0]["cause"])
        self.assertEqual("not due", requalifier.maybe_start_unattended())
        self.assertEqual([], self.rows())


SCRATCH_PORT = 8792       # never the live controller's port, nor 8766, nor 8000


class ServingLoopTests(TriggerWorld):
    def test_the_serving_loop_starts_the_renewal_by_itself_on_the_scratch_port(self) -> None:
        """End to end: a real serving loop (real HTTP server on 127.0.0.1:8792, real intent service) over a Fleet whose record is inside the seven-day window and an administrator-enabled
        setting.  Nobody starts anything; the loop's own maintenance cycle starts the unattended job, recorded as such."""
        self.set_setting("on")
        self.activate_without_dispatch_grade({"expires": self.now + timedelta(days=2), "agent_tool": ACP_TOOL})
        real = fr.FleetRequalifier
        built: list[fr.FleetRequalifier] = []

        def factory(provider, **_options):
            built.append(real(provider, clock=Clock(), start_thread=lambda work: work(), execute_fn=FakeRun(self), sleep=lambda _s: None,
                                                                         drain_poll=0.0, maintenance_blocker=lambda _settings: None))
            return built[-1]
        handlers: dict[int, object] = {}
        seen: list[dict] = []

        def watcher() -> None:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                rows = self.rows()
                if rows and rows[0]["state"] not in fr.ACTIVE_STATES:
                    seen.extend(rows)
                    break
                time.sleep(0.1)
            for number, handler in list(handlers.items()):
                handler(number, None)
        thread = threading.Thread(target=watcher)
        thread.start()
        with patch("forgecommand.fleet_requalify.FleetRequalifier", side_effect=factory), patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            service.serve(self.controller, host="127.0.0.1", port=SCRATCH_PORT, maintenance_interval_seconds=0.2)
        thread.join(10)
        self.assertEqual(1, len(seen), "the loop started a job with nobody asking")
        self.assertEqual(("unattended", "controller (unattended renewal)"), (seen[0]["trigger"], self.job(seen[0]["job_id"])["actor"]))
        print("E2E", SCRATCH_PORT, seen[0]["job_id"], "started by the loop, trigger", seen[0]["trigger"], "(this fixture's fake run records no agent tool, so the job ends", seen[0]["state"], "at activation)")


class WordsTests(unittest.TestCase):
    def test_the_ready_event_does_not_promise_a_person(self) -> None:
        self.assertNotIn("person", timeline._EVENTS["FLEET_REQUALIFY_READY"][1])

    def test_the_serving_loop_asks_once_a_minute(self) -> None:
        self.assertEqual(60.0, service.UNATTENDED_RENEWAL_SECONDS)


if __name__ == "__main__":
    unittest.main()
