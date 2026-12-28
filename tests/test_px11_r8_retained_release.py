"""PX-R8 S5 (ECO-D-145, ECO-D-146), controller side: the audited per-folder release of a RETAINED worker folder, asked for from the Admin page.

Contract: results/px11-r8-retained-contract.md (frozen).  The report lists the RETAINED folders; an administrator asks for one release; the audit row is written first and is the queued command; the
command goes out in every report answer until the machine's result arrives; a refusal that the report already shows changes nothing and writes nothing.  Restart commands are unaffected.
"""
from __future__ import annotations

import json
import shutil
import unittest
from datetime import UTC, datetime, timedelta

from forgecommand.machine_ca import fingerprint_of
from forgecommand.project_cache import ProjectCache
from forgecommand.retained_release import COMMAND, ID_BASE, REQUESTED, VALID_SECONDS, RESULT, RetainedReleases
from forgecommand.service_restart import ServiceCommands
from forgecommand.worker_protocol import ProtocolError, validate
from forgecommand.worker_service import WorkerService
from tests import fast_fixtures
from tests.test_machine_admin import MachineWorld
from tests.worker_world import good_report

MACHINE = "example-machine"
RETAINED_AT = 1795600000
RID = "0f3c9b1e57d24a88b9c1e0a47d6f2b35"
FOLDER = {"job_id": "job-7f3a", "retention_id": RID, "retained_at": RETAINED_AT, "reason": "found by the audited space-guard-reset: in no ledger row and not in the record", "group": "none", "releasable": True}


def guard(*retained: dict, released: list | None = None, count: int | None = None) -> dict:
    body: dict = {"version": 1, "state": "ok", "words": "The space guard is clear.", "degraded_jobs": [], "released": released or []}
    if retained:
        body.update({"retained": list(retained), "retained_count": len(retained) if count is None else count, "retained_contract": 2})
    return body


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SchemaTests(unittest.TestCase):
    def test_the_old_and_the_new_report_shapes_are_both_accepted(self) -> None:
        validate("spaceGuardReport", {"version": 1, "state": "ok", "words": ""})      # (a worker without the fields: unchanged)
        validate("spaceGuardReport", guard(FOLDER))
        validate("spaceGuardReport", guard(FOLDER, released=[{"job_id": "job-old", "released_at": 1, "why": "x", "by": "admin:alex", "command_id": 7},
                                                              {"job_id": "job-older", "released_at": 1}]))
        validate("report", {**good_report(), "space_guard": guard(FOLDER)})

    def test_the_new_fields_are_strict(self) -> None:
        for broken in ({**FOLDER, "group": "maybe"}, {**FOLDER, "releasable": "yes"}, {**FOLDER, "retained_at": "soon"}, {**FOLDER, "reason": "x" * 201}, {**FOLDER, "extra": 1}, {"job_id": "a"}):
            with self.subTest(broken=broken), self.assertRaises(ProtocolError):
                validate("spaceGuardReport", guard(broken))
        with self.assertRaises(ProtocolError):
            validate("spaceGuardReport", guard(*[{**FOLDER, "job_id": f"job-{n}"} for n in range(65)]))
        validate("spaceGuardReport", guard(*[{**FOLDER, "job_id": f"job-{n}"} for n in range(64)], count=200))

    def test_the_command_result_takes_the_release_outcomes(self) -> None:
        validate("report", {**good_report(), "command_results": [{"command_id": ID_BASE + 5, "outcome": "released", "detail": "deleted", "job_id": "job-7f3a", "released_at": 1795600420},
                                                                   {"command_id": 3, "outcome": "restarted", "detail": "ok"}, {"command_id": ID_BASE + 6, "outcome": "accepted", "detail": "running", "job_id": "j"}]})
        with self.assertRaises(ProtocolError):
            validate("report", {**good_report(), "command_results": [{"command_id": 3, "outcome": "deleted", "detail": "x"}]})


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class ReleaseWorld(MachineWorld):
    def setUp(self) -> None:
        super().setUp()
        self.identity = self.enrolled(MACHINE)
        self.cache = ProjectCache(self.db, self.controller.settings.runtime_dir)
        self.controller.project_cache = self.cache
        self.commands = ServiceCommands(self.db)
        self.worker_service = WorkerService(self.db, self.controller.enrollment, self.controller.settings.runtime_dir, commands=self.commands, project_cache=self.cache)

    def approve(self) -> None:
        approval = {"trust_zone": "restricted", "repositories": ["example/forgecommand"], "concurrency": 1, "network_zone": "private-lan", "approved_by": "operator", "approved_at": "t"}
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET state='APPROVED',approval_json=?,qualification='PASSED' WHERE machine_id=?", (json.dumps(approval), MACHINE))

    def report(self, *retained: dict, **more: object) -> dict:
        """The machine reports (the real service path: results are kept, commands answered, the space guard field remembered)."""
        field = guard(*retained, released=more.pop("released", None))      # type: ignore[arg-type]
        return self.worker_service.report(self.controller.enrollment.authenticate(fingerprint_of(self.identity.certificate_path.read_text())), {**good_report(), "space_guard": field, **more})

    def ask(self, device: str = "alex-phone", job_id: str = "job-7f3a", retention_id: str = RID, reason: str = "") -> tuple[int, dict]:
        params: dict = {"job_id": job_id, "retention_id": retention_id}
        if reason:
            params["reason"] = reason
        return self.change(device, "admin.machines.release_retained_folder", MACHINE, params)

    def rows(self, event: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event,))


class RequestTests(ReleaseWorld):
    def test_the_report_with_retained_folders_is_kept_and_shown_on_the_machine_card(self) -> None:
        self.report(FOLDER)
        card = self.overview("alex-phone")[1]["machines"]["machines"][0]
        self.assertEqual("job-7f3a", card["space_guard"]["retained"][0]["job_id"])
        self.assertEqual(1, card["space_guard"]["retained_count"])
        self.assertEqual([], card["retained_releases"])

    def test_an_accepted_request_writes_the_audit_row_then_queues_the_command(self) -> None:
        self.approve()
        self.report(FOLDER)
        status, shown = self.preview("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID})
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        text = " ".join(shown["preview"]["changes"] + shown["preview"]["warnings"])
        for words in ("only that one folder", "does not reopen admission", "space-guard-reset", "uncertain process identity"):
            self.assertIn(words, text)
        self.assertEqual([], self.rows(REQUESTED), "a preview writes nothing")
        body = self.must("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID, "reason": "leftover of a test run"})
        audit = self.rows(REQUESTED)
        self.assertEqual(1, len(audit))
        details = json.loads(audit[0]["details_json"])
        self.assertEqual(("job-7f3a", RID, RETAINED_AT, "leftover of a test run", MACHINE), (details["job_id"], details["retention_id"], details["retained_at"], details["reason"], details["machine_id"]))
        self.assertTrue(audit[0]["actor"].startswith("alex"), audit[0]["actor"])
        self.assertEqual(ID_BASE + audit[0]["audit_id"], body["result"]["command_id"])
        answer = self.report(FOLDER)
        sent = [item for item in answer["commands"] if item["command"] == COMMAND]
        self.assertEqual(1, len(sent))
        self.assertIn(sent[0].pop("valid_for_seconds"), range(VALID_SECONDS - 60, VALID_SECONDS + 1))
        self.assertEqual({"command_id": body["result"]["command_id"], "command": COMMAND, "job_id": "job-7f3a", "retention_id": RID, "requested_by": audit[0]["actor"],
                          "reason": "leftover of a test run"}, sent[0])
        self.assertTrue(audit[0]["actor"] == sent[0]["requested_by"])

    def test_a_non_administrator_is_refused_and_nothing_is_written(self) -> None:
        self.approve()
        self.report(FOLDER)
        params = {"job_id": "job-7f3a", "retention_id": RID}
        self.assertEqual(403, self.preview("team-phone", "admin.machines.release_retained_folder", MACHINE, params)[0])
        # even with an administrator's preview digest, an operator's request is refused
        digest = self.preview("alex-phone", "admin.machines.release_retained_folder", MACHINE, params)[1]["precondition_digest"]
        envelope = self.service.new_envelope("admin.machines.release_retained_folder", MACHINE, params, idempotency_key="ui-operator-1", precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people["team-phone"])
        self.assertEqual(403, status, body)
        self.assertEqual([], self.rows(REQUESTED))
        self.assertNotIn("commands", self.report(FOLDER))

    def test_an_unknown_folder_a_stale_retention_and_a_live_group_are_refused_with_no_audit_and_no_command(self) -> None:
        self.approve()
        live = {**FOLDER, "job_id": "job-live", "group": "live", "releasable": False}
        unreadable = {**FOLDER, "job_id": "job-unread", "group": "unreadable", "releasable": False}
        held = {**FOLDER, "job_id": "job-held", "group": "empty", "releasable": False}
        self.report(FOLDER, live, unreadable, held)
        cases = {"unknown": ("job-nope", RID, "does not list"), "stale": ("job-7f3a", "f" * 32, "retained again since"), "live": ("job-live", RID, "has live processes"),
                 "unreadable": ("job-unread", RID, "cannot be read"), "not releasable": ("job-held", RID, "would refuse")}
        for name, (job_id, retained_at, words) in cases.items():
            with self.subTest(name):
                params = {"job_id": job_id, "retention_id": retained_at}
                status, shown = self.preview("alex-phone", "admin.machines.release_retained_folder", MACHINE, params)
                self.assertEqual(200, status)
                self.assertIn(words, shown["preview"]["blocked"])
                envelope = self.service.new_envelope("admin.machines.release_retained_folder", MACHINE, params, idempotency_key="ui-" + job_id + str(retained_at), precondition_digest=shown["precondition_digest"])
                status, _headers, body = self.post(envelope, self.people["alex-phone"])
                self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
                self.assertIn("Nothing was changed", json.dumps(body))
        self.assertEqual([], self.rows(REQUESTED))
        self.assertNotIn("commands", self.report(FOLDER, live, unreadable, held))

    def test_no_fresh_report_means_no_release(self) -> None:
        params = {"job_id": "job-7f3a", "retention_id": RID}
        status, shown = self.preview("alex-phone", "admin.machines.release_retained_folder", MACHINE, params)
        self.assertIn("no fresh report", shown["preview"]["blocked"])
        self.assertEqual([], self.rows(REQUESTED))

    def test_a_malformed_request_is_refused_before_anything(self) -> None:
        self.report(FOLDER)
        for params in ({"job_id": "../etc", "retention_id": RID}, {"job_id": "job-7f3a"}, {"job_id": "job-7f3a", "retention_id": True}, {"job_id": "job-7f3a", "retention_id": RID.upper()},
                       {"job_id": "job-7f3a", "retention_id": RID, "reason": "x" * 301}, {"job_id": "job-7f3a", "retention_id": RID, "force": True},
                       {"job_id": "job-7f3a", "retained_at": RETAINED_AT}):
            with self.subTest(params=params):
                status, body = self.preview("alex-phone", "admin.machines.release_retained_folder", MACHINE, params)
                self.assertEqual(400, status, body)
        self.assertEqual([], self.rows(REQUESTED))


class DeliveryTests(ReleaseWorld):
    def setUp(self) -> None:
        super().setUp()
        self.approve()
        self.report(FOLDER)
        self.command_id = self.must("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID})["result"]["command_id"]

    def release_commands(self, answer: dict) -> list[dict]:
        return [item for item in answer.get("commands", []) if item["command"] == COMMAND]

    def test_the_command_repeats_until_a_result_arrives_and_a_wait_carries_it_once(self) -> None:
        for _ in range(3):
            self.assertEqual(1, len(self.release_commands(self.report(FOLDER))), "every report answer repeats it")
        fresh = ServiceCommands(self.db)
        self.assertEqual(1, len(fresh.pending_for(MACHINE, fresh_only=True)), "a wait for work carries it the first time")
        self.assertEqual(0, len(fresh.pending_for(MACHINE, fresh_only=True)), "and not again")
        self.assertEqual(1, len(fresh.pending_for(MACHINE)), "a report answer still repeats it")

    def test_the_command_does_not_depend_on_the_restart_switch(self) -> None:
        from forgecommand.settings_store import SettingsStore
        self.assertFalse(SettingsStore(self.db).current().service_restarts)
        self.assertEqual(1, len(self.release_commands(self.report(FOLDER))))

    def test_a_released_result_is_stored_shown_and_ends_the_repetition(self) -> None:
        answer = self.report(FOLDER, command_results=[{"command_id": self.command_id, "outcome": "released", "detail": "the RETAINED folder job-7f3a was deleted; admission is unchanged",
                                                      "job_id": "job-7f3a", "released_at": 1795600420}])
        self.assertEqual([], self.release_commands(answer))
        stored = json.loads(self.rows(RESULT)[0]["details_json"])
        self.assertEqual(("released", "job-7f3a", 1795600420, self.command_id), (stored["outcome"], stored["job_id"], stored["released_at"], stored["command_id"]))
        shown = self.overview("alex-phone")[1]["machines"]["machines"][0]["retained_releases"][0]
        self.assertEqual(("released", "job-7f3a", 1795600420), (shown["state"], shown["job_id"], shown["released_at"]))
        self.assertEqual([], self.release_commands(self.report()), "nothing more is sent")

    def test_a_refused_result_is_stored_shown_and_lets_the_person_ask_again(self) -> None:
        self.report(FOLDER, command_results=[{"command_id": self.command_id, "outcome": "refused", "detail": "the job group of job-7f3a has live processes; nothing was deleted", "job_id": "job-7f3a"}])
        shown = self.overview("alex-phone")[1]["machines"]["machines"][0]["retained_releases"][0]
        self.assertEqual(("refused", "the job group of job-7f3a has live processes; nothing was deleted"), (shown["state"], shown["detail"]))
        self.must("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID})
        self.assertEqual(2, len(self.rows(REQUESTED)))

    def test_accepted_is_a_result_and_shows_as_released_once_the_machines_own_report_lists_it(self) -> None:
        self.report(FOLDER, command_results=[{"command_id": self.command_id, "outcome": "accepted", "detail": "intent durable; deletion running", "job_id": "job-7f3a"}])
        shown = self.overview("alex-phone")[1]["machines"]["machines"][0]["retained_releases"][0]
        self.assertEqual(("sent", True), (shown["state"], shown["accepted"]), "accepted keeps the contract state sent")
        self.assertEqual(1, len(self.release_commands(self.report(FOLDER))), "and the command is still sent until the final answer (S2)")
        self.report(released=[{"job_id": "job-7f3a", "released_at": 1795600430, "why": "released by an audited per-folder release", "by": "admin:alex", "command_id": self.command_id}])
        card = self.overview("alex-phone")[1]["machines"]["machines"][0]
        self.assertEqual("released", card["retained_releases"][0]["state"])
        self.assertEqual("admin:alex", card["space_guard"]["released"][0]["by"])

    def test_a_duplicate_request_for_the_same_folder_is_refused_while_one_is_pending(self) -> None:
        status, shown = self.preview("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID})
        self.assertIn("already waiting", shown["preview"]["blocked"])
        self.assertEqual(1, len(self.rows(REQUESTED)))
        self.assertEqual(1, len(self.release_commands(self.report(FOLDER))))

    def test_the_service_refuses_a_second_request_itself_not_only_the_preview(self) -> None:
        from forgecommand.retained_release import ReleaseRefused
        with self.assertRaises(ReleaseRefused):
            RetainedReleases(self.db).request(MACHINE, "job-7f3a", RID, requested_by="alex", reason="", report=guard(FOLDER))
        self.assertEqual(1, len(self.rows(REQUESTED)))

    def test_a_result_for_another_machines_or_an_unknown_command_is_ignored(self) -> None:
        self.report(FOLDER, command_results=[{"command_id": self.command_id + 50, "outcome": "released", "detail": "x", "job_id": "job-7f3a", "released_at": 1}])
        self.assertEqual([], self.rows(RESULT))
        self.assertEqual(1, len(self.release_commands(self.report(FOLDER))))
        # a final answer is never replaced
        self.report(FOLDER, command_results=[{"command_id": self.command_id, "outcome": "refused", "detail": "no", "job_id": "job-7f3a"}])
        self.report(FOLDER, command_results=[{"command_id": self.command_id, "outcome": "released", "detail": "later", "job_id": "job-7f3a", "released_at": 9}])
        self.assertEqual(["refused"], [json.loads(row["details_json"])["outcome"] for row in self.rows(RESULT)])

    def test_an_unanswered_request_stops_being_sent_after_an_hour_and_shows_expired(self) -> None:
        later = datetime.now(UTC) + timedelta(seconds=VALID_SECONDS + 5)
        releases = RetainedReleases(self.db, clock=lambda: later)
        self.assertEqual([], releases.pending_for(MACHINE))
        self.assertEqual("expired", releases.recent(MACHINE)[0]["state"])      # (the audited expiry itself: tests.test_px11_r9_retained_release)

    def test_an_unapproved_machine_is_sent_nothing(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET state='REVOKED' WHERE machine_id=?", (MACHINE,))
        self.assertEqual([], ServiceCommands(self.db).pending_for(MACHINE))


class RestartCommandsUnaffectedTests(ReleaseWorld):
    def test_a_restart_result_is_still_stored_and_gains_the_new_fields_only_when_present(self) -> None:
        self.approve()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO service_restarts(restart_id,machine_id,service_name,endpoint_name,state,now_requested,requested_by,requested_at,reason) VALUES('restart-0001',?,'model-a','local-model','COMMANDED',0,'a','t','r')", (MACHINE,))
            cursor = connection.execute("INSERT INTO machine_commands(machine_id,command,service_name,restart_id,force_now,issued_at,issued_by) VALUES(?,?,?,?,?,?,?)",
                                        (MACHINE, "restart-service", "model-a", "restart-0001", 0, "t", "a"))
            command_id = int(cursor.lastrowid)
        self.assertLess(command_id, ID_BASE)
        self.commands.accept_results(MACHINE, [{"command_id": command_id, "outcome": "restarted", "detail": "ok", "unit_state": None}])
        stored = json.loads(self.db.query("SELECT result_json FROM machine_commands WHERE command_id=?", (command_id,))[0]["result_json"])
        self.assertEqual({"outcome": "restarted", "detail": "ok"}, stored)
        self.assertEqual([], self.rows(RESULT), "a restart answer is no release answer")

    def test_restart_commands_still_wait_for_the_switch(self) -> None:
        self.approve()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO service_restarts(restart_id,machine_id,service_name,endpoint_name,state,now_requested,requested_by,requested_at,reason) VALUES('restart-0001',?,'model-a','local-model','COMMANDED',0,'a','t','r')", (MACHINE,))
            connection.execute("INSERT INTO machine_commands(machine_id,command,service_name,restart_id,force_now,issued_at,issued_by) VALUES(?,?,?,?,?,?,?)",
                               (MACHINE, "restart-service", "model-a", "restart-0001", 0, datetime.now(UTC).isoformat(timespec="seconds"), "a"))
        self.assertEqual([], ServiceCommands(self.db).pending_for(MACHINE), "the switch is off: no restart is sent")


if __name__ == "__main__":
    unittest.main()
