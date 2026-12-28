"""PX-R9 S2, S3, S5, S6 (contract v2, results/px11-r9-contract.md), controller side of the audited release of a RETAINED worker folder.

S5: the folder is named by the worker's durable ``retention_id``; a replayed command for an earlier retention never matches a folder retained again under the same job id and time.
S3: a request with no final answer is sent with ``valid_for_seconds`` until an hour after it was asked, then it is ``expired``: one audit row, never sent again, shown on the card; a late answer
is recorded and changes nothing; the person may ask again.  S6: results are matched on ``(command, command_id)``; a result without ``command`` (a pre-R9 worker) as before (ruling B1-a).
S2 (controller part): a repeated or late answer writes no second row, never a false ``released``, and nothing is queued again after a final answer.
"""
from __future__ import annotations

import json
import shutil
import unittest
from datetime import UTC, datetime, timedelta

from forgecommand import timeline
from forgecommand.machine_ca import fingerprint_of
from forgecommand.retained_release import COMMAND, EXPIRED, ID_BASE, LATE, REQUESTED, RESULT, VALID_SECONDS, ReleaseRefused, RetainedReleases, is_release_result
from forgecommand.service_restart import ServiceCommands
from forgecommand.settings_store import REMOTE_RESTARTS, SettingsStore
from forgecommand.worker_protocol import ProtocolError, validate
from forgecommand.worker_service import WorkerService
from tests.test_px11_r8_retained_release import FOLDER, MACHINE, RETAINED_AT, RID, ReleaseWorld, guard, setUpModule  # noqa: F401
from tests.worker_world import good_report

NEW_RID = "9e1d0c2b3a4f5e6d7c8b9a0f1e2d3c4b"
RELEASED = {"outcome": "released", "detail": "the RETAINED folder job-7f3a was deleted; admission is unchanged", "job_id": "job-7f3a", "released_at": 1795600420}


class SchemaTests(unittest.TestCase):
    def test_the_report_takes_the_retention_id_and_the_contract_version(self) -> None:
        validate("spaceGuardReport", guard(FOLDER))
        validate("report", {**good_report(), "space_guard": {**guard(FOLDER), "signal_bound": {"qualified": True, "reason": None, "cpus": 2, "memory_bytes": 4 << 30},
                                                             "process_group_optin": {"state": "none", "revision": None, "qualified": False}}})
        for broken in ({**FOLDER, "retention_id": "short"}, {**FOLDER, "retention_id": RID.upper()}):
            with self.subTest(broken=broken), self.assertRaises(ProtocolError):
                validate("spaceGuardReport", guard(broken))
        with self.assertRaises(ProtocolError):
            validate("spaceGuardReport", {**guard(FOLDER), "retained_contract": "2"})

    def test_the_timeline_knows_the_two_new_audit_rows(self) -> None:
        for event in (EXPIRED, LATE):
            self.assertEqual("configuration", timeline.kind_of(event), event)

    def test_a_result_is_a_release_result_by_its_command_or_without_one_by_the_id_range(self) -> None:
        self.assertTrue(is_release_result({"command": COMMAND, "command_id": 5}))
        self.assertFalse(is_release_result({"command": "restart-service", "command_id": ID_BASE + 5}))
        self.assertFalse(is_release_result({"command": 7, "command_id": ID_BASE + 5}))
        self.assertTrue(is_release_result({"command_id": ID_BASE}))
        self.assertFalse(is_release_result({"command_id": ID_BASE - 1}))


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class R9World(ReleaseWorld):
    def setUp(self) -> None:
        super().setUp()
        self.approve()
        self.report(FOLDER)
        self.command_id = self.must("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID})["result"]["command_id"]
        self.asked_at = datetime.fromisoformat(self.rows(REQUESTED)[0]["occurred_at"])

    def at(self, seconds: float) -> ServiceCommands:
        """The controller's command channel with its clock moved ``seconds`` past the request (the injected clock)."""
        later = self.asked_at + timedelta(seconds=seconds)
        return ServiceCommands(self.db, clock=lambda: later)

    def service_at(self, seconds: float) -> WorkerService:
        return WorkerService(self.db, self.controller.enrollment, self.controller.settings.runtime_dir, commands=self.at(seconds), project_cache=self.cache)

    def report_via(self, service: WorkerService, *retained: dict, **more: object) -> dict:
        body = {**good_report(), "space_guard": guard(*retained), **more}
        return service.report(self.controller.enrollment.authenticate(fingerprint_of(self.identity.certificate_path.read_text())), body)

    def release_commands(self, answer: dict) -> list[dict]:
        return [item for item in answer.get("commands", []) if item["command"] == COMMAND]

    def details(self, event: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.rows(event)]


class RetentionIdentityTests(R9World):
    """S5 (threat model C2 fail closed; the C11 release-of-that-exact-folder shape, withdrawn as a guarantee by ECO-D-157 but kept)."""

    def test_the_command_carries_the_retention_id_and_no_retained_at(self) -> None:
        sent = self.release_commands(self.report(FOLDER))[0]
        self.assertEqual(RID, sent["retention_id"])
        self.assertNotIn("retained_at", sent)

    def test_a_replay_of_an_old_command_against_a_folder_retained_again_with_the_same_job_id_and_time_is_not_matched(self) -> None:
        again = {**FOLDER, "retention_id": NEW_RID}          # same job id, same retained_at: only the retention id differs
        self.report(again)
        # the old request is not matched to the new folder: the card shows the new folder with no request, and a request naming the old id is refused with nothing written
        card = self.overview("alex-phone")[1]["machines"]["machines"][0]
        self.assertEqual([NEW_RID], [item["retention_id"] for item in card["space_guard"]["retained"]])
        self.assertEqual([], [item for item in card["retained_releases"] if item["retention_id"] == NEW_RID])
        with self.assertRaises(ReleaseRefused) as refused:
            RetainedReleases(self.db).request(MACHINE, "job-7f3a", RID, requested_by="alex", reason="", report=guard(again))
        self.assertIn("retained again since", str(refused.exception))
        self.assertEqual(1, len(self.rows(REQUESTED)))
        # the command still sent names the OLD retention, so it cannot authorize deleting the new folder (the worker refuses a mismatch; contract S5)
        sent = self.release_commands(self.report(again))
        self.assertEqual([RID], [item["retention_id"] for item in sent])
        self.assertNotIn(NEW_RID, json.dumps(sent))
        # the machine's answer to the old command is kept for the old request only; the new folder is untouched on the card
        self.report(again, command_results=[{"command": COMMAND, "command_id": self.command_id, "outcome": "refused", "detail": "this is not the folder that was retained", "job_id": "job-7f3a"}])
        self.assertEqual([RID], [item["retention_id"] for item in self.details(RESULT)])
        card = self.overview("alex-phone")[1]["machines"]["machines"][0]
        self.assertEqual([("job-7f3a", RID, "refused")], [(item["job_id"], item["retention_id"], item["state"]) for item in card["retained_releases"]])
        self.assertEqual([], self.release_commands(self.report(again)), "the old command is not sent again")

    def test_a_worker_that_does_not_report_contract_2_or_a_retention_id_is_not_asked(self) -> None:
        old = {key: value for key, value in FOLDER.items() if key != "retention_id"}
        for report in ({**guard(FOLDER), "retained_contract": 1}, {key: value for key, value in guard(FOLDER).items() if key != "retained_contract"}, guard(old)):
            with self.subTest(report=report), self.assertRaises(ReleaseRefused) as refused:
                RetainedReleases(self.db).request(MACHINE, "job-7f3a", RID, requested_by="alex", reason="", report=report)
            self.assertTrue("needs updating" in str(refused.exception) or "does not list" in str(refused.exception), str(refused.exception))
        self.assertEqual(1, len(self.rows(REQUESTED)))


class ExpiryTests(R9World):
    """S3 (threat model C3: a request expires and is fenced; a stale answer cannot commit current truth)."""

    def test_valid_for_seconds_is_what_is_left_of_the_hour(self) -> None:
        self.assertEqual([VALID_SECONDS - 1000], [item["valid_for_seconds"] for item in self.at(1000).pending_for(MACHINE)])
        self.assertEqual([1], [item["valid_for_seconds"] for item in self.at(VALID_SECONDS - 1).pending_for(MACHINE)])
        self.assertEqual([], self.at(VALID_SECONDS - 0.5).pending_for(MACHINE), "never sent with less than one second left")

    def test_a_worker_offline_for_more_than_an_hour_ends_in_one_audited_expired_state_not_silence(self) -> None:
        self.assertEqual([], self.rows(EXPIRED))
        service = self.service_at(VALID_SECONDS + 120)          # the worker comes back after more than an hour away
        answer = self.report_via(service, FOLDER)
        self.assertEqual([], self.release_commands(answer), "an expired request is no longer sent")
        for _ in range(3):
            self.report_via(service, FOLDER)
            self.at(VALID_SECONDS + 300).releases.recent(MACHINE)
        expired = self.details(EXPIRED)
        self.assertEqual(1, len(expired), "ONE audit row, however often it is looked at")
        self.assertEqual({"machine_id": MACHINE, "job_id": "job-7f3a", "retention_id": RID, "command_id": self.command_id, "state": "expired"},
                         {key: expired[0][key] for key in ("machine_id", "job_id", "retention_id", "command_id", "state")})
        for key in ("requested_by", "requested_at", "expired_at"):
            self.assertTrue(expired[0][key], key)
        shown = self.overview("alex-phone")[1]["machines"]["machines"][0]["retained_releases"][0]
        self.assertEqual(("expired", RID), (shown["state"], shown["retention_id"]))
        self.assertEqual(expired[0]["expired_at"], shown["expired_at"])
        self.assertEqual([], self.release_commands(self.report(FOLDER)), "not sent again on the real clock either (the audited state stands)")

    def test_a_late_result_is_recorded_once_and_does_not_change_the_state(self) -> None:
        service = self.service_at(VALID_SECONDS + 10)
        self.report_via(service, FOLDER)
        for _ in range(2):
            self.report_via(service, FOLDER, command_results=[{"command": COMMAND, "command_id": self.command_id, **RELEASED}])
        self.assertEqual([], self.rows(RESULT), "a late answer is not a result")
        late = self.details(LATE)
        self.assertEqual([("released", "expired", RID)], [(item["outcome"], item["state"], item["retention_id"]) for item in late])
        shown = self.overview("alex-phone")[1]["machines"]["machines"][0]["retained_releases"][0]
        self.assertEqual(("expired", "released"), (shown["state"], shown["late_result"]), "shown, never a false released")
        self.assertEqual([], self.release_commands(self.report_via(service, FOLDER)))

    def test_the_person_may_ask_again_after_expiry_with_a_new_command_id(self) -> None:
        self.at(VALID_SECONDS + 1).pending_for(MACHINE)          # (the expiry is recorded)
        again = self.must("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID})["result"]["command_id"]
        self.assertNotEqual(self.command_id, again)
        self.assertEqual([again], [item["command_id"] for item in self.release_commands(self.report(FOLDER))])
        self.assertEqual(1, len(self.rows(EXPIRED)), "the old one stays expired")

    def test_an_accepted_request_still_expires_without_a_final_answer(self) -> None:
        self.report(FOLDER, command_results=[{"command": COMMAND, "command_id": self.command_id, "outcome": "accepted", "detail": "intent durable", "job_id": "job-7f3a"}])
        self.assertEqual(1, len(self.release_commands(self.report(FOLDER))), "accepted: still sent until the final answer")
        self.assertEqual([], self.at(VALID_SECONDS + 1).pending_for(MACHINE))
        self.assertEqual(1, len(self.rows(EXPIRED)))


class CommandKeyTests(R9World):
    """S6 (ruling B1-a; threat model C3 no duplicated or misattributed effect, C9 a pre-R9 worker is matched as before)."""

    def restart_row(self, command_id: int, name: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO service_restarts(restart_id,machine_id,service_name,endpoint_name,state,now_requested,requested_by,requested_at,reason,command_id) "
                               "VALUES(?,?,?,?,'COMMANDED',0,'a','t','r',?)", (f"restart-{name}", MACHINE, f"model-{name}", f"endpoint-{name}", command_id))
            connection.execute("INSERT INTO machine_commands(command_id,machine_id,command,service_name,restart_id,force_now,issued_at,issued_by) VALUES(?,?,?,?,?,?,?,?)",
                               (command_id, MACHINE, "restart-service", f"model-{name}", f"restart-{name}", 0, datetime.now(UTC).isoformat(timespec="seconds"), "a"))

    def switch_on(self) -> None:
        store = SettingsStore(self.db)
        store.change({REMOTE_RESTARTS: "on"}, based_on=store.current().version, actor="admin", reason="a test", may_remove_lock=False)

    def restart_result(self, command_id: int) -> dict | None:
        found = self.db.query("SELECT result_json FROM machine_commands WHERE command_id=?", (command_id,))[0]["result_json"]
        return json.loads(found) if found else None

    def test_restart_n_and_release_n_pending_at_once_are_both_sent_and_each_result_matched_on_its_command(self) -> None:
        self.switch_on()
        self.restart_row(self.command_id, "same")          # a restart command with exactly the release's id
        sent = self.report(FOLDER)["commands"]
        self.assertEqual(sorted([("restart-service", self.command_id), (COMMAND, self.command_id)]), sorted((item["command"], item["command_id"]) for item in sent))
        self.report(FOLDER, command_results=[{"command": "restart-service", "command_id": self.command_id, "outcome": "restarted", "detail": "ok"}])
        self.assertEqual({"outcome": "restarted", "detail": "ok"}, self.restart_result(self.command_id))
        self.assertEqual([], self.rows(RESULT), "the restart's answer is not the release's")
        self.assertEqual([(COMMAND, self.command_id)], [(item["command"], item["command_id"]) for item in self.report(FOLDER).get("commands", [])], "the release is still sent")
        self.report(FOLDER, command_results=[{"command": COMMAND, "command_id": self.command_id, **RELEASED}])
        self.assertEqual(["released"], [item["outcome"] for item in self.details(RESULT)])
        self.assertEqual({"outcome": "restarted", "detail": "ok"}, self.restart_result(self.command_id), "the release's answer is not the restart's")
        self.assertNotIn("commands", self.report(FOLDER))

    def test_the_id_boundary_with_and_without_command(self) -> None:
        ids = {"below": ID_BASE - 1, "at": ID_BASE, "above": ID_BASE + 2_000_000, "below-2": ID_BASE - 2}
        for name, command_id in ids.items():
            self.restart_row(command_id, name)
        # without ``command`` (a pre-R9 worker): matched by the id range as before; below ID_BASE is a restart, at or above it a release
        self.commands.accept_results(MACHINE, [{"command_id": ids["below"], "outcome": "restarted", "detail": "old-below"}, {"command_id": ids["at"], "outcome": "restarted", "detail": "old-at"},
                                               {"command_id": self.command_id, **RELEASED}])
        self.assertEqual("old-below", (self.restart_result(ids["below"]) or {}).get("detail"))
        self.assertIsNone(self.restart_result(ids["at"]), "an id at ID_BASE without command is read as a release id, as before")
        self.assertEqual([self.command_id], [item["command_id"] for item in self.details(RESULT)])
        # with ``command``: every restart result reaches its restart row, whatever its id (just below, at and above ID_BASE)
        self.commands.accept_results(MACHINE, [{"command": "restart-service", "command_id": ids[name], "outcome": "restarted", "detail": name} for name in ("below-2", "at", "above")])
        self.assertEqual(["below-2", "at", "above"], [(self.restart_result(ids[name]) or {}).get("detail") for name in ("below-2", "at", "above")])
        self.assertEqual(1, len(self.rows(RESULT)), "no restart answer became a release answer")
        # a release-named result below ID_BASE matches no request and no restart
        self.restart_row(ID_BASE - 3, "below-3")
        self.commands.accept_results(MACHINE, [{"command": COMMAND, "command_id": ID_BASE - 3, **RELEASED}])
        self.assertIsNone(self.restart_result(ID_BASE - 3))
        self.assertEqual(1, len(self.rows(RESULT)))

    def test_a_result_whose_command_is_not_a_string_or_unknown_matches_nothing(self) -> None:
        self.restart_row(ID_BASE - 5, "odd")
        self.commands.accept_results(MACHINE, [{"command": 7, "command_id": ID_BASE - 5, "outcome": "restarted", "detail": "x"},
                                               {"command": "something-else", "command_id": self.command_id, **RELEASED}])
        self.assertIsNone(self.restart_result(ID_BASE - 5))
        self.assertEqual([], self.rows(RESULT))


class RepeatedResultTests(R9World):
    """S2, controller part (threat model C3): the worker returns the original outcome for a repeated command; the controller keeps it once and never re-queues it."""

    def test_a_duplicated_final_result_writes_one_row_and_nothing_is_queued_again(self) -> None:
        result = {"command": COMMAND, "command_id": self.command_id, **RELEASED}
        self.report(FOLDER, command_results=[result, result])
        self.report(FOLDER, command_results=[result])
        self.assertEqual(1, len(self.rows(RESULT)))
        self.assertEqual([], self.release_commands(self.report()))
        self.assertEqual([], self.at(VALID_SECONDS + 60).pending_for(MACHINE), "a final answer is never re-queued, and never expires")
        self.assertEqual([], self.rows(EXPIRED))
        self.assertEqual([], self.rows(LATE))

    def test_repeated_accepted_writes_one_row_and_a_later_different_final_answer_never_replaces_the_first(self) -> None:
        accepted = {"command": COMMAND, "command_id": self.command_id, "outcome": "accepted", "detail": "intent durable", "job_id": "job-7f3a"}
        for _ in range(3):
            self.report(FOLDER, command_results=[accepted])
        self.assertEqual(["accepted"], [item["outcome"] for item in self.details(RESULT)])
        self.report(FOLDER, command_results=[{"command": COMMAND, "command_id": self.command_id, "outcome": "failed", "detail": "cannot be reconciled; nothing more is deleted"}])
        self.report(FOLDER, command_results=[{"command": COMMAND, "command_id": self.command_id, **RELEASED}])
        self.assertEqual(["accepted", "failed"], [item["outcome"] for item in self.details(RESULT)], "no false released after a final answer")
        self.assertEqual("failed", self.overview("alex-phone")[1]["machines"]["machines"][0]["retained_releases"][0]["state"])

    def test_a_result_for_another_machines_command_is_ignored(self) -> None:
        other = self.enrolled("other-machine")
        self.assertIsNotNone(other)
        ServiceCommands(self.db).accept_results("other-machine", [{"command": COMMAND, "command_id": self.command_id, **RELEASED}])
        self.assertEqual([], self.rows(RESULT))
        self.assertEqual([], self.rows(LATE))
        self.assertEqual(1, len(self.release_commands(self.report(FOLDER))), "this machine's request still stands")

    def test_the_release_preview_states_the_l1_limitation(self) -> None:
        self.report(FOLDER, command_results=[{"command": COMMAND, "command_id": self.command_id, **RELEASED}])
        shown = self.preview("alex-phone", "admin.machines.release_retained_folder", MACHINE, {"job_id": "job-7f3a", "retention_id": RID})[1]
        self.assertIn("a job that exceeds its disk estimate can fill the worker disk", " ".join(shown["preview"]["warnings"]))


if __name__ == "__main__":
    unittest.main()
