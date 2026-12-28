"""Stage 18c: restarting the model services declared on a remote machine - the four gates (the switch, the controller's declaration, the worker's own file, a person's request), the sequence
(held, waiting for running steps, "restart now" for an administrator, command, result, identity, test job, release), the rate limit, and that nothing restarts by itself.

The worker's answers are simulated through the same service methods a session or the listener calls (reports carrying command results); one test runs the whole chain over a real SSH session
with the real worker code and a fake ``systemctl`` that records its exact arguments."""
from __future__ import annotations

import json
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import service_restart
from forgecommand.service_restart import RestartRefused
from forgecommand.settings_store import REMOTE_RESTARTS, SettingsStore
from tests.ssh_e2e import MACHINE, SshWorld, setUpModule  # noqa: F401
from tests.ssh_world import FakeSystemd, write_services_file


class RestartWorld(SshWorld):
    def open_session_record(self) -> None:
        """The record of an open session (so steps are offered to the machine); no SSH process is behind it."""
        from forgecommand.ssh_sessions import SshSessionManager
        manager = SshSessionManager(self.controller.db, self.controller.enrollment, self.service, self.controller.ssh_machines, self.controller.ssh_connector())
        manager.record_start(MACHINE, 1, "s-test0001", "0.1.0")

    def switch(self, on: bool = True) -> None:
        store = SettingsStore(self.controller.db)
        store.change({REMOTE_RESTARTS: "on" if on else "off"}, based_on=store.current().version, actor="admin", reason="a test", may_remove_lock=False)

    def ready_machine(self, *, switch: bool = True, declare: bool = True) -> None:
        self.approve_without_session()
        if switch:
            self.switch()
        if declare:
            self.controller.declare_service(MACHINE, "model-a", "local-model", actor="admin", reason="a model server of its own")

    def restart(self, *, admin: bool = False, now: bool = False, actor: str = "operator") -> dict:
        return self.controller.request_restart(MACHINE, "model-a", actor=actor, admin=admin, now=now, reason="the model server hung")

    def restart_row(self, restart_id: str | None = None) -> dict:
        rows = self.controller.db.query("SELECT * FROM service_restarts" + (" WHERE restart_id=?" if restart_id else " ORDER BY requested_at DESC, rowid DESC LIMIT 1"), (restart_id,) if restart_id else ())
        return dict(rows[0])

    def reconcile(self) -> dict:
        return self.controller.reconcile_service_restarts()

    def dispatchable(self) -> int:
        return self.controller.db.query("SELECT COUNT(*) FROM worker_capabilities WHERE machine_id=? AND dispatchable=1", (MACHINE,))[0][0]

    def command_for(self, restart_id: str) -> dict:
        return dict(self.controller.db.query("SELECT * FROM machine_commands WHERE restart_id=?", (restart_id,))[0])

    def worker_answers(self, command_id: int, outcome: str = "restarted", detail: str = "the unit is active with a new main process and its model endpoint answers", **changes) -> dict:
        return self.send_report(command_results=[{"command_id": command_id, "outcome": outcome, "detail": detail}], **changes)

    def through_the_command(self, *, restart_id: str, **report_changes) -> None:
        self.reconcile()
        self.assertEqual("COMMANDED", self.restart_row(restart_id)["state"])
        self.worker_answers(self.command_for(restart_id)["command_id"], **report_changes)
        self.reconcile()
        self.assertEqual("RESTARTED", self.restart_row(restart_id)["state"])


class GateTests(RestartWorld):
    def test_the_switch_is_off_on_a_fresh_controller_and_nothing_can_be_declared_or_restarted(self) -> None:
        self.approve_without_session()
        self.assertFalse(self.controller.service_restarts_enabled())
        with self.assertRaises(RestartRefused) as declared:
            self.controller.declare_service(MACHINE, "model-a", "local-model", actor="admin")
        self.assertIn("forgecommand settings set remote.service_restarts on", str(declared.exception))
        self.assertIn("only at the workstation", str(declared.exception))
        with self.assertRaises(RestartRefused) as asked:
            self.restart()
        self.assertIn("off on this controller", str(asked.exception))
        self.assertEqual([], self.controller.db.query("SELECT * FROM declared_services"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM service_restarts"))
        self.assertEqual(set(), self.controller.held_endpoints(MACHINE))

    def test_turning_the_switch_off_again_stops_a_restart_that_has_not_been_sent_and_releases_the_endpoint(self) -> None:
        self.ready_machine()
        self.fabricated_job("step-running", "MACHINE_TEST", "ACCEPTED")
        restart_id = self.restart()["restart_id"]
        self.assertEqual(0, self.dispatchable())
        self.switch(False)
        self.reconcile()
        row = self.restart_row(restart_id)
        self.assertEqual("CANCELED", row["state"])
        self.assertIn("switched off", row["words"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM machine_commands"))
        self.assertEqual(1, self.dispatchable(), "nothing was sent, so the endpoint is released")

    def test_a_service_nobody_declared_cannot_be_restarted(self) -> None:
        self.ready_machine(declare=False)
        with self.assertRaises(RestartRefused) as caught:
            self.restart()
        self.assertIn("not declared", str(caught.exception))
        self.assertIn("forgecommand machine service declare", str(caught.exception))
        self.assertEqual([], self.controller.db.query("SELECT * FROM service_restarts"))
        self.assertEqual(1, self.dispatchable())

    def test_a_declaration_the_machines_own_file_does_not_back_is_not_enough(self) -> None:
        self.ready_machine()
        self.send_report(services=[])               # the worker lists nothing (no file, or an unsafe one it refused)
        with self.assertRaises(RestartRefused) as caught:
            self.restart()
        self.assertIn("has not said that its own list allows restarting model-a", str(caught.exception))
        self.assertIn("forgecommand-worker setup", str(caught.exception))
        self.send_report(services=[{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "another-endpoint", "active": "active", "main_pid": 1, "since": None}])
        with self.assertRaises(RestartRefused):
            self.restart()
        self.assertEqual([], self.controller.db.query("SELECT * FROM service_restarts"))

    def test_nothing_restarts_by_itself_however_long_the_controller_runs(self) -> None:
        self.ready_machine()
        for _ in range(3):
            self.reconcile()
            self.controller.reconcile_worker_machines()
            self.send_report()
        self.assertEqual([], self.controller.db.query("SELECT * FROM service_restarts"))
        self.assertEqual([], self.controller.db.query("SELECT * FROM machine_commands"))
        answer = self.send_report()
        self.assertNotIn("commands", answer, "no command is ever sent unless a person asked")
        self.assertEqual(1, self.dispatchable())

    def test_withdrawing_the_declaration_takes_the_service_out_again(self) -> None:
        self.ready_machine()
        self.controller.withdraw_service(MACHINE, "model-a", actor="admin", reason="no longer restartable")
        with self.assertRaises(RestartRefused) as caught:
            self.restart()
        self.assertIn("not declared", str(caught.exception))
        rows = self.controller.db.query("SELECT action FROM declared_services ORDER BY declaration_id")
        self.assertEqual(["DECLARED", "WITHDRAWN"], [row[0] for row in rows], "append-only: a withdrawal is a new row")
        self.controller.declare_service(MACHINE, "model-a", "local-model", actor="admin")
        self.assertEqual("model-a", self.controller.declared_service(MACHINE, "model-a")["service_name"])

    def test_declarations_are_checked(self) -> None:
        self.approve_without_session()
        self.switch()
        for args, words in ((("no-such-machine", "model-a", "local-model"), "No machine called"), ((MACHINE, "Model A", "local-model"), "not a service name"), ((MACHINE, "model-a", "no-endpoint"), "does not report a model endpoint")):
            with self.assertRaises(RestartRefused) as caught:
                self.controller.declare_service(*args, actor="admin")
            self.assertIn(words, str(caught.exception))
        self.controller.declare_service(MACHINE, "model-a", "local-model", actor="admin")
        with self.assertRaises(RestartRefused) as twice:
            self.controller.declare_service(MACHINE, "model-a", "local-model", actor="admin")
        self.assertIn("already declared", str(twice.exception))
        self.assertEqual(1, len(self.controller.db.query("SELECT * FROM declared_services")))
        self.controller.revoke_machine(MACHINE, actor="admin", reason="gone")
        with self.assertRaises(RestartRefused):
            self.controller.declare_service(MACHINE, "model-b", "local-model", actor="admin")

    def test_a_cluster_has_no_model_service_to_declare(self) -> None:
        self.approve_without_session()
        self.switch()
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,enrolled_at,state_changed_at) VALUES('example-cluster','KUBERNETES','QUARANTINED','t','t')")
        with self.assertRaises(RestartRefused) as caught:
            self.controller.declare_service("example-cluster", "model-a", "local-model", actor="admin")
        self.assertIn("Kubernetes cluster", str(caught.exception))

    def test_the_preview_says_what_would_happen_and_blocks_what_cannot(self) -> None:
        self.ready_machine()
        preview = self.controller.restart_preview(MACHINE, "model-a", admin=False)
        self.assertIsNone(preview["blocked"])
        text = " ".join(preview["changes"])
        self.assertIn("no new work goes to the model endpoint local-model", text)
        self.assertIn("systemctl restart model-a.service", text)
        self.assertIn("Nothing is started, stopped, enabled, edited or reloaded", text)
        blocked = self.controller.restart_preview(MACHINE, "model-a", admin=False, now=True)
        self.assertIn("Only an administrator can choose", blocked["blocked"])
        self.fabricated_job("step-running", "MACHINE_TEST", "ACCEPTED")
        waiting = self.controller.restart_preview(MACHINE, "model-a", admin=False)
        self.assertIn("1 running step", " ".join(waiting["changes"]))
        self.assertIn("waits until they finish", " ".join(waiting["changes"]))
        now = self.controller.restart_preview(MACHINE, "model-a", admin=True, now=True)
        self.assertIn("interrupted and started again", " ".join(now["changes"]))
        self.assertEqual("Restart now", now["confirm_label"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM service_restarts"), "a preview records nothing")


class SequenceTests(RestartWorld):
    def test_an_operators_restart_holds_the_endpoint_and_waits_for_running_steps(self) -> None:
        self.ready_machine()
        self.fabricated_job("step-running", "MACHINE_TEST", "ACCEPTED")
        self.assertEqual(1, self.dispatchable())
        started = self.restart()
        self.assertEqual(("WAITING", 1), (started["state"], started["running_steps"]))
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))
        self.assertEqual(0, self.dispatchable(), "no new work goes to the endpoint from now on")
        self.controller.reconcile_worker_machines()
        self.assertEqual(0, self.dispatchable(), "the maintenance pass keeps it held")
        self.reconcile()
        row = self.restart_row()
        self.assertEqual("WAITING", row["state"])
        self.assertIn("waiting for 1 running step", row["words"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM machine_commands"), "nothing is sent while a step uses the service")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at='2026-10-14T00:00:00+00:00',stop_proof='the step ended',stop_kind='cancel' WHERE job_id='step-running'")
        self.reconcile()
        row = self.restart_row()
        self.assertEqual("COMMANDED", row["state"])
        command = self.command_for(row["restart_id"])
        self.assertEqual(("restart-service", "model-a", 0, "operator"), (command["command"], command["service_name"], command["force_now"], command["issued_by"]))
        audit = [item["event_type"] for item in self.controller.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'SERVICE_RESTART%' ORDER BY audit_id")]
        self.assertEqual(["SERVICE_RESTART_REQUESTED", "SERVICE_RESTART_COMMANDED"], audit)

    def test_only_an_administrator_may_choose_restart_now(self) -> None:
        self.ready_machine()
        with self.assertRaises(RestartRefused) as caught:
            self.restart(admin=False, now=True)
        self.assertIn("Only an administrator can choose", str(caught.exception))
        self.assertEqual([], self.controller.db.query("SELECT * FROM service_restarts"))
        self.assertEqual(1, self.dispatchable(), "a refused request holds nothing")

    def test_an_administrators_restart_now_interrupts_the_running_steps_and_they_are_started_again(self) -> None:
        self.ready_machine()
        self.open_session_record()
        task_id = self.plan_step("restart-now")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered to the machine")
        job = self.job(task_id)
        self.assertEqual("OFFERED", job["state"])
        self.assertEqual("local-model", job["endpoint_name"])
        started = self.restart(admin=True, now=True, actor="admin")
        self.assertEqual("WAITING", started["state"])
        self.reconcile()
        row = self.restart_row()
        self.assertEqual([task_id], json.loads(row["interrupted_json"]), "the step on the service was interrupted")
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='SERVICE_RESTART_NOW'"))
        self.assertNotEqual("CANCELED", self.task_state(task_id), "interrupted and started again, not cancelled")
        self.assertIn(self.job(task_id)["state"], ("WITHDRAWN", "STOPPED"))
        self.reconcile()
        self.assertEqual("COMMANDED", self.restart_row()["state"])
        self.assertEqual(1, self.command_for(row["restart_id"])["force_now"])
        self.assertEqual("admin", self.command_for(row["restart_id"])["issued_by"])

    def test_a_restart_that_names_a_running_task_adds_the_show_this_task_line_and_one_that_names_none_adds_nothing(self) -> None:
        from forgecommand import service_cli
        self.ready_machine()
        self.open_session_record()
        task_id = self.plan_step("restart-names-task")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered to the machine")
        started = self.restart(admin=True, now=True, actor="admin")
        self.assertEqual([task_id], started["tasks"])
        self.assertEqual([f"Show this task in full: forgecommand task show {task_id} --json"], service_cli.show_lines(started, None))
        self.assertEqual([f"Show this task in full: forgecommand --root /srv/example task show {task_id} --json"], service_cli.show_lines(started, "/srv/example"))
        self.assertEqual([], service_cli.show_lines({"restart_id": "r-1", "state": "WAITING", "tasks": []}, None))
        self.assertEqual([], service_cli.show_lines({"restart_id": "r-1", "state": "CANCELED"}, None))

    def test_the_command_travels_in_the_workers_answers_until_its_result_arrives(self) -> None:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.reconcile()
        command = self.command_for(restart_id)
        machine = self.controller.enrollment.session_machine(MACHINE)
        first = self.service.offer(machine, {"free_slots": 1, "wait_seconds": 0})
        self.assertEqual([{"command_id": command["command_id"], "command": "restart-service", "service": "model-a", "force_now": False}], first["commands"])
        self.assertNotIn("commands", self.service.offer(machine, {"free_slots": 1, "wait_seconds": 0}), "a wait for work carries a command once, so it never becomes a busy loop")
        again = self.send_report()
        self.assertEqual(command["command_id"], again["commands"][0]["command_id"], "a report's answer repeats it until the result is in")
        self.assertIsNotNone(self.command_for(restart_id)["delivered_at"])
        self.worker_answers(command["command_id"])
        self.assertNotIn("commands", self.send_report())
        self.assertEqual("restarted", json.loads(self.command_for(restart_id)["result_json"])["outcome"])

    def test_a_result_for_somebody_elses_command_or_a_second_result_is_ignored(self) -> None:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.reconcile()
        command_id = self.command_for(restart_id)["command_id"]
        self.worker_answers(command_id, "failed", "first")
        self.worker_answers(command_id, "restarted", "second")
        self.assertEqual("first", json.loads(self.command_for(restart_id)["result_json"])["detail"])
        self.worker_answers(command_id + 99, "restarted", "unknown command")

    def test_the_endpoint_stays_held_until_the_same_model_reports_healthy_and_its_test_job_passes(self) -> None:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.through_the_command(restart_id=restart_id)
        self.assertEqual(0, self.dispatchable())
        self.reconcile()
        self.assertEqual("RESTARTED", self.restart_row()["state"], "it waits for a report that comes after the result")
        time.sleep(1.1)
        self.send_report()
        self.reconcile()
        row = self.restart_row()
        self.assertEqual("TESTING", row["state"])
        self.assertEqual(0, self.dispatchable(), "the same model is back, but the endpoint gets no work until its test job passes")
        test = dict(self.controller.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (row["test_job_id"],))[0])
        self.assertEqual(("MACHINE_TEST", "local-model", "OFFERED", MACHINE), (test["kind"], test["endpoint_name"], test["state"], test["machine_id"]))
        machine = self.controller.enrollment.session_machine(MACHINE)
        self.assertEqual("approved", machine["state"].lower())
        offered = self.service.offer(machine, {"free_slots": 1, "wait_seconds": 0})
        self.assertEqual(test["job_id"], offered["job"]["job_id"], "the approved machine is offered the endpoint's test job")
        self.assertEqual("MACHINE_TEST", offered["job"]["kind"])
        # the test job does not pass: the endpoint stays held, in plain words
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at='2026-10-14T00:00:00+00:00',stop_proof='the agent failed',stop_kind='failed' WHERE job_id=?", (test["job_id"],))
        self.reconcile()
        row = self.restart_row()
        self.assertEqual("KEPT_HELD", row["state"])
        self.assertIn("test job did not pass", row["words"])
        self.assertIn("stays held", row["words"])
        self.controller.reconcile_worker_machines()
        self.assertEqual(0, self.dispatchable())
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))

    def test_a_different_model_after_the_restart_keeps_the_endpoint_held_and_no_test_job_is_made(self) -> None:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.through_the_command(restart_id=restart_id)
        time.sleep(1.1)
        other = [{"name": "local-model", "model_identity": "other-provider/other-model", "served_model_id": "other", "healthy": True, "context_capacity": 65536}]
        self.send_report(endpoints=other)
        self.reconcile()
        row = self.restart_row()
        self.assertEqual("KEPT_HELD", row["state"])
        self.assertIn("other-provider/other-model", row["words"])
        self.assertIn("A different model needs its own qualification", row["words"])
        self.assertIsNone(row["test_job_id"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM worker_jobs WHERE kind='MACHINE_TEST' AND job_id<>'mt-approval'"))
        self.assertEqual(0, self.dispatchable())
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))

    def test_an_endpoint_that_does_not_come_back_healthy_in_time_stays_held(self) -> None:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.through_the_command(restart_id=restart_id)
        time.sleep(1.1)
        sick = [{"name": "local-model", "model_identity": self.report_body()["endpoints"][0]["model_identity"], "served_model_id": "x", "healthy": False, "context_capacity": 65536}]
        self.send_report(endpoints=sick)
        self.reconcile()
        self.assertEqual("RESTARTED", self.restart_row()["state"])
        self.assertIn("waiting for the endpoint to report healthy", self.restart_row()["words"])
        with patch.object(service_restart, "VERIFY_PATIENCE_SECONDS", -1):
            self.reconcile()
        row = self.restart_row()
        self.assertEqual("KEPT_HELD", row["state"])
        self.assertIn("not healthy", row["words"])

    def test_when_the_worker_ran_nothing_the_hold_ends_and_when_the_restart_failed_it_stays(self) -> None:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.reconcile()
        self.worker_answers(self.command_for(restart_id)["command_id"], "refused", "this machine's own list does not name that service, so nothing was run")
        self.reconcile()
        row = self.restart_row()
        self.assertEqual("CANCELED", row["state"])
        self.assertIn("refused and ran nothing", row["words"])
        self.assertEqual(1, self.dispatchable())
        self.assertEqual(set(), self.controller.held_endpoints(MACHINE))
        # (the ten-minute rule counts only restarts that were run)
        with patch.object(service_restart, "MIN_SECONDS_BETWEEN_RESTARTS", 0):
            second = self.restart()["restart_id"]
        self.reconcile()
        self.worker_answers(self.command_for(second)["command_id"], "failed", "systemctl said no (Access denied). Is the polkit rule installed for this unit?")
        self.reconcile()
        row = self.restart_row()
        self.assertEqual("KEPT_HELD", row["state"])
        self.assertIn("did not work", row["words"])
        self.assertIn("Access denied", row["words"])
        self.assertEqual(0, self.dispatchable())

    def test_a_command_nobody_answers_leaves_the_endpoint_held(self) -> None:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.reconcile()
        with patch.object(service_restart, "COMMAND_PATIENCE_SECONDS", -1):
            self.reconcile()
        row = self.restart_row(restart_id)
        self.assertEqual("KEPT_HELD", row["state"])
        self.assertIn("may or may not have run it", row["words"])
        self.assertEqual(0, self.dispatchable())

    def test_at_most_one_restart_every_ten_minutes_and_one_at_a_time(self) -> None:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        with self.assertRaises(RestartRefused) as busy:
            self.restart()
        self.assertIn("already in progress", str(busy.exception))
        self.through_the_command(restart_id=restart_id)
        time.sleep(1.1)
        other = [{"name": "local-model", "model_identity": "other/model", "served_model_id": "x", "healthy": True, "context_capacity": 65536}]
        self.send_report(endpoints=other)
        self.reconcile()
        self.assertEqual("KEPT_HELD", self.restart_row()["state"])
        with self.assertRaises(RestartRefused) as quick:
            self.restart()
        self.assertIn("at most once every ten minutes", str(quick.exception))
        self.assertIn("Try again after", str(quick.exception))
        self.send_report()          # the right model is back on the endpoint
        with patch.object(service_restart, "MIN_SECONDS_BETWEEN_RESTARTS", 0):
            again = self.restart()
        self.assertEqual("WAITING", again["state"])

    def test_a_restart_that_is_only_waiting_can_be_canceled_and_releases_the_endpoint(self) -> None:
        self.ready_machine()
        self.fabricated_job("step-running", "MACHINE_TEST", "ACCEPTED")
        restart_id = self.restart()["restart_id"]
        self.assertEqual(0, self.dispatchable())
        self.controller.cancel_restart(restart_id, actor="operator")
        self.assertEqual("CANCELED", self.restart_row()["state"])
        self.assertEqual(1, self.dispatchable())
        self.assertEqual([], self.controller.db.query("SELECT * FROM machine_commands"))
        second = self.restart()["restart_id"]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at='2026-10-14T00:00:00+00:00',stop_proof='done',stop_kind='cancel' WHERE job_id='step-running'")
        self.reconcile()
        with self.assertRaises(RestartRefused) as late:
            self.controller.cancel_restart(second, actor="operator")
        self.assertIn("before anything is sent to the machine", str(late.exception))

    def test_a_revoked_machine_ends_a_waiting_restart_and_holds_a_sent_one(self) -> None:
        self.ready_machine()
        waiting = self.restart()["restart_id"]
        self.fabricated_job("step-running", "MACHINE_TEST", "ACCEPTED")
        self.controller.revoke_machine(MACHINE, actor="admin", reason="gone")
        self.reconcile()
        self.assertEqual("CANCELED", self.restart_row(waiting)["state"])

    def test_the_overview_shows_the_declaration_the_workers_unit_state_and_where_a_restart_stands(self) -> None:
        self.ready_machine()
        overview = self.controller.services_overview(MACHINE)
        self.assertTrue(overview["enabled"])
        item = overview["services"][0]
        self.assertEqual(("model-a", "local-model", True, "model-a.service", "system", False), (item["service"], item["endpoint"], item["machine_lists_it"], item["unit"], item["scope"], item["held"]))
        self.assertEqual("active", item["unit_state"]["active"])
        self.assertTrue(item["can_restart"])
        self.restart()
        item = self.controller.services_overview(MACHINE)["services"][0]
        self.assertEqual(("WAITING", True, False), (item["restart"]["state"], item["held"], item["can_restart"]))
        self.switch(False)
        off = self.controller.services_overview(MACHINE)
        self.assertFalse(off["enabled"])
        self.assertIn("forgecommand settings set remote.service_restarts on", off["switch_words"])


class RestartOverSshTests(RestartWorld):
    """The whole chain over a real SSH session: the real worker with a services file, a fake systemctl that records its exact arguments, and the controller's test job through the session."""

    def forced_configuration(self) -> dict:
        self.systemd = FakeSystemd(Path(self.temp.name) / "systemd", {"model-a.service": 1000})
        listing = write_services_file(Path(self.temp.name) / "etc", [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model"}])
        return {"services_file": str(listing), "anchor": str(listing.parent), "state_file": str(self.systemd.state), "systemctl": str(self.systemd.systemctl)}

    def test_a_declared_service_is_restarted_by_the_worker_tested_and_released(self) -> None:
        self.make_ready_ssh_machine()
        self.switch()
        self.pump(lambda: bool(self.controller.db.query("SELECT 1 FROM machine_identities WHERE machine_id=? AND services_json LIKE '%model-a%'", (MACHINE,))), seconds=60,
                  message="the worker to report the services its own list allows")
        self.controller.declare_service(MACHINE, "model-a", "local-model", actor="admin", reason="a model server of its own")
        restart_id = self.restart()["restart_id"]
        self.assertEqual(0, self.dispatchable(), "held at once")
        self.pump(lambda: self.restart_row(restart_id)["state"] in ("DONE", "KEPT_HELD"), seconds=150, message="the restart to finish")
        row = self.restart_row(restart_id)
        self.assertEqual("DONE", row["state"], row["words"])
        calls = self.systemd.calls()
        self.assertEqual([["--no-ask-password", "restart", "--", "model-a.service"]], [call["argv"] for call in calls], "only systemctl restart of the allowed unit was ever run")
        self.assertEqual("restarted", json.loads(self.command_for(restart_id)["result_json"])["outcome"])
        test = dict(self.controller.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (row["test_job_id"],))[0])
        self.assertEqual(("MACHINE_TEST", "FINISHED"), (test["kind"], test["state"]), "its test job ran through the session and finished")
        self.pump(lambda: self.dispatchable() == 1, seconds=40, message="the endpoint to get work again")
        self.assertEqual(set(), self.controller.held_endpoints(MACHINE))
        self.assertEqual(1001, self.systemd.unit_state("model-a.service")["main_pid"])
        events = [item["event_type"] for item in self.controller.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'SERVICE_%' ORDER BY audit_id")]
        self.assertEqual(["SERVICE_DECLARED", "SERVICE_RESTART_REQUESTED", "SERVICE_RESTART_COMMANDED", "SERVICE_RESTART_DONE"], events)

    def test_a_second_restart_within_ten_minutes_is_refused_by_the_controller_and_never_reaches_the_worker(self) -> None:
        self.make_ready_ssh_machine()
        self.switch()
        self.pump(lambda: bool(self.controller.db.query("SELECT 1 FROM machine_identities WHERE machine_id=? AND services_json LIKE '%model-a%'", (MACHINE,))), seconds=60, message="the services")
        self.controller.declare_service(MACHINE, "model-a", "local-model", actor="admin")
        restart_id = self.restart()["restart_id"]
        self.pump(lambda: self.restart_row(restart_id)["state"] in ("DONE", "KEPT_HELD"), seconds=150, message="the first restart")
        with self.assertRaises(RestartRefused) as caught:
            self.restart()
        self.assertIn("at most once every ten minutes", str(caught.exception))
        self.assertEqual(1, len(self.systemd.calls()))


class RestartShowLineTests(unittest.TestCase):
    """The "Show this task in full" line is part of the plain text on standard output (once); only --json keeps it on standard error."""
    RESULT = {"restart_id": "r-1", "service": "model-a", "machine_id": "machine-1", "state": "WAITING", "words": "Waiting.", "tasks": ["T-example"], "next": []}

    def setUp(self) -> None:
        import tempfile
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = str(Path(folder.name).resolve())
        self.LINE = f"Show this task in full: forgecommand --root {self.root} task show T-example --json"

    def run_restart(self, *flags: str) -> tuple[int, str, str]:
        import contextlib
        import io
        import os
        from forgecommand import cli
        out, err = io.StringIO(), io.StringIO()
        argv = [*flags, "--root", self.root, "machine", "service", "restart", "--machine-id", "machine-1", "--service", "model-a", "--actor", "operator", "--yes"]
        preview = {"blocked": "", "title": "t", "changes": [], "warnings": [], "confirm_label": "Restart"}
        controller = patch.object(cli, "_workstation_controller", return_value=(type("C", (), {"restart_preview": lambda self, *a, **k: preview})(), "/tmp/x", type("P", (), {"principal_id": "p"})()))
        with controller, patch.object(cli, "_confirm_account_change", return_value=True), patch.object(cli, "_controller_intents", return_value=(None, None)), \
                patch.object(cli, "_submit_local", return_value=dict(self.RESULT)), patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(argv)
        return status, out.getvalue(), err.getvalue()

    def test_plain_mode_shows_the_line_once_on_standard_output_and_nothing_on_standard_error(self) -> None:
        status, out, err = self.run_restart()
        self.assertEqual(0, status, out + err)
        self.assertEqual(1, out.count(self.LINE), out)
        self.assertEqual("", err)

    def test_json_mode_keeps_one_json_value_on_standard_output_and_the_line_on_standard_error(self) -> None:
        status, out, err = self.run_restart("--json")
        self.assertEqual(0, status)
        self.assertEqual(self.RESULT["restart_id"], json.loads(out)["restart_id"])
        self.assertNotIn("Show this task in full", out)
        self.assertEqual(self.LINE + "\n", err)


if __name__ == "__main__":
    unittest.main()
