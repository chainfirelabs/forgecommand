"""Stage 18c repair (B-R1, B-R2, S-R1, S-R2, S-R3 and the nits that go with them): a held model endpoint is never released by a restart that ran nothing, a restart that ran is never reported as
refused after the worker's process restarts, a command is delivered only while its restart is waiting for the machine, the rate limit counts a command that was only sent, and the worker
reads its own file again before it reports or acts."""
from __future__ import annotations

import json
import os
import sqlite3
import time
import unittest
from unittest.mock import patch

from forgecommand import service_restart
from forgecommand.service_restart import RestartRefused
from forgecommand.worker.services import ServiceRunner, load_services
from tests.ssh_e2e import MACHINE, setUpModule  # noqa: F401
from tests.ssh_world import FakeSystemd
from tests.test_service_restart import RestartWorld
from tests.test_worker_services import ENTRY, Base

BOTH = [{"name": name, "unit": name + ".service", "scope": "system", "endpoint": "local-model", "active": "active", "main_pid": 1000, "since": "x"} for name in ("model-a", "model-b")]


class HeldEndpointTests(RestartWorld):
    def kept_held(self) -> str:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.reconcile()
        self.worker_answers(self.command_for(restart_id)["command_id"], "failed", "systemctl said no")
        self.reconcile()
        self.assertEqual("KEPT_HELD", self.restart_row()["state"])
        self.assertEqual(0, self.dispatchable())
        return restart_id

    def again(self) -> str:
        with patch.object(service_restart, "MIN_SECONDS_BETWEEN_RESTARTS", 0):
            return self.restart()["restart_id"]

    def test_a_later_restart_the_machine_refused_does_not_release_a_kept_hold(self) -> None:
        self.kept_held()
        second = self.again()
        self.reconcile()
        self.worker_answers(self.command_for(second)["command_id"], "refused", "another restart is in progress on this machine")
        self.reconcile()
        self.assertEqual("CANCELED", self.restart_row(second)["state"])
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))
        self.assertEqual(0, self.dispatchable(), "the first restart did not work, and a later one that ran nothing proves nothing")

    def test_a_later_restart_canceled_at_the_workstation_does_not_release_a_kept_hold(self) -> None:
        self.kept_held()
        self.fabricated_job("step-running", "MACHINE_TEST", "ACCEPTED")          # (so the new restart stays waiting)
        second = self.again()
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))
        self.controller.cancel_restart(second, actor="operator")
        self.assertEqual("CANCELED", self.restart_row(second)["state"])
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))
        self.assertEqual(0, self.dispatchable())

    def test_a_later_restart_canceled_by_the_controller_does_not_release_a_kept_hold(self) -> None:
        self.kept_held()
        self.fabricated_job("step-running", "MACHINE_TEST", "ACCEPTED")
        second = self.again()
        self.switch(False)
        self.reconcile()
        self.assertEqual("CANCELED", self.restart_row(second)["state"])
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))

    def test_only_a_restart_that_passes_its_test_releases_a_kept_hold(self) -> None:
        self.kept_held()
        second = self.again()
        self.through_the_command(restart_id=second)
        time.sleep(1.1)
        self.send_report()
        self.reconcile()
        self.assertEqual("TESTING", self.restart_row(second)["state"])
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))

    def test_two_services_on_one_endpoint_cannot_be_restarted_together_and_one_hold_covers_both(self) -> None:
        self.ready_machine()
        self.send_report(services=BOTH)
        self.controller.declare_service(MACHINE, "model-b", "local-model", actor="admin")
        first = self.restart()["restart_id"]
        with self.assertRaises(RestartRefused) as caught:
            self.controller.request_restart(MACHINE, "model-b", actor="operator", admin=False)
        self.assertIn("serves the same model endpoint", str(caught.exception))
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM service_restarts")))
        with self.assertRaises(sqlite3.IntegrityError):            # (and the database refuses it too, if two requests race)
            with self.controller.db.transaction() as connection:
                connection.execute("INSERT INTO service_restarts(restart_id,machine_id,service_name,endpoint_name,state,requested_by,requested_at,reason) VALUES('r-00000002',?,?,?,'WAITING','x','t','')",
                                   (MACHINE, "model-b", "local-model"))
        self.reconcile()
        self.worker_answers(self.command_for(first)["command_id"], "failed", "systemctl said no", services=BOTH)
        self.reconcile()
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))

    def test_a_service_withdrawn_while_its_endpoint_is_held_says_how_to_release_it(self) -> None:
        self.kept_held()
        withdrawn = self.controller.withdraw_service(MACHINE, "model-a", actor="admin")
        self.assertTrue(withdrawn["endpoint_held"])
        self.assertIn("declare the service again", " ".join(withdrawn["next"]))
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE), "withdrawing releases nothing")


class CommandDeliveryTests(RestartWorld):
    def commanded(self) -> str:
        self.ready_machine()
        restart_id = self.restart()["restart_id"]
        self.reconcile()
        self.assertEqual("COMMANDED", self.restart_row(restart_id)["state"])
        return restart_id

    def test_a_command_is_delivered_only_while_its_restart_waits_for_the_machine(self) -> None:
        restart_id = self.commanded()
        commands = self.service.commands
        self.assertEqual([self.command_for(restart_id)["command_id"]], [item["command_id"] for item in commands.pending_for(MACHINE)])
        self.controller._finish_restart(self.restart_row(restart_id), "KEPT_HELD", "the machine did not answer in time")
        self.assertEqual([], commands.pending_for(MACHINE), "a restart that ended is never sent")
        self.assertIsNone(self.command_for(restart_id)["result_at"])

    def test_nothing_is_delivered_with_the_switch_off_or_for_a_machine_that_is_not_approved(self) -> None:
        self.commanded()
        commands = self.service.commands
        self.switch(False)
        self.assertEqual([], commands.pending_for(MACHINE))
        self.assertIsNone(self.controller.db.query("SELECT delivered_at FROM machine_commands")[0]["delivered_at"], "nothing was marked delivered")
        self.switch(True)
        self.assertEqual(1, len(commands.pending_for(MACHINE)))
        self.controller.revoke_machine(MACHINE, actor="admin", reason="retired")
        self.assertEqual([], commands.pending_for(MACHINE), "a machine that is not approved is sent nothing")

    def test_the_rate_limit_counts_a_command_that_was_only_sent(self) -> None:
        restart_id = self.commanded()
        self.service.commands.pending_for(MACHINE)
        self.controller._finish_restart(self.restart_row(restart_id), "KEPT_HELD", "the machine did not answer in time and may have run it")
        with self.assertRaises(RestartRefused) as caught:
            self.restart()
        self.assertIn("at most once every ten minutes", str(caught.exception))

    def test_an_endpoint_the_machine_does_not_report_cannot_be_restarted_because_the_model_could_not_be_checked(self) -> None:
        self.ready_machine()
        self.send_report(endpoints=[])
        with self.assertRaises(RestartRefused) as caught:
            self.restart()
        self.assertIn("does not report the model endpoint", str(caught.exception))
        self.assertEqual([], self.controller.db.query("SELECT * FROM service_restarts"))


class WorkerRestartTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.systemd = FakeSystemd(self.root / "systemd", {"model-a.service": 1000, "model-c.service": 2000})
        self.path = self.listing(ENTRY)
        self.now = [1_000_000.0]

    def runner(self) -> ServiceRunner:
        loader = lambda: load_services(self.path, **self.trusted)  # noqa: E731
        return ServiceRunner(loader(), self.root / "state.json", systemctl=str(self.systemd.systemctl), reader=lambda entry: json.loads(self.systemd.state.read_text())[entry.unit],
                             probe=lambda endpoint: True, clock=lambda: self.now[0], sleep=lambda seconds: self.now.__setitem__(0, self.now[0] + seconds), settle_seconds=5.0, loader=loader)

    def command(self, number: int = 1, **extra) -> dict:
        return {"command_id": number, "command": "restart-service", "service": "model-a", **extra}

    def test_a_restart_that_ran_is_never_reported_as_refused_after_the_workers_process_restarts(self) -> None:
        first = self.runner()
        self.assertEqual("restarted", first.restart(self.command(7), busy_endpoints=set())["outcome"])
        self.now[0] += 30
        second_process = self.runner()                       # the result was only in memory, and the controller sends the same command again
        result = second_process.restart(self.command(7), busy_endpoints=set())
        self.assertEqual("failed", result["outcome"], result)
        self.assertIn("earlier worker process", result["detail"])
        self.assertEqual(1, len(self.systemd.calls()), "and it is not run a second time")

    def test_a_rate_limit_is_reported_as_failed_never_as_refused(self) -> None:
        runner = self.runner()
        self.assertEqual("restarted", runner.restart(self.command(1), busy_endpoints=set())["outcome"])
        self.now[0] += 100
        again = runner.restart(self.command(2), busy_endpoints=set())
        self.assertEqual("failed", again["outcome"])
        self.assertIn("at most once every ten minutes", again["detail"])
        self.assertEqual(1, len(self.systemd.calls()))

    def test_the_file_is_read_again_for_the_report_and_before_a_restart(self) -> None:
        runner = self.runner()
        self.assertEqual(["model-a"], [item["name"] for item in runner.states()])
        write = lambda *entries: self.listing(*entries)  # noqa: E731
        write({**ENTRY, "unit": "model-z.service"})          # the unit behind the name changed after the controller was told
        result = runner.restart(self.command(1), busy_endpoints=set())
        self.assertEqual("refused", result["outcome"])
        self.assertIn("changed the unit", result["detail"])
        self.assertEqual([], self.systemd.calls())
        write()                                              # put back
        runner.states()
        write({**ENTRY, "name": "model-d", "unit": "model-d.service"})   # the service is gone from the list
        gone = runner.restart(self.command(2), busy_endpoints=set())
        self.assertEqual("refused", gone["outcome"])
        self.assertEqual([], self.systemd.calls())
        self.assertEqual(["model-d"], [item["name"] for item in runner.states()], "the report follows the file")

    def test_an_unsafe_file_makes_nothing_restartable_and_nothing_reported(self) -> None:
        runner = self.runner()
        import os
        os.chmod(self.path, 0o666)
        with self.assertLogs("forgecommand.worker", level="ERROR"):
            self.assertEqual([], runner.states())
            self.assertEqual("refused", runner.restart(self.command(1), busy_endpoints=set())["outcome"])
        self.assertEqual([], self.systemd.calls())

    def test_the_file_that_is_read_is_the_file_that_was_checked(self) -> None:
        from forgecommand.worker import services
        target = self.listing(ENTRY)
        real = target.with_name("real.json")
        target.rename(real)
        target.symlink_to(real)
        with patch.object(services, "file_problem", return_value=None):          # (the name was swapped after the check by name)
            with self.assertRaises(services.ServicesError):
                load_services(target, **self.trusted)
        target.unlink()
        real.rename(target)
        os.chmod(target, 0o666)
        with patch.object(services, "file_problem", return_value=None):
            with self.assertRaises(services.ServicesError) as caught:
                load_services(target, **self.trusted)
        self.assertIn("changed while it was being read", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
