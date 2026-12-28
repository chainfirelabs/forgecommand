"""Stage 18c: who may ask for a model service restart - the intent behind the Admin page's Restart (an administrator or an operator holding the scope, previewed, confirmed and bound to what they
saw), "restart now" for administrators only, and that declaring is not something any device can do over the network."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forgecommand.intents import SCOPES, TOKEN_PRESETS
from forgecommand.key_service import KeyService
from forgecommand.settings_store import REMOTE_RESTARTS, SettingsStore
from forgecommand.worker_service import WorkerService
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.ssh_world import NEEDS_SSH, generate_key, private_key_body

MACHINE = "example-machine"
REPORT = {"facts": {"os": "linux", "arch": "x86_64", "cpu_cores": 8, "memory_mib": 32768, "gpu_count": 0, "worker_version": "0.1.0", "hostname_label": "example-host"},
          "self_test": {name: {"ok": True, "detail": "ok"} for name in ("sandbox", "network", "read_only_root", "git", "model_runtime")},
          "endpoints": [{"name": "local-model", "model_identity": "example-provider/example-model", "served_model_id": "example-model", "healthy": True, "context_capacity": 65536}],
          "services": [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model", "active": "active", "main_pid": 1000, "since": None}]}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


@unittest.skipUnless(NEEDS_SSH, "OpenSSH (ssh-keygen) is needed")
class RestartIntentWorld(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.start_session("alex-phone")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        folder = Path(self.temp.name)
        host_line = generate_key(folder / "host", "")
        generate_key(folder / "user", "")
        keys = KeyService(self.db, state_dir=self.state_dir).store
        keys.add("ssh-key-one", source="encrypted", hosts=["127.0.0.1"], value=private_key_body(folder / "user"), actor="admin", entered_via="command-line", presence="workstation", purpose="ssh")
        self.controller.ssh_add(MACHINE, host="127.0.0.1", port=22, user="forgecommand-worker", key_name="ssh-key-one", host_key=host_line, host_key_fingerprint=None, actor="admin", reason="test")
        self.worker_service = WorkerService(self.db, self.controller.enrollment, self.controller.settings.runtime_dir)
        self.worker_service.report(self.controller.enrollment.session_machine(MACHINE), REPORT)
        stored = self.controller.ssh_machines.current(MACHINE)
        self.controller.ssh_machines.record_check(MACHINE, stored, "CHECK", "PASSED", {}, actor="admin")
        approval = {"trust_zone": "restricted", "repositories": ["example/forgecommand"], "concurrency": 1, "network_zone": "private-lan", "approved_by": "operator", "approved_at": "t",
                    "kind": "SSH", "config_version": 1, "config_digest": stored.digest}
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PENDING' WHERE machine_id=?", (json.dumps(approval), MACHINE))
        self.controller.complete_machine_approval(MACHINE, {"passed": True, "job_id": None, "checks": []})
        self.assertEqual("APPROVED", self.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (MACHINE,))[0]["state"])

    def switch(self, on: bool = True) -> None:
        store = SettingsStore(self.db)
        store.change({REMOTE_RESTARTS: "on" if on else "off"}, based_on=store.current().version, actor="admin", reason="a test", may_remove_lock=False)

    def declare(self) -> None:
        self.switch()
        self.controller.declare_service(MACHINE, "model-a", "local-model", actor="admin", reason="a model server of its own")

    def decide(self, device: str, params: dict) -> tuple[int, dict]:
        status, shown = self.preview(device, "machine.service.restart", MACHINE, params)
        if status != 200:
            return status, shown
        envelope = self.service.new_envelope("machine.service.restart", MACHINE, params, idempotency_key="ui-" + __import__("os").urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body


class AuthorityTests(RestartIntentWorld):
    def test_the_scope_is_known_and_part_of_the_actions_preset_not_the_read_one(self) -> None:
        self.assertIn("machine:restart-service", SCOPES)
        self.assertIn("machine:restart-service", TOKEN_PRESETS["dashboard-actions"])
        self.assertNotIn("machine:restart-service", TOKEN_PRESETS["dashboard-read"])

    def test_an_operator_asks_for_a_restart_sees_the_preview_and_the_request_is_recorded_under_their_name(self) -> None:
        self.declare()
        params = {"service": "model-a", "reason": "the model server hung"}
        status, shown = self.preview("team-phone", "machine.service.restart", MACHINE, params)
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        text = " ".join(shown["preview"]["changes"])
        self.assertIn("no new work goes to the model endpoint local-model", text)
        self.assertIn("systemctl restart model-a.service", text)
        self.assertEqual([], self.db.query("SELECT * FROM service_restarts"), "the preview recorded nothing")
        status, body = self.decide("team-phone", params)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        row = dict(self.db.query("SELECT * FROM service_restarts")[0])
        self.assertEqual(("WAITING", 0, "model-a"), (row["state"], row["now_requested"], row["service_name"]))
        self.assertTrue(row["requested_by"].startswith("team-phone"), row["requested_by"])
        self.assertEqual({"local-model"}, self.controller.held_endpoints(MACHINE))
        audit = self.db.query("SELECT actor,details_json FROM audit_events WHERE event_type='SERVICE_RESTART_REQUESTED'")
        self.assertEqual(1, len(audit))
        self.assertTrue(audit[0]["actor"].startswith("team-phone"))

    def test_with_the_switch_off_the_preview_says_so_and_nothing_is_recorded(self) -> None:
        status, shown = self.preview("team-phone", "machine.service.restart", MACHINE, {"service": "model-a"})
        self.assertEqual(200, status)
        self.assertIn("forgecommand settings set remote.service_restarts on", shown["preview"]["blocked"])
        status, body = self.decide("team-phone", {"service": "model-a"})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        self.assertEqual([], self.db.query("SELECT * FROM service_restarts"))

    def test_a_service_nobody_declared_is_blocked_in_the_preview_even_with_the_switch_on(self) -> None:
        self.switch()
        status, shown = self.preview("team-phone", "machine.service.restart", MACHINE, {"service": "model-a"})
        self.assertIn("not declared", shown["preview"]["blocked"])

    def test_restart_now_is_an_administrators_choice_and_an_operator_is_told_so(self) -> None:
        self.declare()
        status, shown = self.preview("team-phone", "machine.service.restart", MACHINE, {"service": "model-a", "now": True})
        self.assertEqual(200, status)
        self.assertIn("Only an administrator can choose", shown["preview"]["blocked"])
        status, body = self.decide("team-phone", {"service": "model-a", "now": True})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        self.assertEqual([], self.db.query("SELECT * FROM service_restarts"))
        status, shown = self.preview("alex-phone", "machine.service.restart", MACHINE, {"service": "model-a", "now": True})
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertEqual("Restart now", shown["preview"]["confirm_label"])
        status, body = self.decide("alex-phone", {"service": "model-a", "now": True})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(1, self.db.query("SELECT now_requested FROM service_restarts")[0][0])

    def test_a_device_that_belongs_to_nobody_a_reader_and_a_token_without_the_scope_cannot_ask(self) -> None:
        self.declare()
        for device in ("stray-phone", "alex-reader"):
            status, body = self.decide(device, {"service": "model-a"})
            self.assertEqual(403, status, (device, body))
        limited, _ = self.token_principal("limited-phone", "human", "read", "machine:approve")
        self.people["limited-phone"] = limited
        status, body = self.decide("limited-phone", {"service": "model-a"})
        self.assertEqual(403, status, body)
        self.assertIn("cannot ask for a model service to be restarted", json.dumps(body))
        self.assertEqual([], self.db.query("SELECT * FROM service_restarts"))

    def test_a_decision_prepared_before_the_state_changed_is_refused_as_stale(self) -> None:
        self.declare()
        params = {"service": "model-a"}
        status, shown = self.preview("team-phone", "machine.service.restart", MACHINE, params)
        self.assertEqual(200, status)
        self.must("team-phone", "machine.service.restart", MACHINE, params)                     # another person asked first
        stale = self.service.new_envelope("machine.service.restart", MACHINE, params, idempotency_key="ui-stale", precondition_digest=shown["precondition_digest"])
        self.assertEqual(412, self.post(stale, self.people["team-phone"])[0])
        self.assertEqual(1, len(self.db.query("SELECT * FROM service_restarts")))

    def test_the_parameters_are_checked(self) -> None:
        self.declare()
        for params in ({}, {"service": "Model A"}, {"service": "model-a", "now": "yes"}, {"service": "model-a", "extra": 1}, {"service": 5}):
            self.assertEqual(400, self.preview("team-phone", "machine.service.restart", MACHINE, params)[0], params)
        self.assertEqual(400, self.preview("team-phone", "machine.service.restart", "Not A Machine", {"service": "model-a"})[0])

    def test_no_intent_declares_a_service_so_no_device_can_over_the_network(self) -> None:
        self.assertEqual([], [name for name in self.service.specs if ("declare" in name or "service" in name) and name not in ("machine.service.restart", "runtime.declare_ended")])   # (declare_ended: P9-01's admin "declare a run ended", not a service)
        self.assertEqual([], [name for name in self.service.admin.intents if "service" in name], "declaring is done at the workstation (forgecommand machine service declare)")

    def test_the_admin_page_data_lists_the_ssh_machine_and_the_declared_service(self) -> None:
        self.declare()
        status, overview = self.overview("alex-phone")
        self.assertEqual(200, status)
        machines = overview["machines"]
        self.assertEqual([MACHINE], [item["machine_id"] for item in machines["ssh_machines"]])
        shown = machines["ssh_machines"][0]
        self.assertEqual(("ssh-ed25519", True), (shown["host_key_type"], shown["host_key_fingerprint"].startswith("SHA256:")))
        service = machines["services"]["services"][0]
        self.assertEqual((MACHINE, "model-a", "local-model", True, True), (service["machine_id"], service["service"], service["endpoint"], service["machine_lists_it"], service["can_restart"]))
        self.assertNotIn("PRIVATE KEY", json.dumps(overview))


if __name__ == "__main__":
    unittest.main()
