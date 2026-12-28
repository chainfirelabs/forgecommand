"""Stage 18a: the intents behind the Machines section: enrollment codes (shown once), approving and refusing a quarantined machine (an administrator or an operator), revoking it, and
declaring a lost machine's work abandoned.  Real OpenSSL, a real controller, the same HTTP door the Admin page uses."""
from __future__ import annotations

import json
import shutil
import unittest
from unittest.mock import patch

from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.worker_world import good_report
from forgecommand.machine_ca import fingerprint_of
from forgecommand.worker.identity import WorkerIdentity


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class MachineWorld(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        # The test job itself (its model, sandbox and judging) is tested with a real worker elsewhere; here approval only has to record the decision and offer it.
        offered = patch("forgecommand.machine_test.MachineTest.begin", lambda self, machine_id: "mt-offered-by-the-test")
        offered.start()
        self.addCleanup(offered.stop)
        self.start_session("alex-phone")
        self.start_session("team-phone")   # (an operator cannot start one; the answer is checked where it matters)

    def enrolled(self, machine_id: str = "example-machine") -> WorkerIdentity:
        issued = self.controller.create_enrollment_code(machine_id, actor="test-admin")
        identity = WorkerIdentity(self.state_dir.parent / f"identity-{machine_id}")
        answer = self.controller.enrollment.enroll(issued["code"], identity.make_request(), good_report())
        identity.store_authority(answer["authority_pem"], issued["authority_fingerprint"])
        identity.store_certificate(answer["certificate_pem"])
        return identity

    def decide(self, device: str, intent: str, machine: str, params: dict) -> tuple[int, dict]:
        status, shown = self.preview(device, intent, machine, params)
        if status != 200:
            return status, shown
        envelope = self.service.new_envelope(intent, machine, params, idempotency_key="ui-" + __import__("os").urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body


class CodeTests(MachineWorld):
    def test_an_administrator_makes_a_code_that_is_shown_once_and_never_recorded(self) -> None:
        status, shown = self.preview("alex-phone", "admin.machines.create_code", "example-machine", {"ttl_seconds": 3600})
        self.assertEqual(200, status)
        self.assertIn("one-time code", shown["preview"]["changes"][0])
        self.assertIn("forgecommand-worker enroll", " ".join(shown["preview"]["changes"]))
        envelope = self.service.new_envelope("admin.machines.create_code", "example-machine", {"ttl_seconds": 3600}, idempotency_key="make-code-1", precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        code = body["once"]["code"]
        self.assertTrue(code.startswith("fcw1."))
        self.assertIn(code, body["once"]["command"])
        self.assertTrue(body["result"]["secret_shown_once"])
        self.assertNotIn("fcw1", json.dumps(body["result"]))
        secret = code.split(".")[2]
        self.assertNotIn(secret, self.everything_recorded(), "the secret is in no audit row, intent record or result")
        # sending the very same request again replays the record, which no longer holds the code
        status, _headers, replay = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(200, status)
        self.assertTrue(replay["idempotent_replay"])
        self.assertNotIn("once", replay)
        self.assertIn("cannot be shown again", replay["secret_note"])
        view = self.overview("alex-phone")[1]["machines"]
        self.assertEqual(["ACTIVE"], [item["state"] for item in view["codes"]])
        self.assertNotIn(secret, json.dumps(view))

    def test_an_operator_cannot_make_or_revoke_a_code(self) -> None:
        status, body = self.preview("team-phone", "admin.machines.create_code", "example-machine", {})
        self.assertEqual(403, status, body)
        self.assertEqual([], self.db.query("SELECT * FROM enrollment_codes"))

    def test_a_code_can_be_revoked_and_a_bad_id_is_refused(self) -> None:
        self.must("alex-phone", "admin.machines.create_code", "example-machine", {})
        token = self.db.query("SELECT token_id FROM enrollment_codes")[0]["token_id"]
        status, shown = self.preview("alex-phone", "admin.machines.revoke_code", token)
        self.assertEqual(200, status)
        self.must("alex-phone", "admin.machines.revoke_code", token)
        self.assertEqual("REVOKED", self.db.query("SELECT state FROM enrollment_codes")[0]["state"])
        status, shown = self.preview("alex-phone", "admin.machines.revoke_code", token)
        self.assertIn("already revoked", shown["preview"]["blocked"])
        self.assertEqual(400, self.preview("alex-phone", "admin.machines.create_code", "Not A Valid ID")[0])
        self.assertEqual(400, self.preview("alex-phone", "admin.machines.create_code", "example-machine", {"ttl_seconds": 5})[0])

    def test_a_second_code_for_a_machine_that_already_has_one_is_blocked_in_the_preview(self) -> None:
        self.must("alex-phone", "admin.machines.create_code", "example-machine", {})
        status, shown = self.preview("alex-phone", "admin.machines.create_code", "example-machine", {})
        self.assertEqual(200, status)
        self.assertIn("already an unused code", shown["preview"]["blocked"])


class DecisionTests(MachineWorld):
    def setUp(self) -> None:
        super().setUp()
        self.accounts.grant("example/forgecommand", "team-reviewer", "approve", actor="test")      # (B-X2) approving a machine for a repository needs the approve level on it

    def test_an_operator_without_the_approve_level_on_the_repository_cannot_approve_a_machine_for_it(self) -> None:
        self.enrolled()
        self.accounts.revoke("example/forgecommand", "team-reviewer", actor="test")
        params = {"trust_zone": "restricted", "repositories": ["example/forgecommand"], "concurrency": 1}
        status, body = self.preview("team-phone", "machine.approve", "example-machine", params)
        self.assertEqual(403, status, body)
        self.assertIn("needs the approve level on the project", body["message"])
        status, body = self.decide("team-phone", "machine.approve", "example-machine", params)
        self.assertEqual(403, status, body)
        self.assertIsNone(self.db.query("SELECT approval_json FROM machine_identities")[0][0], "nothing was approved")
        status, body = self.decide("alex-phone", "machine.approve", "example-machine", params)      # an administrator still may
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_an_operator_approves_a_restricted_machine_and_the_decision_is_bound_to_what_they_saw(self) -> None:
        self.enrolled()
        params = {"trust_zone": "restricted", "repositories": ["example/forgecommand"], "concurrency": 2}
        status, shown = self.preview("team-phone", "machine.approve", "example-machine", params)
        self.assertEqual(200, status, shown)
        self.assertIn("waiting for approval → approved after its test job passes", shown["preview"]["changes"][0])
        self.assertIsNone(shown["preview"]["blocked"])
        status, body = self.decide("team-phone", "machine.approve", "example-machine", params)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        row = self.db.query("SELECT * FROM machine_identities")[0]
        approval = json.loads(row["approval_json"])
        self.assertEqual(("restricted", 2, "PENDING"), (approval["trust_zone"], approval["concurrency"], row["qualification"]))
        self.assertTrue(approval["approved_by"].startswith("team-phone"))
        # a decision prepared before the approval is refused as stale
        stale = self.service.new_envelope("machine.refuse", "example-machine", {"reason": "no"}, idempotency_key="ui-stale", precondition_digest="0" * 64)
        self.assertEqual(412, self.post(stale, self.people["team-phone"])[0])

    def test_managed_needs_an_administrator(self) -> None:
        self.enrolled()
        params = {"trust_zone": "managed", "repositories": ["example/forgecommand"], "concurrency": 1}
        status, shown = self.preview("team-phone", "machine.approve", "example-machine", params)
        self.assertEqual(200, status)
        self.assertIn("Only an administrator can mark a machine as managed", shown["preview"]["blocked"])
        status, body = self.decide("team-phone", "machine.approve", "example-machine", params)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        self.assertIsNone(self.db.query("SELECT approval_json FROM machine_identities")[0][0])
        status, body = self.decide("alex-phone", "machine.approve", "example-machine", params)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("managed", json.loads(self.db.query("SELECT approval_json FROM machine_identities")[0][0])["trust_zone"])

    def test_a_device_that_belongs_to_nobody_and_a_reader_cannot_decide(self) -> None:
        self.enrolled()
        params = {"trust_zone": "restricted", "repositories": ["example/forgecommand"], "concurrency": 1}
        for device in ("stray-phone", "alex-reader"):
            status, body = self.decide(device, "machine.approve", "example-machine", params)
            self.assertEqual(403, status, (device, body))
        self.assertIsNone(self.db.query("SELECT approval_json FROM machine_identities")[0][0])

    def test_an_operator_refuses_a_machine_and_the_machine_is_locked_out(self) -> None:
        identity = self.enrolled()
        status, body = self.decide("team-phone", "machine.refuse", "example-machine", {"reason": "not ours"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("REFUSED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        from forgecommand.enrollment import MachineRefused
        with self.assertRaises(MachineRefused):
            self.controller.enrollment.authenticate(fingerprint_of(identity.certificate_path.read_text()))
        status, shown = self.preview("team-phone", "machine.refuse", "example-machine", {"reason": "again"})
        self.assertIn("is refused", shown["preview"]["blocked"])

    def test_the_approval_checks_what_it_is_given(self) -> None:
        self.enrolled()
        for params in ({"trust_zone": "friendly", "repositories": ["example/forgecommand"], "concurrency": 1},
                       {"trust_zone": "restricted", "repositories": [], "concurrency": 1},
                       {"trust_zone": "restricted", "repositories": ["example/forgecommand"], "concurrency": 0}):
            self.assertEqual(400, self.preview("team-phone", "machine.approve", "example-machine", params)[0], params)
        status, body = self.decide("alex-phone", "machine.approve", "example-machine", {"trust_zone": "restricted", "repositories": ["no/such-repo"], "concurrency": 1})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        self.assertIn("does not know the repository", json.dumps(body))


class RevokeTests(MachineWorld):
    def test_revoking_is_for_administrators_and_ends_the_machines_access(self) -> None:
        identity = self.enrolled()
        self.assertEqual(403, self.preview("team-phone", "admin.machines.revoke", "example-machine", {})[0])
        status, shown = self.preview("alex-phone", "admin.machines.revoke", "example-machine", {})
        self.assertEqual(200, status)
        self.assertIn("quarantined → revoked", " ".join(shown["preview"]["changes"]).replace("quarantined", "quarantined"))
        body = self.must("alex-phone", "admin.machines.revoke", "example-machine", {"reason": "retired"})
        self.assertEqual("REVOKED", body["result"]["state"])
        self.assertEqual("REVOKED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        from forgecommand.enrollment import MachineRefused
        with self.assertRaises(MachineRefused) as caught:
            self.controller.enrollment.authenticate(fingerprint_of(identity.certificate_path.read_text()))
        self.assertEqual("revoked", caught.exception.reason)
        status, shown = self.preview("alex-phone", "admin.machines.revoke", "example-machine", {})
        self.assertIn("already revoked", shown["preview"]["blocked"])

    def test_abandon_needs_something_held_and_is_an_admin_change(self) -> None:
        self.enrolled()
        self.assertEqual(403, self.preview("team-phone", "admin.machines.abandon", "example-machine", {})[0])
        status, shown = self.preview("alex-phone", "admin.machines.abandon", "example-machine", {})
        self.assertEqual(200, status)
        self.assertIn("Nothing is held", shown["preview"]["blocked"])


class OverviewTests(MachineWorld):
    def test_the_overview_carries_what_the_page_needs_and_no_secret(self) -> None:
        self.enrolled()
        view = self.overview("alex-phone")[1]["machines"]
        self.assertTrue(view["readable"])
        machine = view["machines"][0]
        self.assertEqual(("example-machine", "QUARANTINED", "waiting for approval"), (machine["machine_id"], machine["state"], machine["status"]))
        self.assertEqual("connected", machine["health"])
        self.assertTrue(machine["self_test"]["sandbox"]["ok"])
        self.assertEqual("example-model", machine["endpoints"][0]["served_model_id"])
        self.assertIn("example/forgecommand", view["repositories"])
        self.assertIn("forgecommand-worker enroll", view["worker_command"])
        self.assertTrue(view["worker_command"].endswith("--code -"), view["worker_command"])
        text = json.dumps(view)
        for forbidden in ("PRIVATE KEY", "BEGIN CERTIFICATE", "secret_sha256"):
            self.assertNotIn(forbidden, text)

    def test_the_session_scope_and_the_preset_carry_the_new_permission(self) -> None:
        from forgecommand.intents import SCOPES, TOKEN_PRESETS
        self.assertIn("machine:approve", SCOPES)
        self.assertIn("machine:approve", TOKEN_PRESETS["dashboard-actions"])
        self.assertNotIn("machine:approve", TOKEN_PRESETS["dashboard-read"])


class ListenerCommandTests(MachineWorld):
    """P10-03: the enrollment command is filled from this controller's running worker listener, never a placeholder the person must look up."""

    def test_the_command_names_each_address_of_the_running_listener(self) -> None:
        self.controller.worker_listener_addresses = ("192.0.2.10:9443", "worker.example.test:9443")
        status, shown = self.preview("alex-phone", "admin.machines.create_code", "example-machine", {"ttl_seconds": 3600})
        self.assertEqual(200, status)
        text = " ".join(shown["preview"]["changes"])
        self.assertIn("--controller 192.0.2.10:9443 --code -", text)
        self.assertNotIn("PORT", text)
        envelope = self.service.new_envelope("admin.machines.create_code", "example-machine", {"ttl_seconds": 3600}, idempotency_key="listener-code-1", precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]))
        once = body["once"]
        self.assertEqual(["192.0.2.10:9443", "worker.example.test:9443"], [entry["address"] for entry in once["commands"]])
        for entry in once["commands"]:
            self.assertEqual(f"printf '%s' '{once['code']}' | forgecommand-worker enroll --controller {entry['address']} --code -", entry["command"])
        self.assertEqual(once["commands"][0]["command"], once["command"])
        view = self.overview("alex-phone")[1]["machines"]
        self.assertEqual("running", view["worker_listener"]["state"])
        self.assertIn("--controller 192.0.2.10:9443", view["worker_command"])

    def test_with_no_listener_no_code_is_made_and_the_page_says_how_to_turn_it_on(self) -> None:
        self.controller.worker_listener_addresses = ()
        status, shown = self.preview("alex-phone", "admin.machines.create_code", "example-machine", {"ttl_seconds": 3600})
        self.assertEqual(200, status)
        self.assertIn("not listening for machines", shown["preview"]["blocked"])
        self.assertIn("forgecommand setup worker-listener", shown["preview"]["blocked"])
        view = self.overview("alex-phone")[1]["machines"]
        self.assertEqual(("off", ""), (view["worker_listener"]["state"], view["worker_command"]))
        self.assertEqual([], self.db.query("SELECT token_id FROM enrollment_codes"))

    def test_the_listener_lists_its_certificate_names_and_a_published_address_first(self) -> None:
        from types import SimpleNamespace
        from forgecommand.worker_listener import WorkerListener
        listener = SimpleNamespace(port=9443, names=["worker.example.test", "192.0.2.10", "2001:db8::10"])
        self.assertEqual(("worker.example.test:9443", "192.0.2.10:9443", "[2001:db8::10]:9443"), WorkerListener.reachable_addresses(listener, {}))
        # a container or pod install publishes the listener elsewhere (Compose's published port, a Kubernetes node port): that address comes first and sets the port
        published = WorkerListener.reachable_addresses(listener, {"FORGECOMMAND_WORKER_ADDRESS": "192.0.2.10:30943"})
        self.assertEqual(("192.0.2.10:30943", "worker.example.test:30943", "[2001:db8::10]:30943"), published)
        self.assertEqual(("worker.example.test:9443", "192.0.2.10:9443", "[2001:db8::10]:9443"), WorkerListener.reachable_addresses(listener, {"FORGECOMMAND_WORKER_ADDRESS": "nonsense"}))


class HealthRuleTests(unittest.TestCase):
    """P10-04: Admin's connected/disconnected is the Agent Map's rule (the same bound and the same tolerant time reading)."""

    def test_admin_and_the_map_agree_at_every_age(self) -> None:
        from datetime import UTC, datetime, timedelta
        from forgecommand.admin_machines import _health  # noqa: PLC2701 - the health words are a private rule tested directly (P10-03)
        from forgecommand.agent_map import DISCONNECTED_AFTER_SECONDS, machine_disconnected
        now = datetime(2026, 1, 5, 12, 0, tzinfo=UTC)
        for age in (0, 30, DISCONNECTED_AFTER_SECONDS, DISCONNECTED_AFTER_SECONDS + 1, 90, 119, 121, 599, 601, 7200):
            stamp = (now - timedelta(seconds=age)).isoformat()
            label, words = _health("APPROVED", stamp, now)
            self.assertEqual(machine_disconnected(stamp, "APPROVED", now), label == "disconnected", (age, label))
            self.assertIn(label, ("connected", "disconnected"))
            if label == "disconnected":
                self.assertIn("has not heard from this machine for", words)

    def test_an_unreadable_zoneless_or_future_time_never_breaks_the_overview(self) -> None:
        from datetime import UTC, datetime
        from forgecommand.admin_machines import _health  # noqa: PLC2701 - the health words are a private rule tested directly (P10-03)
        now = datetime(2026, 1, 5, 12, 0, tzinfo=UTC)
        self.assertEqual("connected", _health("APPROVED", "2026-01-05T11:59:30", now)[0])      # (no zone: read as UTC, as the map reads it, never a TypeError)
        self.assertEqual("unknown", _health("APPROVED", "not a time", now)[0])
        self.assertEqual("unknown", _health("APPROVED", "2026-01-05T13:00:00+00:00", now)[0])
        self.assertEqual("never", _health("APPROVED", None, now)[0])
        self.assertEqual("revoked", _health("REVOKED", "2026-01-05T11:59:30+00:00", now)[0])


if __name__ == "__main__":
    unittest.main()
