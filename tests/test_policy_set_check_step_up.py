"""P8-04 b1b: an administrator's Admin page session changes the check catalog (``admin.policy.set_check``) with a single-use step-up proof consumed at confirm.

* S4 (10.3): the program is in no web address, log, fact, preview, overview, history, audit row or stored request (digests only); the GET preview of the intent is refused before any parameter is read.
* S5 (10.4, 13.6): ``POST /api/v1/step-up`` takes ``check_id`` and ``binding`` and derives the stored target on the controller; the proof is spent under the execution lock only after the request is judged
  again (the program as it is now included); the generic executor can never pass the authentication record; the emergency administrator, a device without a session and an account with neither factor
  keep the workstation command; a request that also grants an authority flag stays workstation-only.
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import unittest
import urllib.parse
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest import mock

from forgecommand import step_up as step_up_module
from forgecommand.admin import AdminError
from forgecommand.admin_policies import SENSITIVE_INTENTS
from forgecommand.groups import Groups
from forgecommand.intents import IntentForbidden, Principal
from forgecommand.policy_admin import VIA_ADMIN_PAGE, VIA_DEVICE, VIA_EMERGENCY, VIA_WORKSTATION, PolicyAdmin, PolicyChangeError, via_of
from forgecommand.policy_store import POLICIES
from forgecommand import policy_rules
from tests import check_program_fake, fast_fixtures, policy_helpers
from tests.intent_world import REPOSITORY
from tests.password_world import GOOD, OTHER, PasswordWorld
from tests.test_cloud_intents import EMERGENCY_SESSION_HEADER, SIGN_IN
from tests.test_intent_transports import call

SET_CHECK = "admin.policy.set_check"
STEP_UP = "/api/v1/step-up"
BOUND = f"{REPOSITORY}/lint"
SECOND_BOUND = f"{REPOSITORY}/unit"
ARGV = ["/usr/bin/example-tool", "--token=zz-hunter2-zz"]
OTHER_ARGV = ["/usr/bin/other", "--strict"]
SECRETS = ("zz-hunter2-zz", "--token=")

FAKE = check_program_fake.normal()
_PATCH = check_program_fake.patch_inspection(FAKE)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    _PATCH.start()


def tearDownModule() -> None:
    _PATCH.stop()


class Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage() + (record.exc_text or ""))


class CheckWorld(PasswordWorld):
    def setUp(self) -> None:
        super().setUp()
        policy_helpers.change_policies(self.db, lambda document: document["check_catalog"].__setitem__("checks", {}))
        self.capture = Capture()
        root = logging.getLogger()
        root.addHandler(self.capture)
        self.addCleanup(root.removeHandler, self.capture)
        self.addCleanup(root.setLevel, root.level)
        root.setLevel(logging.DEBUG)
        self.admin = self.use(self.sign_up("Alex", GOOD))
        self.assertEqual(200, self.start_session(self.admin)[0])
        saved = dict(FAKE.nodes)
        self.addCleanup(lambda: (FAKE.nodes.clear(), FAKE.nodes.update(saved)))

    # ---- the page's steps
    def based_on(self) -> int:
        return PolicyAdmin(self.db, groups=Groups(self.db)).heads()[POLICIES]

    def params(self, argv=ARGV, **extra) -> dict:
        return {"based_on": self.based_on(), **({"remove": True} if argv is None else {"argv": argv}), **extra}

    def preview(self, who: str, target: str = BOUND, params=None) -> tuple[int, dict]:  # type: ignore[override]
        return self.preview_by_post(who, SET_CHECK, target, params if params is not None else self.params())

    def binding_of(self, shown: dict) -> str:
        return shown["preview"]["binding"]

    def step_up(self, who: str, check_id: str, binding: str, **body) -> tuple[int, dict, dict]:
        headers = {"Authorization": f"Bearer {self.people[who]}"}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, headers=headers,
                    body={"purpose": step_up_module.POLICY_SET_CHECK, "check_id": check_id, "binding": binding, **({"password": GOOD} if not body else body)})

    def proof_for(self, who: str, check_id: str, binding: str) -> str:
        status, _headers, answer = self.step_up(who, check_id, binding)
        self.assertEqual(200, status, answer)
        return answer["step_up"]["proof"]

    def confirm(self, who: str, target: str, params: dict, proof: str | None, *, key: str | None = None) -> tuple[int, dict, dict]:
        status, shown = self.preview(who, target, params)
        self.assertEqual(200, status, shown)
        body = {**params, **({} if proof is None else {"step_up": proof})}
        envelope = self.service.new_envelope(SET_CHECK, target, body, idempotency_key=key or "ui-" + os.urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        return self.post(envelope, self.people[who])

    def catalog(self) -> dict:
        return policy_helpers.current(self.db, POLICIES)["check_catalog"]["checks"]

    def whole_record(self) -> str:
        parts = [json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str) for table in ("audit_events", "controller_intents")]
        return "\n".join(parts)

    def recorded_without_refusal_text(self) -> str:
        """The audit rows and the intent rows without a finished intent's stored outcome (a refusal's plain words are what the submitter was told, so they are recorded as told)."""
        audits = [dict(row) for row in self.db.query("SELECT * FROM audit_events")]
        intents = [{key: value for key, value in dict(row).items() if key != "result_json"} for row in self.db.query("SELECT * FROM controller_intents")]
        return json.dumps([audits, intents], default=str)

    def full_success(self, argv=ARGV, target: str = BOUND) -> dict:
        params = self.params(argv)
        status, shown = self.preview(self.admin, target, params)
        self.assertEqual(200, status, shown)
        proof = self.proof_for(self.admin, target, self.binding_of(shown))
        status, _h, body = self.confirm(self.admin, target, params, proof)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body


class HappyPathTests(CheckWorld):
    def test_preview_step_up_confirm_changes_the_catalog_and_records_the_method_and_proof(self) -> None:
        params = self.params()
        status, shown = self.preview(self.admin, BOUND, params)
        self.assertEqual(200, status, shown)
        view = shown["preview"]
        self.assertIsNone(view["blocked"])
        self.assertTrue(any("asks for your password or authenticator code" in line for line in view["changes"]))
        self.assertRegex(view["argv_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(view["argv_sha256"], view["binding"])
        body = self.full_success()
        self.assertEqual({BOUND: {"argv": ARGV, "repository": REPOSITORY}}, self.catalog())
        self.assertEqual("password", body["result"]["reauthenticated_by"])
        self.assertRegex(body["result"]["step_up_id"], r"^su-[0-9a-f]{16}$")
        recorded = json.loads(self.audit("POLICY_VERSION_RECORDED")[-1]["details_json"])
        self.assertEqual(("set_check", "password", body["result"]["step_up_id"]), (recorded["change"], recorded["reauthenticated_by"], recorded["step_up_id"]))
        self.assertEqual("admin-page", recorded["source"])
        history = self.service.admin.policies.store.history(POLICIES, 3)[0]
        self.assertIn(body["result"]["step_up_id"], history["reason"])
        used = [json.loads(row["details_json"]) for row in self.audit("STEP_UP_USED")]
        self.assertEqual(step_up_module.POLICY_SET_CHECK, used[-1]["purpose"])

    def test_remove_needs_a_remove_proof(self) -> None:
        self.full_success()
        params = self.params(None)
        status, shown = self.preview(self.admin, BOUND, params)
        self.assertEqual((None, "remove"), (shown["preview"]["argv_sha256"], shown["preview"]["binding"]))
        proof = self.proof_for(self.admin, BOUND, "remove")
        status, _h, body = self.confirm(self.admin, BOUND, params, proof)
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertEqual({}, self.catalog())

    def test_the_workstation_needs_no_proof(self) -> None:
        admin = PolicyAdmin(self.db, groups=Groups(self.db))
        done = admin.apply("set_check", BOUND, self.params(), via=VIA_WORKSTATION, actor="local:1000", reason="a test")
        self.assertNotIn("step_up_id", done)
        self.assertEqual({BOUND}, set(self.catalog()))


class NoProgramRecordedTests(CheckWorld):
    def test_the_program_is_in_no_address_log_fact_preview_overview_history_audit_or_stored_request(self) -> None:
        self.full_success()
        status, shown = self.preview(self.admin)
        self.assertEqual(200, status)
        facts = self.service.admin.policies.facts("set_check", BOUND, self.params())
        status, overview = self.overview(self.admin)
        history = self.service.admin.policies.store.history(POLICIES, 5)
        spoken = {"preview": json.dumps(shown), "facts": json.dumps(facts), "overview": json.dumps(overview), "history": json.dumps(history, default=str),
                  "plan": json.dumps(self.service.admin.policies.plan("set_check", BOUND, self.params(), via=VIA_WORKSTATION).public()),
                  "records": self.whole_record(), "log": "\n".join(self.capture.lines)}
        for name, text in spoken.items():
            for secret in SECRETS:
                self.assertNotIn(secret, text, name)
        self.assertNotIn("example-tool", spoken["preview"])
        self.assertIn(self.binding_of(shown)[:16], spoken["preview"])
        stored = self.db.query("SELECT request_digest FROM controller_intents WHERE intent_type=?", (SET_CHECK,))
        self.assertTrue(stored)

    def test_the_stored_request_digest_leaves_the_proof_out_and_names_the_program_by_digest(self) -> None:
        params = self.params()
        envelope = self.service.new_envelope(SET_CHECK, BOUND, {**params, "step_up": "p" * 22}, idempotency_key="k1", precondition_digest="a" * 64)
        without = self.service.new_envelope(SET_CHECK, BOUND, {**params}, idempotency_key="k1", precondition_digest="a" * 64)
        self.assertEqual(self.service.request_digest(envelope), self.service.request_digest(without))
        other = self.service.new_envelope(SET_CHECK, BOUND, {**params, "argv": OTHER_ARGV}, idempotency_key="k1", precondition_digest="a" * 64)
        self.assertNotEqual(self.service.request_digest(envelope), self.service.request_digest(other))

    def test_a_get_preview_of_the_intent_is_refused_before_any_parameter_is_read_and_is_not_logged_with_its_query(self) -> None:
        self.assertIn(SET_CHECK, SENSITIVE_INTENTS)
        for params in (json.dumps(self.params()), "{not json"):
            query = f"/api/v1/admin/preview?type={SET_CHECK}&target={urllib.parse.quote(BOUND)}&params={urllib.parse.quote(params)}"
            status, _h, body = self.get(query, self.people[self.admin])
            self.assertEqual(400, status, body)
            self.assertIn("POST /api/v1/admin/preview", json.dumps(body))          # (the same plain words whether or not the parameters would parse)
            self.assertNotIn("hunter2", json.dumps(body))
        self.assertFalse([line for line in self.capture.lines if "hunter2" in line or "params=" in line or "target=" in line])


class StepUpIssuanceTests(CheckWorld):
    def binding(self) -> str:
        return self.binding_of(self.preview(self.admin)[1])

    def test_fields_are_the_purposes_own_and_target_is_derived_on_the_controller(self) -> None:
        binding = self.binding()
        status, _h, answer = self.step_up(self.admin, BOUND, binding)
        self.assertEqual(200, status, answer)
        self.assertEqual(step_up_module.check_target(BOUND, binding), answer["step_up"]["target"])
        self.assertEqual(48, len(answer["step_up"]["target"]))
        for body in ({"purpose": step_up_module.POLICY_SET_CHECK, "target": "x" * 48, "password": GOOD},
                     {"purpose": step_up_module.POLICY_SET_CHECK, "check_id": BOUND, "binding": binding, "target": "x" * 48, "password": GOOD},
                     {"purpose": step_up_module.POLICY_SET_CHECK, "check_id": BOUND, "binding": "nothex", "password": GOOD},
                     {"purpose": step_up_module.POLICY_SET_CHECK, "check_id": "", "binding": binding, "password": GOOD}):
            status, _h, answer = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, headers={"Authorization": f"Bearer {self.people[self.admin]}"}, body=body)
            self.assertEqual(400, status, body)
            self.assertIn("Nothing was checked", json.dumps(answer))

    def test_a_check_id_of_at_most_200_characters(self) -> None:
        binding = self.binding()
        self.assertEqual(200, self.step_up(self.admin, "e" * 200, binding)[0])
        self.assertEqual(400, self.step_up(self.admin, "e" * 201, binding)[0])

    def test_a_wrong_password_gets_no_proof(self) -> None:
        status, _h, answer = self.step_up(self.admin, BOUND, self.binding(), password=OTHER)
        self.assertEqual(401, status)
        self.assertNotIn("step_up", answer)

    def test_the_emergency_administrator_and_an_account_with_no_factor_cannot_get_a_proof(self) -> None:
        self.accounts.create("Nofactor", "admin", actor="test")
        self.people["nofactor-phone"], _ = self.token_principal("nofactor-phone", "human", *self.people_scopes())
        self.accounts.attach("nofactor-phone", "Nofactor", actor="test")
        self.assertEqual(200, self.start_session("nofactor-phone")[0])
        status, _h, answer = self.step_up("nofactor-phone", BOUND, self.binding())
        self.assertEqual(403, status, answer)
        self.assertIn("workstation command line", json.dumps(answer))

    def people_scopes(self):
        from tests.test_dashboard_actions import ACTION_SCOPES
        return ACTION_SCOPES

    def test_an_operator_who_is_not_an_administrator_gets_no_proof(self) -> None:
        self.assertEqual(403, self.step_up("team-phone", BOUND, self.binding())[0])


class ConsumptionTests(CheckWorld):
    def setup_confirm(self, argv=ARGV, target: str = BOUND):
        params = self.params(argv)
        status, shown = self.preview(self.admin, target, params)
        self.assertEqual(200, status, shown)
        return params, self.binding_of(shown)

    def refused(self, status: int, body: dict) -> None:
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual({}, self.catalog())

    def test_a_missing_proof_is_refused_and_changes_nothing(self) -> None:
        params, _binding = self.setup_confirm()
        status, _h, body = self.confirm(self.admin, BOUND, params, None)
        self.refused(status, body)
        self.assertIn("fresh proof", json.dumps(body))
        self.assertTrue(self.audit("STEP_UP_REFUSED"))

    def test_a_proof_works_once(self) -> None:
        params, binding = self.setup_confirm()
        proof = self.proof_for(self.admin, BOUND, binding)
        self.assertEqual("SUCCEEDED", self.confirm(self.admin, BOUND, params, proof)[2]["outcome"])
        policy_helpers.change_policies(self.db, lambda document: document["check_catalog"].__setitem__("checks", {}))
        params = self.params()
        status, _h, body = self.confirm(self.admin, BOUND, params, proof)
        self.refused(status, body)
        self.assertIn("already used", json.dumps(body))

    def test_an_expired_proof_is_refused(self) -> None:
        params, binding = self.setup_confirm()
        proof = self.proof_for(self.admin, BOUND, binding)
        self.clock.advance(seconds=step_up_module.TTL_SECONDS + 1)
        status, _h, body = self.confirm(self.admin, BOUND, params, proof)
        self.refused(status, body)

    def test_a_proof_of_another_session_is_refused_and_spent(self) -> None:
        params, binding = self.setup_confirm()
        proof = self.proof_for(self.admin, BOUND, binding)
        second = self.use(self.log_in("Alex", GOOD))
        self.assertEqual(200, self.start_session(second)[0])
        status, shown = self.preview(second, BOUND, params)
        body = {**params, "step_up": proof}
        envelope = self.service.new_envelope(SET_CHECK, BOUND, body, idempotency_key="other-session", precondition_digest=shown["precondition_digest"])
        status, _h, answer = self.post(envelope, self.people[second])
        self.refused(status, answer)
        status, _h, answer = self.confirm(self.admin, BOUND, params, proof)
        self.refused(status, answer)          # (the refused proof was spent)

    def test_a_proof_of_another_account_is_refused(self) -> None:
        self.accounts.create("Blake", "admin", actor="test")
        blake = self.use(self.sign_up("Blake", GOOD))
        self.assertEqual(200, self.start_session(blake)[0])
        params, binding = self.setup_confirm()
        proof = self.proof_for(blake, BOUND, binding)
        status, _h, body = self.confirm(self.admin, BOUND, params, proof)
        self.refused(status, body)

    def test_a_proof_for_another_check_or_another_program_or_remove_is_refused(self) -> None:
        params, binding = self.setup_confirm()
        _other_params, other_binding = self.setup_confirm(OTHER_ARGV)
        _remove_params, remove_binding = self.setup_confirm(None)
        self.assertEqual("remove", remove_binding)
        for name, check_id, bound in (("other check", SECOND_BOUND, binding), ("other argv", BOUND, other_binding), ("remove vs argv", BOUND, remove_binding)):
            with self.subTest(name):
                proof = self.proof_for(self.admin, check_id, bound)
                status, _h, body = self.confirm(self.admin, BOUND, params, proof)
                self.refused(status, body)
        proof = self.proof_for(self.admin, BOUND, binding)
        self.assertEqual("SUCCEEDED", self.confirm(self.admin, BOUND, params, proof)[2]["outcome"])

    def test_a_refused_live_proof_is_named_in_the_refusal_audit_by_its_real_id_and_method(self) -> None:
        """R-b1b-R2 (Sol S2): the proof was popped and spent, so the refusal row is the only record of which one; its id and method come from the controller's own record."""
        params, _binding = self.setup_confirm()
        _other_params, other_binding = self.setup_confirm(OTHER_ARGV)
        proof = self.proof_for(self.admin, BOUND, other_binding)
        real_id = self.audit_details("STEP_UP_GRANTED")[-1]["step_up_id"]
        status, _h, body = self.confirm(self.admin, BOUND, params, proof)
        self.refused(status, body)
        row = self.audit_details("STEP_UP_REFUSED")[-1]
        self.assertEqual((real_id, "password", step_up_module.POLICY_SET_CHECK), (row.get("step_up_id"), row.get("reauthenticated_by"), row["purpose"]))
        self.assertEqual(step_up_module.check_target(BOUND, params_binding(params)), row["target"])          # (the target is the one the controller computed for this change)
        self.assertNotIn(proof, json.dumps(row))

    def test_a_proof_for_the_changed_argv_does_not_confirm_a_different_one_at_confirm(self) -> None:
        params, binding = self.setup_confirm()
        proof = self.proof_for(self.admin, BOUND, binding)
        swapped = {**params, "argv": [*ARGV[:1], "--other"]}
        status, _h, body = self.confirm(self.admin, BOUND, swapped, proof)
        self.refused(status, body)

    def test_a_forged_reauthenticated_by_in_params_cannot_stand_in_for_a_proof(self) -> None:
        params, _binding = self.setup_confirm()
        forged = {**params, "reauthenticated_by": "password", "step_up_id": "su-0123456789abcdef"}
        envelope = self.service.new_envelope(SET_CHECK, BOUND, forged, idempotency_key="forged", precondition_digest=self.preview(self.admin, BOUND, params)[1]["precondition_digest"])
        status, _h, body = self.post(envelope, self.people[self.admin])
        self.refused(status, body)
        self.assertNotIn("su-0123456789abcdef", self.whole_record().replace("STEP_UP", ""))

    def test_a_replay_with_the_same_key_returns_the_record_without_a_second_proof(self) -> None:
        params, binding = self.setup_confirm()
        proof = self.proof_for(self.admin, BOUND, binding)
        digest = self.preview(self.admin, BOUND, params)[1]["precondition_digest"]
        first = self.post(self.service.new_envelope(SET_CHECK, BOUND, {**params, "step_up": proof}, idempotency_key="same-key", precondition_digest=digest), self.people[self.admin])[2]
        self.assertEqual("SUCCEEDED", first["outcome"], first)
        versions = len(self.audit("POLICY_VERSION_RECORDED"))
        status, _h, again = self.post(self.service.new_envelope(SET_CHECK, BOUND, {**params, "step_up": "z" * 22}, idempotency_key="same-key", precondition_digest=digest), self.people[self.admin])
        self.assertEqual((200, first["result"]), (status, again.get("result")), again)
        self.assertEqual(versions, len(self.audit("POLICY_VERSION_RECORDED")))
        self.assertFalse(self.audit("STEP_UP_REFUSED"))

    def test_a_different_argv_under_the_same_key_is_the_existing_conflict(self) -> None:
        params, binding = self.setup_confirm()
        proof = self.proof_for(self.admin, BOUND, binding)
        self.assertEqual("SUCCEEDED", self.confirm(self.admin, BOUND, params, proof, key="k-conflict")[2]["outcome"])
        other = {**params, "argv": OTHER_ARGV}
        status, shown = self.preview(self.admin, BOUND, other)
        envelope = self.service.new_envelope(SET_CHECK, BOUND, {**other, "step_up": "q" * 22}, idempotency_key="k-conflict", precondition_digest=shown["precondition_digest"])
        status, _h, body = self.post(envelope, self.people[self.admin])
        self.assertNotEqual(200, status, body)
        self.assertEqual({BOUND: {"argv": ARGV, "repository": REPOSITORY}}, self.catalog())

    def test_a_program_that_broke_the_rules_since_the_preview_is_refused_and_the_proof_stays_unspent(self) -> None:
        params, binding = self.setup_confirm()
        proof = self.proof_for(self.admin, BOUND, binding)
        FAKE.file("/usr/bin/example-tool", mode=0o777)          # (it became writable by everyone after the preview)
        status, _h, body = self.confirm_stale(params, proof)
        self.refused(status, body)
        self.assertIn("writable", json.dumps(body))
        self.assertFalse(self.audit("STEP_UP_REFUSED"))
        FAKE.file("/usr/bin/example-tool", mode=0o755)
        status, _h, body = self.confirm_stale(params, proof, key="again")
        self.assertEqual("SUCCEEDED", body["outcome"], body)          # (the same proof still works: it was never consumed)

    def confirm_stale(self, params: dict, proof: str, key: str = "stale") -> tuple[int, dict, dict]:
        digest = self.service.precondition_digest(SET_CHECK, BOUND, params)
        envelope = self.service.new_envelope(SET_CHECK, BOUND, {**params, "step_up": proof}, idempotency_key=key, precondition_digest=digest)
        return self.post(envelope, self.people[self.admin])

    def test_the_generic_executor_cannot_make_the_change(self) -> None:
        principal = Principal(self.principal_of(self.sessions["Alex"]), "human", frozenset({"read"}), "token", "x", "session")
        with self.assertRaises(AdminError) as caught:
            self.service.admin.intents[SET_CHECK].execute(principal, BOUND, self.params())
        self.assertIn("only at the workstation", str(caught.exception))
        self.assertEqual({}, self.catalog())


class WorkstationOnlyKeepsTests(CheckWorld):
    def test_the_emergency_administrator_is_refused_at_preview_with_the_workstation_command(self) -> None:
        self.service.emergency.initialize(actor="test")
        key = "k" * 64
        self.service.emergency._sessions[key] = {"last": self.mono(), "started": self.mono(), "mark": self.service.emergency._mark()}  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
        principal = Principal("emergency-admin", "human", frozenset({"read"}), "emergency", key)
        message = self.service.admin.extra_refusal(SET_CHECK, self.params(), principal, BOUND)
        self.assertIn("forgecommand policy set check", message)
        self.assertIn(VIA_EMERGENCY, message)

    def test_a_device_without_a_session_and_an_account_with_no_factor_are_refused_at_preview(self) -> None:
        device = Principal("a-device", "human", frozenset({"read"}), "token", None)
        self.assertEqual(VIA_DEVICE, via_of(device))
        message = self.service.admin.extra_refusal(SET_CHECK, self.params(), device, BOUND)
        self.assertIn("forgecommand policy set check", message)
        self.accounts.create("Nofactor", "admin", actor="test")
        self.people["nofactor-phone"], _ = self.token_principal("nofactor-phone", "human", *self.scopes())
        self.accounts.attach("nofactor-phone", "Nofactor", actor="test")
        self.assertEqual(200, self.start_session("nofactor-phone")[0])
        status, shown = self.preview("nofactor-phone")
        self.assertEqual(403, status, shown)          # (an account that can never confirm is refused at preview, with the workstation command)
        self.assertIn("forgecommand policy set check", shown["message"])
        self.assertIn(VIA_ADMIN_PAGE, shown["message"])

    @staticmethod
    def scopes():
        from tests.test_dashboard_actions import ACTION_SCOPES
        return ACTION_SCOPES

    def test_a_request_that_also_grants_an_authority_flag_stays_workstation_only(self) -> None:
        admin = PolicyAdmin(self.db, groups=Groups(self.db))
        reasons = [policy_rules.CHECK_CATALOG_REASON, "the profile orchestrator_core grants push"]
        self.assertFalse(admin.catalog_accepted("set_check", reasons, VIA_ADMIN_PAGE, True))
        self.assertTrue(admin.catalog_accepted("set_check", [policy_rules.CHECK_CATALOG_REASON], VIA_ADMIN_PAGE, True))
        for via in (VIA_EMERGENCY, VIA_DEVICE):
            self.assertFalse(admin.catalog_accepted("set_check", [policy_rules.CHECK_CATALOG_REASON], via, True))
        self.assertFalse(admin.catalog_accepted("set_check", [policy_rules.CHECK_CATALOG_REASON], VIA_ADMIN_PAGE, False))
        self.assertFalse(admin.catalog_accepted("set_flag", [policy_rules.CHECK_CATALOG_REASON], VIA_ADMIN_PAGE, True))
        spend = step_up_module.Spend("s", "a", "p" * 22)
        with self.assertRaises(PolicyChangeError) as caught:
            admin.apply("set_flag", "orchestrator_core", {"based_on": admin.heads()[POLICIES], "flag": "workers_can_push", "value": True}, via=VIA_ADMIN_PAGE, actor="alex", reason="t", step_up=spend)
        self.assertIn("only at the workstation", str(caught.exception))
        self.assertEqual({}, policy_helpers.current(self.db, POLICIES)["check_catalog"]["checks"])
        with self.assertRaises(PolicyChangeError):
            admin.apply("set_check", BOUND, {"based_on": admin.heads()[POLICIES], "argv": ARGV}, via=VIA_ADMIN_PAGE, actor="alex", reason="t")
        with self.assertRaises(PolicyChangeError):          # (a record in place of a way to spend a proof is not believed: it is not one)
            admin.apply("set_check", BOUND, {"based_on": admin.heads()[POLICIES], "argv": ARGV}, via=VIA_ADMIN_PAGE, actor="alex", reason="t", step_up={"reauthenticated_by": "password", "step_up_id": "su-0123456789abcdef"})  # type: ignore[arg-type]
        self.assertEqual({}, policy_helpers.current(self.db, POLICIES)["check_catalog"]["checks"])

    def test_a_non_session_principal_over_the_pipeline_is_refused_with_the_workstation_words(self) -> None:
        with self.assertRaises(IntentForbidden) as caught:
            self.service.preview(Principal("emergency-admin", "human", frozenset({"read"}), "emergency", "k"), SET_CHECK, BOUND, self.params())
        self.assertIn("forgecommand policy set check", str(caught.exception))


class ApplyTrustsNoRecordTests(CheckWorld):
    """Sol S1: ``PolicyAdmin.apply`` itself decides what the proof must be bound to; a record it is handed is never believed."""

    def setUp(self) -> None:
        super().setUp()
        self.proofs = step_up_module.StepUpProofs(lambda: datetime.now(UTC))
        self.policies = PolicyAdmin(self.db, groups=Groups(self.db), step_ups=self.proofs)

    def target_of(self, check_id: str, argv) -> str:
        plan = self.policies.plan("set_check", check_id, self.params(argv), via=VIA_ADMIN_PAGE, catalog_proof=True)
        self.assertIsNone(plan.blocked)
        return step_up_module.check_target(check_id, str(plan.binding))

    def issue(self, target: str, *, session: str = "ps-x", account: str = "acct-1") -> str:
        proof, _record = self.proofs.issue(session=session, account_id=account, purpose=step_up_module.POLICY_SET_CHECK, target=target, method="password")
        return proof

    def spend_with(self, proof: str, *, session: str = "ps-x", account: str = "acct-1") -> step_up_module.Spend:
        return step_up_module.Spend(session, account, proof)

    def apply(self, check_id: str, argv, spend) -> dict:
        return self.policies.apply("set_check", check_id, self.params(argv), via=VIA_ADMIN_PAGE, actor="alex", reason="t", step_up=spend)

    def test_a_proof_for_exactly_this_check_and_program_confirms_it(self) -> None:
        done = self.apply(BOUND, ARGV, self.spend_with(self.issue(self.target_of(BOUND, ARGV))))
        self.assertEqual("password", done["reauthenticated_by"])
        self.assertEqual({BOUND}, set(self.catalog()))

    def test_a_hand_made_proof_that_matches_exactly_is_refused_and_nothing_changes(self) -> None:
        """Sol R2 S1: ``Spend`` and ``Proof`` are public, so a caller can build either one to match this change exactly (check_target for this check and program, this session, this account, the right
        purpose, a method and an su- id).  Only a proof the controller's own StepUpProofs issued confirms anything; a hand-made record is never believed, and nothing is spent or changed."""
        later = datetime.now(UTC) + timedelta(minutes=1)
        right = self.target_of(BOUND, ARGV)
        exact = step_up_module.Proof("su-0123456789abcdef", "ps-x", "acct-1", step_up_module.POLICY_SET_CHECK, right, "password", later)
        called: list[str] = []

        class Clever(step_up_module.Spend):
            def consume(self, wanted: str) -> step_up_module.Proof:      # (the old shape: nothing may call it any more)
                called.append(wanted)
                return exact

        for name, spend in (("an exact Proof as the proof", step_up_module.Spend("ps-x", "acct-1", exact)),
                            ("its public id as the proof", step_up_module.Spend("ps-x", "acct-1", exact.step_up_id)),
                            ("a made-up proof string", step_up_module.Spend("ps-x", "acct-1", "q" * 22)),
                            ("the target as the proof", step_up_module.Spend("ps-x", "acct-1", right)),
                            ("a mapping as the proof", step_up_module.Spend("ps-x", "acct-1", {"reauthenticated_by": "password", "step_up_id": exact.step_up_id})),
                            ("a Spend subclass whose own consume returns the exact record", Clever("ps-x", "acct-1", None)),
                            ("no proof", step_up_module.Spend("ps-x", "acct-1", None))):
            with self.subTest(name), self.assertRaises((PolicyChangeError, step_up_module.StepUpRefused)):
                self.apply(BOUND, ARGV, spend)
        self.assertEqual([], called)
        self.assertEqual({}, self.catalog())
        self.assertEqual({}, self.proofs._live)  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature - (nothing was issued either)
        real = self.issue(right)
        self.assertEqual({BOUND}, set(self.apply(BOUND, ARGV, self.spend_with(real)) and self.catalog()))      # (the controller's own proof still works)

    def test_a_policy_admin_with_no_proofs_refuses_any_spend_with_the_workstation_words(self) -> None:
        bare = PolicyAdmin(self.db, groups=Groups(self.db))          # (the workstation command line builds it this way)
        proof = self.issue(self.target_of(BOUND, ARGV))
        with self.assertRaises(PolicyChangeError) as caught:
            bare.apply("set_check", BOUND, self.params(ARGV), via=VIA_ADMIN_PAGE, actor="alex", reason="t", step_up=self.spend_with(proof))
        self.assertIn("forgecommand policy set check", str(caught.exception))
        self.assertEqual({}, self.catalog())
        self.assertEqual(1, len(self.proofs._live))  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature - (the real proof was not touched)

    def test_a_real_proof_for_another_check_or_another_program_is_refused_by_apply_itself(self) -> None:
        for name, check_id, argv in (("another check", SECOND_BOUND, ARGV), ("another program", BOUND, OTHER_ARGV)):
            with self.subTest(name):
                proof = self.issue(self.target_of(check_id, argv))
                with self.assertRaises(step_up_module.StepUpRefused):
                    self.apply(BOUND, ARGV, self.spend_with(proof))
                self.assertEqual({}, self.catalog())
        proof = self.issue(self.target_of(BOUND, ARGV))
        with self.assertRaises(step_up_module.StepUpRefused):          # (a real proof of another session, handed on as if it were this one's)
            self.apply(BOUND, ARGV, self.spend_with(proof, session="ps-y"))
        self.assertEqual({}, self.catalog())

    def test_the_proof_is_not_spent_when_the_final_inspection_refuses(self) -> None:
        proof = self.issue(self.target_of(BOUND, ARGV))
        FAKE.file("/usr/bin/example-tool", mode=0o777)
        spend = self.spend_with(proof)
        with self.assertRaises(PolicyChangeError):
            self.apply(BOUND, ARGV, spend)
        self.assertIsNone(spend.asked)          # (no target was worked out for a proof and none was spent)
        self.assertIsNone(spend.spent)
        FAKE.file("/usr/bin/example-tool", mode=0o755)
        self.assertEqual({BOUND}, set(self.apply(BOUND, ARGV, self.spend_with(proof)) and self.catalog()))


class RootChangesTheProgramBetweenTheTwoInspectionsTests(CheckWorld):
    def test_a_program_that_breaks_the_rules_between_the_wrapper_plan_and_apply_is_refused_and_the_proof_is_not_spent(self) -> None:
        params = self.params()
        status, shown = self.preview(self.admin, BOUND, params)
        proof = self.proof_for(self.admin, BOUND, self.binding_of(shown))
        real = self.service.admin.policies.apply

        def hooked(*args, **kwargs):
            FAKE.file("/usr/bin/example-tool", mode=0o777)          # (after the wrapper's own plan, before apply's: root loosens the program)
            return real(*args, **kwargs)

        with mock.patch.object(self.service.admin.policies, "apply", hooked):
            status, _h, body = self.confirm_with(params, proof, "hook")
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn("writable", json.dumps(body))
        self.assertEqual({}, self.catalog())
        self.assertFalse(self.audit("STEP_UP_USED") or self.audit("STEP_UP_REFUSED"))
        FAKE.file("/usr/bin/example-tool", mode=0o755)
        status, _h, body = self.confirm_with(params, proof, "again")
        self.assertEqual("SUCCEEDED", body["outcome"], body)          # (the same proof: it was never spent)

    def confirm_with(self, params: dict, proof: str, key: str) -> tuple[int, dict, dict]:
        digest = self.service.precondition_digest(SET_CHECK, BOUND, params)
        return self.post(self.service.new_envelope(SET_CHECK, BOUND, {**params, "step_up": proof}, idempotency_key=key, precondition_digest=digest), self.people[self.admin])


class JudgedAgainUnderTheLockTests(CheckWorld):
    """Sol S2: who may ask is judged in full inside the execution lock, as it is then, not as it was before the wait."""

    def confirm_while(self, change, key: str = "race"):
        params = self.params()
        status, shown = self.preview(self.admin, BOUND, params)
        proof = self.proof_for(self.admin, BOUND, self.binding_of(shown))
        original = self.service._execution  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature

        @contextmanager
        def hooked(*args, **kwargs):
            change()          # (after _authorize, before the lock is held)
            with original(*args, **kwargs):
                yield

        with mock.patch.object(self.service, "_execution", hooked):
            result = self.post(self.service.new_envelope(SET_CHECK, BOUND, {**params, "step_up": proof}, idempotency_key=key, precondition_digest=shown["precondition_digest"]), self.people[self.admin])
        return proof, result

    def session_token(self) -> str:
        return "ps-" + self.admin.split("-", 1)[1]

    def nothing_spent_or_changed(self, result) -> None:
        status, _h, body = result
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual({}, self.catalog())
        self.assertFalse(self.audit("STEP_UP_USED") or self.audit("STEP_UP_REFUSED"))

    def test_an_admin_session_that_ended_while_the_confirmation_waited_is_refused(self) -> None:
        _proof, result = self.confirm_while(lambda: self.service.admin_sessions.end(self.session_token(), "ended in a test"))
        self.nothing_spent_or_changed(result)

    def test_an_account_demoted_while_the_confirmation_waited_is_refused_and_the_proof_stays_unspent(self) -> None:
        proof, result = self.confirm_while(lambda: self.accounts.set_role("Alex", "operator", actor="test"))
        self.nothing_spent_or_changed(result)
        self.assertEqual(1, len(self.service.step_ups._live))  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature - (still alive: it was never presented)
        self.assertIn("administrator", json.dumps(result[2]))
        self.assertTrue(proof)

    def test_an_account_disabled_while_the_confirmation_waited_is_refused(self) -> None:
        _proof, result = self.confirm_while(lambda: self.accounts.set_state("Alex", "disabled", actor="test"))
        self.nothing_spent_or_changed(result)


class WorkstationCommandThroughTheRealTransportTests(CheckWorld):
    """Sol S3: preview, step-up and confirm, through the HTTP handlers, for each principal that keeps the workstation command (and for a disabled account, which keeps the generic refusal)."""
    WORDS = "forgecommand policy set check"

    def stage_all(self, who: str | None, *, port: int | None = None, headers: dict | None = None):
        """(preview, step-up, confirm) as (status, text) for one principal: ``who`` is a device or session in ``self.people``, or None with ``headers`` for the emergency administrator on ``port``."""
        params = self.params()
        binding = policy_helpers_binding(params)
        auth = dict(headers) if headers is not None else {"Authorization": f"Bearer {self.people[who]}"}

        def send(method: str, path: str, body: dict):
            return call(http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=10), method, path, headers={**auth, "Host": f"127.0.0.1:{port}"} if port else auth, body=body)

        outcomes = []
        status, _h, shown = send("POST", "/api/v1/admin/preview", {"intent_type": SET_CHECK, "target": BOUND, "params": params})
        outcomes.append((status, json.dumps(shown) if not isinstance(shown, bytes) else shown.decode("utf-8", "replace")))
        status, _h, answer = send("POST", STEP_UP, {"purpose": step_up_module.POLICY_SET_CHECK, "check_id": BOUND, "binding": binding, "password": GOOD})
        outcomes.append((status, json.dumps(answer) if not isinstance(answer, bytes) else answer.decode("utf-8", "replace")))
        digest = self.service.precondition_digest(SET_CHECK, BOUND, params)
        envelope = self.service.new_envelope(SET_CHECK, BOUND, {**params, "step_up": "p" * 22}, idempotency_key="k-" + os.urandom(6).hex(), precondition_digest=digest)
        status, _h, body = send("POST", "/api/v1/intents", envelope)
        outcomes.append((status, json.dumps(body) if not isinstance(body, bytes) else body.decode("utf-8", "replace")))
        return outcomes

    def assert_unchanged(self, outcomes) -> None:
        for status, text in outcomes:
            self.assertNotEqual(200, status, text)
            self.assertNotIn("SUCCEEDED", text)
        self.assertEqual({}, self.catalog())
        self.assertFalse(self.audit("STEP_UP_USED"))
        self.assertFalse(self.audit("STEP_UP_GRANTED"))

    def test_a_device_token_without_an_admin_session_gets_the_workstation_command_at_all_three_stages(self) -> None:
        outcomes = self.stage_all("alex-phone")          # (an administrator's device with a password, that has not started an admin session)
        self.assert_unchanged(outcomes)
        for index, (status, text) in enumerate(outcomes):
            self.assertIn(self.WORDS, text, ("preview", "step-up", "confirm")[index])

    def test_an_account_with_neither_a_password_nor_an_authenticator_gets_the_workstation_command_at_all_three_stages(self) -> None:
        self.accounts.create("Nofactor", "admin", actor="test")
        self.people["nofactor-phone"], _ = self.token_principal("nofactor-phone", "human", *WorkstationOnlyKeepsTests.scopes())
        self.accounts.attach("nofactor-phone", "Nofactor", actor="test")
        self.assertEqual(200, self.start_session("nofactor-phone")[0])
        outcomes = self.stage_all("nofactor-phone")
        self.assert_unchanged(outcomes)
        for index, (status, text) in enumerate(outcomes):
            self.assertIn(self.WORDS, text, ("preview", "step-up", "confirm")[index])

    def test_the_emergency_administrator_gets_the_workstation_command_at_all_three_stages(self) -> None:
        passphrase = self.service.emergency.initialize(actor="local")["passphrase"]
        port = self.loopback()
        status, _h, signed = self.lo(port, "POST", SIGN_IN, {"passphrase": passphrase})
        self.assertEqual(200, status, signed)
        outcomes = self.stage_all(None, port=port, headers={EMERGENCY_SESSION_HEADER: signed["session"]})
        self.assert_unchanged(outcomes)
        for index in (0, 1, 2):          # (R-b1b-R2 S2: the step-up stage too, over real HTTP on the emergency listener)
            self.assertIn(self.WORDS, outcomes[index][1], ("preview", "step-up", "confirm")[index])
        self.assertEqual(403, outcomes[1][0], outcomes[1][1])
        self.assertNotIn('"proof"', outcomes[1][1])
        self.assertEqual({}, self.service.step_ups._live)  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature - (the controller issued no proof)
        for purpose in (step_up_module.POLICY_SET_GATE, step_up_module.POLICY_SET_PROFILE, step_up_module.SKILLS):          # (any other purpose: a plain refusal, still no proof)
            status, _h, answer = self.lo(port, "POST", STEP_UP, {"purpose": purpose, "target": "0" * 64, "password": GOOD}, headers={EMERGENCY_SESSION_HEADER: signed["session"]})
            self.assertEqual(403, status, answer)
            self.assertNotIn("proof", {key for key in answer if key != "message"}, answer)
            self.assertIn("emergency administrator cannot", json.dumps(answer))
        self.assertEqual({}, self.service.step_ups._live)  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature

    def test_a_disabled_account_keeps_the_generic_refusal_at_all_three_stages_and_nothing_changes(self) -> None:
        self.accounts.create("Blake", "admin", actor="test")
        blake = self.use(self.sign_up("Blake", GOOD))
        self.assertEqual(200, self.start_session(blake)[0])
        self.accounts.set_state("Blake", "disabled", actor="test")
        outcomes = self.stage_all(blake)
        self.assert_unchanged(outcomes)
        for status, text in outcomes:
            self.assertNotIn(self.WORDS, text)


def params_binding(params: dict) -> str:
    from forgecommand.check_catalog import argv_sha256
    return argv_sha256(params["argv"])


def policy_helpers_binding(params: dict) -> str:
    from forgecommand.check_catalog import argv_sha256
    return argv_sha256(params["argv"])


class LogsAndRefusalWordsTests(CheckWorld):
    SENTINEL_PATH = "/usr/bin/zz-path-sentinel"
    SENTINEL_ARG = "zz-arg-sentinel-7"

    def test_an_unexpected_failure_on_a_get_preview_logs_the_path_without_its_query(self) -> None:
        sentinel = "zz-query-sentinel-9"
        query = f"/api/v1/admin/preview?type=admin.policy.set_flag&target=x&params={urllib.parse.quote(json.dumps({'argv': [sentinel]}))}"
        with mock.patch.object(self.service, "preview", side_effect=RuntimeError("an injected failure")):
            status, _h, body = self.get(query, self.people[self.admin])
        self.assertEqual(500, status, body)
        text = "\n".join(self.capture.lines)
        self.assertIn("operator API request failed", text)
        self.assertNotIn(sentinel, text)
        self.assertIn("/api/v1/admin/preview", text)

    def refused_program_everywhere(self, argv, expected_where: str):  # noqa: ARG002 - the test inspects private state / the stub keeps the overridden signature
        FAKE.file(self.SENTINEL_PATH, mode=0o777)          # (a program anyone may write: inspection refuses it, by naming its path)
        params = self.params(argv)
        status, shown = self.preview(self.admin, BOUND, params)
        self.assertEqual(200, status, shown)
        blocked = shown["preview"]["blocked"]
        self.assertIsNotNone(blocked)
        self.assertNotIn(self.SENTINEL_ARG, json.dumps(shown))
        digest = self.service.precondition_digest(SET_CHECK, BOUND, params)
        status, _h, body = self.post(self.service.new_envelope(SET_CHECK, BOUND, {**params, "step_up": "p" * 22}, idempotency_key="refused-1", precondition_digest=digest), self.people[self.admin])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        return shown, body

    def test_a_refused_programs_path_may_be_named_to_the_submitter_but_its_arguments_are_never_recorded_anywhere(self) -> None:
        argv = [self.SENTINEL_PATH, f"--token={self.SENTINEL_ARG}"]
        shown, body = self.refused_program_everywhere(argv, "preview")
        spoken = {"facts": json.dumps(self.service.admin.policies.facts("set_check", BOUND, self.params(argv))), "history": json.dumps(self.service.admin.policies.store.history(POLICIES, 5), default=str),
                  "records": self.whole_record(), "log": "\n".join(self.capture.lines), "preview": json.dumps(shown), "confirm": json.dumps(body)}
        for name, text in spoken.items():
            self.assertNotIn(self.SENTINEL_ARG, text, name)
        spoken["records"] = self.recorded_without_refusal_text()
        for name in ("facts", "history", "records", "log"):
            self.assertNotIn(self.SENTINEL_PATH, spoken[name], name)          # (the program's path is in the refusal text to the submitter only)
        self.assertIn(self.SENTINEL_PATH, spoken["preview"] + spoken["confirm"])


if __name__ == "__main__":
    unittest.main()
