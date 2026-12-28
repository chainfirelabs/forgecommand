"""PX-1f-1: an administrator's signed-in session turns adapters on and off, and reads them.

* ``adapter.disable`` from a session needs an administrator account and writes ``ADAPTER_DISABLED`` (the person, the device, the reason) in the same transaction as the event.
* ``adapter.enable`` from a session needs the same and a fresh step-up proof bound to the enablement plan's digest.  The order is: (a) early refusals with nothing spent; (b) replay, expiry and
  precondition under the execution lock; (c) the plan is read again and must equal ``confirm`` (nothing spent); (d) the proof is spent; (e) ``enable()``, which derives the plan again.
* Two reads (``GET /api/v1/adapters`` and ``GET /api/v1/adapters/{id}/enable-plan``) write nothing, are rate limited and never pass an exception text on.
* The workstation and a device token granted ``adapter:lifecycle`` there are unchanged; the emergency sign-in stays refused.

Real database, accounts, sessions, allowlist and lifecycle (the mock adapters of ``tests.adapter_world``); no network beyond one loopback listener on an ephemeral port, no model.
"""
from __future__ import annotations

import dataclasses
import http.client
import json
import os
import sqlite3
from pathlib import Path
from unittest import mock

from forgecommand import step_up as step_up_module
from forgecommand.adapter_lifecycle import AdapterLifecycle
from forgecommand.adapter_web import ADMIN_WORDS, NO_ACCOUNT_WORDS, PLAN_MOVED_WORDS, SCOPE_WORDS, SIGN_IN_WORDS, WORDS
from forgecommand.adapter_web import no_proof_words
from forgecommand.step_up import ADAPTER_WORKSTATION
from forgecommand.intents import (ACTIONS_PER_MINUTE, ADAPTER_TOKEN_REAUTH, IntentForbidden, IntentInvalid, IntentRateLimited, IntentService, Principal, TOKEN_PRESETS, local_principal)
from forgecommand.service import BackgroundServer, build_api_server
from tests import fast_fixtures
from tests.adapter_world import ADAPTERS, AdapterWorld, allowlist_entry
from tests.intent_world import MovableClock
from tests.password_world import GOOD
from tests.test_intent_transports import call

PURPOSE = "adapter.enable"
ORBIT, QUILL, AARD = "orbit-planner-v1", "quill-reviewer-v1", "aardvark-reviewer-v1"
STEP_UP = "/api/v1/step-up"
THIRD = ("aardvark-reviewer-v1", "capability-three", "endpoint-three", "qualification-three", "zeta-labs", "quill-3", "quill-build-3", "reviewer", "zeta-quill-cli", "QUILL", "zeta-quill-v1")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SessionAdapterWorld(AdapterWorld):
    """The adapters world with an intent service over the same database and real accounts: Alex (administrator) and Sam (operator)."""

    adapters = {**ADAPTERS, "aard": THIRD}      # (a second reviewer that sorts before the first, so enabling it takes the role over)

    def write_allowlist(self, entries: list[dict[str, object]]) -> None:
        unique = {str(entry["implementation_id"]): entry for entry in entries}      # (two adapters may share one implementation)
        super().write_allowlist(list(unique.values()))

    def setUp(self) -> None:
        super().setUp()
        self.clock = MovableClock()
        self.service = IntentService(self.db, root=self.root, clock=self.clock, transport_provider=lambda: "acp")      # (the real lifecycle: the allowlist is read on every call)
        self.service.credentials._n = 16      # noqa: SLF001 - a fast password hash for tests
        for name, role in (("Alex", "admin"), ("Sam", "operator")):
            self.service.accounts.create(name, role, actor="test")
        self.local = local_principal(os.path.dirname(str(self.settings.database)))

    # ---- people
    def sign_in(self, name: str) -> tuple[dict, Principal]:
        code = self.service.credentials.issue_setup_code(name, actor="test", origin=None)["once"]["setup_code"]
        answer = self.service.sign_in({"setup_code": code, "password": GOOD, "remember": False}, address="127.0.0.1")
        return answer, self.service.authenticate_session("Bearer " + answer["session"])

    def second_session(self, name: str) -> Principal:
        answer = self.service.sign_in({"name": name, "password": GOOD, "remember": False}, address="127.0.0.1")
        return self.service.authenticate_session("Bearer " + answer["session"])

    def token(self, device: str, account: str | None, *scopes: str, kind: str = "human") -> Principal:
        issued = self.service.token_store.issue(principal_id=device, kind=kind, scopes=list(scopes), expires_in_seconds=3600, actor="test")
        if account is not None:
            self.service.accounts.attach(device, account, actor="test")
        return self.service.token_store.authenticate("Bearer " + issued["token"])

    def restricted(self, name: str) -> Principal:
        answer, principal = self.sign_in(name)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES(?,?,?)", (principal.principal_id, "2026-01-01T00:00:00+00:00", "test"))
        return self.service.authenticate_session("Bearer " + answer["session"])

    # ---- the adapters
    def ready(self, *keys: str) -> None:
        for key in keys:
            self.prove(key)

    def fresh_conformance(self, key: str, conformance_id: str) -> None:
        """A new conformance result for the same profile: the plan's digest changes and the plan stays valid."""
        adapter = self.adapters[key][0]
        plan = self.lifecycle.conformance_plan(adapter, conformance_id=conformance_id, mode="registry")
        self.assertEqual("CONFORMANT", self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")["status"])

    def plan(self, principal: Principal, adapter: str) -> dict:
        return self.service.adapter_enable_plan(principal, adapter, {})

    def proof(self, principal: Principal, digest: str, *, password: str = GOOD) -> dict:
        return self.service.step_up(principal, {"purpose": PURPOSE, "target": digest, "password": password}, address="127.0.0.1")["step_up"]

    def enable_envelope(self, principal: Principal, adapter: str, confirm: str, proof: str | None, *, key: str | None = None, reason: str = "Turned on from the Admin page") -> dict:
        params = {"confirm": confirm, "reason": reason, **({} if proof is None else {"step_up": proof})}
        digest = self.service.precondition_digest("adapter.enable", adapter, {}, principal)
        return self.service.new_envelope("adapter.enable", adapter, params, idempotency_key=key or "ui-" + os.urandom(8).hex(), precondition_digest=digest)

    def enable(self, principal: Principal, adapter: str, proof: str | None, *, confirm: str | None = None, **kwargs) -> dict:
        confirm = confirm or self.plan(principal, adapter)["plan_digest"]
        return self.service.submit(principal, self.enable_envelope(principal, adapter, confirm, proof, **kwargs))

    def enable_as_admin(self, principal: Principal, adapter: str) -> dict:
        digest = self.plan(principal, adapter)["plan_digest"]
        done = self.enable(principal, adapter, self.proof(principal, digest)["proof"], confirm=digest)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        return done

    def disable_envelope(self, principal: Principal, adapter: str, *, reason: str = "Taken out of use", key: str | None = None) -> dict:
        return self.service.new_envelope("adapter.disable", adapter, {"reason": reason}, idempotency_key=key or "ui-" + os.urandom(8).hex(),
                                         precondition_digest=self.service.precondition_digest("adapter.disable", adapter, {}, principal))

    def disable(self, principal: Principal, adapter: str, **kwargs) -> dict:
        return self.service.submit(principal, self.disable_envelope(principal, adapter, **kwargs))

    # ---- what a refusal must leave behind
    def events(self) -> list[str]:
        return [f"{row['adapter_id']}:{row['event_type']}" for row in self.db.query("SELECT adapter_id,event_type FROM adapter_enablement_events ORDER BY sequence_id")]

    def audit(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))

    def live_proofs(self) -> int:
        return len(self.service.step_ups._live)      # noqa: SLF001 - the proofs alive in memory: a refusal before the proof is spent leaves them there

    def snapshot(self) -> tuple:
        return tuple(len(self.db.query(f"SELECT 1 FROM {table}")) for table in ("audit_events", "controller_intents", "adapter_enablement_events"))

    def refused(self, principal: Principal, envelope: dict, words: str) -> None:
        before = self.events()
        refusals = len(self.audit("INTENT_REFUSED"))
        with self.assertRaises(IntentForbidden) as caught:
            self.service.submit(principal, envelope)
        self.assertEqual(words, str(caught.exception))
        self.assertEqual(before, self.events(), "nothing was appended")
        self.assertEqual(refusals + 1, len(self.audit("INTENT_REFUSED")), "the refusal is audited")


class ScopeAndRoleTests(SessionAdapterWorld):
    """F1 and the coordinator's answer: a full session of an administrator account; nothing else changes."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit")
        _answer, self.alex = self.sign_in("Alex")
        _answer, self.sam = self.sign_in("Sam")

    def test_a_full_session_holds_the_scope_a_restricted_one_and_the_dashboard_preset_do_not(self) -> None:
        self.assertIn("adapter:lifecycle", self.alex.scopes)
        self.assertEqual(frozenset({"read"}), self.restricted("Sam").scopes)
        self.assertNotIn("adapter:lifecycle", TOKEN_PRESETS["dashboard-actions"])

    def test_an_administrator_session_enables_with_a_proof_and_disables_without_one(self) -> None:
        done = self.enable_as_admin(self.alex, ORBIT)
        self.assertEqual("ENABLED", done["result"]["event_type"])
        self.assertEqual("password", done["result"]["reauthenticated_by"])
        gone = self.disable(self.alex, ORBIT)
        self.assertEqual(("SUCCEEDED", "DISABLED"), (gone["outcome"], gone["result"]["event_type"]), gone)
        self.assertEqual([f"{ORBIT}:ENABLED", f"{ORBIT}:DISABLED"], self.events())

    def test_an_operator_role_session_is_refused_on_both_intents_both_reads_and_the_step_up(self) -> None:
        plan = self.plan(self.alex, ORBIT)
        self.refused(self.sam, self.enable_envelope(self.alex, ORBIT, plan["plan_digest"], "p" * 22), ADMIN_WORDS)
        self.enable_as_admin(self.alex, ORBIT)
        before = self.events()
        self.refused(self.sam, self.disable_envelope(self.alex, ORBIT), ADMIN_WORDS)
        self.assertEqual(before, self.events())
        for read in (lambda: self.service.adapters_view(self.sam), lambda: self.service.adapter_enable_plan(self.sam, ORBIT, {})):
            with self.assertRaises(IntentForbidden) as caught:
                read()
            self.assertEqual(ADMIN_WORDS, str(caught.exception))
        with self.assertRaises(IntentForbidden) as caught:
            self.proof(self.sam, "a1" * 32)
        self.assertEqual(ADMIN_WORDS, str(caught.exception))
        with self.assertRaises(IntentForbidden) as caught:      # (the state an adapter intent is bound to is an administrator's read, too)
            self.service.precondition("adapter.disable", ORBIT, {}, principal=self.sam)
        self.assertEqual(ADMIN_WORDS, str(caught.exception))
        self.assertEqual(0, self.live_proofs())

    def test_a_restricted_session_a_dashboard_token_and_the_emergency_sign_in_are_refused_everywhere(self) -> None:
        envelope = self.disable_envelope(self.alex, ORBIT)
        enable = self.enable_envelope(self.alex, ORBIT, "d" * 64, "p" * 22)
        restricted = self.restricted("Alex")
        dashboard = self.token("alex-phone", "Alex", *TOKEN_PRESETS["dashboard-actions"])
        emergency_read = Principal("emergency-admin", "human", frozenset({"read"}), "emergency", "emergency-key")
        emergency_scoped = Principal("emergency-admin", "human", frozenset({"read", "adapter:lifecycle"}), "emergency", "emergency-key")
        for who in (restricted, dashboard, emergency_read, emergency_scoped):
            with self.subTest(who=who.principal_id, scopes=len(who.scopes)):
                for value in (envelope, enable):
                    with self.assertRaises(IntentForbidden):
                        self.service.submit(who, value)
                for read in (lambda: self.service.adapters_view(who), lambda: self.service.adapter_enable_plan(who, ORBIT, {})):
                    with self.assertRaises(IntentForbidden) as caught:
                        read()
                    self.assertEqual(SCOPE_WORDS, str(caught.exception))
                with self.assertRaises(IntentForbidden):
                    self.service.step_up(who, {"purpose": PURPOSE, "target": "a1" * 32, "password": GOOD}, address="127.0.0.1")
        self.assertEqual([], self.events())
        self.assertEqual(8, len(self.audit("INTENT_REFUSED")), "each refused intent is audited (the emergency sign-in is refused before anything else)")

    def test_a_device_with_no_account_and_a_disabled_account_are_refused(self) -> None:
        loose = self.token("loose-phone", None, "read", "adapter:lifecycle")
        for read in (lambda: self.service.adapters_view(loose), lambda: self.service.adapter_enable_plan(loose, ORBIT, {})):
            with self.assertRaises(IntentForbidden) as caught:
                read()
            self.assertEqual(NO_ACCOUNT_WORDS, str(caught.exception))
        with self.assertRaises(IntentForbidden):
            self.service.submit(loose, self.disable_envelope(self.alex, ORBIT))
        with self.assertRaises(IntentForbidden):
            self.service.submit(loose, self.enable_envelope(self.alex, ORBIT, "d" * 64, None))
        gone_token = self.token("gone-phone", "Sam", "read", "adapter:lifecycle")
        self.service.accounts.set_state("Alex", "disabled", actor="test")      # (the session that was signed in before is judged again on every request)
        self.service.accounts.set_state("Sam", "disabled", actor="test")
        for who in (self.alex, gone_token):
            with self.assertRaises(IntentForbidden):
                self.service.adapters_view(who)
            with self.assertRaises(IntentForbidden):
                self.service.submit(who, self.disable_envelope(self.alex, ORBIT))
        self.assertEqual([], self.events())

    def test_the_session_lists_the_two_intents_for_an_administrator_session_only(self) -> None:
        offered = {"adapter.enable", "adapter.disable"}
        self.assertTrue(offered <= set(self.service.session(self.alex)["actions"]))
        self.assertFalse(offered & set(self.service.session(self.sam)["actions"]), "an operator-role session is not offered them")
        self.assertFalse(offered & set(self.service.session(self.restricted("Alex"))["actions"]))
        tokened = self.token("alex-tablet", "Alex", "read", "adapter:lifecycle")
        self.assertFalse(offered & set(self.service.session(tokened)["actions"]), "a token granted the scope at the workstation uses the command line")
        self.assertFalse(offered & set(self.service.session(self.token("alex-watch", "Alex", *TOKEN_PRESETS["dashboard-actions"]))["actions"]))


class EnableProofTests(SessionAdapterWorld):
    """F2: the order of the proof and what is recorded."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit", "quill")
        _answer, self.alex = self.sign_in("Alex")

    def check_not_enabled(self, adapter: str = ORBIT) -> None:
        self.assertNotIn(f"{adapter}:ENABLED", self.events())

    def failed(self, answer: dict, *fragments: str) -> dict:
        self.assertEqual("FAILED", answer["outcome"], answer)
        for fragment in fragments:
            self.assertIn(fragment, answer["error"]["message"])
        return answer["error"]

    def test_a_proof_for_the_plan_enables_and_the_result_and_the_audit_row_say_how(self) -> None:
        plan = self.plan(self.alex, ORBIT)
        grant = self.proof(self.alex, plan["plan_digest"])
        done = self.enable(self.alex, ORBIT, grant["proof"], confirm=plan["plan_digest"])
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        granted = json.loads(self.audit("STEP_UP_GRANTED")[0]["details_json"])
        self.assertEqual((granted["step_up_id"], "password", plan["plan_digest"]), (done["result"]["step_up_id"], done["result"]["reauthenticated_by"], done["result"]["plan_digest"]))
        used = self.audit("STEP_UP_USED")
        self.assertEqual([done["intent_id"]], [row["intent_id"] for row in used])
        self.assertEqual(0, self.live_proofs())
        row = self.audit("ADAPTER_ENABLED")[0]
        details = json.loads(row["details_json"])
        self.assertEqual((done["intent_id"], ORBIT, done["result"]["event_id"], "Alex", "password", done["result"]["step_up_id"]),
                         (row["intent_id"], details["adapter_id"], details["event_id"], details["account_name"], details["reauthenticated_by"], details["step_up_id"]))
        self.assertEqual(done["intent_id"], details["intent_id"])
        self.assertNotIn("session:", row["details_json"].replace(self.alex.principal_id, ""), "the device is named by its label, and the raw session id is not repeated")

    def test_a_session_without_a_proof_is_refused_audited_and_nothing_is_appended(self) -> None:
        plan = self.plan(self.alex, ORBIT)
        spare = self.proof(self.alex, "b2" * 32)["proof"]
        self.refused(self.alex, self.enable_envelope(self.alex, ORBIT, plan["plan_digest"], None), no_proof_words(ORBIT))
        self.assertEqual(1, self.live_proofs(), "nothing was spent")
        self.assertEqual([], self.db.query("SELECT 1 FROM controller_intents WHERE intent_type='adapter.enable'"))
        self.assertTrue(spare)

    def test_a_kind_of_sign_in_that_is_neither_a_token_nor_a_session_nor_the_workstation_fails_closed(self) -> None:
        odd = dataclasses.replace(self.token("odd-device", "Alex", "read", "adapter:lifecycle"), via="proxy")
        self.refused(odd, self.enable_envelope(self.alex, ORBIT, "d" * 64, "p" * 22), SIGN_IN_WORDS)

    def test_a_proof_for_another_digest_purpose_account_or_session_is_refused_and_spent(self) -> None:
        plan = self.plan(self.alex, ORBIT)
        other_session = self.second_session("Alex")
        account_id = self.service.viewer(self.alex).account["account_id"]
        issue = self.service.step_ups.issue
        cases = {
            "another plan digest": (self.proof(self.alex, "b2" * 32)["proof"], "password"),
            "another purpose": (issue(session=self.alex.token_id, account_id=account_id, purpose="skills.approve_command", target=plan["plan_digest"], method="authenticator")[0], "authenticator"),
            "another account": (issue(session=self.alex.token_id, account_id="ac-someone-else", purpose=PURPOSE, target=plan["plan_digest"], method="password+authenticator")[0], "password+authenticator"),
            "another session of the same account": (self.proof(other_session, plan["plan_digest"])["proof"], "password"),
        }
        for label, (proof, method) in cases.items():
            with self.subTest(label):
                error = self.failed(self.enable(self.alex, ORBIT, proof, confirm=plan["plan_digest"]), "different action, adapter plan, account or session", "nothing was enabled")
                self.assertEqual((step_up_module.public_id(step_up_module.digest(proof)), method), (error["step_up_id"], error["reauthenticated_by"]), "the failure names the proof that was spent")
                self.check_not_enabled()
        self.assertEqual(4, len(self.audit("STEP_UP_REFUSED")))
        self.assertEqual(0, len(self.audit("STEP_UP_USED")))

    def test_an_unknown_reused_expired_or_signed_out_proof_is_refused(self) -> None:
        plan = self.plan(self.alex, ORBIT)
        self.failed(self.enable(self.alex, ORBIT, "not-a-proof-at-all-0000", confirm=plan["plan_digest"]), "unknown, was already used, or has expired")
        old = self.proof(self.alex, plan["plan_digest"])["proof"]
        self.clock.advance(seconds=125)
        self.failed(self.enable(self.alex, ORBIT, old, confirm=plan["plan_digest"]), "has expired")
        earned = self.proof(self.alex, plan["plan_digest"])["proof"]
        self.service.sign_out(self.alex)
        self.assertEqual(0, self.live_proofs(), "a proof dies with the sign-in")
        again = self.second_session("Alex")
        self.failed(self.enable(again, ORBIT, earned, confirm=plan["plan_digest"]), "unknown, was already used, or has expired")
        good = self.proof(again, plan["plan_digest"])["proof"]
        self.assertEqual("SUCCEEDED", self.enable(again, ORBIT, good, confirm=plan["plan_digest"])["outcome"])
        self.failed(self.enable(again, ORBIT, good, confirm=plan["plan_digest"], key="again"), "already enabled")       # (the spent proof is not even looked at: the adapter is no longer enable-able)
        self.assertEqual([f"{ORBIT}:ENABLED"], self.events())

    def test_a_reused_proof_is_refused_when_the_state_would_still_allow_it(self) -> None:
        plan = self.plan(self.alex, ORBIT)
        grant = self.proof(self.alex, plan["plan_digest"])["proof"]
        self.assertEqual("SUCCEEDED", self.enable(self.alex, ORBIT, grant, confirm=plan["plan_digest"])["outcome"])
        self.assertEqual("SUCCEEDED", self.disable(self.alex, ORBIT)["outcome"])
        self.failed(self.enable(self.alex, ORBIT, grant, confirm=plan["plan_digest"], key="reuse"), "unknown, was already used, or has expired")
        self.assertEqual([f"{ORBIT}:ENABLED", f"{ORBIT}:DISABLED"], self.events())

    def test_the_step_up_endpoint_refuses_a_target_that_is_not_64_hex_and_a_session_without_the_scope(self) -> None:
        for target in ("orbit-planner-v1", "a1" * 31, "A1" * 32, "", "g1" * 32):
            with self.subTest(target=target), self.assertRaises(IntentInvalid) as caught:
                self.proof(self.alex, target)
            self.assertIn("plan_digest", str(caught.exception))
        self.assertEqual([], self.audit("STEP_UP_GRANTED"))
        with self.assertRaises(IntentForbidden) as caught:
            self.proof(self.restricted("Alex"), "a1" * 32)
        self.assertIn(ADAPTER_WORKSTATION, str(caught.exception))
        with self.assertRaises(IntentInvalid):
            self.service.step_up(self.alex, {"purpose": PURPOSE, "target": "a1" * 32}, address="127.0.0.1")      # (the password is asked for)

    def test_an_account_with_no_factor_gets_the_adapter_words(self) -> None:
        self.service.accounts.create("Sso", "admin", actor="test")
        sso = self.token("sso-phone", "Sso", "read", "adapter:lifecycle")
        with self.assertRaises(IntentForbidden) as caught:
            self.proof(sso, "a1" * 32)
        self.assertEqual(step_up_module.ADAPTER_NO_FACTOR, str(caught.exception))
        self.assertIn(ADAPTER_WORKSTATION, str(caught.exception))

    def test_a_proof_in_a_precondition_or_a_preview_is_refused(self) -> None:
        with self.assertRaises(IntentInvalid) as caught:
            self.service.precondition("adapter.enable", ORBIT, {"step_up": "x" * 22}, principal=self.alex)
        self.assertIn("never sent in a web address", str(caught.exception))
        with self.assertRaises(IntentInvalid):
            self.service.preview(self.alex, "adapter.enable", ORBIT, {"step_up": "x" * 22})

    def test_a_plan_that_changed_after_the_read_is_refused_with_nothing_spent(self) -> None:
        old = self.plan(self.alex, ORBIT)["plan_digest"]
        stale = self.proof(self.alex, old)["proof"]
        self.fresh_conformance("orbit", "conformance-orbit-2")
        new = self.plan(self.alex, ORBIT)["plan_digest"]
        self.assertNotEqual(old, new)
        self.failed(self.enable(self.alex, ORBIT, stale, confirm=old), PLAN_MOVED_WORDS[:60], "no confirmation was used")
        self.assertEqual((1, 0, 0), (self.live_proofs(), len(self.audit("STEP_UP_REFUSED")), len(self.audit("STEP_UP_USED"))), "the proof was not spent")
        self.check_not_enabled()
        fresh = self.proof(self.alex, new)["proof"]      # (a confirmation earned for the new digest works)
        self.assertEqual("SUCCEEDED", self.enable(self.alex, ORBIT, fresh, confirm=new)["outcome"])

    def test_a_plan_that_changed_between_the_check_and_the_enabling_says_the_confirmation_was_used(self) -> None:
        plan = self.plan(self.alex, ORBIT)["plan_digest"]
        grant = self.proof(self.alex, plan)
        original = AdapterLifecycle.enable

        def moved(lifecycle: AdapterLifecycle, *args, **kwargs):
            self.fresh_conformance("orbit", "conformance-orbit-race")
            return original(lifecycle, *args, **kwargs)
        with mock.patch.object(AdapterLifecycle, "enable", moved):
            answer = self.enable(self.alex, ORBIT, grant["proof"], confirm=plan)
        error = self.failed(answer, "Your confirmation was used", "nothing was enabled", "Read the plan again")
        self.assertEqual(json.loads(self.audit("STEP_UP_GRANTED")[0]["details_json"])["step_up_id"], error["step_up_id"])
        self.assertEqual("password", error["reauthenticated_by"])
        self.check_not_enabled()
        self.assertEqual(1, len(self.audit("STEP_UP_USED")))

    def test_a_resend_with_the_same_key_after_success_returns_the_stored_result(self) -> None:
        plan = self.plan(self.alex, ORBIT)["plan_digest"]
        grant = self.proof(self.alex, plan)["proof"]
        envelope = self.enable_envelope(self.alex, ORBIT, plan, grant, key="same-key")
        first = self.service.submit(self.alex, envelope)
        again = self.service.submit(self.alex, envelope)
        self.assertEqual((first["intent_id"], True, first["result"]), (again["intent_id"], again["idempotent_replay"], again["result"]))
        self.assertEqual(([f"{ORBIT}:ENABLED"], 1), (self.events(), len(self.audit("STEP_UP_USED"))))

    def test_the_proof_is_in_no_audit_row_and_no_stored_request(self) -> None:
        plan = self.plan(self.alex, ORBIT)["plan_digest"]
        grant = self.proof(self.alex, plan)["proof"]
        self.enable(self.alex, ORBIT, grant, confirm=plan)
        self.enable(self.alex, ORBIT, grant, confirm=plan, key="again")
        for table in ("audit_events", "controller_intents", "adapter_enablement_events"):
            dump = json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str)
            self.assertNotIn(grant, dump, table)
        stored = json.loads(self.db.query("SELECT result_json FROM controller_intents WHERE intent_type='adapter.enable' ORDER BY created_at LIMIT 1")[0]["result_json"])
        self.assertNotIn(grant, json.dumps(stored))


class ReasonAndAuditRollbackTests(SessionAdapterWorld):
    """S1: a reason never carries the confirmation value; S8: a failed ADAPTER_ENABLED audit write leaves no event and no success."""

    REFUSAL = "The reason must not contain the confirmation value. Nothing was changed."

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit")
        _answer, self.alex = self.sign_in("Alex")

    def everywhere(self) -> str:
        return json.dumps({table: [dict(row) for row in self.db.query(f"SELECT * FROM {table}")] for table in ("audit_events", "controller_intents", "adapter_enablement_events")}, default=str)

    def test_a_reason_that_is_or_contains_the_confirmation_value_is_refused_before_anything_is_spent(self) -> None:
        plan = self.plan(self.alex, ORBIT)["plan_digest"]
        grant = self.proof(self.alex, plan)["proof"]
        for label, reason in (("equal", grant), ("contained", f"Turned on, confirmation {grant} used"), ("prefix", grant + " done")):
            with self.subTest(label):
                refusals, before = len(self.audit("INTENT_REFUSED")), self.snapshot()
                with self.assertRaises(IntentInvalid) as caught:
                    self.service.submit(self.alex, self.enable_envelope(self.alex, ORBIT, plan, grant, reason=reason))
                self.assertEqual(self.REFUSAL, str(caught.exception))
                self.assertEqual(refusals + 1, len(self.audit("INTENT_REFUSED")), "the refusal is audited")
                self.assertEqual((before[1], before[2]), (self.snapshot()[1], self.snapshot()[2]), "no intent row and no event")
                self.assertEqual(1, self.live_proofs(), "the proof is unspent")
                self.assertEqual((0, 0), (len(self.audit("STEP_UP_REFUSED")), len(self.audit("STEP_UP_USED"))))
                self.assertNotIn(grant, self.everywhere(), "the value is in no audit row and no intent row")
        done = self.enable(self.alex, ORBIT, grant, confirm=plan, reason="Turned on after the plan was read")      # (the same proof still works with an ordinary reason)
        self.assertEqual("SUCCEEDED", done["outcome"], done)

    def test_the_workstation_and_a_token_are_refused_the_same_way(self) -> None:
        plan = self.plan(self.alex, ORBIT)["plan_digest"]
        proof = "q" * 22
        tokened = self.token("op-phone", "Alex", "read", "adapter:lifecycle")
        for principal in (self.local, tokened):
            with self.subTest(principal.auth_method), self.assertRaises(IntentInvalid) as caught:
                self.service.submit(principal, self.enable_envelope(principal, ORBIT, plan, proof, reason="because " + proof))
            self.assertEqual(self.REFUSAL, str(caught.exception))
        self.assertNotIn(proof, self.everywhere())
        self.assertEqual([], self.events())

    def test_a_disable_refuses_a_step_up_value_and_a_reason_that_carries_it(self) -> None:
        self.enable_as_admin(self.alex, ORBIT)
        proof = "z" * 22
        envelope = self.service.new_envelope("adapter.disable", ORBIT, {"reason": "because " + proof, "step_up": proof}, idempotency_key="dis-1",
                                             precondition_digest=self.service.precondition_digest("adapter.disable", ORBIT, {}, self.alex))
        with self.assertRaises(IntentInvalid):
            self.service.submit(self.alex, envelope)      # (the intent takes no step_up at all; the shared check refuses a reason that carries one all the same)
        self.assertEqual(self.REFUSAL, self.service._adapter_reason_refusal(envelope["params"]))      # noqa: SLF001
        self.assertEqual([f"{ORBIT}:ENABLED"], self.events())
        self.assertNotIn(proof, self.everywhere())

    def test_a_failed_audit_write_leaves_no_enabled_event_and_no_success(self) -> None:
        plan = self.plan(self.alex, ORBIT)["plan_digest"]
        grant = self.proof(self.alex, plan)["proof"]
        real = self.db.audit

        def failing(connection, **kwargs):
            if kwargs.get("event_type") == "ADAPTER_ENABLED":
                raise sqlite3.OperationalError("the audit table is busy")
            return real(connection, **kwargs)
        with mock.patch.object(self.db, "audit", failing):
            answer = self.enable(self.alex, ORBIT, grant, confirm=plan, key="rollback")
        self.assertEqual("FAILED", answer["outcome"], answer)
        self.assertNotIn("result", answer)
        self.assertEqual([], self.events(), "the event was rolled back with the row")
        self.assertEqual([], self.audit("ADAPTER_ENABLED"))
        self.assertEqual([], self.db.query("SELECT 1 FROM controller_intents WHERE intent_type='adapter.enable' AND outcome='SUCCEEDED'"))
        self.assertIn("Your confirmation was used", answer["error"]["message"])
        fresh = self.proof(self.alex, plan)["proof"]      # (the used confirmation is gone; a new one enables)
        self.assertEqual("SUCCEEDED", self.enable(self.alex, ORBIT, fresh, confirm=plan, key="retry")["outcome"])
        self.assertEqual([f"{ORBIT}:ENABLED"], self.events())


class MalformedPrincipalTests(SessionAdapterWorld):
    """S7: one rule for who reaches the adapter intents, reads and step-up: the workstation, a token (via and method both "token") or a session.  Anything else fails closed."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit")
        _answer, self.alex = self.sign_in("Alex")
        self.plan_digest = self.plan(self.alex, ORBIT)["plan_digest"]
        self.odd = {
            "via proxy": dataclasses.replace(self.token("odd-proxy", "Alex", "read", "adapter:lifecycle"), via="proxy"),
            "via empty": dataclasses.replace(self.token("odd-empty", "Alex", "read", "adapter:lifecycle"), via=""),
            "token with a made-up method": dataclasses.replace(self.token("odd-method", "Alex", "read", "adapter:lifecycle"), auth_method="proxy"),
        }

    def test_the_two_reads_refuse_a_malformed_principal(self) -> None:
        for label, principal in self.odd.items():
            with self.subTest(label, read="list"), self.assertRaises(IntentForbidden) as caught:
                self.service.adapters_view(principal)
            self.assertEqual(SIGN_IN_WORDS, str(caught.exception))
            with self.subTest(label, read="plan"), self.assertRaises(IntentForbidden) as caught:
                self.service.adapter_enable_plan(principal, ORBIT, {})
            self.assertEqual(SIGN_IN_WORDS, str(caught.exception))

    def test_disable_refuses_a_malformed_principal_audited_with_nothing_changed(self) -> None:
        self.enable_as_admin(self.alex, ORBIT)
        for label, principal in self.odd.items():
            with self.subTest(label):
                self.refused(principal, self.disable_envelope(self.alex, ORBIT, key="d-" + label[:3]), SIGN_IN_WORDS)
        self.assertEqual([f"{ORBIT}:ENABLED"], self.events())

    def test_the_step_up_refuses_a_malformed_principal_and_audits_nothing_granted(self) -> None:
        for label, principal in self.odd.items():
            with self.subTest(label), self.assertRaises(IntentForbidden) as caught:
                self.proof(principal, self.plan_digest)
            self.assertEqual(SIGN_IN_WORDS, str(caught.exception))
        self.assertEqual([], self.audit("STEP_UP_GRANTED"))
        self.assertEqual(0, self.live_proofs())

    def test_a_session_a_token_and_the_workstation_still_pass_the_rule(self) -> None:
        known = IntentService._adapter_principal_known      # noqa: SLF001
        tokened = self.token("good-phone", "Alex", "read", "adapter:lifecycle")
        self.assertEqual((True, True, True), (known(self.alex), known(tokened), known(self.local)))
        self.assertEqual("orbit-planner-v1", self.service.adapter_enable_plan(tokened, ORBIT, {})["adapter_id"])


class UnchangedAuthorityTests(SessionAdapterWorld):
    """The workstation, a token granted the scope there, and automation behave as before."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit", "quill")

    def test_the_workstation_enables_and_disables_with_no_proof_and_the_result_says_local(self) -> None:
        plan = self.service.adapter_enable_plan(self.local, ORBIT, {})["plan_digest"]
        done = self.service.submit(self.local, self.enable_envelope(self.local, ORBIT, plan, None))
        self.assertEqual(("SUCCEEDED", "local", None), (done["outcome"], done["result"]["reauthenticated_by"], done["result"]["step_up_id"]))
        gone = self.service.submit(self.local, self.disable_envelope(self.local, ORBIT))
        self.assertEqual("SUCCEEDED", gone["outcome"], gone)
        rows = {row["event_type"]: json.loads(row["details_json"]) for row in self.db.query("SELECT event_type,details_json FROM audit_events WHERE event_type LIKE 'ADAPTER_%'")}
        self.assertEqual(self.local.principal_id, rows["ADAPTER_ENABLED"]["principal"])
        self.assertEqual(self.local.principal_id, rows["ADAPTER_DISABLED"]["principal"])
        self.assertNotIn("account_name", rows["ADAPTER_DISABLED"])

    def test_the_command_line_still_plans_enables_and_disables(self) -> None:
        code, plan = self.run_cli("adapter", "enable", ORBIT, "--plan")
        self.assertEqual(4, code)
        self.assertEqual(0, self.run_cli("adapter", "enable", ORBIT, "--confirm", plan["payload_sha256"], "--actor", "operator-one", "--reason", "fixture")[0])
        self.assertEqual("ENABLED", self.run_cli("adapter", "status", ORBIT)[1]["adapters"][0]["state"])
        self.assertEqual(0, self.run_cli("adapter", "disable", ORBIT, "--actor", "operator-one", "--reason", "fixture")[0])
        self.assertEqual(2, len(self.audit("ADAPTER_ENABLED") + self.audit("ADAPTER_DISABLED")))

    def test_a_token_granted_the_scope_at_the_workstation_enables_with_no_proof_and_a_proof_it_sends_is_ignored(self) -> None:
        self.service.accounts.create("Ops", "operator", actor="test")
        token = self.token("ops-phone", "Ops", "read", "adapter:lifecycle")
        _answer, alex = self.sign_in("Alex")
        spare = self.proof(alex, "c3" * 32)["proof"]
        plan = self.service.adapter_enable_plan(token, ORBIT, {})["plan_digest"]
        done = self.service.submit(token, self.enable_envelope(token, ORBIT, plan, spare))
        self.assertEqual(("SUCCEEDED", ADAPTER_TOKEN_REAUTH, None), (done["outcome"], done["result"]["reauthenticated_by"], done["result"]["step_up_id"]), done)
        self.assertEqual(1, self.live_proofs(), "a token's request never spends a proof")
        gone = self.service.submit(token, self.disable_envelope(token, ORBIT))
        self.assertEqual("SUCCEEDED", gone["outcome"], gone)
        details = json.loads(self.audit("ADAPTER_DISABLED")[0]["details_json"])
        self.assertEqual("ops-phone", details["principal"])

    def test_an_automation_token_cannot_enable_and_can_still_disable(self) -> None:
        robot = self.token("robot-adapters", None, "read", "adapter:lifecycle", "job:submit", kind="automation")
        plan = self.service.adapter_enable_plan(self.local, ORBIT, {})["plan_digest"]
        with self.assertRaises(IntentForbidden) as caught:
            self.service.submit(robot, self.enable_envelope(self.local, ORBIT, plan, None))
        self.assertIn("human decision", str(caught.exception))
        self.assertEqual([], self.events())
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.enable_envelope(self.local, ORBIT, plan, None))["outcome"])
        gone = self.service.submit(robot, self.service.new_envelope("adapter.disable", ORBIT, {"reason": "robot"}, idempotency_key="robot-1"))
        self.assertEqual("SUCCEEDED", gone["outcome"], gone)
        self.assertEqual([f"{ORBIT}:ENABLED", f"{ORBIT}:DISABLED"], self.events())


class DisableAuditTests(SessionAdapterWorld):
    """F3: the row that names the person is written in the same transaction as the event."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit")
        _answer, self.alex = self.sign_in("Alex")
        self.enable_as_admin(self.alex, ORBIT)

    def test_a_disable_from_a_session_names_the_account_the_device_and_the_reason(self) -> None:
        done = self.disable(self.alex, ORBIT, reason="Replaced by a newer build")
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        row = self.audit("ADAPTER_DISABLED")[0]
        details = json.loads(row["details_json"])
        self.assertEqual((done["intent_id"], ORBIT, done["result"]["event_id"], "Alex", "Replaced by a newer build", done["intent_id"]),
                         (row["intent_id"], details["adapter_id"], details["event_id"], details["account_name"], details["reason"], details["intent_id"]))
        self.assertEqual(self.service.viewer(self.alex).account["account_id"], details["account_id"])
        self.assertTrue(details["device_label"])
        self.assertNotIn("principal", details, "a session records the account, not the raw session id")

    def test_a_failed_audit_write_leaves_no_disabled_event(self) -> None:
        real = self.db.audit

        def failing(connection, **kwargs):
            if kwargs.get("event_type") == "ADAPTER_DISABLED":
                raise sqlite3.OperationalError("the audit table is busy")
            return real(connection, **kwargs)
        with mock.patch.object(self.db, "audit", failing):
            answer = self.disable(self.alex, ORBIT)
        self.assertEqual("FAILED", answer["outcome"])
        self.assertEqual([f"{ORBIT}:ENABLED"], self.events(), "the event was rolled back with the row")
        self.assertEqual([], self.audit("ADAPTER_DISABLED"))
        self.assertEqual("SUCCEEDED", self.disable(self.alex, ORBIT, key="retry")["outcome"])

    def test_the_events_the_read_shows_say_who_when_and_why_and_never_the_session_id(self) -> None:
        self.disable(self.alex, ORBIT, reason="Replaced by a newer build")
        shown = self.service.adapters_view(self.alex)
        events = next(item for item in shown["adapters"] if item["adapter_id"] == ORBIT)["events"]
        self.assertEqual(["ENABLED", "DISABLED"], [event["event_type"] for event in events])
        self.assertTrue(all(event["actor"].startswith("Alex (") for event in events), events)
        self.assertEqual("Replaced by a newer build", events[1]["reason"])
        self.assertNotIn("session:", json.dumps(shown))
        self.assertNotIn(self.alex.token_id, json.dumps(shown))


class ReadTests(SessionAdapterWorld):
    """F4: the two reads."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit", "quill", "aard")
        _answer, self.alex = self.sign_in("Alex")

    def test_the_list_carries_the_fields_the_card_needs_and_the_routing(self) -> None:
        self.enable_as_admin(self.alex, QUILL)
        shown = self.service.adapters_view(self.alex)
        by_id = {item["adapter_id"]: item for item in shown["adapters"]}
        self.assertEqual([AARD, ORBIT, QUILL], sorted(by_id))
        quill = by_id[QUILL]
        self.assertEqual(("ENABLED", ["reviewer"], "zeta-quill-v1", "CONFORMANT", "zeta-quill-cli"), (quill["state"], quill["roles"], quill["implementation_id"], quill["registry_conformance"], quill["adapter_kind"]))
        self.assertEqual(64, len(quill["digest"]))
        self.assertEqual("REGISTERED", by_id[ORBIT]["state"])
        self.assertEqual({"planner": None, "reviewer": QUILL}, shown["routing"]["serving"])
        self.assertIn("planner role", shown["routing"]["planner_note"])

    def test_the_plan_is_the_one_the_command_line_prints_with_a_precondition_digest(self) -> None:
        read = self.plan(self.alex, ORBIT)
        _code, printed = self.run_cli("adapter", "enable", ORBIT, "--plan")
        self.assertEqual((printed["payload_sha256"], printed["payload"]), (read["plan_digest"], read["plan"]["payload"]))
        self.assertEqual(self.service.precondition_digest("adapter.enable", ORBIT, {}, self.alex), read["precondition_digest"])
        self.assertEqual(self.lifecycle.enable_plan(ORBIT)["payload_sha256"], read["plan_digest"])

    def test_the_routing_effect_names_the_adapter_that_would_be_displaced(self) -> None:
        self.enable_as_admin(self.alex, QUILL)
        effect = self.plan(self.alex, AARD)["effect"]["roles"]
        self.assertEqual([{"role": "reviewer", "serving_now": QUILL, "takes_over": True, "displaces": QUILL, "words": mock.ANY}], effect)
        self.assertIn(QUILL, effect[0]["words"])
        planner = self.plan(self.alex, ORBIT)["effect"]["roles"]
        self.assertEqual((False, None), (planner[0]["takes_over"], planner[0]["displaces"]))
        self.assertIn("No routing uses the planner role", planner[0]["words"])

    def test_the_effect_is_outside_the_digest(self) -> None:
        before = self.plan(self.alex, AARD)
        self.enable_as_admin(self.alex, QUILL)
        after = self.plan(self.alex, AARD)
        self.assertNotEqual(before["effect"], after["effect"])
        self.assertEqual(before["plan_digest"], after["plan_digest"])

    def test_the_reads_write_nothing(self) -> None:
        before = self.snapshot()
        proofs = self.live_proofs()
        self.service.adapters_view(self.alex)
        self.plan(self.alex, ORBIT)
        with self.assertRaises(Exception):
            self.plan(self.alex, "no-such-adapter-v1")
        self.assertEqual((before, proofs), (self.snapshot(), self.live_proofs()))

    def test_the_reads_are_rate_limited(self) -> None:
        with self.assertRaises(IntentRateLimited):
            for _ in range(ACTIONS_PER_MINUTE + 1):
                self.service.adapters_view(self.alex)

    def test_a_refusal_is_fixed_words_by_kind_and_never_an_exception_text(self) -> None:
        self.enable_as_admin(self.alex, ORBIT)
        cases = {
            "already": (lambda: self.plan(self.alex, ORBIT), "already enabled"),
            "unregistered": (lambda: self.plan(self.alex, "never-registered-v1"), "not registered"),
            "benchmark": (lambda: self.service.adapter_enable_plan(self.alex, QUILL, {"benchmark_run_id": "no-such-run"}), "benchmark run"),
        }
        for kind, (read, fragment) in cases.items():
            with self.subTest(kind), self.assertRaises(Exception) as caught:
                read()
            self.assertEqual(WORDS[kind][0], str(caught.exception))
            self.assertIn(fragment, str(caught.exception))
        self.assertEqual("SUCCEEDED", self.disable(self.alex, ORBIT)["outcome"])
        with self.assertRaises(Exception) as removed:
            self.lifecycle.remove(ORBIT, actor="operator-one", reason="fixture")
            self.plan(self.alex, ORBIT)
        self.assertEqual(WORDS["removed"][0], str(removed.exception))
        self.fresh_conformance("quill", "conformance-quill-2")      # (a newer CONFORMANT result is fine; a different module is not)
        entries = [allowlist_entry(a[10], a[8], a[9]) for a in ADAPTERS.values()]
        self.write_allowlist([{**entry, "module_sha256": "0" * 64} for entry in entries])
        with self.assertRaises(Exception) as changed:
            self.plan(self.alex, QUILL)
        self.assertEqual(WORDS["allowlist"][0], str(changed.exception))

    def test_a_broken_allowlist_answers_with_no_file_path(self) -> None:
        (Path(self.root) / "config" / "adapters.json").write_text("{ not json", encoding="utf-8")
        for read in (lambda: self.service.adapters_view(self.alex), lambda: self.plan(self.alex, ORBIT)):
            with self.assertRaises(Exception) as caught:
                read()
            message = str(caught.exception)
            self.assertEqual(WORDS["allowlist"][0], message)
            for leaked in (str(self.root), "adapters.json", "/", "\\"):
                self.assertNotIn(leaked, message.replace("and/or", ""))
        with self.assertRaises(Exception) as sent:      # (an intent from a session answers in the same words)
            self.service.submit(self.alex, self.enable_envelope(self.alex, ORBIT, "d" * 64, "p" * 22))
        self.assertNotIn(str(self.root), str(sent.exception))

    def test_an_adapter_id_and_a_benchmark_id_are_checked(self) -> None:
        for bad in ("has space", "x" * 129, "", "a/b"):
            with self.subTest(bad=bad), self.assertRaises(IntentInvalid):
                self.service.adapter_enable_plan(self.alex, bad, {})
        with self.assertRaises(IntentInvalid):
            self.service.adapter_enable_plan(self.alex, ORBIT, {"benchmark_run_id": "x" * 129})


class RouteTests(SessionAdapterWorld):
    """The two routes over a real listener."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit")
        self.alex_answer, self.alex = self.sign_in("Alex")
        self.sam_answer, _sam = self.sign_in("Sam")
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.service.token_store)
        background = BackgroundServer(server, "px1f-api").start()
        self.addCleanup(background.stop)
        self.port = server.server_address[1]

    def get(self, path: str, session: str | None) -> tuple[int, dict, dict]:
        headers = {} if session is None else {"Authorization": f"Bearer {session}"}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=20), "GET", path, headers=headers)

    def test_the_routes_answer_an_administrator_and_refuse_the_rest(self) -> None:
        alex, sam = self.alex_answer["session"], self.sam_answer["session"]
        status, _h, body = self.get("/api/v1/adapters", alex)
        self.assertEqual(200, status, body)
        self.assertEqual([ORBIT], [item["adapter_id"] for item in body["adapters"]])
        status, _h, body = self.get(f"/api/v1/adapters/{ORBIT}/enable-plan", alex)
        self.assertEqual(200, status, body)
        self.assertEqual(64, len(body["plan_digest"]))
        self.assertEqual((401, 401), (self.get("/api/v1/adapters", None)[0], self.get(f"/api/v1/adapters/{ORBIT}/enable-plan", None)[0]))
        status, _h, body = self.get("/api/v1/adapters", sam)
        self.assertEqual((403, ADMIN_WORDS), (status, body["message"]))
        self.assertEqual(403, self.get(f"/api/v1/adapters/{ORBIT}/enable-plan", sam)[0])
        self.assertEqual(404, self.get("/api/v1/adapters/never-registered-v1/enable-plan", alex)[0])
        self.assertEqual(400, self.get(f"/api/v1/adapters/{ORBIT}/enable-plan?benchmark_run_id=a&benchmark_run_id=b", alex)[0])
        self.assertEqual(404, self.get("/api/v1/adapters/has%20space/enable-plan", alex)[0])
        status, _h, body = self.get("/api/v1/session", alex)
        self.assertTrue({"adapter.enable", "adapter.disable"} <= set(body["actions"]))
        status, _h, body = self.get("/api/v1/session", sam)
        self.assertFalse({"adapter.enable", "adapter.disable"} & set(body["actions"]))
