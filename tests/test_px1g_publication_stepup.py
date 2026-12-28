"""PX-1g-1: local publication approval for a signed-in session, behind a fresh step-up bound to the plan digest, and the plan read.

* The step-up endpoint takes the purpose ``publication.approve_local``: its target is a plan digest (64 hex), it needs ``publication:approve``, a human account that is not blocked, and it speaks in
  publication words.  The skills purpose is unchanged (``tests.test_step_up``).
* The approval: a session needs a proof; the order is (a) early refusals with nothing spent, (b) the replay, expiry and precondition under the execution lock, (c) the stateless plan checks,
  (d) the proof is spent, (e) the controller approval.
* The plan read: ``GET /api/v1/tasks/{task_id}/publication-plan``.

Real controller, database, Git and listener for the approval and the read; no network beyond loopback ports the tests open themselves, no model.
"""
from __future__ import annotations

import dataclasses
import fcntl
import http.client
import json
import os
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock

from forgecommand import step_up as step_up_module
from forgecommand.errors import ConductorError
from forgecommand.intents import (TOKEN_PRESETS, TOKEN_REAUTH, IntentBusy, IntentConflict, IntentForbidden, IntentInvalid, IntentRateLimited, IntentService, SESSION_EXTRA_SCOPES, ledger_actor, local_principal)
from forgecommand.service import BackgroundServer, build_api_server
from forgecommand.publication import digest as publication_digest
from tests import fast_fixtures
from tests.environment_advance_fixture import ReceiptFixture
from tests.intent_world import MovableClock, REPOSITORY
from tests.password_world import GOOD, OTHER, PasswordWorld
from tests.test_intent_transports import call

PURPOSE = "publication.approve_local"
STEP_UP = "/api/v1/step-up"
DIGEST = "a1" * 32


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StepUpPurposeTests(PasswordWorld):
    """G2: the endpoint for the publication purpose."""

    def setUp(self) -> None:
        super().setUp()
        self.alex = self.use(self.sign_up("Alex", GOOD))

    def ask(self, who: str, target: str = DIGEST, **body) -> tuple[int, dict, dict]:
        headers = {"Authorization": f"Bearer {self.people[who]}"}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, headers=headers, body={"purpose": PURPOSE, "target": target, **body})

    def test_a_session_with_a_password_gets_a_proof_for_a_plan_digest_in_publication_words(self) -> None:
        status, _h, body = self.ask(self.alex, password=GOOD)
        self.assertEqual(200, status, body)
        shown = body["step_up"]
        self.assertEqual((PURPOSE, DIGEST, "password", 120), (shown["purpose"], shown["target"], shown["method"], shown["expires_in_seconds"]))
        self.assertIn("publication plan", shown["note"])
        self.assertNotIn("skill", shown["note"])

    def test_the_field_help_and_the_factor_prompts_use_publication_words(self) -> None:
        status, _h, body = self.ask(self.alex)
        self.assertEqual(400, status, body)
        self.assertIn("publication approval", body["message"])
        status, _h, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, headers={"Authorization": f"Bearer {self.people[self.alex]}"},
                                body={"purpose": PURPOSE, "password": GOOD})
        self.assertEqual(400, status, body)
        self.assertIn("publication.approve_local", body["message"])
        self.assertNotIn("skill id", body["message"])

    def test_a_target_that_is_not_64_lowercase_hex_is_refused_and_nothing_is_checked(self) -> None:
        for target in ("script-skill", "a1" * 31, "a1" * 33, "A1" * 32, "g1" * 32, "", " " + "a1" * 31 + "a"):
            with self.subTest(target=target):
                status, _h, body = self.ask(self.alex, target, password=GOOD)
                self.assertEqual(400, status, body)
                self.assertIn("plan_digest", body["message"])
        self.assertEqual([], self.audit("STEP_UP_GRANTED"))

    def test_a_wrong_password_is_refused_like_for_skills(self) -> None:
        status, _h, body = self.ask(self.alex, password=OTHER)
        self.assertEqual(401, status, body)
        self.assertEqual(1, len(self.audit("STEP_UP_REFUSED")))

    def test_a_restricted_session_and_a_token_without_the_publication_scope_are_refused(self) -> None:
        self.accounts.create("Reader", "operator", actor="test")
        reader = self.sign_up("Reader", GOOD)
        name = self.use(reader)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES(?,?,?)", (self.principal_of(reader), "2026-01-01T00:00:00+00:00", "test"))
        status, _h, body = self.ask(name, password=GOOD)
        self.assertEqual(403, status, body)
        self.assertIn("cannot approve a publication", body["message"])
        self.assertIn("forgecommand environment approve-local", body["message"])
        status, _h, body = self.ask("alex-reader", password=GOOD)       # (a read-only device token of an account)
        self.assertEqual(403, status, body)
        token = self.token_principal("dash-only", "human", *[scope for scope in ("read", "task:cancel", "task:review")])[0]
        self.people["dash-only"] = token
        self.accounts.attach("dash-only", "Alex", actor="test")
        status, _h, body = self.ask("dash-only", password=GOOD)         # (a token of the dashboard-actions kind without publication:approve)
        self.assertEqual(403, status, body)
        self.assertEqual([], self.audit("STEP_UP_GRANTED"))

    def test_automation_and_a_device_of_no_account_are_refused(self) -> None:
        self.people["robot-pub"] = self.token_principal("robot-pub", "automation", "read", "publication:approve")[0]
        status, _h, body = self.ask("robot-pub", password=GOOD)
        self.assertEqual(403, status, body)
        self.assertIn("forgecommand environment approve-local", body["message"])
        self.people["loose-pub"] = self.token_principal("loose-pub", "human", "read", "publication:approve")[0]
        status, _h, body = self.ask("loose-pub", password=GOOD)
        self.assertEqual(403, status, body)
        self.assertIn("does not belong to a person's account", body["message"])

    def test_an_account_with_no_factor_gets_the_publication_words(self) -> None:
        self.accounts.create("Sso", "operator", actor="test")
        self.people["sso-pub"] = self.token_principal("sso-pub", "human", "read", "publication:approve")[0]
        self.accounts.attach("sso-pub", "Sso", actor="test")
        status, _h, body = self.ask("sso-pub", password=GOOD)
        self.assertEqual(403, status, body)
        self.assertEqual(step_up_module.PUBLICATION_NO_FACTOR, body["message"])
        self.assertIn("forgecommand environment approve-local", body["message"])
        self.assertNotIn("skill", body["message"])

    def test_a_blocked_account_is_refused(self) -> None:
        self.accounts.create("Gone", "operator", actor="test")
        self.people["gone-pub"] = self.token_principal("gone-pub", "human", "read", "publication:approve")[0]
        self.accounts.attach("gone-pub", "Gone", actor="test")
        self.accounts.set_state("Gone", "disabled", actor="test")
        status, _h, body = self.ask("gone-pub", password=GOOD)
        self.assertEqual(403, status, body)

    def test_the_skills_purpose_is_unchanged_next_to_it(self) -> None:
        self.assertEqual(frozenset({"admin.session.start", "skills.approve_command", PURPOSE, "environment.confirm", "adapter.enable", "plan.release_high_risk", "settings.import", "fleet.import", "repo.import_bundle", "policy.set_check", "policy.set_gate", "policy.set_profile", "task.finalize_candidate"}), step_up_module.PURPOSES)
        headers = {"Authorization": f"Bearer {self.people[self.alex]}"}
        status, _h, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, headers=headers,
                                body={"purpose": "skills.approve_command", "target": DIGEST, "password": GOOD})
        self.assertEqual(400, status, body)      # (a plan digest is not a skill id: 1 to 48 lowercase letters, digits or hyphens)
        self.assertIn("skill", body["message"])


class ProofRulesTests(unittest.TestCase):
    """The pure half: the words of a refused proof follow the purpose it was consumed for."""

    def test_a_publication_proof_is_bound_to_its_plan_and_refusals_use_publication_words(self) -> None:
        from datetime import UTC, datetime
        proofs = step_up_module.StepUpProofs(lambda: datetime(2026, 1, 1, tzinfo=UTC))
        proof, _record = proofs.issue(session="s1", account_id="ac-1", purpose=PURPOSE, target=DIGEST, method="password")
        with self.assertRaises(step_up_module.StepUpRefused) as caught:
            proofs.consume(proof, session="s1", account_id="ac-1", purpose=PURPOSE, target="b2" * 32)
        self.assertEqual(step_up_module.PUBLICATION_MISMATCH, str(caught.exception))
        with self.assertRaises(step_up_module.StepUpRefused) as again:
            proofs.consume(proof, session="s1", account_id="ac-1", purpose=PURPOSE, target=DIGEST)
        self.assertEqual(step_up_module.PUBLICATION_UNKNOWN, str(again.exception))      # (spent by the mismatched try)
        with self.assertRaises(step_up_module.StepUpRefused) as missing:
            proofs.consume(None, session="s1", account_id="ac-1", purpose=PURPOSE, target=DIGEST)
        self.assertEqual(step_up_module.PUBLICATION_MISSING, str(missing.exception))
        other, _record = proofs.issue(session="s1", account_id="ac-1", purpose="skills.approve_command", target="a-skill", method="password")
        with self.assertRaises(step_up_module.StepUpRefused) as purpose:
            proofs.consume(other, session="s1", account_id="ac-1", purpose=PURPOSE, target="a-skill")
        self.assertEqual(step_up_module.PUBLICATION_MISMATCH, str(purpose.exception))


class PublicationWorld(ReceiptFixture):
    """A real environment task waiting for human approval, a registered local bare authority, and an intent service over the same database with real accounts.

    Alex (administrator), Ann (approve on the project), Bob (review only) and Cara (no access) each have a password and sign in; ``self.service`` is called in-process (no listener)."""

    PURPOSE = PURPOSE

    def setUp(self) -> None:
        super().setUp()
        self.bare = self._registered_local_bare_authority()
        self.execution_id, self.node_id, self.task_id = self.make_ready()
        self.db = self.controller.db
        self.clock = MovableClock()
        state_dir = os.path.dirname(str(self.controller.settings.database))
        self.service = IntentService(self.db, root=self.controller_root, controller_provider=lambda: self.controller, clock=self.clock, transport_provider=lambda: "acp")
        self.service.credentials._n = 16      # noqa: SLF001 - a fast password hash for tests; the stored parameters are what verification uses
        self.local = local_principal(state_dir)
        for name, role in (("Alex", "admin"), ("Ann", "operator"), ("Bob", "operator"), ("Cara", "operator")):
            self.service.accounts.create(name, role, actor="test")
        self.service.accounts.grant(REPOSITORY, "Ann", "approve", actor="test")
        self.service.accounts.grant(REPOSITORY, "Bob", "review", actor="test")
        self.sessions: dict[str, dict] = {}

    # ---- the world
    def make_ready(self) -> tuple[str, str, str]:
        """What ``ReceiptFixture._approved`` does before the plan: a verified, reviewed, integrated candidate in HUMAN_APPROVAL_REQUIRED, with the remote added."""
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        attempt = self.controller.db.query("SELECT * FROM attempts")[0]
        worktree = self.controller.db.query("SELECT worktree_path FROM worktrees WHERE attempt_id=?", (attempt["attempt_id"],))[0]["worktree_path"]
        with open(os.path.join(worktree, "src", "fixture.py"), "w") as handle:
            handle.write("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=attempt["base_sha"], changed_files=["src/fixture.py"])))
        self.controller._release_acp_result_ownership_for_verification = mock.Mock()      # noqa: SLF001 - the fixture fakes the runtime's shutdown ownership, as ReceiptFixture does
        self.controller.environment_review_runner = mock.Mock(return_value={"decision": "PASS", "summary": "approved", "findings": [], "rework_instructions": []})
        self.controller.environment_advance(execution_id)
        subprocess.run(["git", "-C", str(self.repo), "remote", "add", "origin", str(self.bare)], check=True)
        node = self.controller.db.query("SELECT node_id,task_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))[0]
        return execution_id, node["node_id"], node["task_id"]

    def sign_in(self, name: str) -> tuple[dict, "object"]:
        code = self.service.credentials.issue_setup_code(name, actor="test", origin=None)["once"]["setup_code"]
        answer = self.service.sign_in({"setup_code": code, "password": GOOD, "remember": False}, address="127.0.0.1")
        self.sessions[name] = answer
        return answer, self.service.authenticate_session("Bearer " + answer["session"])

    def second_session(self, name: str) -> "object":
        answer = self.service.sign_in({"name": name, "password": GOOD, "remember": False}, address="127.0.0.1")
        return self.service.authenticate_session("Bearer " + answer["session"])

    def plan_for(self, principal, *, ref: str = "refs/heads/manual-release", expected: str = "ABSENT", now: datetime | None = None) -> dict:
        actor = ledger_actor(principal.principal_id)
        return self.controller.environment_publication_plan(self.execution_id, self.node_id, remote="origin", ref=ref, expected_ref_sha=expected, actor=actor, now=now)

    def proof(self, principal, target: str, *, password: str = GOOD) -> dict:
        return self.service.step_up(principal, {"purpose": PURPOSE, "target": target, "password": password}, address="127.0.0.1")["step_up"]

    def envelope(self, plan: dict, proof: str | None, *, key: str | None = None, principal=None) -> dict:
        params = {"plan": plan, "confirm": plan["plan_digest"], "reason": "Approved from the Review page", **({} if proof is None else {"step_up": proof})}
        digest = self.service.precondition_digest(PURPOSE, plan["plan_digest"], params, principal)
        return self.service.new_envelope(PURPOSE, plan["plan_digest"], params, idempotency_key=key or "ui-" + os.urandom(8).hex(), precondition_digest=digest)

    def approve(self, principal, plan: dict, proof: str | None, **kwargs) -> dict:
        return self.service.submit(principal, self.envelope(plan, proof, principal=principal, **kwargs))

    # ---- what a refusal must leave behind
    def task_state(self) -> str:
        return str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (self.task_id,))[0]["state"])

    def recorded(self) -> int:
        return len(self.db.query("SELECT 1 FROM environment_publication_intents")) + len(self.db.query("SELECT 1 FROM manual_publication_records"))

    def audits(self, event_type: str) -> list[dict]:
        return [dict(row) for row in self.audit(event_type)]

    def audit(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))

    def live_proofs(self) -> int:
        return len(self.service.step_ups._live)      # noqa: SLF001 - the proofs that are alive in memory: a refusal before the proof is spent leaves it there

    def check_nothing_approved(self) -> None:
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.task_state())
        self.assertEqual(0, self.recorded())

    def check_failed_audited(self, answer: dict) -> None:
        """A refused approval is audited: one INTENT_COMPLETED row for the intent, with outcome FAILED."""
        rows = [row for row in self.audits("INTENT_COMPLETED") if row["intent_id"] == answer["intent_id"]]
        self.assertEqual(1, len(rows), "the refusal is audited")
        self.assertEqual("FAILED", json.loads(rows[0]["details_json"])["outcome"])

    def failed(self, answer: dict, *fragments: str) -> dict:
        self.assertEqual("FAILED", answer["outcome"], answer)
        for fragment in fragments:
            self.assertIn(fragment, answer["error"]["message"])
        return answer["error"]


class ApprovalTests(PublicationWorld):
    """G3: the order of the proof and what is recorded."""

    def test_a_signed_in_person_with_a_fresh_proof_for_this_plan_approves_and_it_is_recorded(self) -> None:
        _answer, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        grant = self.proof(ann, plan["plan_digest"])
        done = self.approve(ann, plan, grant["proof"])
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(("READY_FOR_MANUAL_PUBLICATION", "PENDING", False), (done["result"]["task_state"], done["result"]["receipt_state"], done["result"]["published"]))
        self.assertEqual("password", done["result"]["reauthenticated_by"])
        granted = json.loads(self.audits("STEP_UP_GRANTED")[0]["details_json"])
        self.assertEqual(granted["step_up_id"], done["result"]["step_up_id"])
        used = self.audits("STEP_UP_USED")
        self.assertEqual(1, len(used))
        self.assertEqual(done["intent_id"], used[0]["intent_id"], "the use of the confirmation is linked to the intent")
        self.assertIn("for this approval attempt", used[0]["reason"])
        self.assertNotIn("to approve a publication", used[0]["reason"], "the row never claims the approval succeeded")
        self.assertEqual(("READY_FOR_MANUAL_PUBLICATION", 0), (self.task_state(), self.live_proofs()))

    def test_the_proof_is_in_no_audit_row_and_no_stored_request(self) -> None:
        _answer, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        grant = self.proof(ann, plan["plan_digest"])
        self.approve(ann, plan, grant["proof"])
        self.approve(ann, plan, grant["proof"], key="again")      # (a second request with the spent proof, refused as a different request or answered as a stored result)
        for table in ("audit_events", "controller_intents"):
            dump = json.dumps([dict(row) for row in self.db.query(f"SELECT * FROM {table}")], default=str)
            self.assertNotIn(grant["proof"], dump, table)

    def test_a_session_without_a_proof_is_refused_audited_and_nothing_is_recorded(self) -> None:
        _answer, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        with self.assertRaises(IntentForbidden) as caught:
            self.approve(ann, plan, None)
        self.assertIn("password or authenticator code on the Review page", str(caught.exception))
        self.assertIn("Nothing was approved", str(caught.exception))
        refused = self.audits("INTENT_REFUSED")
        self.assertEqual([ann.principal_id], [row["actor"] for row in refused])
        self.assertEqual([], self.db.query("SELECT 1 FROM controller_intents WHERE intent_type='publication.approve_local'"))
        self.check_nothing_approved()

    def test_a_proof_for_another_plan_purpose_account_or_session_is_refused_and_spent(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        other_session = self.second_session("Ann")
        cases = {
            "another plan digest": self.proof(ann, "b2" * 32)["proof"],
            "another purpose": self.service.step_ups.issue(session=ann.token_id, account_id=self.service.viewer(ann).account["account_id"], purpose="skills.approve_command", target=plan["plan_digest"], method="password")[0],
            "another account": self.service.step_ups.issue(session=ann.token_id, account_id="ac-someone-else", purpose=PURPOSE, target=plan["plan_digest"], method="password")[0],
            "another session of the same account": self.proof(other_session, plan["plan_digest"])["proof"],
        }
        for label, proof in cases.items():
            with self.subTest(label):
                answer = self.approve(ann, plan, proof)
                self.failed(answer, "different action, plan, account or session", "nothing was approved")
                self.check_nothing_approved()
        self.assertEqual(4, len(self.audits("STEP_UP_REFUSED")))
        self.assertEqual(0, len(self.audits("STEP_UP_USED")))

    def test_an_unknown_reused_or_expired_proof_is_refused(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        self.failed(self.approve(ann, plan, "not-a-proof-at-all-0000"), "unknown, was already used, or has expired")
        self.assertEqual(1, len(self.audits("STEP_UP_REFUSED")))
        old = self.proof(ann, plan["plan_digest"])["proof"]
        self.clock.advance(seconds=125)
        self.failed(self.approve(ann, plan, old), "has expired")
        self.assertEqual(2, len(self.audits("STEP_UP_REFUSED")))
        self.check_nothing_approved()
        fresh = self.proof(ann, plan["plan_digest"])["proof"]
        self.assertEqual("SUCCEEDED", self.approve(ann, plan, fresh)["outcome"])
        # (a plan that is approved cannot be approved again with a reused proof: the same proof is unknown now)
        self.failed(self.approve(ann, plan, fresh, key="another-key"), "unknown, was already used, or has expired")
        self.assertEqual(3, len(self.audits("STEP_UP_REFUSED")))

    def test_a_proof_is_dropped_when_its_session_signs_out(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        proof = self.proof(ann, plan["plan_digest"])["proof"]
        self.service.sign_out(ann)
        self.assertEqual(0, self.live_proofs())
        again = self.second_session("Ann")
        answer = self.approve(again, self.plan_for(again), proof)      # (the same account in a new session)
        self.failed(answer, "unknown, was already used, or has expired")
        self.assertEqual(1, len(self.audits("STEP_UP_REFUSED")))
        self.check_nothing_approved()

    def test_a_plan_whose_actor_is_another_session_or_the_workstation_is_refused_and_nothing_is_spent(self) -> None:
        _a, ann = self.sign_in("Ann")
        other = self.second_session("Ann")
        for label, plan in (("another session", self.plan_for(other)), ("the workstation", self.plan_for(self.local))):
            with self.subTest(label):
                proof = self.proof(ann, plan["plan_digest"])["proof"]
                before = self.live_proofs()
                answer = self.approve(ann, plan, proof)
                self.failed(answer, "not prepared for this sign-in", "no confirmation was used")
                self.check_failed_audited(answer)
                self.assertEqual(before, self.live_proofs(), "the proof was not spent")
                self.check_nothing_approved()

    def test_a_plan_that_names_the_askers_task_but_another_tasks_execution_is_refused_and_nothing_is_spent(self) -> None:
        self.controller.add_task(task_id="T-ann", repository_id=REPOSITORY, objective="the asker's own task", risk_class="LOW")
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        forged = {key: value for key, value in plan.items() if key not in {"plan_id", "plan_digest"}}
        forged["task_id"] = "T-ann"
        forged_digest = publication_digest(forged)
        forged.update({"plan_digest": forged_digest, "plan_id": "publication-plan-" + forged_digest[:32]})
        proof = self.proof(ann, forged_digest)["proof"]
        envelope = self.service.new_envelope(PURPOSE, forged_digest, {"plan": forged, "confirm": forged_digest, "reason": "r", "step_up": proof},
                                             precondition_digest=self.service.precondition_digest(PURPOSE, forged_digest, {"plan": forged}, ann))
        answer = self.service.submit(ann, envelope)
        self.failed(answer, "does not belong to the task it names", "no confirmation was used")
        self.check_failed_audited(answer)
        self.assertEqual(1, self.live_proofs())
        self.check_nothing_approved()

    def test_an_expired_plan_with_a_fresh_proof_is_refused_and_nothing_is_spent(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann, now=datetime.now(UTC) - timedelta(hours=2))
        proof = self.proof(ann, plan["plan_digest"])["proof"]
        answer = self.approve(ann, plan, proof)
        self.failed(answer, "has expired", "no confirmation was used")
        self.check_failed_audited(answer)
        self.assertEqual(1, self.live_proofs())
        self.check_nothing_approved()

    def test_a_plan_whose_local_facts_changed_after_the_read_fails_after_the_proof_and_says_so(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        subprocess.run(["git", "-C", str(self.repo), "commit", "--allow-empty", "-qm", "the default branch moved"], check=True)
        grant = self.proof(ann, plan["plan_digest"])
        error = self.failed(self.approve(ann, plan, grant["proof"]), "Your confirmation was used and nothing was approved", "prepare the publication again")
        granted = json.loads(self.audits("STEP_UP_GRANTED")[0]["details_json"])
        self.assertEqual(granted["step_up_id"], error["step_up_id"])
        self.assertEqual("password", error["reauthenticated_by"])
        self.check_nothing_approved()

    def test_a_proof_spent_and_then_the_approval_refused_by_the_scan_gate_is_failed_and_records_the_step_up(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        grant = self.proof(ann, plan["plan_digest"])
        with mock.patch.object(self.controller, "_publication_scan_gate", side_effect=ConductorError("secret scan found a finding")):
            answer = self.approve(ann, plan, grant["proof"])
        error = self.failed(answer, "secret scan found a finding", "Your confirmation was used and nothing was approved")
        self.assertTrue(error["step_up_id"].startswith("su-"))
        self.assertEqual(1, len(self.audits("STEP_UP_USED")))
        self.check_nothing_approved()
        stored = self.db.query("SELECT outcome,result_json FROM controller_intents WHERE intent_type='publication.approve_local'")
        self.assertEqual("FAILED", stored[0]["outcome"])
        self.assertIn(error["step_up_id"], stored[0]["result_json"])

    def test_a_resend_with_the_same_key_after_success_returns_the_stored_result_and_needs_no_new_proof(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        grant = self.proof(ann, plan["plan_digest"])
        envelope = self.envelope(plan, grant["proof"], key="resend-key", principal=ann)
        first = self.service.submit(ann, envelope)
        self.assertEqual("SUCCEEDED", first["outcome"])
        again = self.service.submit(ann, envelope)      # (the proof in it is spent, and the request digest leaves the proof out)
        self.assertEqual((True, "SUCCEEDED", first["result"]), (again["idempotent_replay"], again["outcome"], again["result"]))
        self.assertEqual(1, len(self.audits("STEP_UP_USED")))
        different = self.envelope({**plan}, grant["proof"], key="resend-key", principal=ann)
        different["params"]["reason"] = "A different reason"
        with self.assertRaises(IntentConflict):
            self.service.submit(ann, different)

    def test_a_collaborator_below_approve_and_a_stranger_are_refused_before_any_proof_is_spent(self) -> None:
        _b, bob = self.sign_in("Bob")
        _c, cara = self.sign_in("Cara")
        for label, person in (("review only", bob), ("no access", cara)):
            with self.subTest(label):
                plan = self.plan_for(person)
                proof = self.proof(person, plan["plan_digest"])["proof"]
                before, refused_before = self.live_proofs(), len(self.audits("INTENT_REFUSED"))
                with self.assertRaises(IntentForbidden):
                    self.approve(person, plan, proof)
                refused = self.audits("INTENT_REFUSED")
                self.assertEqual((refused_before + 1, person.principal_id), (len(refused), refused[-1]["actor"]), "the refusal is audited")
                self.assertEqual(before, self.live_proofs())
                self.check_nothing_approved()

    def test_a_restricted_session_and_a_dashboard_actions_token_cannot_approve(self) -> None:
        answer, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES(?,?,?)", (ann.principal_id, "2026-01-01T00:00:00+00:00", "test"))
        restricted = self.service.authenticate_session("Bearer " + answer["session"])
        self.assertEqual(frozenset({"read"}), restricted.scopes)
        with self.assertRaises(IntentForbidden):
            self.approve(restricted, plan, "x" * 22)
        self.assertEqual([ann.principal_id], [row["actor"] for row in self.audits("INTENT_REFUSED")], "the restricted session's refusal is audited")
        issued = self.service.token_store.issue(principal_id="ann-dash", kind="human", scopes=list(TOKEN_PRESETS["dashboard-actions"]), expires_in_seconds=3600, actor="test")
        self.service.accounts.attach("ann-dash", "Ann", actor="test")
        token = self.service.token_store.authenticate("Bearer " + issued["token"])
        self.assertNotIn("publication:approve", token.scopes)
        with self.assertRaises(IntentForbidden):
            self.approve(token, plan, "x" * 22)
        self.assertEqual([ann.principal_id, token.principal_id], [row["actor"] for row in self.audits("INTENT_REFUSED")], "the token's refusal is audited")
        self.check_nothing_approved()

    def test_an_unknown_kind_of_sign_in_is_refused_and_never_takes_the_no_proof_token_path(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        proof = self.proof(ann, plan["plan_digest"])["proof"]
        strange = dataclasses.replace(ann, via="oidc")
        with self.assertRaises(IntentForbidden) as caught:
            self.approve(strange, plan, None)
        self.assertIn("This kind of sign-in cannot approve a publication", str(caught.exception))
        self.assertEqual([strange.principal_id], [row["actor"] for row in self.audits("INTENT_REFUSED")], "the refusal is audited")
        with self.assertRaises(IntentForbidden):      # (and with a proof: it is not spent either)
            self.approve(strange, plan, proof)
        with self.assertRaises(IntentForbidden):      # (the executor refuses it too, should the early check ever be bypassed)
            self.service._x_approve_local(strange, plan["plan_digest"], {"plan": plan, "confirm": plan["plan_digest"], "reason": "r"})      # noqa: SLF001
        self.assertEqual(1, self.live_proofs())
        self.assertEqual(0, len(self.audits("STEP_UP_USED")))
        self.check_nothing_approved()

    def test_a_busy_repository_refuses_before_the_proof_is_spent_and_the_same_proof_works_after(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        proof = self.proof(ann, plan["plan_digest"])["proof"]
        fd = self.controller._publication_repository_lock(REPOSITORY)      # noqa: SLF001 - hold the lock another approval or plan read would hold
        try:
            answer = self.approve(ann, plan, proof)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.failed(answer, "checking this repository", "no confirmation was used")
        self.check_failed_audited(answer)
        self.assertEqual((1, 0, 0), (self.live_proofs(), len(self.audits("STEP_UP_USED")), len(self.audits("STEP_UP_REFUSED"))), "no proof was spent")
        self.check_nothing_approved()
        done = self.approve(ann, plan, proof)      # (released: the proof that was never spent approves)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        fd = self.controller._publication_repository_lock(REPOSITORY)      # noqa: SLF001 - the approval released its own lock
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

    def test_step_up_is_refused_in_a_precondition_or_a_preview(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        with self.assertRaises(IntentInvalid) as caught:
            self.service.precondition(PURPOSE, plan["plan_digest"], {"plan": plan, "step_up": "x"}, principal=ann)
        self.assertIn("never sent in a web address", str(caught.exception))
        with self.assertRaises(IntentInvalid):
            self.service.preview(ann, PURPOSE, plan["plan_digest"], {"plan": plan, "step_up": "x"})

    def test_a_step_up_value_must_be_a_short_text(self) -> None:
        _a, ann = self.sign_in("Ann")
        plan = self.plan_for(ann)
        for bad in ("", "x" * 65, 7, None, ["x"]):
            with self.subTest(bad=bad), self.assertRaises(IntentInvalid):
                self.service.submit(ann, self.service.new_envelope(PURPOSE, plan["plan_digest"], {"plan": plan, "confirm": plan["plan_digest"], "reason": "r", "step_up": bad},
                                                                   precondition_digest="0" * 64))

    def test_the_workstation_and_a_token_granted_the_scope_there_approve_as_before_with_no_proof(self) -> None:
        plan = self.plan_for(self.local)
        done = self.approve(self.local, plan, None)
        self.assertEqual(("SUCCEEDED", "local", None), (done["outcome"], done["result"]["reauthenticated_by"], done["result"]["step_up_id"]), done)
        self.assertEqual("READY_FOR_MANUAL_PUBLICATION", self.task_state())
        self.assertEqual(0, len(self.audits("STEP_UP_USED")))

    def test_a_device_token_granted_the_scope_approves_with_no_proof_and_a_proof_it_sends_is_ignored(self) -> None:
        issued = self.service.token_store.issue(principal_id="ann-approver", kind="human", scopes=[*TOKEN_PRESETS["dashboard-actions"], "publication:approve"], expires_in_seconds=3600, actor="test")
        self.service.accounts.attach("ann-approver", "Ann", actor="test")
        token = self.service.token_store.authenticate("Bearer " + issued["token"])
        _a, ann = self.sign_in("Ann")
        spare = self.proof(ann, "c3" * 32)["proof"]      # (a live proof of the person's session: the token's request must not touch it)
        plan = self.plan_for(token)
        done = self.approve(token, plan, spare)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual((TOKEN_REAUTH, None), (done["result"]["reauthenticated_by"], done["result"]["step_up_id"]))
        self.assertEqual(1, self.live_proofs(), "a token's request never spends a proof")

    def test_the_session_scope_set_is_the_two_extras(self) -> None:      # (PX-1f added adapter:lifecycle)
        self.assertEqual(frozenset({"publication:approve", "adapter:lifecycle"}), SESSION_EXTRA_SCOPES)


class PlanReadTests(PublicationWorld):
    """G1: ``GET /api/v1/tasks/{task_id}/publication-plan``, called in-process; the route over real HTTP is below."""

    REF = "refs/heads/manual-release"

    def read(self, principal, task_id: str | None = None, **options) -> dict:
        query = {"ref": self.REF, "expected_ref_sha": "ABSENT", **options}
        return self.service.publication_plan(principal, task_id or self.task_id, query)

    def counts(self) -> tuple[int, ...]:
        return tuple(len(self.db.query(f"SELECT 1 FROM {table}")) for table in ("audit_events", "controller_intents", "environment_publication_intents", "manual_publication_records", "tasks"))

    def test_the_asker_with_approve_gets_the_plan_the_digest_and_the_size(self) -> None:
        _a, ann = self.sign_in("Ann")
        answer = self.read(ann)
        plan = answer["plan"]
        self.assertEqual({"schema_version", "task_id", "plan", "precondition_digest", "plan_bytes", "fits_web_approval"}, set(answer))
        self.assertEqual((self.task_id, "origin", self.REF, "ABSENT", ledger_actor(ann.principal_id)), (plan["task_id"], plan["remote"], plan["target_ref"], plan["expected_ref_sha"], plan["actor"]))
        self.assertEqual(self.service.precondition_digest(PURPOSE, plan["plan_digest"], {"plan": {"task_id": self.task_id}}, ann), answer["precondition_digest"])
        self.assertGreater(answer["plan_bytes"], 1000)
        self.assertIs(True, answer["fits_web_approval"])

    def test_the_plan_that_was_read_is_the_plan_that_can_be_approved(self) -> None:
        _a, ann = self.sign_in("Ann")
        answer = self.read(ann)
        plan = answer["plan"]
        proof = self.proof(ann, plan["plan_digest"])["proof"]
        params = {"plan": plan, "confirm": plan["plan_digest"], "reason": "Approved from the Review page", "step_up": proof}
        envelope = self.service.new_envelope(PURPOSE, plan["plan_digest"], params, precondition_digest=answer["precondition_digest"])
        done = self.service.submit(ann, envelope)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual("READY_FOR_MANUAL_PUBLICATION", self.task_state())

    def test_a_read_writes_nothing_and_contacts_no_remote(self) -> None:
        _a, ann = self.sign_in("Ann")
        before = self.counts()
        seen: list[list[str]] = []
        original = self.controller._publication_git_read      # noqa: SLF001 - recording the git commands the plan builder runs

        def recording(argv, *args, **kwargs):
            seen.append(list(argv))
            return original(argv, *args, **kwargs)
        with mock.patch.object(self.controller, "_publication_git_read", side_effect=recording), mock.patch("subprocess.run", wraps=subprocess.run) as run:
            self.read(ann)
        self.assertEqual(before, self.counts())
        words = {part for argv in seen for part in argv} | {part for call_ in run.call_args_list for part in (call_.args[0] if call_.args and isinstance(call_.args[0], list) else [])}
        self.assertFalse(words & {"ls-remote", "fetch", "push", "pull", "clone"}, words)

    def test_it_is_not_run_under_the_execution_lock(self) -> None:
        _a, ann = self.sign_in("Ann")
        with mock.patch.object(IntentService, "_execution", side_effect=AssertionError("the execution lock was taken")), \
                mock.patch.object(IntentService, "_execution_blocking", side_effect=AssertionError("the execution lock was taken")):
            self.read(ann)

    def test_a_collaborator_below_approve_is_refused_and_a_stranger_gets_the_answer_for_a_missing_task(self) -> None:
        _b, bob = self.sign_in("Bob")
        _c, cara = self.sign_in("Cara")
        with self.assertRaises(IntentForbidden) as caught:
            self.read(bob)
        self.assertIn("approve", str(caught.exception))
        with self.assertRaises(ConductorError) as stranger:
            self.read(cara)
        with self.assertRaises(ConductorError) as missing:
            self.read(cara, "T-nothing")
        self.assertEqual(str(missing.exception).replace("T-nothing", self.task_id), str(stranger.exception))
        self.assertIn("is not known", str(stranger.exception))
        self.assertEqual(0, self.recorded())

    def test_a_restricted_session_a_dashboard_actions_token_and_automation_are_refused(self) -> None:
        answer, ann = self.sign_in("Ann")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES(?,?,?)", (ann.principal_id, "2026-01-01T00:00:00+00:00", "test"))
        restricted = self.service.authenticate_session("Bearer " + answer["session"])
        issued = self.service.token_store.issue(principal_id="ann-dash", kind="human", scopes=list(TOKEN_PRESETS["dashboard-actions"]), expires_in_seconds=3600, actor="test")
        self.service.accounts.attach("ann-dash", "Ann", actor="test")
        robot = self.service.token_store.issue(principal_id="robot-pub", kind="automation", scopes=["read", "publication:approve"], expires_in_seconds=3600, actor="test")
        for label, principal in (("restricted session", restricted), ("dashboard-actions token", self.service.token_store.authenticate("Bearer " + issued["token"])),
                                 ("automation", self.service.token_store.authenticate("Bearer " + robot["token"]))):
            with self.subTest(label), self.assertRaises(IntentForbidden) as caught:
                self.read(principal)
            self.assertIn("Nothing was prepared", str(caught.exception))

    def test_the_default_branch_a_bad_expected_commit_and_a_bad_ref_are_refused_in_plain_words(self) -> None:
        _a, ann = self.sign_in("Ann")
        default = subprocess.run(["git", "-C", str(self.repo), "symbolic-ref", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        with self.assertRaises(IntentInvalid) as caught:
            self.read(ann, ref=default)
        self.assertIn("default branch", str(caught.exception))
        for bad in ("abc", "g" * 40, "a" * 39, "ABSENT ", ""):
            with self.subTest(expected=bad), self.assertRaises(IntentInvalid) as sha:
                self.read(ann, expected_ref_sha=bad)
            self.assertIn("ABSENT", str(sha.exception))
        for bad_ref in ("manual-release", "refs/tags/x", "refs/heads/-x", "refs/heads/a..b"):
            with self.subTest(ref=bad_ref), self.assertRaises(IntentInvalid):
                self.read(ann, ref=bad_ref)
        with self.assertRaises(IntentInvalid):
            self.service.publication_plan(ann, self.task_id, {"expected_ref_sha": "ABSENT"})
        self.assertEqual(self.read(ann, expected_ref_sha="A" * 40)["plan"]["expected_ref_sha"], "a" * 40)

    def test_a_task_already_approved_and_a_task_that_is_not_waiting_are_refused(self) -> None:
        _a, ann = self.sign_in("Ann")
        self.controller.add_task(task_id="T-queued", repository_id=REPOSITORY, objective="queued", risk_class="LOW")
        with self.assertRaises(ConductorError) as waiting:
            self.read(ann, "T-queued")
        self.assertIn("not waiting for your approval", str(waiting.exception))
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id='T-queued'")
        with self.assertRaises(ConductorError) as none:
            self.read(ann, "T-queued")
        self.assertIn("exactly one environment execution", str(none.exception))
        done = self.service.submit(self.local, self.envelope(self.plan_for(self.local), None, principal=self.local))
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        with self.assertRaises(ConductorError) as approved:
            self.read(ann)
        self.assertIn("already approved for publishing", str(approved.exception))

    def test_it_counts_against_the_action_limit(self) -> None:
        _a, ann = self.sign_in("Ann")
        with mock.patch("forgecommand.intents.ACTIONS_PER_MINUTE", 3):
            for _ in range(3):
                self.read(ann)
            with self.assertRaises(IntentRateLimited):
                self.read(ann)

    def test_a_busy_repository_is_a_plain_try_again_and_nothing_is_prepared(self) -> None:
        _a, ann = self.sign_in("Ann")
        fd = self.controller._publication_repository_lock(REPOSITORY)      # noqa: SLF001 - hold the lock an approval would hold
        try:
            with self.assertRaises(IntentBusy) as caught:
                self.read(ann)
        finally:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.assertIn("Try again in a moment", str(caught.exception))
        self.read(ann)      # (released: the same read works)

    def test_an_unregistered_repository_is_its_own_plain_refusal_not_busy(self) -> None:
        _a, ann = self.sign_in("Ann")
        with mock.patch.object(self.controller.registry, "get", side_effect=ConductorError("unknown repository")):
            with self.assertRaises(ConductorError) as caught:
                self.read(ann)
        self.assertNotIsInstance(caught.exception, IntentBusy)
        self.assertIn("not registered any more", str(caught.exception))
        self.assertNotIn("Try again", str(caught.exception))

    def test_only_the_builders_remote_mismatch_errors_get_the_remote_words(self) -> None:
        _a, ann = self.sign_in("Ann")
        for message in ("publication remote does not match the registered authoritative remote", "publication remote URL does not match registered authority"):
            with self.subTest(message=message), mock.patch.object(self.controller, "environment_publication_plan", side_effect=ConductorError(message)):
                with self.assertRaises(ConductorError) as caught:
                    self.read(ann)
            self.assertIn("not the one registered", str(caught.exception))
        with mock.patch.object(self.controller, "environment_publication_plan", side_effect=ConductorError("the remote helper reported something else entirely")):
            with self.assertRaises(ConductorError) as other:
                self.read(ann)
        self.assertNotIn("not the one registered", str(other.exception))
        self.assertIn("could not prepare this publication", str(other.exception))

    def test_a_plan_too_large_for_the_web_limit_says_so(self) -> None:
        _a, ann = self.sign_in("Ann")
        with mock.patch("forgecommand.intents.MAX_NETWORK_BODY_BYTES", 1000):
            self.assertIs(False, self.read(ann)["fits_web_approval"])


class PlanReadHttpTests(PublicationWorld):
    """The route: signed-in only, the two options, the handler's answers."""

    def listen(self) -> None:
        """Start the listener once someone can sign in (it refuses to start before)."""
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.service.token_store)
        background = BackgroundServer(server, "px1g-api").start()
        self.addCleanup(background.stop)
        self.port = server.server_address[1]

    def get(self, path: str, session: str | None) -> tuple[int, dict, dict]:
        headers = {} if session is None else {"Authorization": f"Bearer {session}"}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=20), "GET", path, headers=headers)

    def test_the_route_answers_a_signed_in_asker_and_refuses_the_rest(self) -> None:
        ann = self.sign_in("Ann")[0]
        bob = self.sign_in("Bob")[0]
        self.listen()
        path = f"/api/v1/tasks/{self.task_id}/publication-plan?ref=refs/heads/manual-release&expected_ref_sha=ABSENT"
        status, _h, body = self.get(path, ann["session"])
        self.assertEqual(200, status, body)
        self.assertEqual(self.task_id, body["plan"]["task_id"])
        self.assertEqual(401, self.get(path, None)[0])
        status, _h, body = self.get(path, bob["session"])
        self.assertEqual(403, status, body)
        self.assertEqual(404, self.get(path.replace(self.task_id, "T-nothing"), ann["session"])[0])
        status, _h, body = self.get(path.replace("ABSENT", "nonsense"), ann["session"])
        self.assertEqual(400, status, body)
        self.assertEqual(400, self.get(path + "&ref=refs/heads/other", ann["session"])[0])
        self.assertEqual(400, self.get(path + "&extra=1", ann["session"])[0])
        self.assertEqual(0, self.recorded())


if __name__ == "__main__":      # pragma: no cover
    unittest.main()
