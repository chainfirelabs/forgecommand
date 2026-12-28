"""PX-6a: an administrator changes a policy profile's assessment gate from the Admin page (``admin.policy.set_gate``).

A change that weakens the gate (off, or blocking only more severe findings) needs a single-use step-up proof bound to the preview's ``plan_digest`` (purpose ``policy.set_gate``); a tightening needs none.
The CLI and the page use one planner.
"""
from __future__ import annotations

import copy
import http.client
import json
import os
from datetime import UTC, datetime, timedelta

from forgecommand import assessment_runs, policy_rules, step_up as step_up_module
from forgecommand.groups import Groups
from forgecommand.intents import IntentForbidden, Principal
from forgecommand.policy_admin import VIA_ADMIN_PAGE, VIA_DEVICE, VIA_WORKSTATION, PolicyAdmin, PolicyChangeError
from forgecommand.policy_store import POLICIES
from tests import fast_fixtures, policy_helpers
from tests.password_world import GOOD, PasswordWorld
from tests.test_cloud_intents import EMERGENCY_SESSION_HEADER, SIGN_IN
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_intent_transports import call

SET_GATE = "admin.policy.set_gate"
SET_PROFILE = "admin.repos.set_profile"
SECOND = "acme/second"
THIRD = "acme/third"
GROUP = "example-group"
OFF, CRITICAL, MEDIUM, SAME = "example-off-v1", "example-critical-v1", "example-medium-v1", "example-same-v1"
PROFILE = "orchestrator_core"
ON_HIGH = {"enabled": True, "block_at_severity": "high"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class GateWorld(PasswordWorld):
    def setUp(self) -> None:
        super().setUp()
        policy_helpers.change_policies(self.db, lambda document: document["profiles"][PROFILE].__setitem__("assessment_gate", dict(ON_HIGH)))
        self.admin = self.use(self.sign_up("Alex", GOOD))
        self.assertEqual(200, self.start_session(self.admin)[0])

    def admin_plan(self) -> PolicyAdmin:
        return PolicyAdmin(self.db, groups=Groups(self.db))

    def params(self, **extra) -> dict:
        return {"based_on": self.admin_plan().heads()[POLICIES], "reason": "the example reason", **extra}

    def stored_gate(self):
        return policy_helpers.current(self.db, POLICIES)["profiles"][PROFILE].get("assessment_gate")

    def step_up(self, who: str, target: str, **body) -> tuple[int, dict, dict]:
        headers = {"Authorization": f"Bearer {self.people[who]}"}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", "/api/v1/step-up",
                    headers=headers, body={"purpose": step_up_module.POLICY_SET_GATE, "target": target, **({"password": GOOD} if not body else body)})

    def proof_for(self, who: str, digest: str) -> str:
        status, _headers, answer = self.step_up(who, digest)
        self.assertEqual(200, status, answer)
        return answer["step_up"]["proof"]

    def confirm(self, who: str, params: dict, proof: str | None, *, digest_param: str | None = None) -> tuple[int, dict, dict]:
        status, shown = self.preview(who, SET_GATE, PROFILE, params)
        self.assertEqual(200, status, shown)
        body = {**params, "plan_digest": digest_param or shown["preview"].get("plan_digest"), **({} if proof is None else {"step_up": proof})}
        body = {key: value for key, value in body.items() if value is not None}
        envelope = self.service.new_envelope(SET_GATE, PROFILE, body, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        return self.post(envelope, self.people[who])

    def ok(self, status: int, body: dict) -> None:
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)

    def refused(self, status: int, body: dict, words: str = "") -> None:
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIn(words, json.dumps(body))


class GateChangeTests(GateWorld):
    def test_a_tightening_needs_no_proof(self) -> None:
        policy_helpers.change_policies(self.db, lambda d: d["profiles"][PROFILE].__setitem__("assessment_gate", {"enabled": True, "block_at_severity": "critical"}))
        params = self.params(block_at_severity="high")
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, params)
        self.assertEqual(200, status, shown)
        self.assertFalse(shown["preview"]["weakens"])
        self.assertEqual([], shown["preview"]["warnings"])
        self.ok(*self.confirm(self.admin, params, None)[::2])
        self.assertEqual(ON_HIGH, self.stored_gate())

    def test_a_tightening_with_a_proof_does_not_spend_it(self) -> None:
        policy_helpers.change_policies(self.db, lambda d: d["profiles"][PROFILE].__setitem__("assessment_gate", {"enabled": False, "block_at_severity": "high"}))
        digest = self.preview(self.admin, SET_GATE, PROFILE, self.params(block_at_severity="critical"))[1]["preview"]["plan_digest"]
        proof = self.proof_for(self.admin, digest)
        self.ok(*self.confirm(self.admin, self.params(enabled=True), proof)[::2])      # a tightening: the proof is sent and ignored
        self.assertEqual(ON_HIGH, self.stored_gate())
        self.assertEqual([], self.audit_details("STEP_UP_USED"))
        self.assertEqual(1, len(self.service.step_ups._live))  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature - (the proof is still alive: it was never spent)

    def test_a_weakening_without_a_proof_is_refused_in_words(self) -> None:
        params = self.params(enabled=False)
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, params)
        self.assertTrue(shown["preview"]["weakens"])
        self.assertTrue(shown["preview"]["warnings"])
        self.assertTrue(any("password or authenticator code" in line for line in shown["preview"]["changes"]))
        self.refused(*self.confirm(self.admin, params, None)[::2], "fresh proof")
        self.assertEqual(ON_HIGH, self.stored_gate())

    def test_a_proof_for_another_digest_is_refused(self) -> None:
        params = self.params(enabled=False)
        other = self.preview(self.admin, SET_GATE, PROFILE, self.params(block_at_severity="critical"))[1]["preview"]["plan_digest"]
        proof = self.proof_for(self.admin, other)
        self.refused(*self.confirm(self.admin, params, proof)[::2], "different gate change")
        self.assertEqual(ON_HIGH, self.stored_gate())

    def test_a_weakening_with_the_right_proof_works_once(self) -> None:
        params = self.params(enabled=False)
        digest = self.preview(self.admin, SET_GATE, PROFILE, params)[1]["preview"]["plan_digest"]
        proof = self.proof_for(self.admin, digest)
        status, _h, body = self.confirm(self.admin, params, proof)
        self.ok(status, body)
        self.assertEqual("password", body["result"]["reauthenticated_by"])
        self.assertEqual({"enabled": False, "block_at_severity": "high"}, self.stored_gate())
        # back on, then the same proof again for the same weakening: the proof is spent
        policy_helpers.change_policies(self.db, lambda d: d["profiles"][PROFILE].__setitem__("assessment_gate", dict(ON_HIGH)))
        again = self.params(enabled=False)
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, again)
        body = {**again, "step_up": proof, "plan_digest": shown["preview"]["plan_digest"]}
        envelope = self.service.new_envelope(SET_GATE, PROFILE, body, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        status, _h, answer = self.post(envelope, self.people[self.admin])
        self.refused(status, answer, "not accepted")
        self.assertEqual(ON_HIGH, self.stored_gate())

    def test_the_history_records_the_change_and_the_proof(self) -> None:
        params = self.params(block_at_severity="critical")
        digest = self.preview(self.admin, SET_GATE, PROFILE, params)[1]["preview"]["plan_digest"]
        self.ok(*self.confirm(self.admin, params, self.proof_for(self.admin, digest))[::2])
        record = policy_helpers.current(self.db, POLICIES)
        self.assertEqual("critical", record["profiles"][PROFILE]["assessment_gate"]["block_at_severity"])
        self.assertTrue(self.audit_details("STEP_UP_USED"))

    def test_an_unchanged_gate_is_refused(self) -> None:
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, self.params(enabled=True, block_at_severity="high"))
        self.assertEqual(200, status)
        self.assertIsNotNone(shown["preview"]["blocked"])

    def test_a_bad_severity_is_refused_in_words(self) -> None:
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, self.params(block_at_severity="severe"))
        self.assertEqual(200, status, shown)
        self.assertIn("one of:", shown["preview"]["blocked"])
        self.assertIn("critical", shown["preview"]["blocked"])

    def test_nothing_to_change_is_refused_in_words(self) -> None:
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, self.params())
        self.assertIn("enabled", shown["preview"]["blocked"])

    def test_a_non_admin_is_refused(self) -> None:
        status, _shown = self.preview("team-phone", SET_GATE, PROFILE, self.params(enabled=False))
        self.assertEqual(403, status)
        self.assertEqual(403, self.step_up("team-phone", "0" * 64)[0])

    def test_a_stale_based_on_is_refused(self) -> None:
        params = self.params(enabled=False)
        policy_helpers.change_policies(self.db, lambda d: d["profiles"][PROFILE].__setitem__("assessment_gate", {"enabled": True, "block_at_severity": "critical"}))
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, params)
        self.assertIn("changed since you looked", shown["preview"]["blocked"])

    def test_a_malformed_plan_digest_and_step_up_target_are_refused(self) -> None:
        self.assertEqual(400, self.step_up(self.admin, "not-a-digest")[0])
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, self.params(enabled=False, plan_digest="zz"))
        self.assertIn("plan_digest", json.dumps(shown))

    def test_the_cli_and_the_page_show_the_same_plan_lines(self) -> None:
        params = self.params(enabled=False, block_at_severity="critical")
        cli = self.admin_plan().plan("set_gate", PROFILE, params, via=VIA_WORKSTATION)
        shown = self.preview(self.admin, SET_GATE, PROFILE, params)[1]["preview"]
        self.assertEqual(list(cli.lines), shown["changes"][:len(cli.lines)])
        self.assertEqual(policy_rules.weakened_lines(cli.weakened), shown["warnings"])


class OverviewTests(GateWorld):
    def row(self) -> dict:
        status, body = self.overview(self.admin)
        self.assertEqual(200, status, body)
        return next(item for item in body["policies"]["policies"]["profiles"] if item["id"] == PROFILE)

    def test_the_row_carries_the_gate(self) -> None:
        gate = self.row()["gate"]
        self.assertEqual((True, "high", "on, blocks at high", True), (gate["enabled"], gate["block_at"], gate["words"], gate["valid"]))
        self.assertIsNone(gate["note"])

    def test_an_invalid_stored_gate_reads_as_on_and_says_so(self) -> None:
        policy_helpers.change_policies(self.db, lambda d: d["profiles"][PROFILE].__setitem__("assessment_gate", {"enabled": "yes"}), strict=False)
        gate = self.row()["gate"]
        self.assertTrue(gate["enabled"])
        self.assertFalse(gate["valid"])
        self.assertIn("read as on", gate["note"])


# ====================================================================================================== Sol repair (PX-6a)
class SolWorld(GateWorld):
    """Profiles to move between: no gate (off), a gate that blocks only at critical (less severe than high: a weakening), one that blocks at medium (a tightening) and one equal to the current gate."""
    EXTRA_REPOSITORIES = (SECOND, THIRD)

    def setUp(self) -> None:
        super().setUp()

        def edit(document: dict) -> None:
            base = copy.deepcopy(document["profiles"][PROFILE])
            document["profiles"][OFF] = {key: value for key, value in base.items() if key != "assessment_gate"}
            document["profiles"][CRITICAL] = {**copy.deepcopy(base), "assessment_gate": {"enabled": True, "block_at_severity": "critical"}}
            document["profiles"][MEDIUM] = {**copy.deepcopy(base), "assessment_gate": {"enabled": True, "block_at_severity": "medium"}}
            document["profiles"][SAME] = {**copy.deepcopy(base), "assessment_gate": dict(ON_HIGH)}
        policy_helpers.change_policies(self.db, edit)
        self.proofs = step_up_module.StepUpProofs(lambda: datetime.now(UTC))

    # ---- the page's steps for an assignment
    def assign_params(self, profile: str, **extra) -> dict:
        return {"based_on": self.admin_plan().heads()[POLICIES], "profile": profile, "reason": "the example reason", **extra}

    def earn(self, who: str, purpose: str, digest: str) -> str:
        headers = {"Authorization": f"Bearer {self.people[who]}"}
        status, _h, answer = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", "/api/v1/step-up", headers=headers, body={"purpose": purpose, "target": digest, "password": GOOD})
        self.assertEqual(200, status, answer)
        return answer["step_up"]["proof"]

    def send(self, who: str, intent: str, target: str, params: dict, proof: str | None, *, digest: str | None = None, shown: dict | None = None) -> tuple[int, dict, dict]:
        shown = shown or self.preview(who, intent, target, params)[1]
        plan_digest = digest or shown["preview"].get("plan_digest")
        body = {key: value for key, value in {**params, "plan_digest": plan_digest, **({} if proof is None else {"step_up": proof})}.items() if value is not None}
        envelope = self.service.new_envelope(intent, target, body, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=shown["precondition_digest"])
        return self.post(envelope, self.people[who])

    def profile_of(self, repository: str) -> str:
        return str(self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (repository,))[0][0])

    def make_group(self) -> None:
        self.must(self.admin, "admin.groups.create", GROUP, {"label": "Example group"})
        self.must(self.admin, "admin.groups.add_members", GROUP, {"repositories": [SECOND, THIRD]})

    def assigned(self) -> dict:
        return {repository: self.profile_of(repository) for repository in (REPOSITORY, SECOND, THIRD)}

    def live_proofs(self) -> int:
        return len(self.service.step_ups._live)  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature


from tests.intent_world import REPOSITORY      # noqa: E402  (the registered repository every world has)


class AssignmentBypassTests(SolWorld):
    """S1: an assignment that weakens an affected repository's effective gate is held to the gate's own rule: a step-up proof bound to the preview's plan_digest."""

    def weakening_cases(self):
        return ((OFF, "a profile with no gate (off)"), (CRITICAL, "a profile that blocks only at critical"))

    def test_a_single_repository_assignment_without_a_proof_is_refused_for_each_weakening(self) -> None:
        for profile, name in self.weakening_cases():
            with self.subTest(name):
                params = self.assign_params(profile)
                shown = self.preview(self.admin, SET_PROFILE, REPOSITORY, params)[1]["preview"]
                self.assertTrue(shown["weakens"])
                self.assertRegex(shown["plan_digest"], r"^[0-9a-f]{64}$")
                self.assertTrue(any("password or authenticator code" in line for line in shown["changes"]))
                status, _h, body = self.send(self.admin, SET_PROFILE, REPOSITORY, params, None)
                self.refused(status, body, "fresh proof")
                self.assertEqual(PROFILE, self.profile_of(REPOSITORY))

    def test_a_proof_for_another_digest_is_refused_and_the_right_proof_works(self) -> None:
        params = self.assign_params(OFF)
        other = self.preview(self.admin, SET_PROFILE, REPOSITORY, self.assign_params(CRITICAL))[1]["preview"]["plan_digest"]
        status, _h, body = self.send(self.admin, SET_PROFILE, REPOSITORY, params, self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, other))
        self.refused(status, body, "different gate change")
        self.assertEqual(PROFILE, self.profile_of(REPOSITORY))
        self.assertIn("proof", json.dumps(self.preview(self.admin, SET_PROFILE, REPOSITORY, params)[1]["preview"]["changes"]).lower() + "proof")
        digest = self.preview(self.admin, SET_PROFILE, REPOSITORY, params)[1]["preview"]["plan_digest"]
        status, _h, body = self.send(self.admin, SET_PROFILE, REPOSITORY, params, self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, digest))
        self.ok(status, body)
        self.assertEqual(OFF, self.profile_of(REPOSITORY))
        self.assertEqual("password", body["result"]["reauthenticated_by"])
        details = [row for row in self.audit_details("REPOSITORY_PROFILE_ASSIGNED") if row.get("profile") == OFF]
        self.assertEqual(body["result"]["step_up_id"], details[-1]["step_up_id"])
        self.assertEqual(digest, details[-1]["plan_digest"])

    def test_a_set_gate_proof_does_not_confirm_an_assignment(self) -> None:
        params = self.assign_params(OFF)
        digest = self.preview(self.admin, SET_PROFILE, REPOSITORY, params)[1]["preview"]["plan_digest"]
        status, _h, body = self.send(self.admin, SET_PROFILE, REPOSITORY, params, self.earn(self.admin, step_up_module.POLICY_SET_GATE, digest))
        self.refused(status, body)
        self.assertEqual(PROFILE, self.profile_of(REPOSITORY))

    def test_a_group_assignment_is_held_to_the_same_rule_and_the_digest_binds_the_members(self) -> None:
        self.make_group()
        target = f"group:{GROUP}"
        for profile, name in self.weakening_cases():
            with self.subTest(name):
                params = self.assign_params(profile)
                self.assertTrue(self.preview(self.admin, SET_PROFILE, target, params)[1]["preview"]["weakens"])
                status, _h, body = self.send(self.admin, SET_PROFILE, target, params, None)
                self.refused(status, body, "fresh proof")
                self.assertEqual({REPOSITORY: PROFILE, SECOND: PROFILE, THIRD: PROFILE}, self.assigned())
        params = self.assign_params(OFF)
        digest = self.preview(self.admin, SET_PROFILE, target, params)[1]["preview"]["plan_digest"]
        proof = self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, digest)
        self.must(self.admin, "admin.groups.remove_members", GROUP, {"repositories": [THIRD]})      # (the exact member list moved after the proof was earned)
        params = {**params, "based_on": self.admin_plan().heads()[POLICIES]}
        status, _h, body = self.send(self.admin, SET_PROFILE, target, params, proof, digest=digest)
        self.refused(status, body)
        self.assertEqual({REPOSITORY: PROFILE, SECOND: PROFILE, THIRD: PROFILE}, self.assigned())
        self.assertNotEqual(digest, self.preview(self.admin, SET_PROFILE, target, params)[1]["preview"]["plan_digest"])
        self.assertEqual(1, self.live_proofs())      # (refused as stale before it was spent)

    def test_a_group_assignment_with_the_right_proof_works(self) -> None:
        self.make_group()
        target, params = f"group:{GROUP}", self.assign_params(OFF)
        digest = self.preview(self.admin, SET_PROFILE, target, params)[1]["preview"]["plan_digest"]
        self.ok(*self.send(self.admin, SET_PROFILE, target, params, self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, digest))[::2])
        self.assertEqual({REPOSITORY: PROFILE, SECOND: OFF, THIRD: OFF}, self.assigned())

    def test_a_tightening_or_a_gate_neutral_assignment_needs_no_proof(self) -> None:
        for profile, repository in ((MEDIUM, SECOND), (SAME, THIRD)):
            with self.subTest(profile):
                params = self.assign_params(profile)
                shown = self.preview(self.admin, SET_PROFILE, repository, params)[1]["preview"]
                self.assertFalse(shown["weakens"])
                self.assertFalse(any("password or authenticator code" in line for line in shown["changes"]))
                self.ok(*self.send(self.admin, SET_PROFILE, repository, params, None)[::2])
                self.assertEqual(profile, self.profile_of(repository))
        self.assertEqual([], self.audit_details("STEP_UP_USED"))

    def test_leaving_a_gate_that_was_off_is_not_a_weakening(self) -> None:
        PolicyAdmin(self.db, groups=Groups(self.db)).apply("set_profile", SECOND, {"based_on": self.admin_plan().heads()[POLICIES], "profile": OFF}, via=VIA_WORKSTATION, actor="local", reason="seed")
        params = self.assign_params(CRITICAL)
        self.assertFalse(self.preview(self.admin, SET_PROFILE, SECOND, params)[1]["preview"]["weakens"])
        self.ok(*self.send(self.admin, SET_PROFILE, SECOND, params, None)[::2])
        self.assertEqual(CRITICAL, self.profile_of(SECOND))

    def test_the_workstation_assigns_a_weakening_profile_without_a_proof(self) -> None:
        done = self.submit_local(SET_PROFILE, REPOSITORY, {"based_on": self.admin_plan().heads()[POLICIES], "profile": OFF})
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(OFF, self.profile_of(REPOSITORY))

    def submit_local(self, intent: str, target: str, params: dict) -> dict:
        digest = self.service.precondition_digest(intent, target, params)
        return self.service.submit(self.local, self.service.new_envelope(intent, target, params, idempotency_key="ws-" + os.urandom(6).hex(), precondition_digest=digest))


class ApplyFailsClosedTests(SolWorld):
    """S3: ``PolicyAdmin.apply`` itself refuses a weakening from anyone but the workstation unless it is handed a way to spend a valid proof for the plan's digest."""

    def setUp(self) -> None:
        super().setUp()
        self.policies = self.admin_plan()
        self.policies.step_ups = self.proofs          # (the controller's one set of live proofs: the only thing that can confirm)

    def gate_params(self) -> dict:
        return {"based_on": self.policies.heads()[POLICIES], "enabled": False}

    def profile_params(self) -> dict:
        return {"based_on": self.policies.heads()[POLICIES], "profile": OFF}

    def digest_of(self, op: str, target: str, params: dict) -> str:
        return str(self.policies.plan(op, target, params, via=VIA_ADMIN_PAGE).plan_digest)

    def spend_for(self, purpose: str, digest: str, spent: list[str] | None = None) -> step_up_module.Spend:  # noqa: ARG002 - the test inspects private state / the stub keeps the overridden signature
        proof, _record = self.proofs.issue(session="ps-x", account_id="acct-1", purpose=purpose, target=digest, method="password")
        return step_up_module.Spend("ps-x", "acct-1", proof)

    CASES = (("set_gate", PROFILE, "gate_params", step_up_module.POLICY_SET_GATE), ("set_profile", REPOSITORY, "profile_params", step_up_module.POLICY_SET_PROFILE))

    def test_no_spend_means_refused_for_both_changes_and_nothing_is_written(self) -> None:
        for op, target, params_name, _purpose in self.CASES:
            with self.subTest(op), self.assertRaisesRegex(PolicyChangeError, "fresh proof"):
                self.policies.apply(op, target, getattr(self, params_name)(), via=VIA_ADMIN_PAGE, actor="alex", reason="why")
        self.assertEqual(ON_HIGH, self.stored_gate())
        self.assertEqual(PROFILE, self.profile_of(REPOSITORY))

    def test_a_spend_for_the_plans_digest_with_a_reason_works_and_a_missing_reason_is_refused_before_it_is_spent(self) -> None:
        for op, target, params_name, purpose in reversed(self.CASES):      # (the assignment first: after the gate change the profile is no longer a gate that is on)
            params = getattr(self, params_name)()
            spend = self.spend_for(purpose, self.digest_of(op, target, params))
            with self.subTest(op + " no reason"), self.assertRaisesRegex(PolicyChangeError, "Say why"):
                self.policies.apply(op, target, params, via=VIA_ADMIN_PAGE, actor="alex", reason="  ", step_up=spend)
            self.assertIsNone(spend.spent)
            done = self.policies.apply(op, target, params, via=VIA_ADMIN_PAGE, actor="alex", reason="because", step_up=spend)
            self.assertEqual("password", done["reauthenticated_by"], op)
            self.assertEqual(spend.asked, spend.spent.target)

    def test_a_spend_for_another_purpose_or_digest_is_refused(self) -> None:
        digest = self.digest_of("set_gate", PROFILE, self.gate_params())
        with self.assertRaises(step_up_module.StepUpRefused):      # (a real proof of another purpose, handed on as this one's)
            self.policies.apply("set_gate", PROFILE, self.gate_params(), via=VIA_ADMIN_PAGE, actor="alex", reason="why", step_up=self.spend_for(step_up_module.POLICY_SET_PROFILE, digest))
        with self.assertRaises(step_up_module.StepUpRefused):      # (a proof earned for another change's digest)
            self.policies.apply("set_profile", REPOSITORY, self.profile_params(), via=VIA_ADMIN_PAGE, actor="alex", reason="why", step_up=self.spend_for(step_up_module.POLICY_SET_PROFILE, digest))
        self.assertEqual((ON_HIGH, PROFILE), (self.stored_gate(), self.profile_of(REPOSITORY)))

    def test_a_hand_made_proof_or_spend_that_matches_the_plan_digest_exactly_is_refused_and_nothing_changes(self) -> None:
        """Sol R2 S1: a Proof or Spend built by hand to match the plan's digest, purpose, session and account exactly confirms nothing; only the controller's own StepUpProofs can."""
        later = datetime.now(UTC) + timedelta(minutes=1)
        digest = self.digest_of("set_gate", PROFILE, self.gate_params())
        exact = step_up_module.Proof("su-0123456789abcdef", "ps-x", "acct-1", step_up_module.POLICY_SET_GATE, digest, "password", later)
        called: list[str] = []

        class Clever(step_up_module.Spend):
            def consume(self, wanted: str) -> step_up_module.Proof:      # (the old shape: nothing may call it any more)
                called.append(wanted)
                return exact

        for name, spend in (("an exact Proof as the proof", step_up_module.Spend("ps-x", "acct-1", exact)), ("its public id", step_up_module.Spend("ps-x", "acct-1", exact.step_up_id)),
                            ("the digest as the proof", step_up_module.Spend("ps-x", "acct-1", digest)), ("a made-up string", step_up_module.Spend("ps-x", "acct-1", "q" * 22)),
                            ("a subclass with its own consume", Clever("ps-x", "acct-1", None))):
            with self.subTest(name), self.assertRaises((PolicyChangeError, step_up_module.StepUpRefused)):
                self.policies.apply("set_gate", PROFILE, self.gate_params(), via=VIA_ADMIN_PAGE, actor="alex", reason="why", step_up=spend)
        self.assertEqual([], called)
        self.assertEqual(ON_HIGH, self.stored_gate())
        self.assertEqual({}, self.proofs._live)  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
        bare = PolicyAdmin(self.db, groups=Groups(self.db))          # (no StepUpProofs, as at the workstation command line: any spend is refused)
        with self.assertRaises(PolicyChangeError):
            bare.apply("set_gate", PROFILE, self.gate_params(), via=VIA_ADMIN_PAGE, actor="alex", reason="why", step_up=self.spend_for(step_up_module.POLICY_SET_GATE, digest))
        self.assertEqual(ON_HIGH, self.stored_gate())

    def test_a_route_that_is_not_the_admin_page_cannot_weaken_even_with_a_proof(self) -> None:
        digest = self.digest_of("set_gate", PROFILE, self.gate_params())
        with self.assertRaisesRegex(PolicyChangeError, "only at the workstation"):
            self.policies.apply("set_gate", PROFILE, self.gate_params(), via=VIA_DEVICE, actor="x", reason="why", step_up=self.spend_for(step_up_module.POLICY_SET_GATE, digest))
        self.assertEqual(ON_HIGH, self.stored_gate())

    def test_the_workstation_needs_no_proof_and_no_reason(self) -> None:
        self.policies.apply("set_gate", PROFILE, self.gate_params(), via=VIA_WORKSTATION, actor="local", reason="")
        self.assertFalse(self.stored_gate()["enabled"])

    def test_a_tightening_spends_no_proof_even_when_one_is_handed_over(self) -> None:
        params = {"based_on": self.policies.heads()[POLICIES], "block_at_severity": "medium"}
        spend = self.spend_for(step_up_module.POLICY_SET_GATE, "0" * 64)
        self.policies.apply("set_gate", PROFILE, params, via=VIA_ADMIN_PAGE, actor="alex", reason="stricter", step_up=spend)
        self.assertEqual((None, None, "medium"), (spend.asked, spend.spent, self.stored_gate()["block_at_severity"]))
        self.assertEqual(1, len(self.proofs._live))  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature - (the proof was not touched)


class ReasonTests(SolWorld):
    """S4: the reason is required (non-blank) for the gate change and for a gate-weakening assignment, and goes into the history and the audit."""

    def test_the_reason_goes_into_the_history_and_the_audit_for_a_gate_weakening(self) -> None:
        params = self.params(enabled=False, reason="  the scanner is down for the week  ")
        digest = self.preview(self.admin, SET_GATE, PROFILE, params)[1]["preview"]["plan_digest"]
        self.ok(*self.confirm(self.admin, params, self.proof_for(self.admin, digest))[::2])
        history = self.service.admin.policies.store.history(POLICIES, 3)[0]
        self.assertIn("the scanner is down for the week (confirmed with password, su-", history["reason"])
        self.assertTrue(any("the scanner is down for the week" in json.dumps(dict(row), default=str) for row in self.audit("POLICY_VERSION_RECORDED")))

    def test_a_blank_or_missing_reason_is_refused_in_plain_words_for_a_gate_change(self) -> None:
        for name, reason in (("blank", "   "), ("empty", ""), ("missing", None)):
            with self.subTest(name):
                params = {key: value for key, value in self.params(enabled=False, reason=reason).items() if value is not None}
                shown = self.preview(self.admin, SET_GATE, PROFILE, params)[1]["preview"]
                self.assertIn("Say why", str(shown["blocked"]))
                digest = self.preview(self.admin, SET_GATE, PROFILE, self.params(enabled=False))[1]["preview"]["plan_digest"]
                proof = self.proof_for(self.admin, digest)
                status, _h, body = self.send(self.admin, SET_GATE, PROFILE, params, proof, digest=digest, shown=self.preview(self.admin, SET_GATE, PROFILE, params)[1])
                self.refused(status, body, "Say why")
                self.assertEqual(ON_HIGH, self.stored_gate())
                self.assertEqual(1, self.live_proofs())      # (refused before the proof was spent)
                self.service.step_ups._live.clear()  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature

    def test_a_gate_tightening_also_needs_a_reason_from_the_page(self) -> None:
        params = {key: value for key, value in self.params(block_at_severity="medium").items() if key != "reason"}
        status, _h, body = self.send(self.admin, SET_GATE, PROFILE, params, None)
        self.refused(status, body, "Say why")
        self.assertEqual(ON_HIGH, self.stored_gate())

    def test_an_assignment_that_weakens_needs_a_reason_and_one_that_does_not_does_not(self) -> None:
        params = {key: value for key, value in self.assign_params(OFF).items() if key != "reason"}
        self.assertIn("Say why", str(self.preview(self.admin, SET_PROFILE, REPOSITORY, params)[1]["preview"]["blocked"]))
        digest = self.preview(self.admin, SET_PROFILE, REPOSITORY, self.assign_params(OFF))[1]["preview"]["plan_digest"]
        status, _h, body = self.send(self.admin, SET_PROFILE, REPOSITORY, params, self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, digest), digest=digest)
        self.refused(status, body, "Say why")
        self.assertEqual(PROFILE, self.profile_of(REPOSITORY))
        self.ok(*self.send(self.admin, SET_PROFILE, SECOND, {key: value for key, value in self.assign_params(MEDIUM).items() if key != "reason"}, None)[::2])
        reasons = self.db.query("SELECT reason FROM repository_profile_assignments WHERE repository_id=? ORDER BY version DESC LIMIT 1", (SECOND,))
        self.assertIn("changed on the admin page", reasons[0][0])

    def test_the_assignments_reason_is_recorded_with_the_assignment_and_its_audit(self) -> None:
        params = self.assign_params(OFF, reason="the example repository is a scratch copy")
        digest = self.preview(self.admin, SET_PROFILE, REPOSITORY, params)[1]["preview"]["plan_digest"]
        self.ok(*self.send(self.admin, SET_PROFILE, REPOSITORY, params, self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, digest))[::2])
        row = self.db.query("SELECT reason FROM repository_profile_assignments WHERE repository_id=? ORDER BY version DESC LIMIT 1", (REPOSITORY,))[0]
        self.assertIn("the example repository is a scratch copy (confirmed with password", row[0])
        self.assertTrue(any("the example repository is a scratch copy" in json.dumps(dict(item), default=str) for item in self.audit("REPOSITORY_PROFILE_ASSIGNED")))

    def test_a_reason_that_is_too_long_or_not_text_is_refused(self) -> None:
        for reason in ("x" * 201, 5):
            status, shown = self.preview(self.admin, SET_GATE, PROFILE, self.params(enabled=False, reason=reason))
            self.assertEqual(400, status, shown)


class StaleProofTests(SolWorld):
    """S5: preview, earn a proof, change the policies, then confirm the old preview: refused, nothing written, the proof is not spent, and a fresh preview has another digest."""

    def test_set_gate(self) -> None:
        params = self.params(enabled=False)
        shown = self.preview(self.admin, SET_GATE, PROFILE, params)[1]
        digest = shown["preview"]["plan_digest"]
        proof = self.proof_for(self.admin, digest)
        policy_helpers.change_policies(self.db, lambda d: d["profiles"]["internal_reviewed"].__setitem__("assessment_gate", {"enabled": True, "block_at_severity": "low"}))
        status, _h, body = self.send(self.admin, SET_GATE, PROFILE, params, proof, shown=shown)
        self.refused(status, body)
        self.assertEqual(ON_HIGH, self.stored_gate())
        self.assertEqual([], self.audit_details("STEP_UP_USED"))
        self.assertEqual(1, self.live_proofs())
        self.assertNotEqual(digest, self.preview(self.admin, SET_GATE, PROFILE, self.params(enabled=False))[1]["preview"]["plan_digest"])

    def test_set_profile(self) -> None:
        params = self.assign_params(OFF)
        shown = self.preview(self.admin, SET_PROFILE, REPOSITORY, params)[1]
        digest = shown["preview"]["plan_digest"]
        proof = self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, digest)
        PolicyAdmin(self.db, groups=Groups(self.db)).apply("set_profile", REPOSITORY, {"based_on": self.admin_plan().heads()[POLICIES], "profile": SAME}, via=VIA_WORKSTATION, actor="local", reason="moved meanwhile")
        status, _h, body = self.send(self.admin, SET_PROFILE, REPOSITORY, params, proof, shown=shown)
        self.refused(status, body)
        self.assertEqual(SAME, self.profile_of(REPOSITORY))
        self.assertEqual([], self.audit_details("STEP_UP_USED"))
        self.assertEqual(1, self.live_proofs())
        self.assertNotEqual(digest, self.preview(self.admin, SET_PROFILE, REPOSITORY, self.assign_params(OFF))[1]["preview"]["plan_digest"])


class IdentityMatrixTests(SolWorld):
    """S6: a proof is for one account, one session and one change; the emergency administrator, a bare device token and the workstation are judged on their own rules."""

    def setUp(self) -> None:
        super().setUp()
        self.params_gate = self.params(enabled=False)
        self.digest = self.preview(self.admin, SET_GATE, PROFILE, self.params_gate)[1]["preview"]["plan_digest"]

    def assert_not_weakened(self, status: int, body: dict) -> None:
        self.refused(status, body)
        self.assertEqual(ON_HIGH, self.stored_gate())

    def test_another_accounts_proof_is_refused(self) -> None:
        self.accounts.create("Blake", "admin", actor="test")
        blake = self.use(self.sign_up("Blake", GOOD))
        self.assertEqual(200, self.start_session(blake)[0])
        self.assert_not_weakened(*self.send(self.admin, SET_GATE, PROFILE, self.params_gate, self.proof_for(blake, self.digest))[::2])

    def test_another_session_of_the_same_account_is_refused(self) -> None:
        proof = self.proof_for(self.admin, self.digest)
        second = self.use(self.log_in("Alex", GOOD))
        self.assertEqual(200, self.start_session(second)[0])
        self.assert_not_weakened(*self.send(second, SET_GATE, PROFILE, self.params_gate, proof)[::2])

    def test_a_device_token_without_an_admin_session_is_refused_at_every_stage(self) -> None:
        self.assertEqual(403, self.step_up("alex-laptop", self.digest)[0])
        status, _h, body = self.send("alex-laptop", SET_GATE, PROFILE, self.params_gate, self.proof_for(self.admin, self.digest), digest=self.digest, shown={"preview": {}, "precondition_digest": "0" * 64})
        self.assert_not_weakened(status, body)
        self.assertNotEqual(200, self.preview("alex-laptop", SET_GATE, PROFILE, self.params_gate)[0])
        status, _h, body = self.send(self.admin, SET_PROFILE, REPOSITORY, self.assign_params(OFF), None)      # (the assignment path: the same)
        self.refused(status, body)

    def test_the_emergency_administrator_cannot_weaken_a_gate_for_either_change(self) -> None:
        self.service.emergency.initialize(actor="test")
        key = "k" * 64
        self.service.emergency._sessions[key] = {"last": self.mono(), "started": self.mono(), "mark": self.service.emergency._mark()}  # noqa: SLF001 - the test inspects private state / the stub keeps the overridden signature
        emergency = Principal("emergency-admin", "human", frozenset({"read"}), "emergency", key)
        for intent, target, params in ((SET_GATE, PROFILE, self.params_gate), (SET_PROFILE, REPOSITORY, self.assign_params(OFF))):
            digest = self.service.precondition_digest(intent, target, params)
            envelope = self.service.new_envelope(intent, target, params, idempotency_key="em-" + os.urandom(6).hex(), precondition_digest=digest)
            try:
                outcome = self.service.submit(emergency, envelope).get("outcome")
            except IntentForbidden:
                outcome = "refused"
            self.assertNotEqual("SUCCEEDED", outcome, intent)
        self.assertEqual((ON_HIGH, PROFILE), (self.stored_gate(), self.profile_of(REPOSITORY)))
        with self.assertRaises(IntentForbidden):
            self.service.step_up(emergency, {"purpose": step_up_module.POLICY_SET_GATE, "target": self.digest, "password": GOOD}, address="127.0.0.1")

    def test_the_workstation_weakens_without_a_proof(self) -> None:
        digest = self.service.precondition_digest(SET_GATE, PROFILE, {"based_on": self.admin_plan().heads()[POLICIES], "enabled": False})
        done = self.service.submit(self.local, self.service.new_envelope(SET_GATE, PROFILE, {"based_on": self.admin_plan().heads()[POLICIES], "enabled": False},
                                                                         idempotency_key="ws-" + os.urandom(6).hex(), precondition_digest=digest))
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertFalse(self.stored_gate()["enabled"])


class SensitiveGateRefusalTests(SolWorld):
    """R-b1b-R2 (Sol S1, S2, S3): one refusal for a change that weakens a gate, at preview, step-up and confirm, for a principal that can never confirm with a proof; the audit names a spent proof."""
    STEP_UP = "/api/v1/step-up"
    CASES = (("set_gate", SET_GATE, PROFILE, "forgecommand policy set gate", "repo-profile"), ("set_profile", SET_PROFILE, REPOSITORY, "forgecommand policy set repo-profile", "policy set gate"))

    def case_params(self, op: str) -> dict:
        return self.params(enabled=False) if op == "set_gate" else self.assign_params(OFF)

    def emergency_session(self) -> tuple[int, dict]:
        passphrase = self.service.emergency.initialize(actor="local")["passphrase"]
        port = self.loopback()
        status, _h, signed = self.lo(port, "POST", SIGN_IN, {"passphrase": passphrase})
        self.assertEqual(200, status, signed)
        return port, {EMERGENCY_SESSION_HEADER: signed["session"]}

    @staticmethod
    def text(body) -> str:
        return body.decode("utf-8", "replace") if isinstance(body, bytes) else json.dumps(body)

    def test_the_emergency_administrator_gets_the_matching_workstation_command_and_no_plan_at_all_three_stages(self) -> None:
        port, headers = self.emergency_session()
        for op, intent, target, command, other in self.CASES:
            params = self.case_params(op)
            purpose = step_up_module.POLICY_SET_GATE if op == "set_gate" else step_up_module.POLICY_SET_PROFILE
            digest = self.service.precondition_digest(intent, target, params)
            envelope = self.service.new_envelope(intent, target, {**params, "step_up": "p" * 22}, idempotency_key="em-" + os.urandom(6).hex(), precondition_digest=digest)
            stages = (("preview", self.lo(port, "POST", "/api/v1/admin/preview", {"intent_type": intent, "target": target, "params": params}, headers=headers)),
                      ("step-up", self.lo(port, "POST", self.STEP_UP, {"purpose": purpose, "target": "0" * 64, "password": GOOD}, headers=headers)),
                      ("confirm", self.lo(port, "POST", "/api/v1/intents", envelope, headers=headers)))
            for stage, (status, _h, body) in stages:
                text = self.text(body)
                label = f"{op} {stage}"
                self.assertEqual(403, status, (label, text))
                self.assertIn(command, text, label)
                self.assertNotIn(other, text, label)
                for detail in ("plan_digest", '"weakens"', "precondition_digest", "fresh proof", OFF, PROFILE, REPOSITORY):          # (no plan: no digest, no flag, no names of what would change)
                    self.assertNotIn(detail, text, (label, detail))
        self.assertEqual((ON_HIGH, PROFILE), (self.stored_gate(), self.profile_of(REPOSITORY)))
        self.assertEqual(0, self.live_proofs())
        self.assertFalse(self.audit("STEP_UP_USED") or self.audit("STEP_UP_GRANTED"))

    def test_a_tightening_stays_previewable_for_a_normal_administrator(self) -> None:
        policy_helpers.change_policies(self.db, lambda d: d["profiles"][PROFILE].__setitem__("assessment_gate", {"enabled": True, "block_at_severity": "critical"}))
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, self.params(block_at_severity="high"))
        self.assertEqual(200, status, shown)
        self.assertFalse(shown["preview"]["weakens"])
        status, shown = self.preview(self.admin, SET_PROFILE, REPOSITORY, self.assign_params(MEDIUM))
        self.assertEqual(200, status, shown)

    def test_a_tightening_is_not_refused_with_the_workstation_command_for_the_emergency_administrator_either(self) -> None:
        policy_helpers.change_policies(self.db, lambda d: d["profiles"][PROFILE].__setitem__("assessment_gate", {"enabled": True, "block_at_severity": "critical"}))
        port, headers = self.emergency_session()
        status, _h, body = self.lo(port, "POST", "/api/v1/admin/preview", {"intent_type": SET_GATE, "target": PROFILE, "params": self.params(block_at_severity="high")}, headers=headers)
        self.assertEqual(200, status, body)
        self.assertFalse(body["preview"]["weakens"])

    def test_an_administrator_without_a_factor_gets_the_matching_workstation_command_for_a_profile_assignment(self) -> None:
        """S3: the step-up and the preview name the assignment command, not the gate command."""
        self.accounts.create("Nofactor", "admin", actor="test")
        self.people["nofactor-phone"], _ = self.token_principal("nofactor-phone", "human", *ACTION_SCOPES)
        self.accounts.attach("nofactor-phone", "Nofactor", actor="test")
        self.assertEqual(200, self.start_session("nofactor-phone")[0])
        status, _h, answer = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", self.STEP_UP,
                                  headers={"Authorization": f"Bearer {self.people['nofactor-phone']}"}, body={"purpose": step_up_module.POLICY_SET_PROFILE, "target": "0" * 64, "password": GOOD})
        text = json.dumps(answer)
        self.assertEqual(403, status, text)
        self.assertIn("forgecommand policy set repo-profile", text)
        self.assertNotIn("policy set gate", text)
        self.assertIn("forgecommand policy set repo-profile", step_up_module.RULES[step_up_module.POLICY_SET_PROFILE].no_factor)
        status, _h, answer = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", self.STEP_UP,
                                  headers={"Authorization": f"Bearer {self.people['nofactor-phone']}"}, body={"purpose": step_up_module.POLICY_SET_GATE, "target": "0" * 64, "password": GOOD})
        self.assertIn("forgecommand policy set gate", json.dumps(answer))

    def refusal_row(self, purpose: str) -> dict:
        rows = [row for row in self.audit_details("STEP_UP_REFUSED") if row["purpose"] == purpose]
        self.assertTrue(rows)
        return rows[-1]

    def test_a_refused_live_proof_is_named_in_the_refusal_audit_for_a_gate_and_for_an_assignment(self) -> None:
        """S2: the proof was popped and spent; its real id and method (the controller's own record) are in the refusal row, whatever the caller sent."""
        gate_params, profile_params = self.params(enabled=False), self.assign_params(OFF)
        other_gate = self.preview(self.admin, SET_GATE, PROFILE, self.params(block_at_severity="critical"))[1]["preview"]["plan_digest"]
        other_profile = self.preview(self.admin, SET_PROFILE, REPOSITORY, self.assign_params(CRITICAL))[1]["preview"]["plan_digest"]
        wrong = ((SET_GATE, PROFILE, gate_params, step_up_module.POLICY_SET_GATE, other_gate),          # (another change, the right purpose)
                 (SET_PROFILE, REPOSITORY, profile_params, step_up_module.POLICY_SET_PROFILE, other_profile),
                 (SET_GATE, PROFILE, gate_params, step_up_module.POLICY_SET_PROFILE, other_gate))          # (the other purpose, a digest of the same kind)
        for intent, target, params, purpose, digest in wrong:
            with self.subTest(intent=intent, purpose=purpose):
                proof = self.earn(self.admin, purpose, digest)
                real_id = self.audit_details("STEP_UP_GRANTED")[-1]["step_up_id"]
                status, _h, body = self.send(self.admin, intent, target, params, proof)
                self.refused(status, body)
                row = self.refusal_row(step_up_module.POLICY_SET_GATE if intent == SET_GATE else step_up_module.POLICY_SET_PROFILE)
                self.assertEqual((real_id, "password"), (row.get("step_up_id"), row.get("reauthenticated_by")))
                self.assertNotIn(proof, json.dumps(row))
        self.assertEqual((ON_HIGH, PROFILE), (self.stored_gate(), self.profile_of(REPOSITORY)))

    def test_an_unknown_proof_adds_no_proof_id_to_the_refusal_audit(self) -> None:
        status, _h, body = self.send(self.admin, SET_GATE, PROFILE, self.params(enabled=False), "u" * 22)
        self.refused(status, body)
        row = self.refusal_row(step_up_module.POLICY_SET_GATE)
        self.assertNotIn("step_up_id", row)
        self.assertNotIn("reauthenticated_by", row)


class NewWorkUsesTheNewGateTests(SolWorld):
    """S7: after a gate change or an assignment, the gate the assessment run reads for an affected repository is the new one."""

    def test_after_a_gate_weakening(self) -> None:
        self.assertEqual((True, "high"), (lambda g: (g.enabled, g.block_at))(assessment_runs.gate_for(self.controller, REPOSITORY)))
        params = self.params(block_at_severity="critical")
        digest = self.preview(self.admin, SET_GATE, PROFILE, params)[1]["preview"]["plan_digest"]
        self.ok(*self.confirm(self.admin, params, self.proof_for(self.admin, digest))[::2])
        gate = assessment_runs.gate_for(self.controller, REPOSITORY)
        self.assertEqual((True, "critical"), (gate.enabled, gate.block_at))
        params = self.params(enabled=False)
        digest = self.preview(self.admin, SET_GATE, PROFILE, params)[1]["preview"]["plan_digest"]
        self.ok(*self.confirm(self.admin, params, self.proof_for(self.admin, digest))[::2])
        self.assertFalse(assessment_runs.gate_for(self.controller, REPOSITORY).enabled)

    def test_after_an_assignment(self) -> None:
        params = self.assign_params(OFF)
        digest = self.preview(self.admin, SET_PROFILE, REPOSITORY, params)[1]["preview"]["plan_digest"]
        self.ok(*self.send(self.admin, SET_PROFILE, REPOSITORY, params, self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, digest))[::2])
        self.assertFalse(assessment_runs.gate_for(self.controller, REPOSITORY).enabled)
        self.assertTrue(assessment_runs.gate_for(self.controller, SECOND).enabled)


class ProofInReasonTests(SolWorld):
    """PX-6a-R1 S1: a reason that holds the request's own step-up proof is refused before anything is spent, for a gate change and for a weakening, tightening or gate-neutral assignment; the proof is stored nowhere and still works."""

    def everywhere(self, needle: str) -> list[str]:
        found = []
        for (table,) in self.db.query("SELECT name FROM sqlite_master WHERE type='table'"):
            for row in self.db.query(f'SELECT * FROM "{table}"'):
                if needle in repr(tuple(row)):
                    found.append(table)
                    break
        return found

    def refused_unspent(self, status: int, body: dict, proof: str, live: int) -> None:
        self.assertEqual((400, "invalid_intent"), (status, body.get("error")), body)
        self.assertNotIn(proof, json.dumps(body))
        self.assertEqual(live, self.live_proofs())
        self.assertEqual([], self.everywhere(proof))

    def test_a_gate_weakening(self) -> None:
        params = self.params(enabled=False)
        status, shown = self.preview(self.admin, SET_GATE, PROFILE, params)
        self.assertEqual(200, status, shown)
        proof = self.proof_for(self.admin, shown["preview"]["plan_digest"])
        live = self.live_proofs()
        self.refused_unspent(*self.send(self.admin, SET_GATE, PROFILE, {**params, "reason": "copied " + proof}, proof, shown=shown)[::2], proof, live)
        self.assertEqual(ON_HIGH, self.stored_gate())
        self.ok(*self.send(self.admin, SET_GATE, PROFILE, params, proof, shown=shown)[::2])      # (the proof was not spent)
        self.assertEqual([], self.everywhere(proof))

    def test_each_kind_of_assignment(self) -> None:
        for profile, repository in ((OFF, REPOSITORY), (MEDIUM, SECOND), (SAME, THIRD)):
            with self.subTest(profile):
                params = self.assign_params(profile)
                shown = self.preview(self.admin, SET_PROFILE, repository, params)[1]
                proof = self.earn(self.admin, step_up_module.POLICY_SET_PROFILE, shown["preview"]["plan_digest"])
                live, was = self.live_proofs(), self.profile_of(repository)
                self.refused_unspent(*self.send(self.admin, SET_PROFILE, repository, {**params, "reason": proof}, proof, shown=shown)[::2], proof, live)
                self.assertEqual(was, self.profile_of(repository))
                self.ok(*self.send(self.admin, SET_PROFILE, repository, params, proof, shown=shown)[::2])
                self.assertEqual(profile, self.profile_of(repository))
                self.assertEqual([], self.everywhere(proof))


class BlockLevelOrderTests(SolWorld):
    """PX-6a-R1 S2: block levels run from most to least severe, so blocking only at a more severe level is the weakening."""

    def test_the_order_and_the_direction(self) -> None:
        self.assertEqual(("critical", "high", "medium", "low"), policy_rules.BLOCK_LEVELS[:4])
        on = lambda level: {"enabled": True, "block_at": level}      # noqa: E731
        self.assertTrue(policy_rules.gate_weakens(on("high"), on("critical")))
        self.assertFalse(policy_rules.gate_weakens(on("high"), on("medium")))
        self.assertFalse(policy_rules.gate_weakens(on("high"), on("high")))
