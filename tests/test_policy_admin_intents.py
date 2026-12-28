"""Stage 17b.3a (D-028, D-041): the Admin page's Groups, Policies and Limits through the one intent pipeline.

Every change is previewed (what changes, before and after, and every rule it weakens), bound to the state it was computed from, confirmed and audited with its own events.  The
workstation-only changes are refused in the service layer, for an admin session, the emergency administrator, a device token and an automation token alike, with the exact
workstation command, and allowed for the workstation.  The overview never carries a check's program or arguments.
"""
from __future__ import annotations

import json
import os
import unittest

from forgecommand import timeline
from forgecommand.intents import IntentForbidden, Principal
from forgecommand.policy_store import CAPACITY, POLICIES, RETRY, PolicyStore
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.intent_world import REPOSITORY

SECOND = "acme/second"
THIRD = "acme/third"
GROUP = "example-group"
SEEDED_ARGV = ["/usr/bin/example-secret-program", "--token=hunter2"]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PolicyWorld(AdminWorld):
    EXTRA_REPOSITORIES = (SECOND, THIRD)
    CLOUD_ALLOWED = False

    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session()[0])

    def versions(self):
        return PolicyStore(self.db).heads()

    def submit_as(self, principal, intent, target, params):
        digest = self.service.precondition_digest(intent, target, params)
        return self.service.submit(principal, self.service.new_envelope(intent, target, params, idempotency_key="t-" + os.urandom(6).hex(), precondition_digest=digest))

    def emergency_principal(self):
        """The emergency administrator's principal with a live session (as the loopback listener builds it)."""
        self.service.emergency.initialize(actor="test")
        key = "k" * 64
        self.service.emergency._sessions[key] = {"last": self.mono(), "started": self.mono(), "mark": self.service.emergency._mark()}
        return Principal("emergency-admin", "human", frozenset({"read"}), "emergency", key)


class OverviewTests(PolicyWorld):
    def test_the_overview_has_the_three_sections_and_never_carries_a_checks_program_or_arguments(self) -> None:
        self.run_catalog_change()
        status, view = self.overview("alex-phone")
        self.assertEqual(200, status)
        self.assertEqual([], view["groups"]["groups"])
        policies = view["policies"]
        self.assertTrue(policies["readable"])
        self.assertEqual({"policies": 2, "retry": 1, "capacity": 1}, policies["versions"])
        self.assertIn("example/secret-check", policies["policies"]["check_names"])
        self.assertEqual(sorted(["orchestrator_core", "internal_reviewed", "personal_private", "personal_public"]), [item["id"] for item in policies["policies"]["profiles"]])
        profile = next(item for item in policies["policies"]["profiles"] if item["id"] == "orchestrator_core")
        self.assertEqual([SECOND, THIRD, REPOSITORY], profile["repositories"])
        self.assertTrue(profile["requirements"]["human_approval_high"])
        self.assertEqual(19, len(policies["retry"]["rules"]))
        self.assertIn("self_merge", policies["workstation_only"]["authority_flags"])
        self.assertEqual(1, view["limits"]["version"])
        self.assertEqual(2, view["limits"]["read_only"]["worker_limit"])
        self.assertIn("forgecommand setup setting worker_limit --set", view["limits"]["read_only"]["how_to_change"]["worker_limit"])
        everything = json.dumps(view)
        for secret in ("example-secret-program", "hunter2", "/bin/true", "argv"):
            self.assertNotIn(secret, everything)
        audit = json.dumps([dict(row) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type IN ('POLICY_VERSION_RECORDED','INTENT_ACCEPTED')")])
        self.assertNotIn("example-secret-program", audit)
        self.assertNotIn("hunter2", audit)

    def run_catalog_change(self):
        from tests import policy_helpers
        policy_helpers.change_policies(self.db, lambda body: body["check_catalog"]["checks"].__setitem__("example/secret-check", {"argv": SEEDED_ARGV}))

    def test_a_reader_who_is_not_an_admin_sees_none_of_it(self) -> None:
        self.assertEqual(403, self.overview("team-phone")[0])
        self.assertEqual(403, self.preview("team-phone", "admin.policy.set_flag", "orchestrator_core", {"based_on": 1, "flag": "human_approval", "value": True})[0])


class FieldChangeThroughThePipelineTests(PolicyWorld):
    def test_a_flag_change_is_previewed_with_its_weakened_rules_confirmed_and_audited(self) -> None:
        params = {"based_on": 1, "flag": "restricted_parallelism", "value": False}
        status, shown = self.preview("alex-phone", "admin.policy.set_flag", "orchestrator_core", params)
        self.assertEqual(200, status)
        preview = shown["preview"]
        self.assertEqual(("Change a policy flag", "Change the flag", None), (preview["title"], preview["confirm_label"], preview["blocked"]))
        self.assertEqual("Profile orchestrator_core: restricted_parallelism on → off", preview["changes"][0])
        self.assertTrue(any("A new version applies to new work, and a retry also takes it." in line for line in preview["changes"]))
        self.assertFalse(any("new work only" in line for line in preview["changes"]))
        self.assertTrue(any(f"repository {REPOSITORY}: the requirement restricted_parallelism is turned off" in line for line in preview["warnings"]))
        done = self.must("alex-phone", "admin.policy.set_flag", "orchestrator_core", params)
        self.assertEqual({"policies": 2}, done["result"]["versions"])
        self.assertFalse(self.controller.policy_body["profiles"]["orchestrator_core"]["restricted_parallelism"])
        self.assertTrue(done["result"]["weakened"])
        recorded = json.loads(self.audit("POLICY_VERSION_RECORDED")[-1]["details_json"])
        self.assertEqual(("policies", 2, "admin-page", "set_flag"), (recorded["document"], recorded["version"], recorded["source"], recorded["change"]))
        self.assertEqual("alex-phone", self.audit("POLICY_VERSION_RECORDED")[-1]["actor"])

    def test_a_stale_preview_is_refused_and_nothing_changes(self) -> None:
        params = {"based_on": 1, "flag": "restricted_parallelism", "value": False}
        status, shown = self.preview("alex-phone", "admin.policy.set_flag", "orchestrator_core", params)
        self.must("alex-phone", "admin.policy.set_flag", "personal_private", {"based_on": 1, "flag": "human_approval", "value": True})        # moves the version
        envelope = self.service.new_envelope("admin.policy.set_flag", "orchestrator_core", params, idempotency_key="stale-1", precondition_digest=shown["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(412, status, body)
        self.assertTrue(self.controller.policy_body["profiles"]["orchestrator_core"]["restricted_parallelism"])
        self.assertEqual(2, self.versions()[POLICIES])

    def test_a_stale_based_on_with_a_fresh_preview_is_refused_by_the_service(self) -> None:
        self.must("alex-phone", "admin.policy.set_flag", "personal_private", {"based_on": 1, "flag": "human_approval", "value": True})
        status, shown = self.preview("alex-phone", "admin.policy.set_flag", "orchestrator_core", {"based_on": 1, "flag": "restricted_parallelism", "value": False})
        self.assertEqual(200, status)
        self.assertIn("changed since you looked", shown["preview"]["blocked"])
        envelope = self.service.new_envelope("admin.policy.set_flag", "orchestrator_core", {"based_on": 1, "flag": "restricted_parallelism", "value": False}, idempotency_key="stale-2",
                                             precondition_digest=shown["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertNotEqual(200, status, body)
        self.assertTrue(self.controller.policy_body["profiles"]["orchestrator_core"]["restricted_parallelism"])

    def test_retry_limits_and_profiles_through_the_pipeline(self) -> None:
        self.must("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 1, "max_retries": 1, "delays": [30]})
        self.assertEqual(1, self.controller.retry_policy_body["rules"]["TIMEOUT"]["max_retries"])
        self.must("alex-phone", "admin.policy.create_profile", "example-strict-v1", {"based_on": 1, "layer": "operating"})
        self.must("alex-phone", "admin.policy.set_limit", "example-strict-v1", {"based_on": 2, "limit": "attempt_limit", "value": 2})
        self.must("alex-phone", "admin.policy.set_allowlist", "example-strict-v1", {"based_on": 3, "dimension": "machine", "values": ["local"]})
        self.must("alex-phone", "admin.policy.create_profile", "example-copy-v1", {"based_on": 4, "layer": "policy", "source": "orchestrator_core", "operating": "example-strict-v1"})
        self.must("alex-phone", "admin.repos.set_profile", SECOND, {"based_on": 5, "profile": "example-copy-v1"})
        self.assertEqual("example-copy-v1", self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (SECOND,))[0][0])
        status, shown = self.preview("alex-phone", "admin.policy.delete_profile", "example-copy-v1", {"based_on": 5})
        self.assertIn("is used by", shown["preview"]["blocked"])

    def test_option_intents_validate_preview_and_apply_with_weakened_listed(self) -> None:
        self.must("alex-phone", "admin.policy.create_profile", "example-strict-v1", {"based_on": 1, "layer": "operating"})
        self.must("alex-phone", "admin.policy.set_operating_option", "example-strict-v1", {"based_on": 2, "minimum_review": "CROSS_MODEL", "verification_depth": "FULL", "min_qualification_kind": "STANDARD"})
        status, shown = self.preview("alex-phone", "admin.policy.set_operating_option", "example-strict-v1", {"based_on": 3, "minimum_review": None})
        self.assertEqual(200, status)
        self.assertTrue(any("minimum review changes from CROSS_MODEL to none" in line for line in shown["preview"]["warnings"]))
        self.must("alex-phone", "admin.policy.set_operating_option", "example-strict-v1", {"based_on": 3, "minimum_review": None})
        entry = self.controller.policy_body["operating_profiles"]["example-strict-v1"]
        self.assertEqual((None, "FULL", "STANDARD"), (entry.get("review"), entry["verification"]["minimum_depth"], entry["min_qualification_kind"]))
        self.must("alex-phone", "admin.policy.set_profile_option", "orchestrator_core", {"based_on": 4, "operating": "example-strict-v1"})
        status, shown = self.preview("alex-phone", "admin.policy.set_profile_option", "orchestrator_core", {"based_on": 5, "operating": None})
        self.assertTrue(any("is detached" in line for line in shown["preview"]["warnings"]))
        self.must("alex-phone", "admin.policy.set_profile_option", "orchestrator_core", {"based_on": 5, "min_qualification_kind": "EXTENDED"})
        self.assertEqual("EXTENDED", self.controller.policy_body["profiles"]["orchestrator_core"]["min_qualification_kind"])
        status, shown = self.preview("alex-phone", "admin.policy.set_profile_option", "orchestrator_core", {"based_on": 6, "min_qualification_kind": "QUICK"})
        self.assertTrue(any("minimum qualification changes from EXTENDED to QUICK" in line for line in shown["preview"]["warnings"]))

    def test_a_review_rule_intent_takes_a_position(self) -> None:
        self.must("alex-phone", "admin.policy.create_review_policy", "example-review", {"based_on": 1})
        self.must("alex-phone", "admin.policy.set_review_rule", "example-review", {"based_on": 2, "rule_id": "extra", "mode": "CROSS_MODEL", "risk": ["HIGH"], "position": 1})
        rules = self.controller.policy_body["review_policies"]["example-review"]["rules"]
        self.assertEqual(["extra", "legacy-default"], [rule["rule_id"] for rule in rules])

    def test_option_intents_refuse_a_bad_request_in_plain_words(self) -> None:
        for intent, target, params, words in (
                ("admin.policy.set_profile_option", "orchestrator_core", {"based_on": 1}, "exactly one option"),
                ("admin.policy.set_profile_option", "orchestrator_core", {"based_on": 1, "min_qualification_kind": "QUICK", "operating": None}, "exactly one option"),
                ("admin.policy.set_profile_option", "orchestrator_core", {"based_on": 1, "operating": "example-missing-v1"}, "There is no operating profile called"),
                ("admin.policy.set_operating_option", "example-missing-v1", {"based_on": 1, "minimum_review": "CROSS_MODEL"}, "There is no operating profile called"),
                ("admin.policy.set_operating_option", "example-missing-v1", {"based_on": 1}, "Say what to change"),
                ("admin.policy.set_retry", "TIMEOUT", {"based_on": 1, "remove": True}, "only together with operating"),
                ("admin.policy.set_retry", "TIMEOUT", {"based_on": 1, "operating": "example-missing-v1", "max_retries": 1}, "There is no operating profile called"),
                ("admin.limits.set_pool", "example-pool", {"based_on": 1, "scope": "all", "limit": 1, "on_unknown": "ignore"}, "on_unknown is one of")):
            with self.subTest(intent=intent, params=params):
                status, shown = self.preview("alex-phone", intent, target, params)
                self.assertIn(words, json.dumps(shown))

    def test_the_operating_retry_overlay_and_pool_on_unknown_through_the_pipeline(self) -> None:
        self.must("alex-phone", "admin.policy.create_profile", "example-strict-v1", {"based_on": 1, "layer": "operating"})
        self.must("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 2, "operating": "example-strict-v1", "max_retries": 1, "action": "FAIL"})
        self.assertEqual({"max_retries": 1, "action": "FAIL"}, self.controller.policy_body["operating_profiles"]["example-strict-v1"]["retry"]["TIMEOUT"])
        self.assertEqual(1, self.versions()[RETRY])
        status, shown = self.preview("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 3, "operating": "example-strict-v1", "remove": True})
        self.assertTrue(any("retry rule for TIMEOUT is removed" in line for line in shown["preview"]["warnings"]))
        self.must("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 3, "operating": "example-strict-v1", "remove": True})
        self.must("alex-phone", "admin.limits.set_pool", "example-pool", {"based_on": 1, "scope": "all", "limit": 2})
        status, shown = self.preview("alex-phone", "admin.limits.set_pool", "example-pool", {"based_on": 2, "limit": 2, "on_unknown": "match"})
        self.assertTrue(any("on_unknown" in line for line in shown["preview"]["warnings"]))
        self.must("alex-phone", "admin.limits.set_pool", "example-pool", {"based_on": 2, "limit": 2, "on_unknown": "match"})
        self.assertEqual("match", PolicyStore(self.db).current(CAPACITY).document["pools"][0]["on_unknown"])

    def test_pools_through_the_pipeline_and_a_raise_or_removal_is_listed_as_weakened(self) -> None:
        self.must("alex-phone", "admin.limits.set_pool", "example-pool", {"based_on": 1, "scope": "repository", "value": REPOSITORY, "limit": 1})
        status, shown = self.preview("alex-phone", "admin.limits.set_pool", "example-pool", {"based_on": 2, "limit": 3})
        self.assertTrue(any("capacity pool example-pool is raised from 1 to 3" in line for line in shown["preview"]["warnings"]))
        status, shown = self.preview("alex-phone", "admin.limits.remove_pool", "example-pool", {"based_on": 2})
        self.assertTrue(any("capacity pool example-pool (limit 1) is removed" in line for line in shown["preview"]["warnings"]))
        # ECO-D-324: removing the last pool says no pool limits that work any more (the remaining-pools sentence is for one of several)
        self.assertIn("No pool limits that work together any more. The worker limit and each model's slots still apply.", str(shown["preview"]))
        self.assertNotIn("Nothing limits that work together any more.", str(shown["preview"]))
        self.must("alex-phone", "admin.limits.remove_pool", "example-pool", {"based_on": 2})
        self.assertEqual([], PolicyStore(self.db).current(CAPACITY).document["pools"])
        self.assertTrue(self.audit("CAPACITY_POLICY_CHANGED"))
        self.assertEqual(2, len(self.audit("CAPACITY_POLICY_CHANGED")))

    def test_removing_one_of_two_pools_does_not_say_nothing_limits_that_work(self) -> None:
        self.must("alex-phone", "admin.limits.set_pool", "all-work-pool", {"based_on": 1, "scope": "all", "limit": 4})
        self.must("alex-phone", "admin.limits.set_pool", "repo-pool", {"based_on": 2, "scope": "repository", "value": REPOSITORY, "limit": 1})
        status, shown = self.preview("alex-phone", "admin.limits.remove_pool", "repo-pool", {"based_on": 3})
        text = json.dumps(shown["preview"])
        self.assertNotIn("Nothing limits", text)
        self.assertIn("The remaining pools and the worker limit still apply to it.", text)
        self.must("alex-phone", "admin.limits.remove_pool", "repo-pool", {"based_on": 3})
        self.assertEqual(["all-work-pool"], [pool["pool_id"] for pool in PolicyStore(self.db).current(CAPACITY).document["pools"]])
        status, shown = self.preview("alex-phone", "admin.limits.remove_pool", "all-work-pool", {"based_on": 4})
        text = json.dumps(shown["preview"])
        self.assertNotIn("Nothing limits", text)
        self.assertIn("No pool limits that work together any more. The worker limit and each model's slots still apply.", text)

    def test_the_field_level_intents_fit_the_existing_caps(self) -> None:
        from forgecommand import intents
        self.assertNotIn("admin.policy.set_flag", intents.LARGE_BODY_INTENTS)
        self.assertEqual(524_288, intents.MAX_LARGE_BODY_BYTES)
        # a preview's parameters travel in the address and are capped at 2,048 characters: an allowlist is changed one name at a time, so the longest list still fits
        from forgecommand.policy_admin import VIA_WORKSTATION, PolicyAdmin
        self.must("alex-phone", "admin.policy.create_profile", "example-strict-v1", {"based_on": 1, "layer": "operating"})
        names = [("a-long-machine-name-" * 12)[:200] + str(index) for index in range(64)]
        PolicyAdmin(self.db).apply("set_allowlist", "example-strict-v1", {"based_on": 2, "dimension": "machine", "values": names}, via=VIA_WORKSTATION, actor="local", reason="fill")
        params = {"based_on": 3, "dimension": "machine", "without": names[0]}
        self.assertLess(len(json.dumps(params)), 2048)
        status, shown = self.preview("alex-phone", "admin.policy.set_allowlist", "example-strict-v1", params)
        self.assertEqual((200, None), (status, shown["preview"]["blocked"]))
        self.must("alex-phone", "admin.policy.set_allowlist", "example-strict-v1", params)
        self.must("alex-phone", "admin.policy.set_allowlist", "example-strict-v1", {"based_on": 4, "dimension": "machine", "add": names[0]})
        status, shown = self.preview("alex-phone", "admin.policy.set_allowlist", "example-strict-v1", {"based_on": 5, "dimension": "machine", "add": "one-more"})
        self.assertIn("at most 64 names", shown["preview"]["blocked"])
        status, body = self.preview("alex-phone", "admin.policy.set_allowlist", "example-strict-v1", {"based_on": 5, "dimension": "machine", "values": ["x"], "add": "y"})
        self.assertEqual(200, status, "a value that is not allowed is explained in the preview, where the person sees it")
        self.assertIn("exactly one of", body["preview"]["blocked"])
        status, body = self.preview("alex-phone", "admin.policy.set_allowlist", "example-strict-v1", {"based_on": 5, "dimension": "machine", "values": ["x"], "surprise": 1})
        self.assertNotEqual(200, status, "an unknown field is a malformed request")


class OperatingReferenceThroughThePipelineTests(PolicyWorld):
    """P8-04a1 repair (S1, S6)."""

    def withholding_overlay(self) -> None:
        self.must("alex-phone", "admin.policy.create_profile", "example-strict-v1", {"based_on": 1, "layer": "operating"})
        self.must("alex-phone", "admin.policy.set_flag", "example-strict-v1", {"based_on": 2, "layer": "operating", "flag": "controller_can_push", "value": False})
        self.must("alex-phone", "admin.policy.set_profile_option", "orchestrator_core", {"based_on": 3, "operating": "example-strict-v1"})
        self.assertEqual("example-strict-v1", self.controller.policy_body["profiles"]["orchestrator_core"]["operating_profile"])

    def test_detaching_a_push_withholding_overlay_is_refused_from_the_admin_session_and_allowed_for_the_workstation(self) -> None:
        from forgecommand.policy_admin import VIA_WORKSTATION, PolicyAdmin
        self.withholding_overlay()
        params = {"based_on": 4, "operating": None}
        command = "forgecommand policy set profile-option orchestrator_core --no-operating"
        status, body = self.preview("alex-phone", "admin.policy.set_profile_option", "orchestrator_core", params)
        self.assertEqual(403, status, body)
        self.assertIn(command, body["message"])
        self.assertIn("controller_can_push", body["message"])
        self.assertIn("only at the workstation", body["message"])
        envelope = self.service.new_envelope("admin.policy.set_profile_option", "orchestrator_core", params, idempotency_key="ws-" + os.urandom(4).hex(),
                                             precondition_digest=self.service.precondition_digest("admin.policy.set_profile_option", "orchestrator_core", params))
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(403, status, body)
        self.assertEqual(4, self.versions()[POLICIES])
        self.assertEqual("example-strict-v1", self.controller.policy_body["profiles"]["orchestrator_core"]["operating_profile"])
        with self.assertRaises(IntentForbidden):
            self.submit_as(self.emergency_principal(), "admin.policy.set_profile_option", "orchestrator_core", params)
        PolicyAdmin(self.db).apply("set_profile_option", "orchestrator_core", params, via=VIA_WORKSTATION, actor="local", reason="detach")
        self.assertNotIn("operating_profile", self.controller.policy_body["profiles"]["orchestrator_core"])

    def test_an_overlay_retry_change_touches_only_the_policies_and_a_global_one_only_the_retry_document(self) -> None:
        self.must("alex-phone", "admin.policy.create_profile", "example-strict-v1", {"based_on": 1, "layer": "operating"})
        self.assertEqual({POLICIES: 2, RETRY: 1}, {key: self.versions()[key] for key in (POLICIES, RETRY)})
        self.must("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 2, "operating": "example-strict-v1", "max_retries": 1, "action": "FAIL"})
        self.assertEqual({POLICIES: 3, RETRY: 1}, {key: self.versions()[key] for key in (POLICIES, RETRY)})
        self.must("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 1, "max_retries": 1})
        self.assertEqual({POLICIES: 3, RETRY: 2}, {key: self.versions()[key] for key in (POLICIES, RETRY)})

    def test_a_stale_based_on_is_refused_for_each_retry_kind_against_its_own_document(self) -> None:
        self.must("alex-phone", "admin.policy.create_profile", "example-strict-v1", {"based_on": 1, "layer": "operating"})
        # policies are at version 2 and the retry document at 1: the overlay change is based on the policies version, the global one on the retry version
        status, shown = self.preview("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 1, "operating": "example-strict-v1", "max_retries": 1})
        self.assertIn("changed since you looked (you saw version 1, the newest is 2)", shown["preview"]["blocked"])
        status, shown = self.preview("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 2, "max_retries": 1})
        self.assertIn("changed since you looked (you saw version 2, the newest is 1)", shown["preview"]["blocked"])
        status, shown = self.preview("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 2, "operating": "example-strict-v1", "max_retries": 1})
        self.assertIsNone(shown["preview"]["blocked"])
        status, shown = self.preview("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 1, "max_retries": 1})
        self.assertIsNone(shown["preview"]["blocked"])


class WorkstationOnlyThroughThePipelineTests(PolicyWorld):
    CASES = (
        ("admin.policy.set_flag", "personal_private", {"based_on": 1, "flag": "workers_can_push", "value": True}, "forgecommand policy set flag personal_private workers_can_push true"),
        ("admin.policy.set_flag", "orchestrator_core", {"based_on": 1, "flag": "human_approval_high", "value": False}, "forgecommand policy set flag orchestrator_core human_approval_high false"),
        ("admin.policy.create_profile", "example-pushy-v1", {"based_on": 1, "layer": "policy", "source": "internal_reviewed"},
         "forgecommand policy set create-profile internal_reviewed example-pushy-v1"),
        ("admin.repos.set_profile", REPOSITORY, {"based_on": 1, "profile": "internal_reviewed"}, f"forgecommand policy set repo-profile {REPOSITORY} internal_reviewed"),
    )

    def test_refused_from_an_admin_session_at_the_preview_and_at_the_change(self) -> None:
        for intent, target, params, command in self.CASES:
            with self.subTest(intent, target=target):
                status, body = self.preview("alex-phone", intent, target, params)
                self.assertEqual(403, status, body)
                self.assertIn(command, body["message"])
                self.assertIn("only at the workstation", body["message"])
                envelope = self.service.new_envelope(intent, target, params, idempotency_key="ws-" + os.urandom(4).hex(), precondition_digest=self.service.precondition_digest(intent, target, params))
                status, _h, body = self.post(envelope, self.people["alex-phone"])
                self.assertEqual(403, status, body)
                self.assertIn(command, body["message"])
        self.assertEqual({POLICIES: 1, RETRY: 1, CAPACITY: 1}, self.versions())
        self.assertEqual("orchestrator_core", self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (REPOSITORY,))[0][0])

    def test_refused_for_the_emergency_administrator_for_a_device_token_and_for_automation(self) -> None:
        emergency = self.emergency_principal()
        _, automation = self.token_principal("robot-admin", "automation", "read", "control:switch")
        for who, principal in (("the emergency administrator", emergency), ("a device token without an admin session", self.tokens.authenticate("Bearer " + self.people["alex-laptop"])), ("automation", automation)):
            for intent, target, params, command in self.CASES:
                with self.subTest(who, intent=intent, target=target):
                    with self.assertRaises(IntentForbidden) as caught:
                        self.submit_as(principal, intent, target, params)
                    message = str(caught.exception)
                    if who == "the emergency administrator":
                        self.assertIn(command, message)
                        self.assertIn("only at the workstation", message)
        self.assertEqual({POLICIES: 1, RETRY: 1, CAPACITY: 1}, self.versions())

    def test_the_service_layer_refuses_even_when_the_pipeline_check_is_skipped(self) -> None:
        from forgecommand.policy_admin import PolicyAdmin, PolicyChangeError, via_of
        emergency = self.emergency_principal()
        for principal in (emergency, self.tokens.authenticate("Bearer " + self.people["alex-phone"])):
            with self.assertRaisesRegex(PolicyChangeError, "only at the workstation"):
                PolicyAdmin(self.db).apply("set_flag", "personal_private", {"based_on": 1, "flag": "self_merge", "value": True}, via=via_of(principal), actor="x", reason="x")
        self.assertEqual(1, self.versions()[POLICIES])

    def test_allowed_for_the_workstation_and_recorded_as_its_own_change(self) -> None:
        for number, (intent, target, params, _command) in enumerate(self.CASES[:2]):
            done = self.submit_as(self.local, intent, target, {**params, "based_on": 1 + number})
            self.assertEqual("SUCCEEDED", done["outcome"], done)
        document = PolicyStore(self.db).current(POLICIES).document
        self.assertTrue(document["profiles"]["personal_private"]["workers_can_push"])
        self.assertFalse(document["profiles"]["orchestrator_core"]["human_approval_high"])
        self.assertEqual(["workstation", "workstation"], [row[0] for row in self.db.query("SELECT source FROM policy_document_versions WHERE doc_key='policies' AND version>1 ORDER BY version")])

    def test_an_ordinary_change_is_allowed_for_the_emergency_administrator(self) -> None:
        done = self.submit_as(self.emergency_principal(), "admin.policy.set_retry", "TIMEOUT", {"based_on": 1, "max_retries": 1})
        self.assertEqual("SUCCEEDED", done["outcome"])
        self.assertEqual("emergency-admin", self.audit("POLICY_VERSION_RECORDED")[-1]["actor"])


class GroupThroughThePipelineTests(PolicyWorld):
    def test_create_add_share_cloud_and_assign_with_previews_and_events(self) -> None:
        self.must("alex-phone", "admin.groups.create", GROUP, {"label": "Example group"})
        status, shown = self.preview("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [REPOSITORY, SECOND]})
        self.assertEqual([f"{REPOSITORY}: not a member → member of {GROUP}", f"{SECOND}: not a member → member of {GROUP}"], shown["preview"]["changes"][:2])
        self.must("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [REPOSITORY, SECOND]})
        status, shown = self.preview("alex-phone", "admin.groups.share", GROUP, {"to": "team-reviewer", "level": "edit"})
        self.assertEqual(200, status)
        self.assertEqual([f"{SECOND}: no access → edit", f"{REPOSITORY}: no access → edit"], [line for line in shown["preview"]["changes"] if "→" in line])
        self.must("alex-phone", "admin.groups.share", GROUP, {"to": "team-reviewer", "level": "edit"})
        self.assertEqual({REPOSITORY: "edit", SECOND: "edit"}, {share["project"]: share["level"] for share in self.accounts.shares() if share["account"] == "team-reviewer"})
        self.must("alex-phone", "admin.groups.cloud", GROUP, {"grant": True})
        self.assertEqual({REPOSITORY, SECOND}, self.service.admin.cloud.granted_ids())
        self.must("alex-phone", "admin.policy.create_profile", "example-looser-v1", {"based_on": 1, "layer": "policy", "source": "orchestrator_core"})
        self.must("alex-phone", "admin.policy.set_flag", "example-looser-v1", {"based_on": 2, "flag": "restricted_parallelism", "value": False})
        status, shown = self.preview("alex-phone", "admin.repos.set_profile", f"group:{GROUP}", {"based_on": 3, "profile": "example-looser-v1"})
        self.assertEqual(2, sum("weakens 1 rule" in line for line in shown["preview"]["changes"]), "each member's line says what it weakens")
        self.assertEqual(2, sum("the requirement restricted_parallelism is turned off" in line for line in shown["preview"]["warnings"]))
        self.must("alex-phone", "admin.repos.set_profile", f"group:{GROUP}", {"based_on": 3, "profile": "example-looser-v1"})
        status, shown = self.preview("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [THIRD]})
        text = " ".join(shown["preview"]["changes"])
        self.assertIn(f"{THIRD} does not receive", text)
        self.assertEqual(3, text.count("does not receive"))
        self.assertIn("assigned the policy profile example-looser-v1", text)
        self.must("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [THIRD]})
        self.assertNotIn(THIRD, self.service.admin.cloud.granted_ids())
        self.assertEqual("orchestrator_core", self.db.query("SELECT policy_profile FROM repositories WHERE repository_id=?", (THIRD,))[0][0])
        view = self.overview("alex-phone")[1]["groups"]
        self.assertEqual([SECOND, THIRD, REPOSITORY], view["groups"][0]["members"])
        for event in ("GROUP_CREATED", "GROUP_MEMBERS_ADDED", "GROUP_ACTION_APPLIED", "REPOSITORY_PROFILE_ASSIGNED", "PROJECT_SHARED", "CLOUD_ACCESS_GRANTED"):
            self.assertTrue(self.audit(event), event)
        self.must("alex-phone", "admin.groups.rename", GROUP, {"label": "Example set"})
        status, shown = self.preview("alex-phone", "admin.groups.delete", GROUP, {})
        self.assertIn("was assigned through this group", shown["preview"]["blocked"])

    def test_group_changes_are_refused_for_the_emergency_administrator_and_a_state_change_moves_the_digest(self) -> None:
        self.must("alex-phone", "admin.groups.create", GROUP, {"label": "Example group"})
        self.must("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [REPOSITORY]})
        emergency = self.emergency_principal()
        for intent, params in (("admin.groups.share", {"to": "team-reviewer", "level": "read"}), ("admin.groups.cloud", {"grant": True})):
            with self.assertRaises(IntentForbidden) as caught:
                self.submit_as(emergency, intent, GROUP, params)
            self.assertIn("emergency administrator", str(caught.exception))
        before = self.service.precondition_digest("admin.groups.add_members", GROUP, {"repositories": [SECOND]})
        self.must("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [SECOND]})
        self.assertNotEqual(before, self.service.precondition_digest("admin.groups.add_members", GROUP, {"repositories": [SECOND]}))
        self.assertEqual("SUCCEEDED", self.submit_as(emergency, "admin.groups.create", "example-other", {"label": "Other"})["outcome"])

    def test_the_share_rule_for_an_owner_applies_through_the_pipeline_too(self) -> None:
        self.must("alex-phone", "admin.groups.create", GROUP, {"label": "Example group"})
        self.must("alex-phone", "admin.groups.add_members", GROUP, {"repositories": [REPOSITORY]})
        status, shown = self.preview("alex-phone", "admin.groups.share", GROUP, {"to": "team-reviewer", "level": "approve"})
        self.assertEqual((200, None), (status, shown["preview"]["blocked"]))
        status, shown = self.preview("alex-phone", "admin.groups.share", GROUP, {"to": "nobody", "level": "approve"})
        self.assertEqual(200, status)
        self.assertIn("no account called", shown["preview"]["blocked"])


class TimelineAndAuditWordsTests(PolicyWorld):
    def test_every_new_event_has_its_own_timeline_sentence_and_is_not_routine(self) -> None:
        for event in ("GROUP_CREATED", "GROUP_RENAMED", "GROUP_DELETED", "GROUP_MEMBERS_ADDED", "GROUP_MEMBERS_REMOVED", "GROUP_ACTION_APPLIED", "POLICY_VERSION_RECORDED",
                      "REPOSITORY_PROFILE_ASSIGNED", "CAPACITY_POLICY_CHANGED"):
            with self.subTest(event):
                self.assertEqual("configuration", timeline.kind_of(event))
        described = timeline.describe({"audit_id": 1, "event_type": "REPOSITORY_PROFILE_ASSIGNED", "repository_id": REPOSITORY, "task_id": None, "occurred_at": "t", "details_json": json.dumps({"profile": "x"})})
        self.assertEqual("A repository was given a policy profile (example/forgecommand); different review rules also reach work that already started and is not yet reviewed.", described["sentence"])
        for event in ("POLICY_VERSION_RECORDED", "GROUP_ACTION_APPLIED", "CAPACITY_POLICY_CHANGED"):
            sentence = timeline.describe({"audit_id": 1, "event_type": event, "repository_id": None, "task_id": None, "occurred_at": "t", "details_json": "{}"})["sentence"]
            self.assertNotIn("Recorded:", sentence)
            self.assertNotIn(event, sentence)

    def test_a_real_change_shows_on_the_timeline_without_its_details(self) -> None:
        self.must("alex-phone", "admin.groups.create", GROUP, {"label": "Example group"})
        self.must("alex-phone", "admin.policy.set_retry", "TIMEOUT", {"based_on": 1, "max_retries": 1})
        rows = [dict(row) for row in self.db.query("SELECT * FROM audit_events WHERE event_type IN ('GROUP_CREATED','POLICY_VERSION_RECORDED') ORDER BY audit_id DESC")]
        entries, _more = timeline.collect(rows, limit=10, kind="configuration")
        sentences = [entry["sentence"] for entry in entries]
        self.assertIn("A repository group was created.", sentences)
        self.assertTrue(any(sentence.startswith("A new version of the policies") for sentence in sentences))
        self.assertNotIn("TIMEOUT", json.dumps(sentences))


if __name__ == "__main__":
    unittest.main()
