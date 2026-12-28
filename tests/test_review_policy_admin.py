"""P8-04 slice c1c: creating, deleting and editing review policies, and choosing one for a profile, through ``PolicyAdmin`` (so the page and the command line cannot disagree).

Every change is judged by the c1b review-outcome judge (``policy_rules.review_outcome_weakenings``); validity is decided by the review policy parser alone.
"""
from __future__ import annotations

import copy
import json
import time
import unittest

from forgecommand.policy_admin import VIA_ADMIN_PAGE, VIA_WORKSTATION, PolicyChangeError
from forgecommand.policy_store import POLICIES
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_policy_admin_intents import SECOND, PolicyWorld
from tests.test_policy_changes import ChangeWorld
from tests.test_policy_cli import PolicyCliWorld

PROFILE = "orchestrator_core"
NEW = "example-review-v1"
COPY = "example-review-v2"
TIMING_BOUND_SECONDS = 20.0


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def review_items(plan) -> list[dict]:
    return [item for item in plan.weakened if item["kind"] in {"review_outcome_weaker", "review_outcome_too_many"}]


class ServiceTests(ChangeWorld):
    def change(self, op, target, params, **kwargs):
        return self.run_change(op, target, params, **kwargs)

    def plan(self, op, target, params):
        return self.admin.plan(op, target, {"based_on": self.heads()[POLICIES], **params}, via=VIA_WORKSTATION)

    def rules(self, policy: str = NEW) -> list[dict]:
        return self.store.current(POLICIES).document["review_policies"][policy]["rules"]

    def use(self, policy: str | None) -> None:
        self.change("set_profile_option", PROFILE, {"review_policy": policy})

    # ---- create and delete
    def test_create_without_copy_starts_with_the_default_rules_and_a_copy_copies(self) -> None:
        done = self.change("create_review_policy", NEW, {})
        self.assertEqual({POLICIES: 2}, done["versions"])
        rules = self.rules()
        self.assertEqual(["legacy-default"], [rule["rule_id"] for rule in rules])
        self.assertEqual("CROSS_MODEL", rules[0]["mode"])
        self.change("set_review_rule", NEW, {"rule_id": "extra", "mode": "SAME_MODEL_INDEPENDENT", "risk": ["LOW"]})
        self.change("create_review_policy", COPY, {"copy": NEW})
        self.assertEqual(self.rules(NEW), self.rules(COPY))
        self.assertEqual(COPY, self.store.current(POLICIES).document["review_policies"][COPY]["policy_id"])

    def test_create_refuses_an_existing_id_a_missing_source_and_a_bad_id(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.assertIn("already a review policy", self.plan("create_review_policy", NEW, {}).blocked)
        self.assertIn("There is no review policy called 'nope' to copy", self.plan("create_review_policy", COPY, {"copy": "nope"}).blocked)
        self.assertIn("policy_id must be a stable identifier", self.plan("create_review_policy", "bad id!", {}).blocked)

    def test_delete_an_unreferenced_policy_is_done_and_a_referenced_one_is_refused_in_plain_words(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.use(NEW)
        blocked = self.plan("delete_review_policy", NEW, {}).blocked
        self.assertIn(PROFILE, blocked)
        self.assertIn("policy set profile-option", blocked)
        self.assertIn("--no-review-policy", blocked)
        self.use(None)
        self.change("delete_review_policy", NEW, {})
        self.assertNotIn("review_policies", self.store.current(POLICIES).document)
        self.assertIn("There is no review policy called", self.plan("delete_review_policy", NEW, {}).blocked)

    # ---- rules
    def test_a_rule_can_be_added_changed_moved_and_removed(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.change("set_review_rule", NEW, {"rule_id": "docs", "mode": "DETERMINISTIC_ONLY", "risk": ["LOW"], "task_kinds": ["docs"], "max_changed_files": 5})
        self.assertEqual(["legacy-default", "docs"], [rule["rule_id"] for rule in self.rules()])
        self.change("set_review_rule", NEW, {"rule_id": "docs", "max_changed_files": 9, "repositories": [REPOSITORY]})
        self.assertEqual({"risk": ["LOW"], "task_kinds": ["docs"], "max_changed_files": 9, "repositories": [REPOSITORY]}, self.rules()[1]["match"])
        self.change("set_review_rule", NEW, {"rule_id": "docs", "task_kinds": None, "repositories": None})
        self.assertEqual({"risk": ["LOW"], "max_changed_files": 9}, self.rules()[1]["match"])
        self.change("set_review_rule", NEW, {"rule_id": "docs", "position": 1})
        self.assertEqual(["docs", "legacy-default"], [rule["rule_id"] for rule in self.rules()])
        self.change("set_review_rule", NEW, {"rule_id": "docs", "mode": "CROSS_MODEL", "min_tier": "standard"})
        self.assertEqual({"role": "review", "min_tier": "standard", "independence": "MODEL"}, self.rules()[0]["reviewer"])
        self.change("set_review_rule", NEW, {"rule_id": "docs", "remove": True})
        self.assertEqual(["legacy-default"], [rule["rule_id"] for rule in self.rules()])

    def test_the_parser_decides_a_rules_validity(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.assertIn("may only match LOW risk", self.plan("set_review_rule", NEW, {"rule_id": "skip", "mode": "NO_MODEL_REVIEW", "risk": ["HIGH"], "max_changed_files": 1, "max_changed_bytes": 1}).blocked)
        self.assertIn("must set max_changed_files", self.plan("set_review_rule", NEW, {"rule_id": "skip", "mode": "NO_MODEL_REVIEW", "risk": ["LOW"]}).blocked)
        self.assertIn("must not name a reviewer", self.plan("set_review_rule", NEW, {"rule_id": "d", "mode": "DETERMINISTIC_ONLY", "risk": ["LOW"], "min_tier": "basic"}).blocked)
        self.assertIn("min_tier is unsupported", self.plan("set_review_rule", NEW, {"rule_id": "x", "mode": "CROSS_MODEL", "risk": ["LOW"], "min_tier": "godlike"}).blocked)
        self.assertIn("role 'review'", self.plan("set_review_rule", NEW, {"rule_id": "x", "mode": "CROSS_MODEL", "risk": ["LOW"], "reviewer_role": "writer"}).blocked)
        self.assertIn("no rule called", self.plan("set_review_rule", NEW, {"rule_id": "ghost", "remove": True}).blocked)
        self.assertIn("To add it, say its mode", self.plan("set_review_rule", NEW, {"rule_id": "ghost", "max_changed_files": 3}).blocked)
        self.assertIn("position is from 1 to", self.plan("set_review_rule", NEW, {"rule_id": "docs", "mode": "CROSS_MODEL", "risk": ["LOW"], "position": 9}).blocked)

    def test_removing_the_last_rule_is_refused_and_a_policy_holds_at_most_32_rules(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.assertIn("1..32", self.plan("set_review_rule", NEW, {"rule_id": "legacy-default", "remove": True}).blocked)
        for number in range(31):
            self.change("set_review_rule", NEW, {"rule_id": f"rule-{number}", "mode": "CROSS_MODEL", "risk": ["LOW"]})
        self.assertEqual(32, len(self.rules()))
        self.assertIn("1..32", self.plan("set_review_rule", NEW, {"rule_id": "one-more", "mode": "CROSS_MODEL", "risk": ["LOW"]}).blocked)
        with self.assertRaises(PolicyChangeError):
            self.change("set_review_rule", NEW, {"rule_id": "one-more", "mode": "CROSS_MODEL", "risk": ["LOW"]})

    # ---- weakening
    def test_a_weakening_rule_edit_is_reported_with_the_affected_repositories(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.use(NEW)
        plan = self.plan("set_review_rule", NEW, {"rule_id": "legacy-default", "mode": "SAME_MODEL_INDEPENDENT"})
        self.assertIsNone(plan.blocked)
        found = review_items(plan)
        self.assertTrue(found, plan.weakened)
        self.assertIn("was cross-model review, now same-model review", found[0]["words"])
        self.assertEqual(sorted([REPOSITORY, SECOND]), plan.affected)
        self.assertEqual([], review_items(self.plan("set_review_rule", NEW, {"rule_id": "legacy-default", "min_tier": "advanced"})), "a stricter tier is not weaker")

    def test_a_reorder_that_puts_a_weaker_rule_first_is_weakened(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.change("set_review_rule", NEW, {"rule_id": "docs", "mode": "SAME_MODEL_INDEPENDENT", "risk": ["LOW", "MEDIUM"], "task_kinds": ["docs"]})
        self.use(NEW)
        plan = self.plan("set_review_rule", NEW, {"rule_id": "docs", "position": 1})
        self.assertIn("task kind docs", " ".join(item["words"] for item in review_items(plan)))
        self.assertEqual(sorted([REPOSITORY, SECOND]), plan.affected)

    def test_switching_a_profile_to_an_identical_copy_is_not_weakened_and_to_a_weaker_policy_is(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.use(NEW)
        self.change("create_review_policy", COPY, {"copy": NEW})
        same = self.plan("set_profile_option", PROFILE, {"review_policy": COPY})
        self.assertEqual([], review_items(same))
        self.change("set_review_rule", COPY, {"rule_id": "legacy-default", "mode": "SAME_MODEL_INDEPENDENT"})
        weaker = self.plan("set_profile_option", PROFILE, {"review_policy": COPY})
        self.assertTrue(review_items(weaker), weaker.weakened)
        self.assertEqual(sorted([REPOSITORY, SECOND]), weaker.affected)

    def test_a_profile_option_names_an_existing_review_policy_or_none(self) -> None:
        self.assertIn("There is no review policy called 'nope'", self.plan("set_profile_option", PROFILE, {"review_policy": "nope"}).blocked)
        self.assertIn("Say exactly one option", self.plan_error("set_profile_option", PROFILE, {"review_policy": "x", "operating": None}))
        self.change("create_review_policy", NEW, {})
        self.use(NEW)
        self.assertEqual(NEW, self.store.current(POLICIES).document["profiles"][PROFILE]["review_policy"])
        self.use(None)
        self.assertNotIn("review_policy", self.store.current(POLICIES).document["profiles"][PROFILE])

    def plan_error(self, op, target, params) -> str:
        try:
            self.plan(op, target, params)
        except PolicyChangeError as exc:
            return str(exc)
        return ""

    def test_set_profile_reassignment_to_a_weaker_review_policy_is_weakened(self) -> None:
        self.change("create_review_policy", NEW, {})
        self.change("set_review_rule", NEW, {"rule_id": "legacy-default", "mode": "SAME_MODEL_INDEPENDENT"})
        self.change("create_profile", "example-weak-v1", {"source": PROFILE})
        self.change("set_profile_option", "example-weak-v1", {"review_policy": NEW})
        plan = self.admin.plan("set_profile", SECOND, {"based_on": self.heads()[POLICIES], "profile": "example-weak-v1"}, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked, plan.blocked)
        found = review_items(plan)
        self.assertEqual(["repository " + SECOND], [item["where"] for item in found], plan.weakened)
        self.assertIn(SECOND, plan.per_repository[0]["weakened"][-1])
        self.assertEqual([SECOND], plan.affected)
        back = self.admin.plan("set_profile", SECOND, {"based_on": self.heads()[POLICIES], "profile": PROFILE}, via=VIA_WORKSTATION)
        self.assertEqual([], review_items(back))

    def test_the_admin_page_may_make_these_changes_and_the_overview_shows_the_parsed_rules(self) -> None:
        plan = self.admin.plan("create_review_policy", NEW, {"based_on": 1}, via=VIA_ADMIN_PAGE)
        self.assertEqual((None, []), (plan.blocked, plan.reasons))
        self.change("create_review_policy", NEW, {})
        self.change("set_review_rule", NEW, {"rule_id": "docs", "mode": "CROSS_MODEL", "risk": ["LOW"], "min_tier": "standard", "task_kinds": ["docs"]})
        self.use(NEW)
        shown = self.admin.overview()["policies"]["review_policies"]
        self.assertEqual([NEW], [item["id"] for item in shown])
        self.assertEqual([PROFILE], shown[0]["used_by"])
        first, second = shown[0]["rules"]
        self.assertEqual((1, "legacy-default", "CROSS_MODEL", ["LOW", "MEDIUM"], None), (first["position"], first["rule_id"], first["mode"], first["risk"], first["task_kinds"]))
        self.assertEqual((2, "docs", "standard", ["docs"], "review"), (second["position"], second["rule_id"], second["min_tier"], second["task_kinds"], second["reviewer_role"]))

    def test_a_near_cap_policy_previews_within_the_bound(self) -> None:
        document = copy.deepcopy(self.store.current(POLICIES).document)
        rules = [{"rule_id": f"rule-{number}", "match": {"risk": ["LOW", "MEDIUM"], "task_kinds": [f"kind-{number}-{item}-" + "x" * 10 for item in range(24)],
                                                          "repositories": [f"org/repository-{number}-{item}-" + "y" * 10 for item in range(24)]},
                  "mode": "CROSS_MODEL", "reviewer": {"role": "review", "min_tier": None, "independence": "MODEL"}, "on_unavailable": "ESCALATE_HUMAN"} for number in range(32)]
        document["review_policies"] = {NEW: {"schema_version": "1.0", "policy_id": NEW, "version": "1", "rules": rules}}
        document["profiles"][PROFILE]["review_policy"] = NEW
        self.admin.apply_import(document, based_on=self.heads()[POLICIES], via=VIA_WORKSTATION, actor="local:1000", reason="a test")
        started = time.monotonic()
        plan = self.plan("set_review_rule", NEW, {"rule_id": "rule-31", "mode": "SAME_MODEL_INDEPENDENT", "repositories": [REPOSITORY], "task_kinds": None, "position": 1})
        elapsed = time.monotonic() - started
        self.assertIsNone(plan.blocked)
        self.assertTrue(review_items(plan))
        self.assertLess(elapsed, TIMING_BOUND_SECONDS, f"a 32-rule policy with 64-item lists previewed in {elapsed:.1f} s")


class IntentTests(PolicyWorld):
    def test_the_four_changes_round_trip_through_the_intents_with_a_preview(self) -> None:
        self.must("alex-phone", "admin.policy.create_review_policy", NEW, {"based_on": 1})
        self.must("alex-phone", "admin.policy.set_profile_option", PROFILE, {"based_on": 2, "review_policy": NEW})
        status, shown = self.preview("alex-phone", "admin.policy.set_review_rule", NEW, {"based_on": 3, "rule_id": "legacy-default", "mode": "SAME_MODEL_INDEPENDENT"})
        self.assertEqual((200, None), (status, shown["preview"]["blocked"]))
        self.assertTrue(any("same-model review" in line for line in shown["preview"]["warnings"]), shown["preview"])
        self.must("alex-phone", "admin.policy.set_review_rule", NEW, {"based_on": 3, "rule_id": "legacy-default", "mode": "SAME_MODEL_INDEPENDENT"})
        status, shown = self.preview("alex-phone", "admin.policy.delete_review_policy", NEW, {"based_on": 4})
        self.assertIn(PROFILE, shown["preview"]["blocked"])
        self.must("alex-phone", "admin.policy.set_profile_option", PROFILE, {"based_on": 4, "review_policy": None})
        self.must("alex-phone", "admin.policy.delete_review_policy", NEW, {"based_on": 5})
        self.assertEqual(6, self.versions()[POLICIES])
        self.assertNotIn("review_policies", self.controller.policy_body)

    def test_the_overview_carries_the_rules_and_an_unknown_field_is_refused(self) -> None:
        self.must("alex-phone", "admin.policy.create_review_policy", NEW, {"based_on": 1})
        status, view = self.overview("alex-phone")
        self.assertEqual(200, status)
        shown = view["policies"]["policies"]["review_policies"]
        self.assertEqual("legacy-default", shown[0]["rules"][0]["rule_id"])
        self.assertNotIn("secret", json.dumps(shown))
        status, _body = self.preview("alex-phone", "admin.policy.set_review_rule", NEW, {"based_on": 2, "rule_id": "x", "surprise": 1})
        self.assertNotEqual(200, status)


class CliTests(PolicyCliWorld):
    def test_the_commands_plan_show_the_weakening_and_make_the_change(self) -> None:
        self.done("policy", "set", "review-policy", "create", NEW)
        self.done("policy", "set", "profile-option", PROFILE, "--review-policy", NEW)
        code, out, err = self.cli("policy", "set", "review-rule", NEW, "legacy-default", "--mode", "SAME_MODEL_INDEPENDENT", "--risk", "LOW,MEDIUM", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("Change a review rule", err)
        self.assertIn("This weakens a rule", err)
        self.assertEqual("SAME_MODEL_INDEPENDENT", self.controller.policy_body["review_policies"][NEW]["rules"][0]["mode"])
        self.done("policy", "set", "review-rule", NEW, "docs", "--mode", "CROSS_MODEL", "--risk", "LOW", "--task-kinds", "docs,notes", "--min-tier", "basic", "--position", "1")
        rule = self.controller.policy_body["review_policies"][NEW]["rules"][0]
        self.assertEqual(("docs", ["docs", "notes"], "basic"), (rule["rule_id"], rule["match"]["task_kinds"], rule["reviewer"]["min_tier"]))
        self.done("policy", "set", "review-rule", NEW, "docs", "--remove")
        self.assertEqual(["legacy-default"], [item["rule_id"] for item in self.controller.policy_body["review_policies"][NEW]["rules"]])

    def test_delete_is_refused_while_a_profile_names_the_policy_and_the_refusals_are_plain(self) -> None:
        self.done("policy", "set", "review-policy", "create", NEW)
        self.done("policy", "set", "profile-option", PROFILE, "--review-policy", NEW)
        message = self.refused("policy", "set", "review-policy", "delete", NEW)
        self.assertIn("--no-review-policy", message)
        self.done("policy", "set", "profile-option", PROFILE, "--no-review-policy")
        self.assertNotIn("review_policy", self.controller.policy_body["profiles"][PROFILE])
        self.done("policy", "set", "review-policy", "delete", NEW)
        self.assertIn("--remove takes the policy", self.refused("policy", "set", "review-rule", NEW, "x", "--remove", "--mode", "CROSS_MODEL"))
        self.assertIn("Say exactly one option", self.refused("policy", "set", "profile-option", PROFILE, "--review-policy", "a", "--no-review-policy"))


if __name__ == "__main__":
    unittest.main()
