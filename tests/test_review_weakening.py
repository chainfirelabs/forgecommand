"""P8-04 slice c1b: the review-outcome weakening judge (``policy_rules.review_outcome_weakenings``).

It compares what ``review_rules.review_decision`` decides before and after a policies change, on a finite partition of cells per registered repository (plus one unregistered
repository): risk x task kind x size x the profile's permission x checks.  Tests per contract 10.2, 12.3 and 15.5, then one wired-through plan per policy operation.
"""
from __future__ import annotations

import copy
import unittest
from unittest.mock import patch

from forgecommand import policy_rules
from forgecommand.policy_admin import VIA_WORKSTATION
from forgecommand.policy_rules import MAX_REVIEW_CELLS, TOO_MANY_WORDS, UNREGISTERED, review_outcome_weakenings, weakened_lines
from forgecommand.policy_store import POLICIES
from tests import fast_fixtures
from tests.review_world import ReviewWorld
from tests.test_policy_changes import OPERATING, ChangeWorld
from tests.test_profiles import operating

PROFILE = "example-profile"
POLICY = "example-policy"
LOW = ["LOW"]
LOW_MEDIUM = ["LOW", "MEDIUM"]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def rule(rule_id: str, mode: str, *, risk=None, tier: str | None = None, **match) -> dict:
    """A review rule; ``match`` is the rule's size and kind filters (max_changed_files, max_changed_bytes, task_kinds, repositories)."""
    return ReviewWorld.rule(rule_id, mode, match={"risk": risk or (LOW if mode == "NO_MODEL_REVIEW" else LOW_MEDIUM), **match}, min_tier=tier)


def bounded(rule_id: str, mode: str, **match) -> dict:
    return rule(rule_id, mode, max_changed_files=8, max_changed_bytes=65536, **match)


def body(rules: list[dict], *, permit: bool = True, floor: str | None = None, flags: dict | None = None, policy_id: str = POLICY, extra: dict | None = None) -> dict:
    """A policies document with one profile that uses one review policy (and an operating profile that sets a minimum review mode when ``floor`` is given)."""
    profile = {"review_policy": policy_id, "allow_no_model_review": permit, **(flags or {})}
    document = {"schema_version": "1.0", "version": "1", "check_catalog": {}, "profiles": {PROFILE: profile},
                "review_policies": {policy_id: {"schema_version": "1.0", "policy_id": policy_id, "version": "1", "rules": rules}}}
    if floor is not None:
        profile["operating_profile"] = "floor-v1"
        document["operating_profiles"] = {"floor-v1": operating("floor-v1", review={"minimum_mode": floor})}
    document.update(extra or {})
    return document


def judge(before: dict, after: dict, repositories: dict[str, str] | None = None) -> list[dict]:
    return review_outcome_weakenings(before, after, {"example/repo": PROFILE} if repositories is None else repositories)


class JudgeTests(unittest.TestCase):
    def assert_weaker(self, items: list[dict], *, where: str = "repository example/repo") -> dict:
        found = [item for item in items if item["kind"] == "review_outcome_weaker" and item["where"] == where]
        self.assertEqual(1, len(found), items)
        return found[0]

    # ---- 10.2
    def test_sols_example_widening_a_repository_limited_no_model_rule_to_a_new_repository_is_weaker(self) -> None:
        broad = rule("broad", "CROSS_MODEL")
        before = body([bounded("skip", "NO_MODEL_REVIEW", repositories=["org/x"]), broad])
        after = body([bounded("skip", "NO_MODEL_REVIEW", repositories=["org/x", "org/y"]), broad])
        items = judge(before, after, {"org/x": PROFILE, "org/y": PROFILE})
        self.assertEqual(["repository org/y"], [item["where"] for item in items])
        item = self.assert_weaker(items, where="repository org/y")
        self.assertIn("repository org/y", item["words"])
        self.assertIn("was cross-model review, now no model review", item["words"])

    def test_a_reorder_that_leaves_the_mode_set_per_risk_unchanged_is_still_judged_on_the_outcome(self) -> None:
        strict, lax = rule("strict", "CROSS_MODEL"), rule("lax", "SAME_MODEL_INDEPENDENT", task_kinds=["docs"])
        self.assertEqual([], judge(body([strict, lax]), body([strict, lax])))
        item = self.assert_weaker(judge(body([strict, lax]), body([lax, strict])))
        self.assertIn("task kind docs", item["words"])
        self.assertIn("was cross-model review, now same-model review", item["words"])
        self.assertEqual([], judge(body([lax, strict]), body([strict, lax])))        # the other way round is stricter

    def test_narrowing_a_strict_early_rule_lets_a_weaker_later_rule_win(self) -> None:
        later = rule("later", "SAME_MODEL_INDEPENDENT")
        before = body([rule("early", "CROSS_MODEL", max_changed_files=10, max_changed_bytes=65536), later])
        after = body([rule("early", "CROSS_MODEL", max_changed_files=2, max_changed_bytes=65536), later])
        item = self.assert_weaker(judge(before, after))
        self.assertIn("3 changed files", item["words"])
        self.assertEqual([], judge(after, before))

    def test_adding_a_weaker_rule_first_and_removing_the_strict_rule_are_weaker(self) -> None:
        strict, lax = rule("strict", "CROSS_MODEL"), rule("lax", "SAME_MODEL_INDEPENDENT", task_kinds=["docs"])
        self.assert_weaker(judge(body([strict]), body([lax, strict])))
        self.assert_weaker(judge(body([strict, lax]), body([lax])))
        self.assert_weaker(judge(body([lax]), body([strict, lax])))        # work no rule matched went to a person; now a model reviews it: any move away from a person is listed
        self.assertEqual([], judge(body([lax, strict]), body([strict])))

    def test_a_removed_rule_that_leaves_work_without_a_rule_is_not_weaker_because_a_person_decides(self) -> None:
        self.assertEqual([], judge(body([rule("a", "CROSS_MODEL"), rule("b", "SAME_MODEL_INDEPENDENT", task_kinds=["docs"])]), body([rule("a", "CROSS_MODEL")])))
        self.assertEqual([], judge(body([rule("a", "CROSS_MODEL")]), body([rule("a", "CROSS_MODEL", task_kinds=["docs"])])))

    def test_a_minimum_tier_drop_is_weaker_and_none_ranks_below_basic(self) -> None:
        for was, now in (("advanced", "standard"), ("standard", "basic"), ("basic", None), ("advanced", None)):
            with self.subTest(was=was, now=now):
                item = self.assert_weaker(judge(body([rule("r", "CROSS_MODEL", tier=was)]), body([rule("r", "CROSS_MODEL", tier=now)])))
                self.assertIn("reviewer tier", item["words"])
        self.assertEqual([], judge(body([rule("r", "CROSS_MODEL", tier=None)]), body([rule("r", "CROSS_MODEL", tier="basic")])))
        self.assertEqual([], judge(body([rule("r", "CROSS_MODEL", tier="standard")]), body([rule("r", "CROSS_MODEL", tier="standard")])))

    def test_a_reference_to_a_weaker_policy_is_weaker_and_to_an_identical_copy_is_not(self) -> None:
        strict, lax = [rule("r", "CROSS_MODEL")], [rule("r", "SAME_MODEL_INDEPENDENT")]
        before = body(strict, policy_id="strict")
        before["review_policies"]["lax"] = {"schema_version": "1.0", "policy_id": "lax", "version": "1", "rules": lax}
        before["review_policies"]["strict-copy"] = {"schema_version": "1.0", "policy_id": "strict-copy", "version": "1", "rules": copy.deepcopy(strict)}
        for name, weaker in (("lax", True), ("strict-copy", False)):
            after = copy.deepcopy(before)
            after["profiles"][PROFILE]["review_policy"] = name
            items = judge(before, after)
            self.assertEqual(weaker, bool(items), items)
            if weaker:
                self.assertIn("strict to lax", self.assert_weaker(items)["words"])

    def test_dropping_the_review_policy_reference_falls_back_to_the_legacy_default(self) -> None:
        before = body([rule("r", "CROSS_MODEL", tier="standard")])
        after = copy.deepcopy(before)
        del after["profiles"][PROFILE]["review_policy"]
        self.assert_weaker(judge(before, after))       # the legacy default asks for any cross-model reviewer: a lower minimum tier
        self.assertEqual([], judge(after, before))

    def test_a_forced_model_mode_drop_is_weaker(self) -> None:
        flags = {"require_model_review": True}
        low = rule("low", "DETERMINISTIC_ONLY", risk=LOW, max_changed_files=8, max_changed_bytes=65536)
        before = body([low, rule("medium", "CROSS_MODEL", risk=["MEDIUM"])], flags=flags)
        after = body([low, rule("medium", "SAME_MODEL_INDEPENDENT", risk=["MEDIUM"])], flags=flags)
        items = judge(before, after)
        item = self.assert_weaker(items)
        self.assertIn("LOW risk", item["words"])       # the LOW rule is forced to the strongest model mode in the policy, which dropped
        self.assertEqual([], judge(after, before))

    def test_more_cells_than_the_cap_is_weaker_in_the_words_of_the_contract(self) -> None:
        def many(offset: int) -> list[dict]:
            return [rule(f"r{index}", "CROSS_MODEL", max_changed_files=offset + index + 1, max_changed_bytes=1000 * (offset + index + 1),
                         task_kinds=[f"kind-{offset}-{index}-{n}" for n in range(3)]) for index in range(32)]
        items = judge(body(many(0)), body(many(100)))
        self.assertEqual(["review_outcome_too_many"], [item["kind"] for item in items])
        self.assertIn(TOO_MANY_WORDS, items[0]["words"])
        self.assertEqual("repository example/repo", items[0]["where"])
        self.assertGreater(MAX_REVIEW_CELLS, 0)
        self.assertIn(TOO_MANY_WORDS, weakened_lines(items)[0])

    def test_nothing_changed_and_a_stricter_change_list_nothing(self) -> None:
        document = body([rule("r", "SAME_MODEL_INDEPENDENT")])
        self.assertEqual([], judge(document, copy.deepcopy(document)))
        self.assertEqual([], judge(document, body([rule("r", "CROSS_MODEL")])))
        self.assertEqual([], judge(document, document, {}))

    # ---- 12.3 (the effective outcome: operating floor, requirement flags, permission, bounds)
    def test_a_profile_without_permission_goes_from_a_person_to_a_model_review_is_weaker(self) -> None:
        before = body([bounded("skip", "NO_MODEL_REVIEW")], permit=False)       # without the profile's permission the rule ends with a person
        after = body([rule("model", "SAME_MODEL_INDEPENDENT")], permit=False)
        item = self.assert_weaker(judge(before, after))
        self.assertIn("was human review only, now same-model review", item["words"])

    def test_the_deterministic_only_rule_without_bounds_twin(self) -> None:
        before = body([rule("det", "DETERMINISTIC_ONLY")], permit=False)       # no size bounds and no permission: a person decides
        after = body([rule("model", "SAME_MODEL_INDEPENDENT")], permit=False)
        item = self.assert_weaker(judge(before, after))
        self.assertIn("was human review only, now same-model review", item["words"])
        self.assertIn("the profile does not permit skipping a model review", item["words"])
        self.assertEqual([], judge(after, before))

    def test_a_change_that_only_alters_cells_already_escalated_is_not_weaker(self) -> None:
        low = rule("low", "CROSS_MODEL", risk=LOW)
        self.assertEqual([], judge(body([low, rule("high", "CROSS_MODEL", risk=["HIGH"])]), body([low, rule("high", "SAME_MODEL_INDEPENDENT", risk=["HIGH"])])))
        self.assertEqual([], judge(body([rule("skip", "NO_MODEL_REVIEW", max_changed_files=8, max_changed_bytes=65536)], permit=False),
                                   body([rule("skip", "NO_MODEL_REVIEW", max_changed_files=8, max_changed_bytes=1)], permit=False)))

    def test_an_operating_floor_that_masks_a_rule_change_is_not_weaker(self) -> None:
        before = body([rule("r", "SAME_MODEL_INDEPENDENT")], floor="CROSS_MODEL")
        after = body([bounded("r", "DETERMINISTIC_ONLY")], floor="CROSS_MODEL")
        self.assertEqual([], judge(before, after))
        self.assert_weaker(judge(body([rule("r", "SAME_MODEL_INDEPENDENT")]), body([bounded("r", "DETERMINISTIC_ONLY")])))        # without the floor the same edit is weaker

    def test_lowering_the_floor_and_a_requirement_flag_turned_off_are_weaker(self) -> None:
        document = [bounded("r", "DETERMINISTIC_ONLY", task_kinds=["docs"]), rule("model", "CROSS_MODEL")]
        self.assert_weaker(judge(body(document, floor="CROSS_MODEL"), body(document, floor="SAME_MODEL_INDEPENDENT")))
        self.assert_weaker(judge(body(document, flags={"require_model_review": True}), body(document)))

    def test_an_unreadable_side_is_listed_as_weaker_and_unreadable_on_both_is_not_compared(self) -> None:
        good = body([rule("r", "CROSS_MODEL")])
        broken = copy.deepcopy(good)
        broken["profiles"][PROFILE]["review_policy"] = "no-such-policy"
        for before, after in ((good, broken), (broken, good)):
            items = judge(before, after)
            self.assertEqual(["current_rules_unreadable"], [item["kind"] for item in items])
            self.assertEqual("repository example/repo", items[0]["where"])
        self.assertEqual([], judge(broken, copy.deepcopy(broken)))

    def test_the_judge_asks_review_decision_for_every_outcome(self) -> None:
        with patch.object(policy_rules, "review_decision", wraps=policy_rules.review_decision) as spy:
            judge(body([rule("r", "CROSS_MODEL")]), body([rule("r", "SAME_MODEL_INDEPENDENT")]))
        self.assertGreaterEqual(spy.call_count, 28)       # 14 cells, before and after

    # ---- 15.5
    def test_a_weakened_rule_for_one_repository_is_reported_only_for_a_repository_it_matches(self) -> None:
        scoped = rule("scoped", "CROSS_MODEL", repositories=["org/x"])
        before = body([scoped])
        after = body([bounded("scoped", "DETERMINISTIC_ONLY", repositories=["org/x"])])
        items = judge(before, after, {"org/x": PROFILE})
        item = self.assert_weaker(items, where="repository org/x")
        self.assertIn("was cross-model review, now checks only", item["words"])
        self.assertIn("all checks pass", item["words"])
        self.assertEqual([], judge(before, after, {"org/y": PROFILE}))       # the same edit, a repository the rule does not name

    def test_an_unregistered_repository_is_judged_too_and_reported_when_it_is_affected(self) -> None:
        before = body([rule("scoped", "CROSS_MODEL", repositories=["org/x"]), rule("broad", "CROSS_MODEL")])
        after = body([rule("scoped", "CROSS_MODEL", repositories=["org/x"]), rule("broad", "SAME_MODEL_INDEPENDENT")])
        items = judge(before, after, {"org/x": PROFILE})
        self.assertEqual([UNREGISTERED], [item["where"] for item in items])
        self.assertIn(UNREGISTERED, items[0]["words"])

    def test_repositories_the_rules_cannot_tell_apart_are_each_reported_with_their_own_name(self) -> None:
        items = judge(body([rule("r", "CROSS_MODEL")]), body([rule("r", "SAME_MODEL_INDEPENDENT")]), {"org/a": PROFILE, "org/b": PROFILE})
        self.assertEqual(["repository org/a", "repository org/b"], [item["where"] for item in items])
        self.assertIn("repository org/a", items[0]["words"])
        self.assertNotIn("org/b", items[0]["words"])

    # ---- reporting
    def test_at_most_five_examples_in_plain_words_and_the_lines_a_preview_shows(self) -> None:
        kinds = [f"kind-{n}" for n in range(8)]
        before = body([rule("strict", "CROSS_MODEL")])
        after = body([*[rule(f"lax-{n}", "SAME_MODEL_INDEPENDENT", task_kinds=[kind]) for n, kind in enumerate(kinds)], rule("strict", "CROSS_MODEL")])
        item = self.assert_weaker(judge(before, after))
        self.assertEqual(5, item["words"].count("was cross-model review, now same-model review"))
        self.assertEqual(("review_policy." + POLICY, POLICY, POLICY), (item["rule"], item["before"], item["after"]))
        self.assertTrue(weakened_lines([item])[0].startswith("This weakens a rule in repository example/repo: "))
        self.assertIn("LOW risk, task kind kind-0, repository example/repo, any size: was cross-model review, now same-model review", item["words"])


class WiredPlanTests(ChangeWorld):
    """``PolicyAdmin.plan`` lists the review-outcome items with the existing weakened rules, for each operation that can change a review outcome."""

    def setUp(self) -> None:
        super().setUp()
        self.profile = self.profile_of("acme/second")

    def document(self) -> dict:
        return copy.deepcopy(self.store.current(POLICIES).document)

    def install(self, document: dict) -> None:
        self.admin.apply_import(document, based_on=self.heads()[POLICIES], via=VIA_WORKSTATION, actor="local:1000", reason="a test")

    def with_review_policy(self, rules: list[dict]) -> dict:
        document = self.document()
        document["review_policies"] = {POLICY: {"schema_version": "1.0", "policy_id": POLICY, "version": "1", "rules": rules}}
        document["profiles"][self.profile]["review_policy"] = POLICY
        return document

    def kinds(self, plan) -> list[str]:
        return [item["kind"] for item in plan.weakened]

    def review_items(self, plan) -> list[dict]:
        return [item for item in plan.weakened if item["kind"] in {"review_outcome_weaker", "review_outcome_too_many"}]

    def test_set_operating_option_minimum_review_lists_the_existing_item_and_no_outcome_when_the_rule_decides(self) -> None:
        self.install(self.with_review_policy([rule("r", "CROSS_MODEL")]))
        self.operating_profile()
        self.run_change("set_profile_option", self.profile, {"operating": OPERATING})
        self.run_change("set_operating_option", OPERATING, {"minimum_review": "CROSS_MODEL"})
        plan = self.admin.plan("set_operating_option", OPERATING, {"based_on": self.heads()[POLICIES], "minimum_review": "SAME_MODEL_INDEPENDENT"}, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)
        self.assertIn("review_mode_lowered", self.kinds(plan))       # (the existing item stays)
        # the rule asks for CROSS_MODEL, so the floor never decided the outcome: nothing is weaker in effect.
        self.assertEqual([], self.review_items(plan))

    def test_set_operating_option_minimum_review_lowering_a_floor_that_decided_the_outcome_lists_it(self) -> None:
        self.install(self.with_review_policy([rule("r", "SAME_MODEL_INDEPENDENT")]))
        self.operating_profile()
        self.run_change("set_profile_option", self.profile, {"operating": OPERATING})
        self.run_change("set_operating_option", OPERATING, {"minimum_review": "CROSS_MODEL"})
        plan = self.admin.plan("set_operating_option", OPERATING, {"based_on": self.heads()[POLICIES], "minimum_review": "SAME_MODEL_INDEPENDENT"}, via=VIA_WORKSTATION)
        self.assertIn("review_mode_lowered", self.kinds(plan))
        found = self.review_items(plan)
        self.assertEqual("review_outcome_weaker", found[0]["kind"])
        self.assertIn("was cross-model review, now same-model review", found[0]["words"])
        self.assertTrue(any("same-model review" in line for line in weakened_lines(plan.weakened)))

    def test_set_profile_option_operating_detaching_a_floor_lists_the_outcome_and_the_existing_item(self) -> None:
        self.install(self.with_review_policy([rule("r", "SAME_MODEL_INDEPENDENT")]))
        self.operating_profile()
        self.run_change("set_operating_option", OPERATING, {"minimum_review": "CROSS_MODEL"})
        self.run_change("set_profile_option", self.profile, {"operating": OPERATING})
        plan = self.admin.plan("set_profile_option", self.profile, {"based_on": self.heads()[POLICIES], "operating": None}, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)
        self.assertIn("overlay_detached", self.kinds(plan))
        self.assertEqual("review_outcome_weaker", self.review_items(plan)[0]["kind"])
        self.assertIn("was cross-model review, now same-model review", self.review_items(plan)[0]["words"])

    def test_policy_import_of_a_weaker_review_policy_lists_the_outcome_and_a_stricter_one_lists_nothing(self) -> None:
        self.install(self.with_review_policy([rule("r", "CROSS_MODEL")]))
        weaker = self.with_review_policy([rule("r", "SAME_MODEL_INDEPENDENT")])
        plan = self.admin.plan_import(weaker, via=VIA_WORKSTATION)
        self.assertIsNone(plan.blocked)
        self.assertEqual(["review_outcome_weaker"] * len(self.review_items(plan)), self.kinds(plan))
        self.assertTrue(self.review_items(plan))
        self.assertTrue(all("was cross-model review, now same-model review" in item["words"] for item in self.review_items(plan)))
        self.assertTrue(all(item["where"].startswith("repository ") for item in self.review_items(plan)))
        self.install(weaker)
        stricter = self.admin.plan_import(self.with_review_policy([rule("r", "CROSS_MODEL")]), via=VIA_WORKSTATION)
        self.assertEqual([], self.review_items(stricter))

    def test_a_change_that_touches_no_review_leaves_the_review_items_out(self) -> None:
        self.install(self.with_review_policy([rule("r", "CROSS_MODEL")]))
        plan = self.admin.plan("set_flag", self.profile, {"based_on": self.heads()[POLICIES], "flag": "human_approval", "value": True}, via=VIA_WORKSTATION)
        self.assertEqual([], self.review_items(plan))


if __name__ == "__main__":
    unittest.main()
