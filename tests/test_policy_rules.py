"""Stage 17b.3a (D-041): what a policy change weakens, and what only the workstation may change.

``weakened_rules`` is the one function every preview uses; it is tested here for each rule type, in both directions (a rule that gets stricter is never listed).
``workstation_only_reasons`` judges the document that would result, so it holds however the result is reached.
"""
from __future__ import annotations

import copy
import unittest

from forgecommand import policy_rules as rules
from forgecommand.failures import explicit_rules
from forgecommand.profiles import effective_policy_for


def view(**sections):
    base = rules.empty_view()
    base.update(sections)
    return base


def kinds(items):
    return sorted(item["kind"] for item in items)


class WeakenedRuleTests(unittest.TestCase):
    def test_a_requirement_switched_off_is_weaker_and_switched_on_is_not(self) -> None:
        on = rules.view_of_policy_profile({"require_secret_scan": True, "human_approval": True})
        off = rules.view_of_policy_profile({"require_secret_scan": True})
        found = rules.weakened_rules(on, off, where="profile example")
        self.assertEqual(["requirement_off"], kinds(found))
        self.assertEqual("human_approval", found[0]["rule"])
        self.assertIn("profile example: the requirement human_approval is turned off", found[0]["words"])
        self.assertEqual([], rules.weakened_rules(off, on))

    def test_the_assessment_gate_off_or_less_strict_is_weaker_and_the_other_views_are_not_compared(self) -> None:
        gate = lambda **fields: rules.view_of_policy_profile({"assessment_gate": fields})      # noqa: E731
        self.assertEqual(["gate_off"], kinds(rules.weakened_rules(gate(enabled=True), gate(enabled=False))))
        self.assertEqual(["gate_off"], kinds(rules.weakened_rules(gate(enabled=True), rules.view_of_policy_profile({}))))
        self.assertEqual(["gate_lowered"], kinds(rules.weakened_rules(gate(enabled=True, block_at_severity="high"), gate(enabled=True, block_at_severity="critical"))))
        self.assertEqual([], rules.weakened_rules(gate(enabled=True, block_at_severity="critical"), gate(enabled=True, block_at_severity="info")))
        self.assertEqual([], rules.weakened_rules(gate(enabled=False), gate(enabled=True)))
        self.assertEqual([], rules.weakened_rules(gate(enabled=False, block_at_severity="high"), gate(enabled=False, block_at_severity="critical")))
        self.assertEqual("on", "on" if rules.view_of_policy_profile({"assessment_gate": {"enabled": "yes"}})["gate"]["enabled"] else "off")      # (a gate that cannot be read counts as on)
        empty = rules.empty_view()
        for other in (rules.view_of_operating_profile({}), rules.view_of_retry_document({}), rules.view_of_capacity_document({})):
            self.assertIsNone(other["gate"])
            self.assertEqual([], rules.weakened_rules(other, empty))
            self.assertEqual([], rules.weakened_rules(empty, other))

    def test_a_permission_granted_is_weaker_and_withdrawn_is_not(self) -> None:
        none = rules.view_of_policy_profile({})
        granted = rules.view_of_policy_profile({"self_merge": True})
        self.assertEqual(["permission_granted"], kinds(rules.weakened_rules(none, granted)))
        self.assertEqual([], rules.weakened_rules(granted, none))

    def test_an_operating_profile_that_stops_withholding_a_permission_is_weaker(self) -> None:
        withheld = rules.view_of_operating_profile({"permissions": {"direct_main_push": False, "publish": False}})
        free = rules.view_of_operating_profile({})
        self.assertEqual(["permission_granted", "permission_granted"], kinds(rules.weakened_rules(withheld, free)))
        self.assertEqual([], rules.weakened_rules(free, withheld))

    def test_an_allowlist_widened_or_removed_is_weaker_and_narrowed_is_not(self) -> None:
        narrow = rules.view_of_operating_profile({"allowlists": {"machine": ["m1"]}})
        wider = rules.view_of_operating_profile({"allowlists": {"machine": ["m1", "m2"]}})
        swapped = rules.view_of_operating_profile({"allowlists": {"machine": ["m2"]}})
        removed = rules.view_of_operating_profile({})
        empty = rules.view_of_operating_profile({"allowlists": {"machine": []}})
        self.assertEqual(["allowlist_widened"], kinds(rules.weakened_rules(narrow, wider)))
        self.assertEqual(["allowlist_widened"], kinds(rules.weakened_rules(narrow, swapped)), "a value that was not admitted before is admitted now")
        self.assertEqual(["allowlist_removed"], kinds(rules.weakened_rules(narrow, removed)))
        self.assertEqual(["allowlist_widened"], kinds(rules.weakened_rules(empty, narrow)))
        self.assertEqual([], rules.weakened_rules(wider, narrow))
        self.assertEqual([], rules.weakened_rules(narrow, empty))
        self.assertEqual([], rules.weakened_rules(removed, narrow), "adding an allowlist where there was none restricts")

    def test_a_limit_raised_or_removed_is_weaker_and_lowered_is_not(self) -> None:
        three = rules.view_of_operating_profile({"limits": {"attempt_limit": 3, "turn_limit": 10}})
        five = rules.view_of_operating_profile({"limits": {"attempt_limit": 5, "turn_limit": 10}})
        gone = rules.view_of_operating_profile({"limits": {"turn_limit": 10}})
        self.assertEqual(["limit_raised"], kinds(rules.weakened_rules(three, five)))
        self.assertEqual(["limit_removed"], kinds(rules.weakened_rules(three, gone)))
        self.assertEqual([], rules.weakened_rules(five, three))
        self.assertEqual([], rules.weakened_rules(gone, three))

    def test_retries_raised_are_weaker_and_lowered_are_not(self) -> None:
        low = rules.view_of_retry_document({"rules": {"TIMEOUT": {"action": "RETRY", "max_retries": 2, "delays_seconds": [1, 2]}}})
        high = rules.view_of_retry_document({"rules": {"TIMEOUT": {"action": "RETRY", "max_retries": 5, "delays_seconds": [1, 2]}}})
        found = rules.weakened_rules(low, high)
        self.assertEqual(["retry_raised"], kinds(found))
        self.assertIn("retries for TIMEOUT are raised from 2 to 5", found[0]["words"])
        self.assertEqual([], rules.weakened_rules(high, low))

    def test_a_retry_action_moved_away_from_asking_a_person_or_failing_is_weaker(self) -> None:
        def retry(action, count=0):
            return rules.view_of_retry_document({"rules": {"UNKNOWN_FAILURE": {"action": action, "max_retries": count}}})
        self.assertEqual(["retry_action_loosened"], kinds(rules.weakened_rules(retry("APPROVAL_REQUIRED"), retry("RETRY", 0))))
        self.assertEqual(["retry_action_loosened"], kinds(rules.weakened_rules(retry("FAIL"), retry("DEFER", 0))))
        self.assertEqual([], rules.weakened_rules(retry("FAIL"), retry("APPROVAL_REQUIRED")), "moving between the two conservative actions is not a loosening")
        self.assertEqual([], rules.weakened_rules(retry("APPROVAL_REQUIRED"), retry("FAIL")))
        self.assertEqual([], rules.weakened_rules(retry("RETRY"), retry("FAIL")), "tightening is never listed")
        self.assertEqual([], rules.weakened_rules(retry("DEFER"), retry("RETRY")), "neither was conservative")

    def test_an_overlay_retry_rule_removed_is_weaker(self) -> None:
        with_rule = rules.view_of_operating_profile({"retry": {"TIMEOUT": {"max_retries": 1}}})
        self.assertEqual(["retry_rule_removed"], kinds(rules.weakened_rules(with_rule, rules.view_of_operating_profile({}))))

    def test_a_capacity_pool_raised_or_removed_is_weaker_and_lowered_or_added_is_not(self) -> None:
        def pools(**limits):
            return rules.view_of_capacity_document({"pools": [{"pool_id": name, "limit": limit, "selector": {}, "group_by": [], "on_unknown": "refuse"} for name, limit in limits.items()]})
        self.assertEqual(["pool_raised"], kinds(rules.weakened_rules(pools(a=1), pools(a=2))))
        self.assertEqual(["pool_removed"], kinds(rules.weakened_rules(pools(a=1), pools())))
        self.assertEqual([], rules.weakened_rules(pools(a=2), pools(a=1)))
        self.assertEqual([], rules.weakened_rules(pools(), pools(a=1)))

    def test_a_pool_that_changes_what_it_limits_is_weaker_whatever_its_limit(self) -> None:
        """S6: a changed selector, grouping, unit or unknown-value rule changes what the limit protects, so it is listed even when the number is the same."""
        def pool(**changes):
            body = {"pool_id": "example-pool", "limit": 2, "selector": {"repository": ["example/repo"]}, "group_by": [], "unit": "slots", "on_unknown": "refuse"}
            body.update(changes)
            return rules.view_of_capacity_document({"pools": [body]})
        base = pool()
        self.assertEqual([], rules.weakened_rules(base, pool()))
        for change, name in (({"selector": {"repository": ["example/other"]}}, "selector"), ({"group_by": ["machine"]}, "group_by"), ({"unit": "tokens"}, "unit"),
                             ({"on_unknown": "match"}, "on_unknown")):
            found = rules.weakened_rules(base, pool(**change))
            self.assertEqual(["pool_changed"], kinds(found), name)
            self.assertIn(name, found[0]["words"])
            self.assertIn("changed what it limits", found[0]["words"])
        self.assertEqual(["pool_changed", "pool_raised"], kinds(rules.weakened_rules(base, pool(limit=3, on_unknown="match"))))

    def test_the_compact_generated_retry_form_means_every_class_fails_with_no_retries(self) -> None:
        """B3: the same expansion on both sides, so loosening the compact form is a weakening and an unchanged compact form is not."""
        compact = {"version": "workstation-v1", "rules": {}}
        expanded = explicit_rules(compact)
        expanded["AUTHENTICATION_UNAVAILABLE"] = {"max_retries": 50, "action": "RETRY", "delays_seconds": [1]}
        loosened = {"version": "workstation-v2", "rules": expanded}
        before, after = rules.view_of_retry_document(compact), rules.view_of_retry_document(loosened)
        self.assertGreater(len(before["retry"]), 5, "every failure class is a rule in the compact form")
        self.assertEqual({"max_retries": 0, "action": "FAIL"}, before["retry"]["AUTHENTICATION_UNAVAILABLE"])
        self.assertEqual([], rules.weakened_rules(before, rules.view_of_retry_document(copy.deepcopy(compact))))
        found = rules.weakened_rules(before, after)
        self.assertIn("retry_raised", kinds(found))
        self.assertTrue(all("AUTHENTICATION_UNAVAILABLE" in item["rule"] for item in found))
        self.assertEqual([], rules.weakened_rules(after, before))

    def test_a_lower_review_verification_or_qualification_minimum_is_weaker(self) -> None:
        strong = rules.view_of_operating_profile({"review": {"minimum_mode": "CROSS_MODEL"}, "verification": {"minimum_depth": "FULL"}, "min_qualification_kind": "EXTENDED"})
        weak = rules.view_of_operating_profile({"review": {"minimum_mode": "DETERMINISTIC_ONLY"}, "verification": {"minimum_depth": "STANDARD"}, "min_qualification_kind": "QUICK"})
        self.assertEqual(["qualification_lowered", "review_mode_lowered", "verification_lowered"], kinds(rules.weakened_rules(strong, weak)))
        self.assertEqual([], rules.weakened_rules(weak, strong))
        self.assertEqual(["review_mode_lowered"], kinds(rules.weakened_rules(strong, rules.view_of_operating_profile({"verification": {"minimum_depth": "FULL"}, "min_qualification_kind": "EXTENDED"}))))

    def test_detaching_an_operating_profile_is_weaker(self) -> None:
        self.assertEqual(["overlay_detached"], kinds(rules.weakened_rules(rules.view_of_policy_profile({"operating_profile": "strict-v1"}), rules.view_of_policy_profile({}))))
        self.assertEqual([], rules.weakened_rules(rules.view_of_policy_profile({}), rules.view_of_policy_profile({"operating_profile": "strict-v1"})))

    def test_an_unchanged_or_stricter_change_lists_nothing(self) -> None:
        profile = rules.view_of_policy_profile({"require_secret_scan": True, "workers_can_push": False})
        self.assertEqual([], rules.weakened_rules(profile, copy.deepcopy(profile)))

    def test_the_effective_view_catches_what_the_composition_removes(self) -> None:
        document = {"schema_version": "1.0", "version": "t", "profiles": {"example-a": {"human_approval": True, "operating_profile": "strict-v1"}},
                    "operating_profiles": {"strict-v1": {"schema_version": "1.0", "profile_id": "strict-v1", "version": "1", "allowlists": {"machine": ["m1"]}, "limits": {"attempt_limit": 2}}}}
        loose = copy.deepcopy(document)
        loose["operating_profiles"]["strict-v1"]["allowlists"]["machine"] = ["m1", "m2"]
        loose["operating_profiles"]["strict-v1"]["limits"]["attempt_limit"] = 9
        loose["profiles"]["example-a"]["human_approval"] = False
        found = rules.weakened_rules(rules.view_of_effective(effective_policy_for(document, "example-a")), rules.view_of_effective(effective_policy_for(loose, "example-a")), where="repository example/repo")
        self.assertEqual(["allowlist_widened", "limit_raised", "requirement_off"], kinds(found))

    def test_the_warning_lines_are_plain_and_capped(self) -> None:
        items = [{"words": f"profile p{index}: the requirement x{index} is turned off"} for index in range(15)]
        lines = rules.weakened_lines(items, limit=12)
        self.assertEqual(13, len(lines))
        self.assertTrue(lines[0].startswith("This weakens a rule"))
        self.assertIn("3 more rule(s) are weakened", lines[-1])

    def test_the_warning_names_where_once_with_one_colon(self) -> None:
        def pools(**limits):
            return rules.view_of_capacity_document({"pools": [{"pool_id": name, "limit": limit, "selector": {}, "group_by": [], "on_unknown": "refuse"} for name, limit in limits.items()]})
        items = rules.weakened_rules(pools(**{"example-pool": 1}), pools(), where="the capacity pools")
        self.assertEqual(["This weakens a rule in the capacity pools: the capacity pool example-pool (limit 1) is removed."], rules.weakened_lines(items))
        self.assertNotIn(": the capacity pools:", rules.weakened_lines(items)[0])
        self.assertEqual("the capacity pools: the capacity pool example-pool (limit 1) is removed", items[0]["words"])

    def test_a_warning_without_a_matching_where_keeps_the_plain_form(self) -> None:
        self.assertEqual(["This weakens a rule: the limit x is removed."], rules.weakened_lines([{"where": "", "words": "the limit x is removed"}]))
        self.assertEqual(["This weakens a rule: other place: the limit x is removed."], rules.weakened_lines([{"where": "this change", "words": "other place: the limit x is removed"}]))
        self.assertEqual(["This weakens a rule: the limit x is removed."], rules.weakened_lines([{"words": "the limit x is removed"}]))


class WorkstationOnlyTests(unittest.TestCase):
    def document(self):
        return {"schema_version": "1.0", "version": "t", "check_catalog": {"schema_version": "1.0", "checks": {"example/check": {"argv": ["/bin/true"]}}},
                "profiles": {"example-a": {"human_approval_high": True, "controller_can_push": False}, "example-b": {}},
                "operating_profiles": {"strict-v1": {"schema_version": "1.0", "profile_id": "strict-v1", "version": "1", "permissions": {"direct_main_push": False, "publish": False},
                                                     "requirements": {"human_approval_high": True}}}}

    def changed(self, edit):
        after = copy.deepcopy(self.document())
        edit(after)
        return rules.workstation_only_reasons(self.document(), after)

    def test_every_authority_flag_is_workstation_only_to_grant(self) -> None:
        for flag in rules.AUTHORITY_FLAGS:
            with self.subTest(flag):
                found = self.changed(lambda doc, flag=flag: doc["profiles"]["example-b"].__setitem__(flag, True))
                self.assertEqual([f"the profile example-b grants {flag}"], found)
        self.assertIn("assistant_can_push", rules.AUTHORITY_FLAGS)
        self.assertEqual(7, len(rules.AUTHORITY_FLAGS))

    def test_withdrawing_an_authority_flag_or_granting_a_review_flag_is_not_workstation_only(self) -> None:
        self.assertEqual([], self.changed(lambda doc: doc["profiles"]["example-a"].__setitem__("controller_can_push", False)))
        self.assertEqual([], self.changed(lambda doc: doc["profiles"]["example-b"].__setitem__("require_secret_scan", True)))
        self.assertEqual([], self.changed(lambda doc: doc["profiles"]["example-b"].__setitem__("allow_no_model_review", True)), "loosening review is an admin's to do, with a warning")

    def test_a_granted_flag_that_was_already_granted_is_not_a_change(self) -> None:
        before = self.document()
        before["profiles"]["example-b"]["self_merge"] = True
        self.assertEqual([], rules.workstation_only_reasons(before, copy.deepcopy(before)))

    def test_any_change_to_the_check_catalog_is_workstation_only(self) -> None:
        self.assertEqual(["the commands the controller runs as checks (the check catalog) change"],
                         self.changed(lambda doc: doc["check_catalog"]["checks"].__setitem__("example/other", {"argv": ["/bin/true"]})))
        self.assertTrue(self.changed(lambda doc: doc["check_catalog"]["checks"]["example/check"].__setitem__("argv", ["/bin/false"])))
        self.assertTrue(self.changed(lambda doc: doc.pop("check_catalog")))

    def test_turning_off_human_approval_for_high_risk_work_is_workstation_only(self) -> None:
        self.assertEqual(["the profile example-a no longer requires human approval of high-risk work"],
                         self.changed(lambda doc: doc["profiles"]["example-a"].__setitem__("human_approval_high", False)))
        self.assertTrue(self.changed(lambda doc: doc["profiles"]["example-a"].pop("human_approval_high")))
        self.assertTrue(self.changed(lambda doc: doc["operating_profiles"]["strict-v1"]["requirements"].__setitem__("human_approval_high", False)))
        self.assertEqual([], self.changed(lambda doc: doc["profiles"]["example-a"].__setitem__("human_approval_high", True)))

    def test_lifting_an_operating_profiles_restriction_on_authority_is_workstation_only(self) -> None:
        self.assertTrue(self.changed(lambda doc: doc["operating_profiles"]["strict-v1"]["permissions"].__setitem__("direct_main_push", True)))
        self.assertTrue(self.changed(lambda doc: doc["operating_profiles"]["strict-v1"]["permissions"].pop("publish")))
        self.assertEqual([], self.changed(lambda doc: doc["operating_profiles"]["strict-v1"]["permissions"].__setitem__("self_merge", False)))

    def test_a_new_profile_that_grants_authority_is_workstation_only_and_one_that_does_not_is_not(self) -> None:
        self.assertEqual(["the new profile example-c-v1 grants workers_can_push"],
                         self.changed(lambda doc: doc["profiles"].__setitem__("example-c-v1", {"workers_can_push": True})))
        self.assertEqual([], self.changed(lambda doc: doc["profiles"].__setitem__("example-c-v1", {"require_secret_scan": True})))

    def test_assigning_a_profile_is_workstation_only_when_it_grants_what_the_old_one_did_not(self) -> None:
        document = {"schema_version": "1.0", "version": "t", "profiles": {"plain": {"human_approval_high": True}, "pushy": {"controller_can_push": True, "human_approval_high": True},
                                                                      "lax": {}}}
        plain, pushy, lax = (effective_policy_for(document, name) for name in ("plain", "pushy", "lax"))
        self.assertEqual(["the profile pushy grants controller_can_push, which the current profile does not"], rules.effective_authority_reasons(plain, pushy))
        self.assertEqual([], rules.effective_authority_reasons(pushy, plain))
        self.assertEqual([], rules.effective_authority_reasons(pushy, pushy))
        self.assertEqual(["the profile lax does not require human approval of high-risk work, which the current profile does"], rules.effective_authority_reasons(plain, lax))

    def test_a_current_profile_that_cannot_be_read_is_treated_as_the_strictest(self) -> None:
        """S12: with no readable old policy, any authority, publication or a dropped human-approval rule is workstation-only; nothing is called harmless."""
        document = {"schema_version": "1.0", "version": "t", "profiles": {"plain": {"human_approval_high": True}, "pushy": {"controller_can_push": True, "human_approval_high": True},
                                                                      "lax": {}}}
        plain, pushy, lax = (effective_policy_for(document, name) for name in ("plain", "pushy", "lax"))
        pushy_reasons = rules.effective_authority_reasons(None, pushy)
        self.assertTrue(any("grants controller_can_push" in reason for reason in pushy_reasons))
        self.assertTrue(any("permits publication" in reason for reason in pushy_reasons))
        self.assertTrue(all("cannot be read" in reason for reason in pushy_reasons))
        self.assertTrue(any("does not require human approval" in reason for reason in rules.effective_authority_reasons(None, lax)))
        self.assertEqual(1, len(rules.effective_authority_reasons(None, plain)), "only publication: the profile asks for human approval and grants no authority")
        item = rules.unreadable_current_rules("repository example/repo")
        self.assertEqual("current_rules_unreadable", item["kind"])
        self.assertIn("cannot be read", rules.weakened_lines([item])[0])


class OperatingReferenceChangeTests(unittest.TestCase):
    """P8-04a1 repair (S1): a policy profile that points at a different operating profile, or at none, is judged on what the old one withheld against the new one."""
    FLAGS = (*rules.AUTHORITY_FLAGS, rules.PUBLISH)

    def overlay(self, *withheld, approval=False):
        return {"schema_version": "1.0", "profile_id": "x", "version": "1", "permissions": {flag: False for flag in withheld}, "requirements": {"human_approval_high": True} if approval else {}}

    def document(self, reference="old-v1", **overlays):
        profile = {"operating_profile": reference} if reference else {}
        return {"schema_version": "1.0", "version": "t", "profiles": {"example-a": profile}, "operating_profiles": overlays}

    def test_detaching_an_overlay_that_withheld_a_flag_gives_a_reason_for_every_flag(self) -> None:
        for flag in self.FLAGS:
            with self.subTest(flag):
                before = self.document(**{"old-v1": self.overlay(flag)})
                after = self.document(None, **{"old-v1": self.overlay(flag)})
                self.assertEqual([f"the profile example-a's operating profile change stops withholding {flag}"], rules.workstation_only_reasons(before, after))

    def test_replacing_an_overlay_with_one_that_withholds_less_gives_a_reason_for_every_flag(self) -> None:
        for flag in self.FLAGS:
            with self.subTest(flag):
                overlays = {"old-v1": self.overlay(flag), "new-v1": self.overlay()}
                self.assertEqual([f"the profile example-a's operating profile change stops withholding {flag}"],
                                 rules.workstation_only_reasons(self.document(**overlays), self.document("new-v1", **overlays)))

    def test_dropping_or_replacing_an_overlay_that_required_human_approval_gives_a_reason(self) -> None:
        overlays = {"old-v1": self.overlay(approval=True), "new-v1": self.overlay()}
        words = ["the profile example-a's operating profile change stops requiring human approval of high-risk work"]
        self.assertEqual(words, rules.workstation_only_reasons(self.document(**overlays), self.document(None, **overlays)))
        self.assertEqual(words, rules.workstation_only_reasons(self.document(**overlays), self.document("new-v1", **overlays)))

    def test_a_stricter_or_equal_overlay_or_a_first_attachment_gives_no_reason(self) -> None:
        overlays = {"old-v1": self.overlay("self_merge"), "new-v1": self.overlay("self_merge", "publish", approval=True), "empty-v1": self.overlay()}
        self.assertEqual([], rules.workstation_only_reasons(self.document(**overlays), self.document("new-v1", **overlays)))
        self.assertEqual([], rules.workstation_only_reasons(self.document(None, **overlays), self.document("new-v1", **overlays)), "nothing was withheld before")
        self.assertEqual([], rules.workstation_only_reasons(self.document("empty-v1", **overlays), self.document(None, **overlays)))
        self.assertEqual([], rules.workstation_only_reasons(self.document(**overlays), copy.deepcopy(self.document(**overlays))))

    def test_an_old_overlay_that_is_missing_or_unreadable_fails_closed(self) -> None:
        reasons = rules.workstation_only_reasons(self.document("gone-v1"), self.document(None))
        self.assertEqual(len(self.FLAGS) + 1, len(reasons), reasons)
        self.assertIn("the profile example-a's operating profile change stops withholding publish", reasons)
        self.assertTrue(any("stops requiring human approval" in reason for reason in reasons))
        unreadable = {"old-v1": "not a mapping", "new-v1": self.overlay()}
        self.assertEqual(len(self.FLAGS) + 1, len(rules.workstation_only_reasons(self.document(**unreadable), self.document("new-v1", **unreadable))))

    def test_an_old_overlay_with_disagreeing_spellings_reads_as_withholding(self) -> None:
        old = {"schema_version": "1.0", "profile_id": "x", "version": "1", "permissions": {"assistant_can_push": True, "codex_can_push": False}}
        overlays = {"old-v1": old, "new-v1": self.overlay()}
        self.assertIn("the profile example-a's operating profile change stops withholding assistant_can_push",
                      rules.workstation_only_reasons(self.document(**overlays), self.document("new-v1", **overlays)))


class GuidedOptionRuleTests(unittest.TestCase):
    """P8-04a1: the options the guided commands change are weakened by the existing rules, in the direction that lowers them only."""

    def test_a_profile_minimum_qualification_lowered_or_a_detached_overlay_is_weaker(self) -> None:
        strong = rules.view_of_policy_profile({"min_qualification_kind": "EXTENDED", "operating_profile": "example-profile-v1"})
        lower = rules.view_of_policy_profile({"min_qualification_kind": "QUICK", "operating_profile": "example-profile-v1"})
        detached = rules.view_of_policy_profile({"min_qualification_kind": "EXTENDED"})
        self.assertEqual(["qualification_lowered"], kinds(rules.weakened_rules(strong, lower)))
        self.assertEqual(["overlay_detached"], kinds(rules.weakened_rules(strong, detached)))
        self.assertEqual([], rules.weakened_rules(lower, strong))

    def test_an_operating_option_lowered_or_cleared_is_weaker(self) -> None:
        full = rules.view_of_operating_profile({"review": {"minimum_mode": "CROSS_MODEL"}, "verification": {"minimum_depth": "FULL"}, "min_qualification_kind": "STANDARD"})
        low = rules.view_of_operating_profile({"review": {"minimum_mode": "DETERMINISTIC_ONLY"}, "verification": {"minimum_depth": "STANDARD"}, "min_qualification_kind": "QUICK"})
        cleared = rules.view_of_operating_profile({})
        self.assertEqual(["qualification_lowered", "review_mode_lowered", "verification_lowered"], kinds(rules.weakened_rules(full, low)))
        self.assertEqual(["qualification_lowered", "review_mode_lowered", "verification_lowered"], kinds(rules.weakened_rules(full, cleared)))
        self.assertEqual([], rules.weakened_rules(low, full))

    def test_an_operating_retry_overlay_raised_or_removed_is_weaker(self) -> None:
        one = rules.view_of_operating_profile({"retry": {"TIMEOUT": {"max_retries": 1, "action": "FAIL"}}})
        three = rules.view_of_operating_profile({"retry": {"TIMEOUT": {"max_retries": 3, "action": "FAIL"}}})
        self.assertEqual(["retry_raised"], kinds(rules.weakened_rules(one, three)))
        self.assertEqual(["retry_rule_removed"], kinds(rules.weakened_rules(one, rules.view_of_operating_profile({}))))
        self.assertEqual([], rules.weakened_rules(rules.view_of_operating_profile({}), one))

    def test_a_pool_that_stops_refusing_unknown_work_is_listed(self) -> None:
        def document(on_unknown):
            return {"pools": [{"pool_id": "example-pool", "selector": {"global": ["all"]}, "group_by": [], "limit": 2, "unit": "slots", "on_unknown": on_unknown}]}
        found = rules.weakened_rules(rules.view_of_capacity_document(document("refuse")), rules.view_of_capacity_document(document("match")))
        self.assertEqual(["pool_changed"], kinds(found))
        self.assertIn("on_unknown", found[0]["words"])


if __name__ == "__main__":
    unittest.main()
