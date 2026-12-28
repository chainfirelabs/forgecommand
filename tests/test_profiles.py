"""Stage 11A: operating profiles, strict validation, and pure effective-policy composition."""
from __future__ import annotations

import itertools
import json
import unittest
from datetime import UTC, datetime
from pathlib import Path

from forgecommand.capacity import check_claim, make_vector
from forgecommand.errors import ConfigurationError
from forgecommand.failures import FailureClass, RetryPolicy
from forgecommand.legacy_translation import POLICY_FLAG_RENAMES
from forgecommand.policy import RISK_ORDER, PolicyEngine
from forgecommand.profiles import (
    ALLOWLIST_DIMENSIONS, LEGACY_PROFILE_KEYS, PERMISSION_FLAGS, REQUIREMENT_FLAGS, SECURITY_FLOOR, EffectivePolicy,
    OperatingPolicyRefusal, SecurityFloor, compose, effective_policy_for, overlay_pools, parse_operating_profile,
    parse_repository_profile, resolve_layers, validate_catalog,
)
from forgecommand.review_policy import ReviewRule, apply_mode_floor, parse_policy, resolve_policy

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = json.loads((ROOT / "config" / "policies.json").read_text(encoding="utf-8"))
RETRY = json.loads((ROOT / "config" / "retry-policy.json").read_text(encoding="utf-8"))


def operating(profile_id: str = "tight-v1", **sections) -> dict:
    return {"schema_version": "1.0", "profile_id": profile_id, "version": "1", **sections}


def layers(repo_body: dict | None = None, profile: dict | None = None, floor: SecurityFloor = SECURITY_FLOOR) -> EffectivePolicy:
    repo = parse_repository_profile("repo-profile", repo_body or {})
    return compose(repo, None if profile is None else parse_operating_profile(profile, key=profile["profile_id"]), floor)


class LegacyKeyTests(unittest.TestCase):
    def test_every_shipped_profile_key_is_accepted_and_the_set_is_exactly_todays(self) -> None:
        used = {key for body in SHIPPED["profiles"].values() for key in body}
        self.assertTrue(used <= LEGACY_PROFILE_KEYS, used - LEGACY_PROFILE_KEYS)
        # The shipped file uses these bodies as-is.
        for name, body in SHIPPED["profiles"].items():
            self.assertEqual(name, parse_repository_profile(name, body).profile_id)
        # Plus the keys the controller and the review module already read from a profile.
        self.assertEqual({"review_policy", "environment", "allow_no_model_review"}, {"review_policy", "environment", "allow_no_model_review"} & LEGACY_PROFILE_KEYS)
        self.assertEqual(len(PERMISSION_FLAGS) + len(REQUIREMENT_FLAGS) + 2, len(LEGACY_PROFILE_KEYS))

    def test_unknown_key_wrong_type_and_non_object_refuse_with_plain_language(self) -> None:
        for label, body in {"unknown key": {"workers_can_push": False, "restrict_everything": True}, "string flag": {"workers_can_push": "no"},
                            "integer flag": {"controller_can_push": 1}, "bad review policy": {"review_policy": ""}, "bad environment": {"environment": []},
                            "bad reference": {"operating_profile": 3}, "not an object": []}.items():
            with self.subTest(label), self.assertRaises(OperatingPolicyRefusal) as caught:
                parse_repository_profile("p", body)
            self.assertEqual("operating_profile_invalid", caught.exception.code)
            self.assertIn("No new work is claimed", str(caught.exception))

    def test_dangling_and_missing_references_refuse(self) -> None:
        body = {"profiles": {"p": {"operating_profile": "ghost-v1"}}, "operating_profiles": {}}
        with self.assertRaisesRegex(OperatingPolicyRefusal, "not in the operating_profiles catalog"):
            resolve_layers(body, "p")
        with self.assertRaisesRegex(OperatingPolicyRefusal, "not defined"):
            resolve_layers(body, "missing")
        with self.assertRaisesRegex(OperatingPolicyRefusal, "not in the operating_profiles catalog"):
            resolve_layers({"profiles": {"p": {"operating_profile": "ghost-v1"}}}, "p")


class OperatingProfileValidationTests(unittest.TestCase):
    def test_a_valid_profile_parses_with_a_digest_and_sorted_data(self) -> None:
        profile = parse_operating_profile(operating(allowlists={"provider": ["b", "a"]}, limits={"turn_limit": 5}), key="tight-v1")
        self.assertEqual({"provider": ("a", "b")}, dict(profile.allowlists))
        self.assertEqual(64, len(profile.digest))

    def test_strict_validation_refuses_everything_unexpected(self) -> None:
        cases = {
            "unknown top key": {**operating(), "extra": 1}, "missing version": {k: v for k, v in operating().items() if k != "version"},
            "unversioned id": operating("economy"), "uppercase id": operating("Tight-v1"), "bad schema_version": {**operating(), "schema_version": "2.0"},
            "unknown allowlist dimension": operating(allowlists={"colour": ["x"]}), "duplicate allowlist value": operating(allowlists={"provider": ["a", "a"]}),
            "non-string allowlist value": operating(allowlists={"provider": [1]}), "zero limit": operating(limits={"turn_limit": 0}),
            "float limit": operating(limits={"turn_limit": 1.5}), "bool limit": operating(limits={"turn_limit": True}), "unknown limit": operating(limits={"cpu_limit": 1}),
            "bad review mode": operating(review={"minimum_mode": "TRUST_ME"}), "bad depth": operating(verification={"minimum_depth": "NONE"}),
            "unknown requirement": operating(requirements={"require_vibes": True}), "non-bool requirement": operating(requirements={"human_approval": "yes"}),
            "unknown permission": operating(permissions={"can_launch": True}), "unknown failure class": operating(retry={"BAD": {"max_retries": 1}}),
            "empty retry rule": operating(retry={"TIMEOUT": {}}), "bad retry action": operating(retry={"TIMEOUT": {"action": "SHRUG"}}),
            "negative retries": operating(retry={"TIMEOUT": {"max_retries": -1}}), "bad pool": operating(capacity_pools=[{"pool_id": "p"}]),
            "not an object": [],
        }
        for label, body in cases.items():
            with self.subTest(label), self.assertRaises(OperatingPolicyRefusal):
                parse_operating_profile(body)

    def test_catalog_key_must_equal_the_profile_id(self) -> None:
        with self.assertRaisesRegex(OperatingPolicyRefusal, "must equal its profile_id"):
            parse_operating_profile(operating(), key="other-v1")

    def test_catalog_inspection_reports_each_entry(self) -> None:
        report = validate_catalog({"operating_profiles": {"tight-v1": operating(), "bad-v1": {"nope": 1}}})
        self.assertIsNone(report["tight-v1"])
        self.assertIn("invalid", report["bad-v1"])

    def test_the_schema_file_and_the_python_vocabularies_cannot_drift(self) -> None:
        from forgecommand.profiles import LIMIT_NAMES, REVIEW_STRICTNESS, _schema
        schema = _schema()["properties"]
        # the schema also accepts the earlier spelling of the three renamed flags (FC-37.9)
        self.assertEqual({"codex_can_push", "require_codex_review", "codex_high_review"}, set(POLICY_FLAG_RENAMES))
        self.assertEqual({*REQUIREMENT_FLAGS, "require_codex_review", "codex_high_review"}, set(schema["requirements"]["propertyNames"]["enum"]))
        self.assertEqual({*PERMISSION_FLAGS, "publish", "codex_can_push"}, set(schema["permissions"]["propertyNames"]["enum"]))
        self.assertEqual({item.value for item in FailureClass}, set(schema["retry"]["propertyNames"]["enum"]))
        self.assertEqual(set(LIMIT_NAMES), set(schema["limits"]["properties"]))
        self.assertEqual(set(ALLOWLIST_DIMENSIONS), set(schema["allowlists"]["properties"]))
        self.assertEqual(set(REVIEW_STRICTNESS), set(schema["review"]["properties"]["minimum_mode"]["enum"]))

    def test_shipped_policy_file_is_unchanged_by_this_slice(self) -> None:
        self.assertNotIn("operating_profiles", SHIPPED)
        self.assertTrue(all("operating_profile" not in body for body in SHIPPED["profiles"].values()))


class CompositionTableTests(unittest.TestCase):
    """One row per precedence rule: (layers) -> effective value."""

    def test_allowlists_intersect_absent_inherits_empty_denies(self) -> None:
        floor = SecurityFloor(allowlists={"provider": ("a", "b", "c")})
        self.assertEqual(("b",), layers(profile=operating(allowlists={"provider": ["b", "z"]}), floor=floor).allowlists["provider"])
        self.assertEqual(("a", "b", "c"), layers(profile=operating(), floor=floor).allowlists["provider"])  # absent inherits
        self.assertEqual((), layers(profile=operating(allowlists={"provider": []}), floor=floor).allowlists["provider"])  # empty denies
        self.assertEqual((), layers(profile=operating(allowlists={"provider": ["z"]}), floor=floor).allowlists["provider"])  # disjoint denies
        self.assertEqual({}, layers(profile=operating()).allowlists)  # nothing restricts anything
        self.assertEqual(("x",), layers(profile=operating(allowlists={"machine": ["x"]})).allowlists["machine"])

    def test_numeric_limits_take_the_minimum(self) -> None:
        floor = SecurityFloor(limits={"runtime_limit_seconds": 600, "turn_limit": 50})
        effective = layers(profile=operating(limits={"runtime_limit_seconds": 900, "turn_limit": 10, "context_limit": 4096}), floor=floor)
        self.assertEqual({"runtime_limit_seconds": 600, "turn_limit": 10, "context_limit": 4096}, dict(effective.limits))
        self.assertEqual(600, effective.limit("runtime_limit_seconds", 3600))
        self.assertEqual(100, effective.limit("runtime_limit_seconds", 100))  # an existing smaller limit is kept
        self.assertEqual(3, effective.limit("attempt_limit", 3))  # no cap

    def test_review_mode_and_verification_depth_take_the_stricter(self) -> None:
        self.assertEqual("CROSS_MODEL", layers(profile=operating(review={"minimum_mode": "CROSS_MODEL"})).minimum_review_mode)
        self.assertIsNone(layers().minimum_review_mode)
        self.assertEqual("STANDARD", layers().minimum_verification)
        self.assertEqual("FULL", layers(profile=operating(verification={"minimum_depth": "FULL"})).minimum_verification)
        self.assertEqual("FULL", layers({"require_full_verification": True}, operating(verification={"minimum_depth": "STANDARD"})).minimum_verification)

    def test_gates_and_requirements_or(self) -> None:
        effective = layers({"human_approval_high": True}, operating(requirements={"human_approval": True, "human_approval_high": False}))
        self.assertTrue(effective.flags["human_approval_high"])  # the repository's requirement survives an overlay "false"
        self.assertTrue(effective.flags["human_approval"])  # the overlay adds its own
        self.assertFalse(effective.flags["simulation_required"])

    def test_permissions_and(self) -> None:
        both = layers({"controller_can_push": True, "workers_can_push": True}, operating(permissions={"controller_can_push": True, "workers_can_push": False}))
        self.assertTrue(both.flags["controller_can_push"])
        self.assertFalse(both.flags["workers_can_push"])  # removed by the overlay
        self.assertFalse(layers({"controller_can_push": True}, operating(permissions={"publish": False})).publish_permitted)
        self.assertTrue(layers({"controller_can_push": True}, operating()).publish_permitted)
        self.assertTrue(layers().publish_permitted)

    def test_retry_rules_carry_the_overlay_per_class(self) -> None:
        effective = layers(profile=operating(retry={"TIMEOUT": {"max_retries": 0}, "STALE_BASE": {"action": "FAIL", "max_retries": 1}}))
        self.assertEqual({"TIMEOUT": {"max_retries": 0}, "STALE_BASE": {"action": "FAIL", "max_retries": 1}}, {k: dict(v) for k, v in effective.retry.items()})

    def test_capacity_overlay_pools_add_to_policy_pools(self) -> None:
        pool = {"pool_id": "overlay-cap", "selector": {"provider": ["a"]}, "group_by": [], "limit": 1, "on_unknown": "refuse"}
        effective = layers(profile=operating(capacity_pools=[pool]))
        base = {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "default", "pools": [{**pool, "pool_id": "base", "unit": "slots", "limit": 5}]}
        merged = overlay_pools(base, effective)
        self.assertEqual(["base", "overlay-cap"], [item["pool_id"] for item in merged["pools"]])
        self.assertEqual(base["pools"], overlay_pools(base, layers())["pools"])  # identity
        with self.assertRaisesRegex(OperatingPolicyRefusal, "repeats capacity pool"):
            overlay_pools({**base, "pools": [{**pool, "unit": "slots"}]}, effective)
        # The overlay pool really limits a claim that the base policy alone would allow.
        vector = make_vector({"global": "all", "provider": "a"}, slots=1)
        check_claim(base, vector, [vector])  # the base pool alone would admit a second claim
        with self.assertRaisesRegex(Exception, "capacity_pool_exhausted:overlay-cap"):
            check_claim(merged, vector, [vector])

    def test_digest_is_stable_and_changes_with_content(self) -> None:
        one = layers({"human_approval": True, "workers_can_push": False}, operating(allowlists={"provider": ["a", "b"]}))
        two = layers({"workers_can_push": False, "human_approval": True}, operating(allowlists={"provider": ["a", "b"]}))
        self.assertEqual(one.digest, two.digest)  # key order never matters
        self.assertNotEqual(one.digest, layers({"human_approval": True}, operating(allowlists={"provider": ["a"]})).digest)
        self.assertNotEqual(one.digest, layers({"human_approval": True, "workers_can_push": False}).digest)

    def test_payload_round_trips_and_a_damaged_payload_is_refused(self) -> None:
        pool = {"pool_id": "overlay-cap", "selector": {}, "group_by": [], "limit": 4, "on_unknown": "refuse"}
        effective = layers({"controller_can_push": True}, operating(
            allowlists={"model": ["m"]}, limits={"turn_limit": 5}, review={"minimum_mode": "SAME_MODEL_INDEPENDENT"},
            retry={"TIMEOUT": {"max_retries": 1}}, capacity_pools=[pool], permissions={"publish": False}))
        rebuilt = EffectivePolicy.from_payload(json.loads(effective.payload_json()))
        self.assertEqual(effective.digest, rebuilt.digest)
        self.assertEqual(effective, rebuilt)
        for mutate in (lambda p: p["policy"].update(extra=1), lambda p: p["policy"]["flags"].pop("self_merge"), lambda p: p["policy"]["invariants"].update(critical_requires_human=False),
                       lambda p: p["policy"].update(minimum_review_mode="TRUST_ME"), lambda p: p.update(schema_version="2.0"), lambda p: p["policy"]["limits"].update(turn_limit=0)):
            payload = json.loads(effective.payload_json())
            mutate(payload)
            with self.assertRaises(OperatingPolicyRefusal):
                EffectivePolicy.from_payload(payload)

    def test_explain_names_the_layer_of_each_rule(self) -> None:
        effective = layers({"controller_can_push": True, "workers_can_push": True, "human_approval": True},
                           operating("tight-v1", permissions={"workers_can_push": False}, limits={"turn_limit": 5}, requirements={"simulation_required": True}))
        by_rule = {item["rule"]: item for item in effective.explain()}
        self.assertIn("tight-v1", by_rule["workers_can_push"]["layer"])
        self.assertEqual(False, by_rule["workers_can_push"]["value"])
        self.assertIn("repo-profile", by_rule["controller_can_push"]["layer"])
        self.assertIn("tight-v1", by_rule["turn_limit"]["layer"])
        self.assertIn("tight-v1", by_rule["simulation_required"]["layer"])
        self.assertIn("repo-profile", by_rule["human_approval"]["layer"])
        self.assertEqual("security floor", by_rule["critical_requires_human"]["layer"])


class StricterPrecedenceTests(unittest.TestCase):
    """An overlay can only tighten: it cannot loosen, enable, raise, widen, or bypass a floor."""

    def test_an_overlay_cannot_enable_push_or_publish(self) -> None:
        repo = {"controller_can_push": False}
        effective = layers(repo, operating(permissions={flag: True for flag in (*PERMISSION_FLAGS, "publish")}))
        for flag in PERMISSION_FLAGS:
            self.assertFalse(effective.flags[flag], flag)
        engine_decision = effective.decide("push", risk="LOW", visibility="private")
        self.assertFalse(engine_decision.allowed)
        self.assertFalse(effective.decide("worker_push", risk="LOW", visibility="private").allowed)

    def test_an_overlay_cannot_lower_the_review_mode_of_a_rule(self) -> None:
        strong = ReviewRule("r", ("LOW",), None, None, None, None, "CROSS_MODEL", None, "MODEL", "ESCALATE_HUMAN", None)
        weak = ReviewRule("r", ("LOW",), None, None, 10, 10, "NO_MODEL_REVIEW", None, None, "ESCALATE_HUMAN", None)
        for minimum in (None, "NO_MODEL_REVIEW", "DETERMINISTIC_ONLY", "SAME_MODEL_INDEPENDENT", "CROSS_MODEL"):
            self.assertEqual("CROSS_MODEL", apply_mode_floor(strong, minimum).mode, minimum)
        raised = apply_mode_floor(weak, "SAME_MODEL_INDEPENDENT")
        self.assertEqual(("SAME_MODEL_INDEPENDENT", "SESSION", "r+floor"), (raised.mode, raised.independence, raised.rule_id))
        self.assertEqual("CROSS_MODEL", apply_mode_floor(weak, "CROSS_MODEL").mode)
        self.assertEqual("DETERMINISTIC_ONLY", apply_mode_floor(weak, "DETERMINISTIC_ONLY").mode)
        self.assertIs(weak, apply_mode_floor(weak, None))
        self.assertIsNone(apply_mode_floor(parse_policy(self._legacy_like()).rules[0], "CROSS_MODEL").compat)
        with self.assertRaises(ConfigurationError):
            apply_mode_floor(weak, "TRUST_ME")

    @staticmethod
    def _legacy_like() -> dict:
        return {"schema_version": "1.0", "policy_id": "p1", "version": "1", "rules": [
            {"rule_id": "r", "match": {"risk": ["LOW"]}, "mode": "SAME_MODEL_INDEPENDENT", "reviewer": {"role": "review", "min_tier": None, "independence": "SESSION"}, "on_unavailable": "ESCALATE_HUMAN"}]}

    def test_an_overlay_cannot_lower_retries_or_make_the_action_less_conservative(self) -> None:
        policy = RetryPolicy(RETRY)
        now = datetime(2026, 10, 5, tzinfo=UTC)
        for failure_class in FailureClass:
            base = policy.decide(failure_class, prior_retry_count=0, risk_class="LOW", now=now)
            loose = {failure_class.value: {"max_retries": 99, "action": "RETRY"}}
            self.assertEqual(base, policy.decide(failure_class, prior_retry_count=0, risk_class="LOW", now=now, overlay=loose), failure_class)
        self.assertEqual("RETRY", policy.decide(FailureClass.TIMEOUT, prior_retry_count=0, risk_class="LOW", now=now).action.value)
        capped = policy.decide(FailureClass.TIMEOUT, prior_retry_count=0, risk_class="LOW", now=now, overlay={"TIMEOUT": {"max_retries": 0}})
        self.assertEqual("FAIL", capped.action.value)
        conservative = policy.decide(FailureClass.TIMEOUT, prior_retry_count=0, risk_class="LOW", now=now, overlay={"TIMEOUT": {"action": "APPROVAL_REQUIRED"}})
        self.assertEqual(("APPROVAL_REQUIRED", True), (conservative.action.value, conservative.approval_required))
        failing = policy.decide(FailureClass.TIMEOUT, prior_retry_count=0, risk_class="LOW", now=now, overlay={"TIMEOUT": {"action": "FAIL"}})
        self.assertEqual("FAIL", failing.action.value)
        # A rule that is already conservative stays conservative.
        self.assertEqual("FAIL", policy.decide(FailureClass.POLICY_DENIAL, prior_retry_count=0, risk_class="LOW", now=now, overlay={"POLICY_DENIAL": {"action": "RETRY", "max_retries": 9}}).action.value)

    def test_an_overlay_cannot_add_a_provider_the_floor_disallows(self) -> None:
        floor = SecurityFloor(allowlists={"provider": ("a",)})
        effective = layers(profile=operating(allowlists={"provider": ["a", "b"]}), floor=floor)
        self.assertIsNone(effective.allowlist_refusal({"provider": "a"}))
        self.assertIn("'b'", effective.allowlist_refusal({"provider": "b"}))
        self.assertIn("unknown", effective.allowlist_refusal({"provider": None}))
        self.assertIsNone(layers().allowlist_refusal({"provider": None, "model": None}))

    def test_an_overlay_cannot_bypass_critical_changed_work_or_shadow(self) -> None:
        wide_open = operating(permissions={flag: True for flag in (*PERMISSION_FLAGS, "publish")}, requirements={flag: False for flag in REQUIREMENT_FLAGS})
        effective = layers({"controller_can_push": True, "direct_main_push": True}, wide_open)
        self.assertEqual({"critical_requires_human": True, "changed_work_requires_human": True, "shadow_blocks_remote_writes": True}, dict(effective.invariants))
        self.assertTrue(effective.decide("anything", risk="CRITICAL", visibility="private").human_approval_required)
        for operation in ("push", "publish", "merge", "worker_push"):
            self.assertFalse(effective.decide(operation, risk="LOW", visibility="private", shadow=True).allowed, operation)
        self.assertTrue(effective.decide("push", risk="LOW", visibility="private", shadow=False).allowed)
        for operation in ("self_deploy", "history_rewrite", "protected_branch_change"):
            self.assertTrue(effective.decide(operation, risk="LOW", visibility="private").human_approval_required)
        with self.assertRaises(OperatingPolicyRefusal):
            SecurityFloor(critical_requires_human=False)
        with self.assertRaises(OperatingPolicyRefusal):
            SecurityFloor(shadow_blocks_remote_writes=False)
        with self.assertRaises(OperatingPolicyRefusal):
            SecurityFloor(changed_work_requires_human=False)
        # No key can switch a floor off.
        for body in ({"critical_requires_human": False}, {"shadow_blocks_remote_writes": False}):
            with self.assertRaises(OperatingPolicyRefusal):
                parse_repository_profile("p", body)
            with self.assertRaises(OperatingPolicyRefusal):
                parse_operating_profile(operating(**body))


class IdentityOverlayEquivalenceTests(unittest.TestCase):
    """With no operating profile, composition behaves exactly as the repository profile alone did before Stage 11."""

    OPERATIONS = ("worker_push", "assistant_push", "codex_push", "push", "publish", "merge", "self_deploy", "history_rewrite", "protected_branch_change", "review", "integrate")
    VISIBILITIES = ("public", "private")

    def test_policy_decision_matches_the_policy_engine_for_every_profile_operation_risk_visibility(self) -> None:
        extras = {"flags_on": {key: True for key in (*PERMISSION_FLAGS, *REQUIREMENT_FLAGS)}, "empty": {}}
        bodies = {**SHIPPED["profiles"], **extras}
        engine = PolicyEngine({**SHIPPED, "profiles": bodies})
        checked = 0
        for name in bodies:
            effective = effective_policy_for({**SHIPPED, "profiles": bodies}, name)
            for operation, risk, visibility in itertools.product(self.OPERATIONS, (*RISK_ORDER, "BOGUS"), self.VISIBILITIES):
                self.assertEqual(engine.evaluate(name, operation=operation, risk=risk, visibility=visibility),
                                 effective.decide(operation, risk=risk, visibility=visibility), (name, operation, risk, visibility))
                checked += 1
        self.assertGreater(checked, 500)

    def test_review_policy_resolution_is_unchanged(self) -> None:
        review = {"schema_version": "1.0", "policy_id": "p1", "version": "1", "rules": [
            {"rule_id": "r", "match": {"risk": ["LOW"]}, "mode": "CROSS_MODEL", "reviewer": {"role": "review", "min_tier": None, "independence": "MODEL"}, "on_unavailable": "ESCALATE_HUMAN"}]}
        body = {"schema_version": "1.0", "version": "x", "profiles": {"with": {"review_policy": "p1", "allow_no_model_review": True}, "without": {}}, "review_policies": {"p1": review}}
        for name in ("with", "without"):
            effective = effective_policy_for(body, name)
            policy = resolve_policy(body, name)
            self.assertEqual(body["profiles"][name].get("review_policy"), effective.review_policy)
            self.assertEqual(bool(body["profiles"][name].get("allow_no_model_review")), effective.flags["allow_no_model_review"])
            self.assertIsNone(effective.minimum_review_mode)
            rule = policy.select_rule(risk="LOW", task_kind=None, repository_id="r", files=1, size_bytes=1)
            self.assertIs(rule, apply_mode_floor(rule, effective.minimum_review_mode))

    def test_retry_decisions_are_unchanged_for_every_class_risk_and_prior_count(self) -> None:
        policy = RetryPolicy(RETRY)
        now = datetime(2026, 10, 5, tzinfo=UTC)
        for name in SHIPPED["profiles"]:
            overlay = effective_policy_for(SHIPPED, name).retry
            self.assertEqual({}, dict(overlay))
            for failure_class, risk, prior in itertools.product(FailureClass, (*RISK_ORDER, "BOGUS"), range(5)):
                self.assertEqual(policy.decide(failure_class, prior_retry_count=prior, risk_class=risk, now=now),
                                 policy.decide(failure_class, prior_retry_count=prior, risk_class=risk, now=now, overlay=overlay))

    def test_capacity_admission_and_limits_are_unchanged(self) -> None:
        pool = {"pool_id": "p", "selector": {"provider": ["a"]}, "group_by": [], "limit": 1, "on_unknown": "refuse", "unit": "slots"}
        base = {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "default", "pools": [pool]}
        for name in SHIPPED["profiles"]:
            effective = effective_policy_for(SHIPPED, name)
            self.assertEqual(base, overlay_pools(base, effective))
            for provider in ("a", "b", None):
                self.assertIsNone(effective.allowlist_refusal(make_vector({"global": "all", "provider": provider, "model": None, "machine": None, "runtime": None}, slots=1)["dimensions"]))
            for limit_name, current in (("runtime_limit_seconds", 3600), ("turn_limit", 20), ("context_limit", 65536), ("attempt_limit", 3)):
                self.assertEqual(current, effective.limit(limit_name, current))
            self.assertIsNone(effective.publication_refusal())
            self.assertEqual("STANDARD" if not SHIPPED["profiles"][name].get("require_full_verification") else "FULL", effective.minimum_verification)

    def test_flags_mirror_the_repository_profile_exactly(self) -> None:
        for name, body in SHIPPED["profiles"].items():
            effective = effective_policy_for(SHIPPED, name)
            for flag in (*PERMISSION_FLAGS, *REQUIREMENT_FLAGS):
                self.assertEqual(bool(body.get(flag, False)), effective.flags[flag], (name, flag))

    def test_dimension_names_are_capacity_vocabulary_names(self) -> None:
        from forgecommand.capacity import dimension_names
        self.assertTrue(set(ALLOWLIST_DIMENSIONS) <= set(dimension_names()))


if __name__ == "__main__":
    unittest.main()
