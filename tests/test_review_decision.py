"""P8-04 slice c1a: one pure function decides an automated review's outcome, and ``run_automated_review`` only acts on it.

``PipelineGoldenTests`` drives the real pipeline over the whole matrix and compares every persisted decision record (its digest
with the per-run identifiers and timestamps removed), the outcome and the task state with ``fixtures/review_decision_golden.json``,
a capture of the pipeline before the decision moved out of it.  ``ReviewDecisionUnitTests`` run the function alone over the same cells.
Regenerate the golden only on purpose: ``REVIEW_DECISION_REGEN=1``.
"""
from __future__ import annotations

import itertools
import json
import os
import unittest
from contextlib import ExitStack
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import patch

from forgecommand.environment_contracts import payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.profiles import OperatingPolicyRefusal
from forgecommand.review_policy import ReviewPolicy, ReviewRule, parse_policy
from forgecommand.review_rules import (
    BOUNDS_NEED_PERMISSION, CHECKS_REQUIRED, CHECKS_STATES, ESCALATE, MODEL, NO_MODEL, NO_MODEL_NOT_PERMITTED, NO_RULE, NO_RULE_ID, OPERATING_UNTRUSTED, POLICY_CHANGED,
    POLICY_INVALID, RISK_CANNOT_SKIP_MODEL, RISK_TOO_HIGH, TRUST_REFUSED, UNRESOLVED_MODE, UNRESOLVED_RULE_ID, ReviewDecision, ReviewInputs, reason_words, review_decision)
from tests.test_policy_enforcement_controller import FlagWorld, setUpModule  # noqa: F401  (setUpModule installs the scratch databases)

GOLDEN = Path(__file__).parent / "fixtures" / "review_decision_golden.json"
LOW_PATH = "docs/feature.md"
HIGH_PATH = "tests/auth_policy_check.py"
CRITICAL_PATH = "tests/credential_store_check.py"
VOLATILE = ("attempt_id", "task_id", "plan_id", "decision_id", "created_at", "evidence_digest", "request_digest", "output_digest",
            "reviewer_session_id", "executor_session_id")
SIZES = {"within": {"max_changed_files": 8, "max_changed_bytes": 65536}, "over": {"max_changed_files": 8, "max_changed_bytes": 1}, "unbounded": {}}


def cell_matrix() -> list[dict]:
    """Every cell the pipeline is driven through; the name is the golden's key."""
    cells: list[dict] = []
    for declared, mode, size, checks, profile, effective in itertools.product(
            ("LOW", "MEDIUM"), ("DETERMINISTIC_ONLY", "NO_MODEL_REVIEW"), SIZES, ("absent", "failing", "passing"), (False, True), (False, True)):
        cells.append({"name": f"{declared}/{mode}/{size}/{checks}/profile-{'on' if profile else 'off'}/effective-{'on' if effective else 'off'}",
                      "declared": declared, "mode": mode, "size": size, "checks": checks, "profile": profile, "effective": effective})
    for path, label in ((HIGH_PATH, "HIGH"), (CRITICAL_PATH, "CRITICAL")):
        for mode in ("SAME_MODEL_INDEPENDENT", "CROSS_MODEL", "DETERMINISTIC_ONLY", "NO_MODEL_REVIEW"):
            for checks in ("absent", "passing"):
                cells.append({"name": f"{label}/{mode}/{checks}", "declared": "LOW", "path": path, "mode": mode, "size": "within", "checks": checks,
                              "profile": True, "effective": True, "match_risk": ["LOW", "MEDIUM", "HIGH", "CRITICAL"] if mode in ("SAME_MODEL_INDEPENDENT", "CROSS_MODEL") else None})
    for mode in ("SAME_MODEL_INDEPENDENT", "CROSS_MODEL"):
        cells.append({"name": f"MEDIUM/{mode}/model", "declared": "MEDIUM", "mode": mode, "size": "within", "checks": "absent", "profile": False, "effective": False})
    cells += [
        {"name": "untrusted-qualification", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "untrusted": True},
        {"name": "invalid-policy", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "after": "invalid-policy"},
        {"name": "invalid-policy/no-model-unbounded", "declared": "LOW", "mode": "NO_MODEL_REVIEW", "size": "within", "checks": "passing", "profile": True, "effective": True, "after": "invalid-policy"},
        {"name": "untrusted-operating-policy", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "operating_untrusted": True},
        {"name": "digest-changed", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "after": "digest-changed"},
        {"name": "no-rule", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "match_risk": ["MEDIUM"]},
        {"name": "no-rule/task-kind", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "task_kinds": ["nothing-like-this"]},
        {"name": "floor/no-model-raised-to-same-model", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "floor": "SAME_MODEL_INDEPENDENT"},
        {"name": "floor/no-model-raised-to-cross-model", "declared": "LOW", "mode": "NO_MODEL_REVIEW", "size": "within", "checks": "passing", "profile": True, "effective": True, "floor": "CROSS_MODEL"},
        {"name": "floor/no-model-raised-to-deterministic", "declared": "LOW", "mode": "NO_MODEL_REVIEW", "size": "within", "checks": "passing", "profile": True, "effective": True, "floor": "DETERMINISTIC_ONLY"},
        {"name": "floor/model-rule-unchanged", "declared": "MEDIUM", "mode": "CROSS_MODEL", "size": "within", "checks": "absent", "profile": False, "effective": False, "floor": "DETERMINISTIC_ONLY"},
        {"name": "forced-model/from-deterministic", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "flags": {"require_model_review": True}},
        {"name": "forced-model/from-no-model", "declared": "LOW", "mode": "NO_MODEL_REVIEW", "size": "within", "checks": "passing", "profile": True, "effective": True, "flags": {"require_model_review": True}},
        {"name": "forced-model/strongest-in-policy", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True,
         "flags": {"require_model_review": True}, "extra_rule": "CROSS_MODEL"},
        {"name": "retired-flag/changes-nothing-on-low-work", "declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True, "flags": {"model_review_high": True}},
    ]
    return cells


def cell_rules(cell: dict) -> list[dict]:
    """The review-policy rules a cell is driven under."""
    if cell["mode"] in ("SAME_MODEL_INDEPENDENT", "CROSS_MODEL"):
        match: dict = {"risk": cell.get("match_risk") or ["LOW", "MEDIUM"]}
    else:
        match = {"risk": cell.get("match_risk") or (["LOW"] if cell["mode"] == "NO_MODEL_REVIEW" else ["LOW", "MEDIUM"]), **SIZES[cell["size"]]}
    if "task_kinds" in cell:
        match["task_kinds"] = cell["task_kinds"]
    rules = [FlagWorld.rule("cell-rule", cell["mode"], match=match)]
    if "extra_rule" in cell:
        rules.append(FlagWorld.rule("extra-rule", cell["extra_rule"], match={"risk": ["MEDIUM"]}))
    return rules


def normalised(row) -> dict:
    body = json.loads(row["payload_json"])
    for name in VOLATILE:
        body.pop(name, None)
    return body


class PipelineDriver(FlagWorld):
    """Runs one cell through the real pipeline and captures what it persisted."""

    def run_cell(self, index: int, cell: dict) -> dict:
        profile = self.controller.policy_body["profiles"][self.profile_name()]
        profile.pop("operating_profile", None)
        for flag in ("require_model_review", "model_review_high"):
            profile.pop(flag, None)
        rules = cell_rules(cell)
        self.set_policy(rules)
        profile["allow_no_model_review"] = cell["effective"]   # read into the attempt's recorded operating policy when it is prepared
        profile.update(cell.get("flags", {}))
        if "floor" in cell:
            self.use_floor(cell["floor"])
        task = f"cell-{index}"
        receipt = self.candidate_attempt(task, path=cell.get("path", LOW_PATH), risk=cell["declared"])
        self.set_cell_checks(receipt["attempt_id"], cell["checks"])
        profile["allow_no_model_review"] = cell["profile"]    # the profile's own permission is read when the review runs
        if cell.get("after") == "invalid-policy":
            profile["review_policy"] = "no-such-policy"
        elif cell.get("after") == "digest-changed":
            self.controller.policy_body["review_policies"]["test-policy"]["version"] = "2"
        router = self.router("PASS")
        with ExitStack() as stack:
            if cell.get("untrusted"):
                stack.enter_context(patch("forgecommand.review_pipeline.trust_refusal", lambda connection, attempt_id, **_: "unqualified_capability:test"))
            if cell.get("operating_untrusted"):
                stack.enter_context(patch.object(type(self.controller), "_attempt_effective_policy_standalone", side_effect=OperatingPolicyRefusal("UNTRUSTED", "recorded policy digest does not match")))
            outcome = self.controller.run_automated_review(receipt["attempt_id"])
        row = self.decision_row(receipt["attempt_id"])
        return {
            "outcome": outcome["outcome"], "reason": outcome.get("reason"), "mode": outcome.get("mode"),
            "state": self.task_state(receipt["task_id"]), "reviewer_called": router.legacy.call_count,
            "decision": None if row is None else row["decision"], "rule_id": None if row is None else row["rule_id"],
            "record_mode": None if row is None else row["mode"], "failure_class": None if row is None else row["failure_class"],
            "human_gated": None if row is None else row["human_gated"],
            "record_digest": None if row is None else payload_sha256(normalised(row)),
        }

    def use_floor(self, mode: str) -> None:
        from tests.test_profiles import operating
        body = self.controller.policy_body
        body.setdefault("operating_profiles", {})["floor-v1"] = operating("floor-v1", review={"minimum_mode": mode})
        body["profiles"][self.profile_name()]["operating_profile"] = "floor-v1"

    def set_cell_checks(self, attempt_id: str, state: str) -> None:
        if state == "absent":
            row = self.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (attempt_id,))[0]
            body = json.loads(row["verification_json"])
            body["checks"] = []
            with self.db.transaction() as connection:
                connection.execute("UPDATE attempts SET verification_json=? WHERE attempt_id=?", (json.dumps(body), attempt_id))
        else:
            self.set_checks(attempt_id, state == "passing")

    def drive(self, cells: list[dict]) -> dict[str, dict]:
        return {cell["name"]: self.run_cell(index, cell) for index, cell in enumerate(cells)}


class PipelineGoldenTests(PipelineDriver):
    def test_every_cell_matches_the_capture_taken_before_the_decision_moved_out_of_the_pipeline(self) -> None:
        cells = cell_matrix()
        names = [cell["name"] for cell in cells]
        self.assertEqual(len(names), len(set(names)))
        captured = self.drive(cells)
        if os.environ.get("REVIEW_DECISION_REGEN") == "1":
            GOLDEN.write_text(json.dumps(captured, indent=1, sort_keys=True) + "\n")
            self.skipTest("golden regenerated")
        golden = json.loads(GOLDEN.read_text())
        self.assertEqual(sorted(golden), sorted(captured))
        for name in names:
            with self.subTest(cell=name):
                self.assertEqual(golden[name], captured[name])


def cell_inputs(cell: dict) -> ReviewInputs:
    """The facts the pipeline reads for a cell, without a database."""
    derived = "HIGH" if cell.get("path") == HIGH_PATH else "CRITICAL" if cell.get("path") == CRITICAL_PATH else cell["declared"]
    flags = cell.get("flags", {})
    invalid = cell.get("after") == "invalid-policy"
    policy, policy_error = None, "review policy: policy profile 'orchestrator_core' references unknown review policy 'no-such-policy'"
    if not invalid:
        try:   # a cell whose rules the parser refuses is an invalid review policy for the pipeline too
            policy, policy_error = parse_policy({"schema_version": "1.0", "policy_id": "test-policy", "version": "1", "rules": cell_rules(cell)}), ""
        except ConfigurationError as exc:
            policy_error = str(exc)
    return ReviewInputs(
        trust_refusal="unqualified_capability:test" if cell.get("untrusted") else None, declared_risk=cell["declared"], derived_risk=derived,
        policy=policy, policy_error=policy_error, effective_trusted=not cell.get("operating_untrusted"),
        effective_error="recorded policy digest does not match" if cell.get("operating_untrusted") else "",
        review_policy_unchanged=cell.get("after") != "digest-changed", minimum_review_mode=cell.get("floor"),
        model_review_required=bool(flags.get("require_model_review")),
        allow_no_model_review=cell["effective"], profile_permits_no_model_review=cell["profile"], task_kind="change", repository_id="example/repo",
        file_count=1, byte_count=100, checks=cell["checks"])


BASE = {"declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True}


def expected_kind(golden: dict) -> str:
    if golden["decision"] == "ESCALATE":
        return ESCALATE
    return NO_MODEL if golden["outcome"] == "HUMAN_REVIEW_REQUIRED" else MODEL


class ReviewDecisionUnitTests(unittest.TestCase):
    def test_the_function_alone_agrees_with_the_pipeline_capture_for_every_cell(self) -> None:
        golden = json.loads(GOLDEN.read_text())
        for cell in cell_matrix():
            with self.subTest(cell=cell["name"]):
                decision, captured = review_decision(cell_inputs(cell)), golden[cell["name"]]
                self.assertEqual(expected_kind(captured), decision.kind)
                self.assertEqual((captured["record_mode"], captured["rule_id"]), (decision.mode, decision.rule_id))
                if decision.kind == ESCALATE:
                    self.assertEqual(captured["failure_class"], decision.failure_class)
                    self.assertEqual(captured["reason"], reason_words(decision))
                else:
                    self.assertIsNone(decision.reason_code)
                    self.assertEqual(captured["rule_id"], decision.rule.rule_id)

    def test_high_and_critical_work_always_escalates_whatever_the_rule(self) -> None:
        for risk, mode, checks in itertools.product(("HIGH", "CRITICAL"), ("SAME_MODEL_INDEPENDENT", "CROSS_MODEL", "DETERMINISTIC_ONLY", "NO_MODEL_REVIEW"), CHECKS_STATES):
            with self.subTest(risk=risk, mode=mode, checks=checks):
                rule = ReviewRule("hand-built", ("LOW", "MEDIUM", "HIGH", "CRITICAL"), None, None, 8, 65536, mode, None, None, "ESCALATE_HUMAN")   # a rule the parser would refuse
                inputs = replace(cell_inputs(BASE), policy=ReviewPolicy("p", "1", (rule,), "digest", "FILE"), derived_risk=risk, checks=checks, model_review_required=True)
                decision = review_decision(inputs)
                self.assertEqual((ESCALATE, RISK_TOO_HIGH, risk), (decision.kind, decision.reason_code, decision.risk))
                self.assertEqual((UNRESOLVED_RULE_ID, UNRESOLVED_MODE), (decision.rule_id, decision.mode))

    def test_the_steps_run_in_order(self) -> None:
        other = parse_policy({"schema_version": "1.0", "policy_id": "p", "version": "1", "rules": [FlagWorld.rule("r", "DETERMINISTIC_ONLY", match={"risk": ["LOW"], "task_kinds": ["y"]})]})
        current = replace(cell_inputs({**BASE, "after": "digest-changed", "operating_untrusted": True}), trust_refusal="unqualified_capability:test", derived_risk="HIGH", policy=None, task_kind="x")
        # Each step is refused in turn; the fix that lets the next step run follows the assertion.
        for code, fix in ((TRUST_REFUSED, {"trust_refusal": None}), (RISK_TOO_HIGH, {"derived_risk": "LOW"}), (POLICY_INVALID, {"policy": other}),
                          (OPERATING_UNTRUSTED, {"effective_trusted": True}), (POLICY_CHANGED, {"review_policy_unchanged": True}), (NO_RULE, {})):
            with self.subTest(code=code):
                decision = review_decision(current)
                self.assertEqual(code, decision.reason_code)
                current = replace(current, **fix)
        self.assertEqual(NO_RULE_ID, decision.rule_id)

    def test_a_no_model_rule_at_medium_risk_cannot_skip_the_model(self) -> None:
        rule = ReviewRule("hand-built", ("MEDIUM",), None, None, 8, 65536, "NO_MODEL_REVIEW", None, None, "ESCALATE_HUMAN")
        policy = ReviewPolicy("p", "1", (rule,), "digest", "FILE")
        decision = review_decision(replace(cell_inputs({"declared": "MEDIUM", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": "passing", "profile": True, "effective": True}), policy=policy))
        self.assertEqual((ESCALATE, RISK_CANNOT_SKIP_MODEL, "hand-built", "NO_MODEL_REVIEW"), (decision.kind, decision.reason_code, decision.rule_id, decision.mode))

    def test_permission_needs_both_the_profile_and_the_effective_flag(self) -> None:
        for profile, effective in itertools.product((False, True), repeat=2):
            cell = {"declared": "LOW", "mode": "NO_MODEL_REVIEW", "size": "within", "checks": "passing", "profile": profile, "effective": effective}
            decision = review_decision(cell_inputs(cell))
            self.assertEqual(NO_MODEL if profile and effective else ESCALATE, decision.kind, (profile, effective))

    def test_every_reason_code_has_words_and_the_failure_class_matches_today(self) -> None:
        codes = (TRUST_REFUSED, RISK_TOO_HIGH, POLICY_INVALID, OPERATING_UNTRUSTED, POLICY_CHANGED, NO_RULE, RISK_CANNOT_SKIP_MODEL, NO_MODEL_NOT_PERMITTED, BOUNDS_NEED_PERMISSION, CHECKS_REQUIRED)
        self.assertEqual(len(codes), len({reason_words(ReviewDecision(ESCALATE, "DETERMINISTIC_ONLY", "r", reason_code=code)) for code in codes}))
        with self.assertRaises(ValueError):
            reason_words(ReviewDecision(ESCALATE, "DETERMINISTIC_ONLY", "r", reason_code="UNKNOWN"))
        for checks in ("absent", "failing"):
            decision = review_decision(cell_inputs({"declared": "LOW", "mode": "DETERMINISTIC_ONLY", "size": "within", "checks": checks, "profile": True, "effective": True}))
            self.assertEqual((CHECKS_REQUIRED, "FAILED_DETERMINISTIC_CHECK"), (decision.reason_code, decision.failure_class))

    def test_inputs_and_decisions_are_immutable(self) -> None:
        with self.assertRaises(FrozenInstanceError):
            cell_inputs(cell_matrix()[0]).checks = "passing"  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
