"""The one decision that says how an automated review ends: escalate to a person, pass on verified evidence alone, or ask a model.

Pure.  It reads no database and holds no controller state; ``review_pipeline.run_automated_review`` gathers the facts into a
``ReviewInputs`` once, calls ``review_decision`` once, and only acts on the answer, so the rules cannot drift between callers.

Steps, in order: (1) the qualification trust refusal; (2) a derived risk that is not LOW or MEDIUM; (3) an invalid review policy, an
untrusted operating policy, or a review policy that changed since the attempt was prepared; (4) rule selection; (5) the operating
profile's minimum review mode; (6) the review-requirement flags forcing a model mode; (7) the gates on the modes that use no model.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from .failures import FailureClass
from .review_policy import MODE_STRICTNESS, MODEL_MODES, NO_MODEL_MODES, ReviewPolicy, ReviewRule, apply_mode_floor

ESCALATE: Final = "ESCALATE"
NO_MODEL: Final = "NO_MODEL"
MODEL: Final = "MODEL"

TRUST_REFUSED: Final = "TRUST_REFUSED"
RISK_TOO_HIGH: Final = "RISK_TOO_HIGH"
POLICY_INVALID: Final = "POLICY_INVALID"
OPERATING_UNTRUSTED: Final = "OPERATING_UNTRUSTED"
POLICY_CHANGED: Final = "POLICY_CHANGED"
NO_RULE: Final = "NO_RULE"
RISK_CANNOT_SKIP_MODEL: Final = "RISK_CANNOT_SKIP_MODEL"
NO_MODEL_NOT_PERMITTED: Final = "NO_MODEL_NOT_PERMITTED"
BOUNDS_NEED_PERMISSION: Final = "BOUNDS_NEED_PERMISSION"
CHECKS_REQUIRED: Final = "CHECKS_REQUIRED"

CHECKS_STATES: Final = ("absent", "failing", "passing")
# What a record carries when the escalation happens before any rule applies (the pipeline's starting values).
UNRESOLVED_RULE_ID: Final = "unresolved"
NO_RULE_ID: Final = "no-rule"
UNRESOLVED_MODE: Final = "DETERMINISTIC_ONLY"
_POLICY_DENIAL: Final = FailureClass.POLICY_DENIAL.value


@dataclass(frozen=True)
class ReviewInputs:
    """Every fact the decision uses, already read by the caller."""

    trust_refusal: str | None            # the qualification refusal text, None when the capability is trusted
    declared_risk: str
    derived_risk: str                    # max(declared, what the changed files imply)
    policy: ReviewPolicy | None          # None when the repository's review policy cannot be resolved
    policy_error: str                    # why, when policy is None
    effective_trusted: bool              # the attempt's recorded operating policy could be read and trusted
    effective_error: str                 # why not, when it could not
    review_policy_unchanged: bool        # the recorded review-policy digest is absent or equals the live one
    minimum_review_mode: str | None      # the operating profile's floor
    model_review_required: bool          # the operating profile's requirement flags, for the derived risk
    allow_no_model_review: bool          # the operating profile's allow_no_model_review flag
    profile_permits_no_model_review: bool  # the repository's policy profile permission
    task_kind: str | None
    repository_id: str
    file_count: int
    byte_count: int | None
    checks: str                          # "absent" | "failing" | "passing"


@dataclass(frozen=True)
class ReviewDecision:
    """The final outcome.  ESCALATE carries the reason and the record values; NO_MODEL and MODEL carry the effective rule."""

    kind: str
    mode: str
    rule_id: str
    rule: ReviewRule | None = None
    reason_code: str | None = None
    failure_class: str | None = None
    risk: str = ""
    declared_risk: str = ""
    policy_error: str = ""
    effective_error: str = ""
    trust_refusal: str = ""


def _escalate(code: str, inputs: ReviewInputs, *, failure: str = _POLICY_DENIAL, rule_id: str = UNRESOLVED_RULE_ID, mode: str = UNRESOLVED_MODE) -> ReviewDecision:
    return ReviewDecision(ESCALATE, mode, rule_id, None, code, failure, inputs.derived_risk, inputs.declared_risk, inputs.policy_error,
                          inputs.effective_error, inputs.trust_refusal or "")


def reason_words(decision: ReviewDecision) -> str:
    """The plain words recorded for an ESCALATE, looked up from its reason code."""
    code = decision.reason_code
    if code == TRUST_REFUSED:
        return (f"{decision.trust_refusal}: the capability that produced this attempt had no valid qualification, so its output is not trusted "
                "and automated review is skipped; a human must review it (no model reviewed this work)")
    if code == RISK_TOO_HIGH:
        return (f"the changed files raise this work's risk to {decision.risk} (declared {decision.declared_risk}); "
                "HIGH and CRITICAL work is never reviewed automatically, so human review is required")
    if code == POLICY_INVALID:
        return f"the review policy for this repository is invalid ({decision.policy_error}); human review required"
    if code == OPERATING_UNTRUSTED:
        return f"the operating policy for this attempt cannot be trusted ({decision.effective_error}); human review required"
    if code == POLICY_CHANGED:
        return ("the review policy changed after this attempt was prepared, so the recorded review rules can no longer "
                "be applied; human review required")
    if code == NO_RULE:
        return "no review policy rule matches this change; human review required"
    if code == RISK_CANNOT_SKIP_MODEL:
        return "this risk class cannot skip model review; human review required"
    if code == NO_MODEL_NOT_PERMITTED:
        return "the repository's policy profile does not permit skipping model review; human review required"
    if code == BOUNDS_NEED_PERMISSION:
        return ("a deterministic-only review rule without max_changed_files and max_changed_bytes needs the policy "
                "profile's allow_no_model_review permission; human review required")
    if code == CHECKS_REQUIRED:
        return ("no model reviews this change, so at least one deterministic check must have run and every check must pass; "
                "human review required")
    raise ValueError(f"unknown review reason code {code!r}")


def review_decision(inputs: ReviewInputs) -> ReviewDecision:
    """Steps (1)-(7) in order; the first that refuses decides."""
    if inputs.trust_refusal is not None:
        return _escalate(TRUST_REFUSED, inputs)
    risk = inputs.derived_risk
    if risk not in {"LOW", "MEDIUM"}:
        return _escalate(RISK_TOO_HIGH, inputs)
    policy = inputs.policy
    if policy is None:
        return _escalate(POLICY_INVALID, inputs)
    if not inputs.effective_trusted:
        return _escalate(OPERATING_UNTRUSTED, inputs)
    if not inputs.review_policy_unchanged:
        return _escalate(POLICY_CHANGED, inputs)
    rule = policy.select_rule(risk=risk, task_kind=inputs.task_kind, repository_id=inputs.repository_id, files=inputs.file_count, size_bytes=inputs.byte_count)
    if rule is None:
        return _escalate(NO_RULE, inputs, rule_id=NO_RULE_ID)
    rule = apply_mode_floor(rule, inputs.minimum_review_mode)
    if inputs.model_review_required and rule.mode in NO_MODEL_MODES:
        model_modes = [item.mode for item in policy.rules if item.mode in MODEL_MODES]
        forced = max(model_modes, key=MODE_STRICTNESS.__getitem__) if model_modes else "SAME_MODEL_INDEPENDENT"
        rule = apply_mode_floor(rule, forced)
    if rule.mode not in NO_MODEL_MODES:
        return ReviewDecision(MODEL, rule.mode, rule.rule_id, rule)

    def refuse(code: str, failure: str = _POLICY_DENIAL) -> ReviewDecision:
        return _escalate(code, inputs, failure=failure, rule_id=rule.rule_id, mode=rule.mode)
    permitted = inputs.profile_permits_no_model_review and inputs.allow_no_model_review
    if risk not in {"LOW", "MEDIUM"} or (rule.mode == "NO_MODEL_REVIEW" and risk != "LOW"):
        return refuse(RISK_CANNOT_SKIP_MODEL)
    if rule.mode == "NO_MODEL_REVIEW" and not permitted:
        return refuse(NO_MODEL_NOT_PERMITTED)
    # DETERMINISTIC_ONLY is only as safe as its evidence bound: size limits on the rule, or the profile's explicit permission to run without them.
    if rule.mode == "DETERMINISTIC_ONLY" and (rule.max_files is None or rule.max_bytes is None) and not permitted:
        return refuse(BOUNDS_NEED_PERMISSION)
    # With no model reviewing, the checks are the only automated evidence: at least one, and all must pass.
    if inputs.checks != "passing":
        return refuse(CHECKS_REQUIRED, FailureClass.FAILED_DETERMINISTIC_CHECK.value)
    return ReviewDecision(NO_MODEL, rule.mode, rule.rule_id, rule)
