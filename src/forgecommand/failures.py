from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Mapping

from .errors import ConfigurationError
from .policy import RISK_ORDER


RETRY_POLICY_SCHEMA_VERSION = "1.0"
# Least to most conservative about acting without a person.
# RC-RUNNER-EXIT: the compact local profile retries a step whose agent ended with no result, within the step's attempt limit.
MISSING_RESULT_AUTOMATIC_RETRIES = 2
MISSING_RESULT_RETRY_DELAY_SECONDS = 5
RETRY_CONSERVATISM = {"RETRY": 0, "DEFER": 1, "APPROVAL_REQUIRED": 2, "FAIL": 3}


class FailureClass(StrEnum):
    VALIDATION_FAILURE = "VALIDATION_FAILURE"
    POLICY_DENIAL = "POLICY_DENIAL"
    UNAVAILABLE_RUNTIME = "UNAVAILABLE_RUNTIME"
    UNAVAILABLE_INFERENCE_ENDPOINT = "UNAVAILABLE_INFERENCE_ENDPOINT"
    CAPACITY_EXHAUSTION = "CAPACITY_EXHAUSTION"
    TIMEOUT = "TIMEOUT"
    CANCELLATION = "CANCELLATION"
    MALFORMED_RESULT = "MALFORMED_RESULT"
    MISSING_RESULT = "MISSING_RESULT"
    FAILED_DETERMINISTIC_CHECK = "FAILED_DETERMINISTIC_CHECK"
    WRITE_SCOPE_VIOLATION = "WRITE_SCOPE_VIOLATION"
    STALE_BASE = "STALE_BASE"
    MERGE_CONFLICT = "MERGE_CONFLICT"
    AUTHENTICATION_UNAVAILABLE = "AUTHENTICATION_UNAVAILABLE"
    NETWORK_UNAVAILABLE = "NETWORK_UNAVAILABLE"
    PROVIDER_RATE_LIMIT = "PROVIDER_RATE_LIMIT"
    REMOTE_DIVERGENCE = "REMOTE_DIVERGENCE"
    INTERNAL_CONTROLLER_FAILURE = "INTERNAL_CONTROLLER_FAILURE"
    UNKNOWN_FAILURE = "UNKNOWN_FAILURE"


class RetryAction(StrEnum):
    RETRY = "RETRY"
    DEFER = "DEFER"
    FAIL = "FAIL"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"


@dataclass(frozen=True)
class RetryDecision:
    failure_class: FailureClass
    action: RetryAction
    retry_count: int
    deferred_until: str | None
    approval_required: bool
    reason: str
    policy_version: str


def explicit_rules(body: Mapping[str, Any]) -> Any:
    """The rules of a retry document with the compact generated form made explicit.  The local Workstation profile ships ``{"version": "workstation-v1", "rules": {}}``, which means
    "fail, with no retries" for every failure class except one: an agent that ended without leaving a result is tried again, at most twice, five seconds apart (RC-RUNNER-EXIT).
    Every reader of the rules (the policy itself, the previews and the weakened-rule judgement) uses this one expansion."""
    rules = body.get("rules")
    if body.get("version") == "workstation-v1" and rules == {}:
        expanded: dict[str, dict[str, Any]] = {item.value: {"action": "FAIL", "max_retries": 0} for item in FailureClass}
        expanded[FailureClass.MISSING_RESULT.value] = {"action": "RETRY", "max_retries": MISSING_RESULT_AUTOMATIC_RETRIES, "delays_seconds": [MISSING_RESULT_RETRY_DELAY_SECONDS]}
        return expanded
    return rules


class RetryPolicy:
    def __init__(self, body: dict[str, Any]):
        if body.get("schema_version") != RETRY_POLICY_SCHEMA_VERSION:
            raise ConfigurationError("unsupported retry policy schema_version")
        self.version = str(body.get("version", "unknown"))
        rules = explicit_rules(body)
        if not isinstance(rules, dict):
            raise ConfigurationError("retry policy rules must be an object")
        missing = sorted(item.value for item in FailureClass if item.value not in rules)
        extra = sorted(set(rules) - {item.value for item in FailureClass})
        if missing or extra:
            raise ConfigurationError(
                f"retry policy class mismatch missing={missing} extra={extra}"
            )
        self.rules: dict[FailureClass, dict[str, Any]] = {}
        for failure_class in FailureClass:
            rule = rules[failure_class.value]
            if not isinstance(rule, dict):
                raise ConfigurationError(f"retry rule {failure_class} must be an object")
            try:
                action = RetryAction(rule["action"])
                maximum = int(rule["max_retries"])
                delays = tuple(int(value) for value in rule.get("delays_seconds", []))
            except (KeyError, TypeError, ValueError) as exc:
                raise ConfigurationError(f"invalid retry rule {failure_class}") from exc
            if maximum < 0 or any(value < 0 for value in delays):
                raise ConfigurationError(f"retry rule {failure_class} has negative values")
            if action in {RetryAction.RETRY, RetryAction.DEFER} and (maximum < 1 or not delays):
                raise ConfigurationError(f"retry rule {failure_class} requires retry budget and delays")
            self.rules[failure_class] = {
                "action": action, "max_retries": maximum, "delays_seconds": delays,
            }

    def decide(
        self,
        failure_class: FailureClass | str,
        *,
        prior_retry_count: int,
        risk_class: str,
        now: datetime,
        overlay: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> RetryDecision:
        failure_class = FailureClass(failure_class)
        if now.tzinfo is None:
            raise ConfigurationError("retry decision timestamp must include a timezone")
        if risk_class not in RISK_ORDER:
            return RetryDecision(
                failure_class, RetryAction.APPROVAL_REQUIRED, prior_retry_count, None,
                True, "unknown risk class requires operator approval", self.version,
            )
        if risk_class == "CRITICAL":
            return RetryDecision(
                failure_class, RetryAction.APPROVAL_REQUIRED, prior_retry_count, None,
                True, "critical-risk retries require operator approval", self.version,
            )
        rule = self.rules[failure_class]
        action: RetryAction = rule["action"]
        maximum = rule["max_retries"]
        tightening = (overlay or {}).get(failure_class.value)
        if tightening:
            # An operating profile may only tighten: the lower count and the more conservative action.
            maximum = min(maximum, int(tightening.get("max_retries", maximum)))
            if "action" in tightening and RETRY_CONSERVATISM[tightening["action"]] > RETRY_CONSERVATISM[action.value]:
                action = RetryAction(tightening["action"])
        next_count = prior_retry_count + 1
        if action in {RetryAction.RETRY, RetryAction.DEFER} and next_count > maximum:
            return RetryDecision(
                failure_class, RetryAction.FAIL, prior_retry_count, None, False,
                f"retry budget exhausted at {prior_retry_count}", self.version,
            )
        if action == RetryAction.APPROVAL_REQUIRED:
            return RetryDecision(
                failure_class, action, prior_retry_count, None, True,
                "retry policy requires operator approval", self.version,
            )
        if action == RetryAction.FAIL:
            return RetryDecision(
                failure_class, action, prior_retry_count, None, False,
                "failure class is not automatically retryable", self.version,
            )
        delays: tuple[int, ...] = rule["delays_seconds"]
        delay = delays[min(prior_retry_count, len(delays) - 1)]
        deferred = (now.astimezone(UTC) + timedelta(seconds=delay)).isoformat(timespec="seconds")
        return RetryDecision(
            failure_class, action, next_count, deferred, False,
            f"{action.value.lower()} after deterministic {delay}-second delay", self.version,
        )
