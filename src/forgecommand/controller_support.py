"""Small helpers shared by the controller facade and the mixins that implement its behavior (FR-43)."""
from __future__ import annotations

import uuid

from .errors import (
    CheckTimedOut,
    DeterministicCheckFailure,
    MergeConflict,
    PacketValidationError,
    PolicyBlocked,
    StaleBaseFailure,
    ValidationFailure,
    WriteScopeViolation,
)
from .failures import FailureClass


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4()}"


def failure_class_for_exception(
    exc: Exception, *, default: FailureClass = FailureClass.UNKNOWN_FAILURE,
) -> FailureClass:
    """Classify typed controller failures without parsing exception text."""
    if isinstance(exc, WriteScopeViolation):
        return FailureClass.WRITE_SCOPE_VIOLATION
    if isinstance(exc, CheckTimedOut):
        return FailureClass.TIMEOUT
    if isinstance(exc, DeterministicCheckFailure):
        return FailureClass.FAILED_DETERMINISTIC_CHECK
    if isinstance(exc, StaleBaseFailure):
        return FailureClass.STALE_BASE
    if isinstance(exc, MergeConflict):
        return FailureClass.MERGE_CONFLICT
    if isinstance(exc, PolicyBlocked):
        return FailureClass.POLICY_DENIAL
    if isinstance(exc, (ValidationFailure, PacketValidationError)):
        return FailureClass.VALIDATION_FAILURE
    return default
