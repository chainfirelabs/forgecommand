from __future__ import annotations

from dataclasses import dataclass

from .errors import RemoteDivergence


@dataclass(frozen=True)
class Reconciliation:
    status: str
    retry_allowed: bool
    reason: str


def reconcile_remote_operation(
    *, expected_old_sha: str | None, intended_new_sha: str, actual_sha: str | None
) -> Reconciliation:
    if actual_sha == intended_new_sha:
        return Reconciliation("SUCCEEDED", False, "remote already has intended commit")
    if actual_sha == expected_old_sha:
        return Reconciliation("NOT_APPLIED", True, "remote remains at expected old commit")
    raise RemoteDivergence(
        f"remote SHA {actual_sha!r} matches neither expected {expected_old_sha!r} nor intended {intended_new_sha!r}"
    )

