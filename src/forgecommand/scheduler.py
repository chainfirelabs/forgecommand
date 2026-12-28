from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .scope import literal_root, scopes_overlap


@dataclass(frozen=True)
class SchedulableTask:
    task_id: str
    repository_id: str
    priority: int
    created_at: str
    risk_class: str
    write_scope: tuple[str, ...]


def conflict_score(left: Iterable[str], right: Iterable[str]) -> int:
    """2 = the scopes may touch the same file (serialize), 1 = same top-level directory only, 0 = provably disjoint.

    Overlap is deliberately conservative (``scope.scopes_overlap``): two patterns are treated as overlapping unless
    they are provably disjoint, so ``src/*/x.py`` against ``src/a/*`` serializes.
    """
    left_items, right_items = tuple(left), tuple(right)
    score = 0
    for a in left_items:
        for b in right_items:
            if scopes_overlap(a, b):
                return 2
            a_root, b_root = literal_root(a), literal_root(b)
            if a_root is not None and a_root == b_root:
                score = 1
    return score


def choose_tasks(
    candidates: Iterable[SchedulableTask], active: Iterable[SchedulableTask], limit: int
) -> list[SchedulableTask]:
    selected: list[SchedulableTask] = []
    active_items = list(active)
    ordered = sorted(candidates, key=lambda item: (item.priority, item.created_at, item.task_id))
    for candidate in ordered:
        if len(selected) + len(active_items) >= limit:
            break
        conflicts = active_items + selected
        if any(
            other.repository_id == candidate.repository_id
            and conflict_score(candidate.write_scope, other.write_scope) >= 2
            for other in conflicts
        ):
            continue
        if candidate.risk_class == "CRITICAL" and conflicts:
            continue
        selected.append(candidate)
    return selected

