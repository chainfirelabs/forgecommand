"""Helpers for tests that change the policies, the retry rules or the capacity pools (no tests of their own).

Since Stage 17b.3a the controller's own versions of these documents are the source of truth; the files under ``config/`` are only read on the first start and by ``policy import``.  A
test that used to rewrite a file and expect the running controller to notice now records a new version instead, through the same store the Admin page and the workstation
commands use (``strict=False`` lets a test store a document the real commands would refuse, to prove that the readers still fail closed).
"""
from __future__ import annotations

import copy
import json
from typing import Any, Callable

from forgecommand.policy_store import CAPACITY, POLICIES, RETRY, PolicyStore


def record(database: Any, key: str, document: dict[str, Any], *, strict: bool = True, source: str = "workstation", actor: str = "test") -> dict[str, Any]:
    store = PolicyStore(database)
    with database.transaction() as connection:
        return store.record(key, document, based_on=store.head(key, connection), source=source, actor=actor, reason="a test", connection=connection, strict=strict)


def current(database: Any, key: str) -> dict[str, Any]:
    return copy.deepcopy(PolicyStore(database).require(key).document)


def change(database: Any, key: str, edit: Callable[[dict[str, Any]], None], *, strict: bool = True) -> dict[str, Any]:
    """Record the newest version of ``key`` after ``edit`` changed a copy of it."""
    document = current(database, key)
    edit(document)
    return record(database, key, document, strict=strict)


def change_policies(database: Any, edit: Callable[[dict[str, Any]], None], *, strict: bool = True) -> dict[str, Any]:
    return change(database, POLICIES, edit, strict=strict)


def change_retry(database: Any, edit: Callable[[dict[str, Any]], None], *, strict: bool = True) -> dict[str, Any]:
    return change(database, RETRY, edit, strict=strict)


def set_capacity(database: Any, document: dict[str, Any]) -> dict[str, Any]:
    from forgecommand.capacity import validate_policy
    return record(database, CAPACITY, validate_policy(document), source="import")


def write_and_import(controller: Any, document: dict[str, Any]) -> dict[str, Any]:
    """What ``forgecommand policy import`` does for a capacity file: the file is written (it is what a person would hand to the command) and imported."""
    (controller.settings.root / "config" / "capacity-policy.json").write_text(json.dumps(document))
    result = set_capacity(controller.db, document)
    controller._sync_capacity_policy()
    return result
