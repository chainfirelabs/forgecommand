"""Test helper (Stage 17a.3): cloud connections are off on a fresh install, so a test that exercises the cloud planner or reviewer route turns them on.

``allow_cloud(db)`` sets the stored ``cloud.connections`` to on and grants cloud access to every repository registered at that moment (or to the
``repositories`` named); it uses the same stores the product uses, so the decision under test is the real one.
"""
from __future__ import annotations

from typing import Any, Iterable

from forgecommand.cloud_access import CloudAccess
from forgecommand.settings_store import CONNECTIONS, SettingsStore

ACTOR = "test-setup"


def allow_cloud(db: Any, repositories: Iterable[str] | None = None) -> CloudAccess:
    store = SettingsStore(db)
    record = store.current()
    if not record.cloud_connections_on:
        store.change({CONNECTIONS: "on"}, based_on=record.version, actor=ACTOR, reason="test setup", may_remove_lock=True)
    access = CloudAccess(db, settings=store)
    names = list(repositories) if repositories is not None else [str(row[0]) for row in db.query("SELECT repository_id FROM repositories")]
    if names:
        access.grant(names, actor=ACTOR)
    return access
