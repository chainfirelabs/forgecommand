"""Sweep N3: the Environments list and its counts come from one read snapshot.

The first page lists the newest confirmed-but-unqueued environments and counts the rest (meta["confirmed_more"]) and the unqueueable ones
(meta["confirmed_unqueueable"]).  The list SELECT and the count SELECT are two statements; this test confirms a new environment between them
(a wrapped read connection commits it from a second connection just before the count runs, no sleeps or threads) and checks that the page
neither lists it nor counts it: both statements see the same snapshot, so the list and its counts always agree.
"""
from __future__ import annotations

import contextlib
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterator
from unittest import mock

from forgecommand import queries
from forgecommand.database import Database
from forgecommand.queries import QueryService
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _hex(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _confirm(path: Path, number: int, *, queueable: bool = True) -> str:
    """Record one confirmed environment that is not queued (the ledger row only: the read never follows its foreign keys)."""
    saga_id = f"saga-{number:04d}"
    payload = '{"check_catalog_digest":"' + _hex("catalog") + '"}' if queueable else "{}"
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "INSERT INTO environment_sagas(saga_id,payload_sha256,schema_version,payload_json,state,environment_id,spec_digest,preview_id,preview_digest,inspection_digest,confirmation_digest,recorded_at,recorded_by,reason)"
            " VALUES(?,?,'1.0',?,'PREPARED',?,?,?,?,?,?,?,'operator','confirm')",
            (saga_id, _hex(saga_id), payload, f"environment-{number:04d}", _hex("spec" + saga_id), "preview-" + saga_id, _hex("preview" + saga_id),
             _hex("inspection" + saga_id), _hex("confirmation" + saga_id), f"2026-01-01T00:00:{number:02d}+00:00"))
        connection.commit()
    finally:
        connection.close()
    return saga_id


class _CountHook:
    """A read connection that runs ``before_count`` once, just before the Environments count SELECT is sent."""

    def __init__(self, connection: sqlite3.Connection, before_count: Any) -> None:
        self._connection = connection
        self._before_count = before_count
        self.fired = False

    def execute(self, sql: str, *values: Any) -> Any:
        if not self.fired and "FROM environment_sagas" in sql and "SUM(" in sql:
            self.fired = True
            self._before_count()
        return self._connection.execute(sql, *values)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)


class EnvironmentListSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "environments.sqlite3")
        self.db.migrate()

    def test_an_environment_confirmed_between_the_list_and_the_count_is_in_neither(self) -> None:
        listed_before = _confirm(self.db.path, 1)
        hooks: list[_CountHook] = []
        late: list[str] = []
        opened = queries.read_only_connection

        @contextlib.contextmanager
        def hooked(*args: Any, **kwargs: Any) -> Iterator[_CountHook]:
            with opened(*args, **kwargs) as connection:
                hook = _CountHook(connection, lambda: late.extend((_confirm(self.db.path, 2), _confirm(self.db.path, 3, queueable=False))))
                hooks.append(hook)
                yield hook

        # one confirmed environment a page, so a second queueable one would show as confirmed_more=1
        with mock.patch.object(queries, "read_only_connection", hooked), mock.patch.object(queries, "CONFIRMED_LIST_LIMIT", 1):
            answer = QueryService(self.db.path).project("environments", limit=50)
        self.assertTrue(hooks and hooks[0].fired, "the count SELECT was not reached")
        listed = [row["saga_id"] for row in answer["data"] if row["execution_id"] is None]
        self.assertEqual(listed, [listed_before])
        self.assertEqual((answer["meta"]["confirmed_more"], answer["meta"]["confirmed_unqueueable"]), (0, 0),
                         "the counts saw environments the list did not: the two reads are not one snapshot")

        # the late confirmations were committed: the next read lists the newer queueable one and counts both
        with mock.patch.object(queries, "CONFIRMED_LIST_LIMIT", 1):
            again = QueryService(self.db.path).project("environments", limit=50)
        self.assertEqual([row["saga_id"] for row in again["data"] if row["execution_id"] is None], [late[0]])
        self.assertEqual((again["meta"]["confirmed_more"], again["meta"]["confirmed_unqueueable"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
