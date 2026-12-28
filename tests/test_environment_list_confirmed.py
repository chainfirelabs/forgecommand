"""ECO-D-240: the Environments list always reaches every confirmed environment.

The queued environments are paged (newest first, at most ``limit`` a page).  The confirmed ones that are not queued are not paged:
the first page carries them (up to ``CONFIRMED_LIST_LIMIT``, see test_environment_confirmed_bound), however many environments are queued, so the page can always offer **Queue it**.
"""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgecommand.database import Database
from forgecommand.queries import QueryService
from tests import fast_fixtures

CAP = 50       # what the Environments page asks for


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _hex(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


class ConfirmedEnvironmentsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "environments.sqlite3")
        self.db.migrate()
        self.step = 0

    def _rows(self, *, queued: int, confirmed: int, confirmed_first: bool = False) -> tuple[list[str], list[str]]:
        """Record ``queued`` queued environments and ``confirmed`` confirmed ones not queued; return (queued saga ids, confirmed saga ids)."""
        queued_ids, confirmed_ids = [], []
        connection = sqlite3.connect(self.db.path)      # the ledger rows only: the read never follows their foreign keys
        try:
            def saga() -> str:
                self.step += 1
                saga_id = f"saga-{self.step:04d}"
                connection.execute(
                    "INSERT INTO environment_sagas(saga_id,payload_sha256,schema_version,payload_json,state,environment_id,spec_digest,preview_id,preview_digest,inspection_digest,confirmation_digest,recorded_at,recorded_by,reason)"
                    " VALUES(?,?,'1.0',?,'PREPARED',?,?,?,?,?,?,?,'operator','confirm')",      # (a payload with a catalog digest, so the saga can be queued and is listed)
                    (saga_id, _hex(saga_id), '{"check_catalog_digest":"' + _hex("catalog") + '"}', f"environment-{self.step:04d}", _hex("spec" + saga_id), "preview-" + saga_id, _hex("preview" + saga_id),
                     _hex("inspection" + saga_id), _hex("confirmation" + saga_id), f"2026-01-01T00:{self.step // 60:02d}:{self.step % 60:02d}+00:00"))
                return saga_id

            def confirm_only() -> None:
                for _ in range(confirmed):
                    confirmed_ids.append(saga())

            if confirmed_first:
                confirm_only()
            for _ in range(queued):
                saga_id = saga()
                connection.execute(
                    "INSERT INTO environment_executions(execution_id,payload_sha256,schema_version,payload_json,saga_id,saga_digest,environment_id,spec_digest,preview_id,preview_digest,confirmation_digest,policy_digest,check_catalog_digest,recorded_at,recorded_by,reason)"
                    " VALUES(?,?,'1.0','{}',?,?,?,?,?,?,?,?,?,'2026-01-02T00:00:00+00:00','operator','queue')",
                    ("execution-" + saga_id, _hex("execution" + saga_id), saga_id, _hex(saga_id), "environment-" + saga_id, _hex("spec" + saga_id),
                     "preview-" + saga_id, _hex("preview" + saga_id), _hex("confirmation" + saga_id), _hex("policy"), _hex("catalog")))
                queued_ids.append(saga_id)
            if not confirmed_first:
                confirm_only()
            connection.commit()
        finally:
            connection.close()
        return queued_ids, confirmed_ids

    def listed(self, **options: int) -> dict:
        return QueryService(self.db.path).project("environments", **options)

    def test_a_confirmed_environment_is_listed_when_more_than_the_cap_are_queued(self) -> None:
        queued, confirmed = self._rows(queued=CAP + 5, confirmed=1, confirmed_first=True)
        answer = self.listed(limit=CAP)
        rows = answer["data"]
        self.assertIn((None, confirmed[0]), [(row["execution_id"], row["saga_id"]) for row in rows])
        self.assertEqual(list(reversed(queued))[:CAP], [row["saga_id"] for row in rows if row["execution_id"] is not None])
        self.assertTrue(answer["meta"]["has_more"], "more queued environments are left for the next page")

    def test_every_confirmed_environment_is_present_whatever_is_queued(self) -> None:
        queued, confirmed = self._rows(queued=CAP, confirmed=CAP + 7)
        rows = self.listed(limit=CAP)["data"]
        self.assertEqual(list(reversed(confirmed)), [row["saga_id"] for row in rows if row["execution_id"] is None])
        self.assertEqual(CAP, sum(1 for row in rows if row["execution_id"] is not None))
        self.assertEqual(set(queued) | set(confirmed), {row["saga_id"] for row in rows})

    def test_queued_ones_still_come_first_and_later_pages_hold_only_queued_ones(self) -> None:
        queued, confirmed = self._rows(queued=CAP + 3, confirmed=2)
        first = self.listed(limit=CAP)["data"]
        self.assertEqual([None, None], [row["execution_id"] for row in first[CAP:]])
        self.assertTrue(all(row["execution_id"] for row in first[:CAP]))
        second = self.listed(limit=CAP, offset=CAP)
        self.assertEqual(list(reversed(queued))[CAP:], [row["saga_id"] for row in second["data"]])
        self.assertFalse(second["meta"]["has_more"])
        self.assertEqual(set(confirmed), {row["saga_id"] for row in first if row["execution_id"] is None})


if __name__ == "__main__":
    unittest.main()
