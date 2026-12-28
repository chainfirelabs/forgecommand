"""A confirmed environment whose stored saga has no confirmed check catalog digest can never be queued, so the Environments list leaves it out.

``environment execute`` refuses a saga whose payload has no string ``check_catalog_digest``, and a saga row never changes, so such a saga would sit in the
list and in ``meta.confirmed_more`` for good.  The read leaves it out of both and counts it in ``meta.confirmed_unqueueable``.  A payload that is not valid
JSON proves nothing, so that saga stays listed.  The 100 places go to listed sagas only.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgecommand.database import Database
from forgecommand.queries import CONFIRMED_LIST_LIMIT, QueryService
from tests import fast_fixtures

WITH_DIGEST = json.dumps({"state": "PREPARED", "check_catalog_digest": "a" * 64})
NO_DIGEST = json.dumps({"state": "PREPARED"})
NUMBER_DIGEST = json.dumps({"state": "PREPARED", "check_catalog_digest": 7})
NOT_JSON = "{not json"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _hex(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


class UnqueueableConfirmedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "environments.sqlite3")
        self.db.migrate()
        self.step = 0

    def _sagas(self, *payloads: str, queue: bool = False) -> list[str]:
        """Record one confirmed saga per payload, oldest first; queue each one too when ``queue`` is set."""
        ids = []
        connection = sqlite3.connect(self.db.path)      # the ledger rows only: the read never follows their foreign keys
        if NOT_JSON in payloads:
            connection.execute("PRAGMA ignore_check_constraints=ON")      # the table refuses invalid JSON; this row checks that the read still lists one if it is there
        try:
            for payload in payloads:
                self.step += 1
                saga_id = f"saga-{self.step:04d}"
                connection.execute(
                    "INSERT INTO environment_sagas(saga_id,payload_sha256,schema_version,payload_json,state,environment_id,spec_digest,preview_id,preview_digest,inspection_digest,confirmation_digest,recorded_at,recorded_by,reason)"
                    " VALUES(?,?,'1.0',?,'PREPARED',?,?,?,?,?,?,?,'operator','confirm')",
                    (saga_id, _hex(saga_id), payload, f"environment-{self.step:04d}", _hex("spec" + saga_id), "preview-" + saga_id, _hex("preview" + saga_id),
                     _hex("inspection" + saga_id), _hex("confirmation" + saga_id), f"2026-01-01T00:{self.step // 60 % 60:02d}:{self.step % 60:02d}+00:00"))
                if queue:
                    connection.execute(
                        "INSERT INTO environment_executions(execution_id,payload_sha256,schema_version,payload_json,saga_id,saga_digest,environment_id,spec_digest,preview_id,preview_digest,confirmation_digest,policy_digest,check_catalog_digest,recorded_at,recorded_by,reason)"
                        " VALUES(?,?,'1.0','{}',?,?,?,?,?,?,?,?,?,'2026-01-02T00:00:00+00:00','operator','queue')",
                        ("execution-" + saga_id, _hex("execution" + saga_id), saga_id, _hex(saga_id), "environment-" + saga_id, _hex("spec" + saga_id),
                         "preview-" + saga_id, _hex("preview" + saga_id), _hex("confirmation" + saga_id), _hex("policy"), _hex("catalog")))
                ids.append(saga_id)
            connection.commit()
        finally:
            connection.close()
        return ids

    def listed(self, **options: int) -> dict:
        return QueryService(self.db.path).project("environments", **options)

    @staticmethod
    def confirmed(answer: dict) -> list[str]:
        return [row["saga_id"] for row in answer["data"] if row["execution_id"] is None]

    def test_a_saga_without_a_catalog_digest_is_left_out_and_counted(self) -> None:
        kept, missing, number, broken = self._sagas(WITH_DIGEST, NO_DIGEST, NUMBER_DIGEST, NOT_JSON)
        answer = self.listed(limit=50)
        shown = self.confirmed(answer)
        self.assertNotIn(missing, shown)
        self.assertNotIn(number, shown)
        self.assertEqual([broken, kept], shown, "invalid JSON proves nothing, so that saga stays listed")
        self.assertEqual(0, answer["meta"]["confirmed_more"])
        self.assertEqual(2, answer["meta"]["confirmed_unqueueable"])
        self.assertNotIn(NO_DIGEST, json.dumps(answer))

    def test_a_left_out_saga_takes_no_place_and_is_not_in_confirmed_more(self) -> None:
        kept = self._sagas(*[WITH_DIGEST] * CONFIRMED_LIST_LIMIT)
        dead = self._sagas(*[NO_DIGEST] * 5)      # newer than every kept one
        answer = self.listed(limit=50)
        self.assertEqual(list(reversed(kept)), self.confirmed(answer))
        self.assertEqual(0, answer["meta"]["confirmed_more"])
        self.assertEqual(5, answer["meta"]["confirmed_unqueueable"])
        self.assertFalse(set(dead) & set(self.confirmed(answer)))

    def test_past_the_limit_only_listed_sagas_are_counted_as_more(self) -> None:
        older = self._sagas(*[WITH_DIGEST] * 3)
        self._sagas(NO_DIGEST, NO_DIGEST)
        newer = self._sagas(*[WITH_DIGEST] * CONFIRMED_LIST_LIMIT)
        answer = self.listed(limit=50)
        self.assertEqual(list(reversed(newer)), self.confirmed(answer))
        self.assertEqual(3, answer["meta"]["confirmed_more"])
        self.assertEqual(2, answer["meta"]["confirmed_unqueueable"])
        self.assertFalse(set(older) & set(self.confirmed(answer)))

    def test_a_queued_saga_is_never_counted_and_the_count_is_zero_when_none(self) -> None:
        queued = self._sagas(NO_DIGEST, queue=True)
        answer = self.listed(limit=50)
        self.assertEqual(queued, [row["saga_id"] for row in answer["data"]])
        self.assertEqual(0, answer["meta"]["confirmed_unqueueable"])

    def test_later_pages_and_other_routes(self) -> None:
        self._sagas(NO_DIGEST)
        self.assertEqual(0, self.listed(limit=50, offset=50)["meta"]["confirmed_unqueueable"])
        self.assertNotIn("confirmed_unqueueable", QueryService(self.db.path).project("repositories")["meta"])


if __name__ == "__main__":
    unittest.main()
