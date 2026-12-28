"""A confirmed environment whose check catalog changed after confirmation is not counted as waiting to be queued (RC-ENV-WAIT-COUNT, once ROADMAP.md backlog item 2).

``environment execute`` compares the saga's ``check_catalog_digest`` with the digest of the controller's current check catalog and refuses a saga whose
digest differs.  The Environments read makes the same comparison against the newest stored policies document: such a saga is left out of the list and of
``meta.confirmed_more`` and counted in ``meta.confirmed_catalog_changed`` (0 on every other page).  Saga rows are never rewritten, so putting the catalog
back as it was makes the saga listed again.  When the current catalog cannot be read, the read lists the saga as before.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from forgecommand.check_catalog import resolve_node_checks
from forgecommand.database import Database
from forgecommand.policy_store import digest_of
from forgecommand.queries import CONFIRMED_LIST_LIMIT, QueryService
from tests import fast_fixtures

FIRST = {"schema_version": "1.0", "checks": {"example/app/unit": {"argv": ["python3", "-m", "unittest"], "repository": "example/app"}}}
SECOND = {"schema_version": "1.0", "checks": {**FIRST["checks"], "example/app/lint": {"argv": ["python3", "-m", "compileall", "."], "repository": "example/app"}}}
NO_DIGEST = json.dumps({"state": "PREPARED"})


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _hex(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def queue_time_digest(catalog: dict) -> str:
    """The digest ``environment execute`` compares a saga's digest with (the queue-time function, with no checks to resolve)."""
    return resolve_node_checks({"check_catalog": catalog}, [], {})[0]


def with_digest(catalog: dict) -> str:
    return json.dumps({"state": "PREPARED", "check_catalog_digest": queue_time_digest(catalog)})


class CatalogChangedFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "environments.sqlite3")
        self.db.migrate()
        self.step = 0
        self.version = 0

    def set_catalog(self, catalog: dict) -> None:
        """Store a new version of the policies document holding ``catalog``, as the Admin page or the workstation would."""
        self.version += 1
        document = {"schema_version": "1.0", "version": self.version, "check_catalog": catalog, "profiles": {}}
        connection = sqlite3.connect(self.db.path)
        try:
            connection.execute("INSERT INTO policy_document_versions(doc_key,version,document_json,document_digest,based_on,source,changed_at,changed_by,reason) VALUES('policies',?,?,?,?,?,?,'operator','test')",
                               (self.version, json.dumps(document), digest_of(document), self.version - 1, "first-start" if self.version == 1 else "workstation", f"2026-01-01T00:00:{self.version:02d}+00:00"))
            connection.commit()
        finally:
            connection.close()

    def sagas(self, *payloads: str) -> list[str]:
        """Record one confirmed saga per payload, oldest first (the ledger rows only: the read never follows their foreign keys)."""
        ids = []
        connection = sqlite3.connect(self.db.path)
        try:
            for payload in payloads:
                self.step += 1
                saga_id = f"saga-{self.step:04d}"
                connection.execute(
                    "INSERT INTO environment_sagas(saga_id,payload_sha256,schema_version,payload_json,state,environment_id,spec_digest,preview_id,preview_digest,inspection_digest,confirmation_digest,recorded_at,recorded_by,reason)"
                    " VALUES(?,?,'1.0',?,'PREPARED',?,?,?,?,?,?,?,'operator','confirm')",
                    (saga_id, _hex(saga_id), payload, f"environment-{self.step:04d}", _hex("spec" + saga_id), "preview-" + saga_id, _hex("preview" + saga_id),
                     _hex("inspection" + saga_id), _hex("confirmation" + saga_id), f"2026-01-01T00:{self.step // 60 % 60:02d}:{self.step % 60:02d}+00:00"))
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

    def scenario(self) -> tuple[dict, dict[str, str]]:
        """One environment confirmed under the first catalog, then the catalog changes and a second is confirmed under it; a third has no digest."""
        self.set_catalog(FIRST)
        (old,) = self.sagas(with_digest(FIRST))
        self.set_catalog(SECOND)
        (current,) = self.sagas(with_digest(SECOND))
        (missing,) = self.sagas(NO_DIGEST)
        return self.listed(limit=50), {"confirmed_before_the_change": old, "confirmed_after_the_change": current, "no_digest": missing}


class CatalogChangedTests(CatalogChangedFixture):
    def test_a_saga_whose_catalog_changed_is_not_listed_or_counted_as_waiting(self) -> None:
        answer, ids = self.scenario()
        shown = self.confirmed(answer)
        self.assertEqual([ids["confirmed_after_the_change"]], shown, "only the environment confirmed under the current catalog waits to be queued")
        self.assertEqual(0, answer["meta"]["confirmed_more"])
        self.assertEqual(1, answer["meta"]["confirmed_catalog_changed"])
        self.assertEqual(1, answer["meta"]["confirmed_unqueueable"], "the no-digest count is unchanged")

    def test_putting_the_catalog_back_lists_it_again(self) -> None:
        _answer, ids = self.scenario()
        self.set_catalog(FIRST)
        again = self.listed(limit=50)
        self.assertEqual([ids["confirmed_before_the_change"]], self.confirmed(again))
        self.assertEqual(1, again["meta"]["confirmed_catalog_changed"])
        self.assertEqual(1, again["meta"]["confirmed_unqueueable"])

    def test_an_unchanged_catalog_lists_and_counts_as_before(self) -> None:
        self.set_catalog(FIRST)
        older = self.sagas(*[with_digest(FIRST)] * 3)
        newer = self.sagas(*[with_digest(FIRST)] * CONFIRMED_LIST_LIMIT)
        answer = self.listed(limit=50)
        self.assertEqual(list(reversed(newer)), self.confirmed(answer))
        self.assertFalse(set(older) & set(self.confirmed(answer)))
        self.assertEqual(3, answer["meta"]["confirmed_more"])
        self.assertEqual(0, answer["meta"]["confirmed_catalog_changed"])
        self.assertEqual(0, answer["meta"]["confirmed_unqueueable"])

    def test_a_changed_saga_takes_no_place_and_is_not_in_confirmed_more(self) -> None:
        self.set_catalog(FIRST)
        stale = self.sagas(*[with_digest(SECOND)] * 5)
        kept = self.sagas(*[with_digest(FIRST)] * CONFIRMED_LIST_LIMIT)
        stale += self.sagas(*[with_digest(SECOND)] * 2)      # newer than every kept one
        answer = self.listed(limit=50)
        self.assertEqual(list(reversed(kept)), self.confirmed(answer))
        self.assertEqual(0, answer["meta"]["confirmed_more"])
        self.assertEqual(7, answer["meta"]["confirmed_catalog_changed"])
        self.assertFalse(set(stale) & set(self.confirmed(answer)))

    def test_later_pages_and_other_routes(self) -> None:
        self.scenario()
        self.assertEqual(0, self.listed(limit=50, offset=50)["meta"]["confirmed_catalog_changed"])
        self.assertNotIn("confirmed_catalog_changed", QueryService(self.db.path).project("repositories")["meta"])

    def test_with_no_stored_catalog_the_read_lists_as_before(self) -> None:
        listed = self.sagas(with_digest(FIRST), with_digest(SECOND))
        answer = self.listed(limit=50)
        self.assertEqual(list(reversed(listed)), self.confirmed(answer))
        self.assertEqual(0, answer["meta"]["confirmed_catalog_changed"])

    def test_with_an_unreadable_catalog_the_read_lists_as_before(self) -> None:
        self.set_catalog({"schema_version": "1.0", "checks": "not an object"})
        listed = self.sagas(with_digest(FIRST))
        answer = self.listed(limit=50)
        self.assertEqual(listed, self.confirmed(answer))
        self.assertEqual(0, answer["meta"]["confirmed_catalog_changed"])


if __name__ == "__main__":
    unittest.main()
