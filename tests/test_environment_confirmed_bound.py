"""The Environments list shows at most ``CONFIRMED_LIST_LIMIT`` confirmed environments that are not queued, newest first, and says how many more there are.

Confirming is never refused because of this limit; only the list read is bounded.  The route is for administrators only, so a reader who is not one gets the
existing refusal and no count.
"""
from __future__ import annotations

import sqlite3
import unittest

from forgecommand import visibility
from forgecommand.check_catalog import catalog_digest
from forgecommand.policy_store import POLICIES, current_on
from forgecommand.queries import CONFIRMED_LIST_LIMIT, QueryService
from tests import fast_fixtures
from tests.account_world import SharingWorld
from tests.test_environment_list_confirmed import CAP, ConfirmedEnvironmentsTests


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ConfirmedBoundTests(ConfirmedEnvironmentsTests):
    """Reuses the row fixture of the ECO-D-240 tests; their own tests are not run again here."""

    test_a_confirmed_environment_is_listed_when_more_than_the_cap_are_queued = None  # type: ignore[assignment]
    test_every_confirmed_environment_is_present_whatever_is_queued = None  # type: ignore[assignment]
    test_queued_ones_still_come_first_and_later_pages_hold_only_queued_ones = None  # type: ignore[assignment]

    def test_the_limit_holds_the_existing_confirmed_test(self) -> None:
        self.assertGreater(CONFIRMED_LIST_LIMIT, CAP + 7)

    def test_exactly_the_limit_is_shown_whole(self) -> None:
        queued, confirmed = self._rows(queued=3, confirmed=CONFIRMED_LIST_LIMIT)
        answer = self.listed(limit=CAP)
        shown = [row["saga_id"] for row in answer["data"] if row["execution_id"] is None]
        self.assertEqual(list(reversed(confirmed)), shown)
        self.assertEqual(0, answer["meta"].get("confirmed_more"))
        self.assertEqual(list(reversed(queued)), [row["saga_id"] for row in answer["data"] if row["execution_id"] is not None])

    def test_past_the_limit_the_newest_are_shown_and_the_rest_counted(self) -> None:
        queued, confirmed = self._rows(queued=CAP + 2, confirmed=CONFIRMED_LIST_LIMIT + 5)
        answer = self.listed(limit=CAP)
        shown = [row["saga_id"] for row in answer["data"] if row["execution_id"] is None]
        self.assertEqual(CONFIRMED_LIST_LIMIT, len(shown))
        self.assertEqual(list(reversed(confirmed))[:CONFIRMED_LIST_LIMIT], shown)
        self.assertEqual(5, answer["meta"].get("confirmed_more"))
        self.assertEqual(list(reversed(queued))[:CAP], [row["saga_id"] for row in answer["data"] if row["execution_id"] is not None])
        self.assertTrue(answer["meta"]["has_more"])
        second = self.listed(limit=CAP, offset=CAP)
        self.assertEqual(list(reversed(queued))[CAP:], [row["saga_id"] for row in second["data"]])
        self.assertTrue(all(row["execution_id"] for row in second["data"]))
        self.assertEqual(0, second["meta"].get("confirmed_more"))
        self.assertFalse(second["meta"]["has_more"])

    def test_other_routes_carry_no_count(self) -> None:
        self.assertNotIn("confirmed_more", QueryService(self.db.path).project("repositories")["meta"])


class ConfirmedBoundReaderTests(SharingWorld):
    """``visibility.anonymise`` returns the environments list unchanged for every reader, so no reader sees fewer rows; a reader who is not an administrator is refused."""

    def test_anonymise_hides_no_environment_row(self) -> None:
        rows = [{"execution_id": None, "environment_id": "environment-a", "saga_id": "saga-a", "spec_digest": "0" * 64, "recorded_at": "x", "state": None}]
        self.assertIs(rows, visibility.anonymise("environments", rows, visibility.NOBODY))

    def test_a_reader_who_is_not_an_administrator_gets_the_refusal_and_no_count(self) -> None:
        self.set_up_accounts()
        connection = sqlite3.connect(self.db.path)
        try:
            stored = current_on(connection, POLICIES)      # confirmed under the controller's current check catalog, so the list shows it (not counted as catalog changed)
            digest = "6" * 64 if stored is None else catalog_digest(stored.document)
            connection.execute(
                "INSERT INTO environment_sagas(saga_id,payload_sha256,schema_version,payload_json,state,environment_id,spec_digest,preview_id,preview_digest,inspection_digest,confirmation_digest,recorded_at,recorded_by,reason)"
                " VALUES('saga-only','" + "1" * 64 + "','1.0','{\"check_catalog_digest\":\"" + digest + "\"}','PREPARED','environment-only','" + "2" * 64 + "','preview-only','" + "3" * 64 + "','" + "4" * 64 + "','"
                + "5" * 64 + "','2026-01-01T00:00:00+00:00','operator','confirm')")
            connection.commit()
        finally:
            connection.close()
        status, body = self.read("alice-phone", "/api/v1/environments")
        self.assertEqual(403, status, body)
        self.assertEqual(visibility.ADMIN_ONLY_WORDS, body.get("message"))
        self.assertNotIn("confirmed_more", str(body))
        self.assertNotIn("saga-only", str(body))
        status, body = self.read("root-phone", "/api/v1/environments")
        self.assertEqual(200, status, body)
        self.assertEqual(0, body["meta"].get("confirmed_more"))
        self.assertIn("saga-only", [row["saga_id"] for row in body["data"]])


del ConfirmedEnvironmentsTests      # (imported for its fixture; its tests run in their own module)

if __name__ == "__main__":
    unittest.main()
