"""RC-ADD-PROJECT-FINISH item 3 (ECO-D-616 option 1, issue 204): a member's wish for cloud access becomes one Admin notice.

The notice lives in the audit log (no schema change).  It names who asked, which project and when; the one button opens the cloud card for that project; Dismiss closes it and grants nothing.
Real temporary folders and real Git.  No network, no live controller, no port.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from forgecommand import project_adds as pa
from forgecommand.intents import IntentError
from tests import fast_fixtures
from tests.test_project_add import AddWorld

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
CLOUD_ROWS = "SELECT COUNT(*) FROM audit_events WHERE event_type IN ('CLOUD_ACCESS_GRANTED','CLOUD_ACCESS_REVOKED')"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CloudWishNotice(AddWorld):
    def wishes(self) -> list[dict]:
        return pa.waiting_cloud_wishes(self.db)

    def test_a_member_add_with_the_wish_files_exactly_one_notice_and_grants_nothing(self) -> None:
        granted = int(self.db.query(CLOUD_ROWS)[0][0])
        result = self.send(self.params(cloud_wish=True))
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        found = self.wishes()
        self.assertEqual(["example/alpha"], [item["repository_id"] for item in found])
        self.assertEqual("cloud_wish", found[0]["kind"])
        self.assertIn("Ana", found[0]["notice"])
        self.assertIn("example/alpha", found[0]["notice"])
        self.assertTrue(found[0]["updated_at"])
        self.assertEqual(granted, int(self.db.query(CLOUD_ROWS)[0][0]), "the add granted nothing")

    def test_no_wish_or_a_false_wish_files_nothing(self) -> None:
        self.assertEqual("SUCCEEDED", self.send(self.params(cloud_wish=False)).get("outcome"))
        self.assertEqual([], self.wishes())

    def test_an_administrator_files_no_notice(self) -> None:
        boss = self.account("Boss", "admin", "session:boss")
        result = self.send(self.params(account=boss, cloud_wish=True), principal=boss["principal"])
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertEqual([], self.wishes())

    def test_a_second_wish_for_the_same_project_files_no_second_open_notice(self) -> None:
        self.assertTrue(pa.file_cloud_wish(self.db, account_id=self.ana["account_id"], repository_id="example/alpha"))
        self.assertFalse(pa.file_cloud_wish(self.db, account_id=self.ana["account_id"], repository_id="example/alpha"))
        self.assertEqual(1, len(self.wishes()))
        self.assertTrue(pa.file_cloud_wish(self.db, account_id=self.ana["account_id"], repository_id="example/other"))
        self.assertEqual(["example/alpha", "example/other"], sorted(item["repository_id"] for item in self.wishes()))

    def test_dismiss_closes_the_notice_grants_nothing_and_cannot_be_repeated(self) -> None:
        granted = int(self.db.query(CLOUD_ROWS)[0][0])
        self.send(self.params(cloud_wish=True))
        wish = self.wishes()[0]["add_id"]
        self.assertTrue(pa.acknowledge_notice(self.db, wish, actor="admin"))
        self.assertFalse(pa.acknowledge_notice(self.db, wish, actor="admin"))
        self.assertEqual([], self.wishes())
        self.assertEqual(granted, int(self.db.query(CLOUD_ROWS)[0][0]))
        self.assertEqual(["PROJECT_CLOUD_WISH", "PROJECT_CLOUD_WISH_CLOSED"], [row[0] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'PROJECT_CLOUD_WISH%' ORDER BY audit_id")])
        self.assertTrue(pa.file_cloud_wish(self.db, account_id=self.ana["account_id"], repository_id="example/alpha"), "a closed notice no longer blocks a new one")

    def test_the_admin_overview_lists_it_and_a_person_without_admin_cannot_dismiss_it(self) -> None:
        self.send(self.params(cloud_wish=True))
        boss = self.account("Boss", "admin", "session:boss")
        view = self.service.admin.overview(boss["principal"])["project_add_notices"]
        self.assertEqual([("cloud_wish", "example/alpha")], [(item["kind"], item["project"]) for item in view])
        wish = view[0]["add_id"]
        self.assertRegex(wish, r"cw-[0-9]+")
        refused = self.service.submit  # the dismissal is an admin intent; a person without the admin role is refused before anything is closed
        envelope = self.service.new_envelope("admin.project_adds.acknowledge_notice", wish, {}, idempotency_key="k-dismiss", precondition_digest="0" * 64)
        with self.assertRaises(IntentError):
            refused(self.ana["principal"], envelope)
        self.assertEqual(1, len(self.wishes()))


class CloudWishPage(unittest.TestCase):
    def test_the_button_opens_the_cloud_card_for_that_project_and_dismiss_is_the_acknowledge_intent(self) -> None:
        js = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        self.assertIn("Open cloud access for this project", js)
        self.assertIn("notice.kind==='cloud_wish'", js)
        self.assertIn("Dismiss", js)
        self.assertIn("admin.project_adds.acknowledge_notice", js)


if __name__ == "__main__":
    unittest.main()
