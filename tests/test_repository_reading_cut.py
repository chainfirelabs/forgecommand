"""FC-37.5r (D-033): the repository list and a single repository are cut to the projects the reader may read.

Sharing is per project, so a reader who cannot read a project is not told it exists: it is missing from the list, and asking for it by name is
the same 404 as asking for one that does not exist.  An administrator sees every project.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.account_world import LevelWorld, SECOND
from tests.intent_world import REPOSITORY

SOLO = "solo-project"   # (an id with no slash: a single repository is read by an id that holds none)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RepositoryReadingCutTests(LevelWorld):
    EXTRA_REPOSITORIES = (SECOND, SOLO)

    def setUp(self) -> None:
        super().setUp()
        self.accounts.set_owner(SOLO, "Bob", actor="test")      # Bob owns the slash-free project; Alice owns REPOSITORY; Dana reads none; SECOND has no owner

    def listed(self, device: str, query: str = "") -> list[str]:
        status, body = self.read(device, "/api/v1/repositories" + query)
        self.assertEqual(200, status, body)
        return [row["repository_id"] for row in body["data"]]

    def test_a_reader_sees_only_the_projects_they_may_read_in_the_list(self) -> None:
        self.assertEqual([REPOSITORY], self.listed("alice-phone"))
        self.assertEqual([SOLO], self.listed("bob-phone"))
        self.assertEqual([], self.listed("dana-phone"))
        self.grant("Dana", "read", SOLO)
        self.assertEqual([SOLO], self.listed("dana-phone"))

    def test_an_administrator_sees_every_project(self) -> None:
        self.assertEqual(sorted([REPOSITORY, SECOND, SOLO]), self.listed("root-phone"))

    def test_the_answer_carries_no_count_that_reveals_a_hidden_project(self) -> None:
        status, body = self.read("dana-phone", "/api/v1/repositories")
        self.assertEqual(200, status)
        self.assertEqual({"limit", "offset", "has_more", "source", "collected_at", "database_schema_version", "audit_high_watermark"}, set(body["meta"]))
        self.assertFalse(body["meta"]["has_more"])
        for hidden in (REPOSITORY, SECOND, SOLO):
            self.assertNotIn(hidden, json.dumps(body))

    def test_a_page_of_the_list_holds_readable_projects_even_when_hidden_ones_sort_first(self) -> None:
        self.grant("Dana", "read", SOLO)      # (the two hidden ids sort before this one)
        self.assertEqual([SOLO], self.listed("dana-phone", "?limit=1"))
        self.assertFalse(self.read("dana-phone", "/api/v1/repositories?limit=1")[1]["meta"]["has_more"])
        self.assertEqual([], self.listed("dana-phone", "?limit=1&offset=1"))

    def test_a_project_the_reader_may_not_read_is_the_same_404_as_one_that_does_not_exist(self) -> None:
        missing = self.read("dana-phone", "/api/v1/repositories/nothing")
        self.assertEqual(404, missing[0])
        hidden = self.read("dana-phone", f"/api/v1/repositories/{SOLO}")
        self.assertEqual(missing, hidden)
        self.assertEqual(missing, self.read("alice-phone", f"/api/v1/repositories/{SOLO}"))

    def test_a_reader_and_an_administrator_still_read_a_project_they_may_read(self) -> None:
        for device in ("bob-phone", "root-phone"):
            with self.subTest(device):
                status, body = self.read(device, f"/api/v1/repositories/{SOLO}")
                self.assertEqual(200, status, body)
                self.assertEqual(SOLO, body["data"]["repository_id"])

    def test_an_administrator_reads_a_slash_id_by_raw_slash_and_by_encoded_slash(self) -> None:
        for path in (f"/api/v1/repositories/{REPOSITORY}", "/api/v1/repositories/" + REPOSITORY.replace("/", "%2F")):
            with self.subTest(path):
                status, body = self.read("root-phone", path)
                self.assertEqual(200, status, body)
                self.assertEqual(REPOSITORY, body["data"]["repository_id"])

    def test_a_reader_without_the_slash_project_gets_the_missing_answer(self) -> None:
        missing = self.read("dana-phone", "/api/v1/repositories/example/nothing")
        self.assertEqual(404, missing[0])
        self.assertEqual(missing, self.read("dana-phone", f"/api/v1/repositories/{REPOSITORY}"))

    def test_a_malformed_slash_id_is_still_refused(self) -> None:
        for ident in ("a//b", "a/../b", "/a", "a/", "a/./b"):
            for form in (ident, ident.replace("/", "%2F")):
                with self.subTest(form):
                    status = self.read("root-phone", "/api/v1/repositories/" + form)[0]
                    self.assertEqual(404 if form == "a/" else 400, status)      # (the router itself drops one trailing slash, so a raw "a/" is a missing route, never a record)

    def test_another_one_record_route_still_refuses_a_slash_id(self) -> None:
        self.assertEqual(400, self.read("root-phone", "/api/v1/tasks/a/b")[0])
        self.assertEqual(400, self.read("root-phone", "/api/v1/tasks/a%2Fb")[0])

    def test_the_fleet_is_still_shown_to_every_reader(self) -> None:
        self.assertEqual(200, self.read("dana-phone", "/api/v1/fleet")[0])


if __name__ == "__main__":
    unittest.main()
