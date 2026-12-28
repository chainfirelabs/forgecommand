"""Stage 17b.3b repair cycle, area 1: asking for work when no repository is named (B1).

With one registered repository, planning puts the work there.  A person with no access to it must be refused for that repository, by a direct intent and by the request flow.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_request_flow import RequestWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OnlyRepositoryTests(RequestWorld):
    def people(self) -> tuple[str, str]:
        bob, self.bob_id = self.token_principal("bob-phone", "human", *ACTION_SCOPES)
        alice, _ = self.token_principal("alice-phone", "human", *ACTION_SCOPES)
        accounts = self.service.accounts
        accounts.create("Alice", "operator", actor="t")
        accounts.create("Bob", "operator", actor="t")
        accounts.attach("alice-phone", "Alice", actor="t")
        accounts.attach("bob-phone", "Bob", actor="t")
        accounts.set_owner(REPOSITORY, "Alice", actor="t")
        return alice, bob

    def test_b1_a_request_that_names_no_repository_is_judged_against_the_only_registered_one(self) -> None:
        self.assertEqual(1, len(self.controller.registry.repositories))
        alice, bob = self.people()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, _h, body = self.act("work.submit", "work", {"request": "Tidy", "risk": "LOW", "kind": "WORK"}, bob)
        self.assertEqual(403, status, body)
        self.assertIn(REPOSITORY, body["message"])
        self.assertEqual([], self.service.requests._all(), "nothing was created for the refused asker")
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, _h, body = self.act("work.submit", "work", {"request": "Tidy", "risk": "LOW", "kind": "WORK"}, alice)
        self.assertEqual(200, status, body)

    def test_b1_the_request_flow_itself_refuses_when_no_repository_is_named(self) -> None:
        self.people()
        principal = self.bob_id.principal_id
        from forgecommand.errors import ConductorError
        with self.assertRaisesRegex(ConductorError, "cannot ask for work"):
            self.service.requests.submit(principal, "Tidy", None, "LOW", kind="WORK", human=True)


if __name__ == "__main__":
    unittest.main()
