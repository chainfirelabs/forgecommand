"""AUTH-12: the remembered sign-in lifetime is an administrator's setting (remembered_sign_in_days, changed with `forgecommand setup setting` or the Admin page)."""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.password_world import GOOD, PasswordWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RememberedLifetimeTests(PasswordWorld):
    """The remembered sign-in lifetime is an administrator's setting (remembered_sign_in_days): 30 days and 7 days unused unless changed; 0 means it is not offered; a lower
    value applies to remembered sign-ins that already exist at their next use."""

    def setUp(self) -> None:
        super().setUp()
        self.sign_up()

    def days(self, value: int) -> None:
        self.service.credentials.remember_days_source = lambda: value

    def test_by_default_a_remembered_sign_in_lasts_30_days_and_7_unused(self) -> None:
        status, _h, body = self.sign_in("Alex", GOOD, remember=True)
        self.assertEqual((200, True, 7 * 86_400), (status, body["remembered"], body["idle_limit_seconds"]), body)
        status, _h, shown = self.get("/api/v1/sign-in/oidc/start?check=true", "")
        self.assertEqual(30, shown.get("remember_days"), shown)

    def test_at_0_remembering_is_not_offered_and_is_refused(self) -> None:
        self.days(0)
        status, _h, shown = self.get("/api/v1/sign-in/oidc/start?check=true", "")
        self.assertEqual(0, shown.get("remember_days"), shown)                                    # the sign-in page hides the box
        status, _h, body = self.sign_in("Alex", GOOD, remember=True)
        self.assertEqual(400, status, body)
        self.assertIn("not offered", body["message"])
        self.assertEqual(200, self.sign_in("Alex", GOOD)[0])

    def test_a_shorter_value_shortens_new_remembered_sign_ins(self) -> None:
        self.days(3)
        status, _h, body = self.sign_in("Alex", GOOD, remember=True)
        self.assertEqual((200, 3 * 86_400), (status, body["idle_limit_seconds"]), body)

    def test_a_lower_value_applies_to_existing_remembered_sign_ins_at_their_next_use(self) -> None:
        session = self.log_in(remember=True)
        name = self.use(session)
        self.clock.advance(seconds=86_400)
        self.assertEqual(200, self.get("/api/v1/account", self.people[name])[0])
        self.days(1)
        self.clock.advance(seconds=3600)
        self.assertEqual(401, self.get("/api/v1/account", self.people[name])[0])                  # over a day old: ended at this use


if __name__ == "__main__":
    unittest.main()
