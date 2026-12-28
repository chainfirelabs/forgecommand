"""FC-CI1d: an API answer never carries the controller host's operating-system login in a suggested command; the CLI still does."""
from __future__ import annotations

import getpass
import http.client
import re
import unittest
from unittest.mock import patch

from forgecommand import operator_commands as oc
from tests import fast_fixtures
from tests import test_route_matrix as trm

LOGIN = "zz-host-login"
QUOTED_PLACEHOLDER = "'<your-name>'"      # as shlex quotes it: the angle brackets need quoting in a shell


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SuggestedActorTests(unittest.TestCase):
    def test_outside_the_context_the_real_login_is_used(self) -> None:
        with patch.object(getpass, "getuser", return_value=LOGIN):
            self.assertEqual(LOGIN, oc.suggested_actor())
            self.assertIn(f"--actor {LOGIN} ", oc.requalify_fleet_command())
            self.assertIn(f"--principal {LOGIN} ", oc.token_issue_command())
            self.assertIn(f"--actor {LOGIN} ", oc.qualification_run_command(None, "endpoint-a"))
            self.assertIn(f"--actor {LOGIN} ", oc.model_change_command(None, "endpoint-a"))

    def test_inside_the_context_the_placeholder_is_used_and_it_ends_with_the_context(self) -> None:
        with patch.object(getpass, "getuser", return_value=LOGIN):
            with oc.suggestion_actor_placeholder():
                self.assertEqual("<your-name>", oc.suggested_actor())
                for text in (oc.requalify_fleet_command(), oc.token_issue_command(), oc.qualification_run_command(None, "endpoint-a"), oc.model_change_command(None, "endpoint-a")):
                    self.assertIn(QUOTED_PLACEHOLDER, text)
                    self.assertNotIn(LOGIN, text)
            self.assertEqual(LOGIN, oc.suggested_actor())

    def test_a_recorded_actor_is_never_a_placeholder(self) -> None:
        with patch.object(getpass, "getuser", return_value=LOGIN), oc.suggestion_actor_placeholder():
            self.assertEqual(LOGIN, oc.os_actor())

    def test_an_explicit_actor_is_kept(self) -> None:
        with oc.suggestion_actor_placeholder():
            self.assertIn("--actor alex ", oc.requalify_fleet_command(actor="alex"))

    def test_the_placeholder_is_flagged_by_the_cli_checker(self) -> None:
        with oc.suggestion_actor_placeholder():
            self.assertEqual(["<your-name>"], [t for t in oc.placeholder_tokens(oc.requalify_fleet_command()) if "your-name" in t])


class ApiAnswerTests(trm.MatrixWorld):
    def test_the_requalify_answer_shows_the_placeholder_not_the_login(self) -> None:
        with patch.object(getpass, "getuser", return_value=LOGIN):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
            connection.request("GET", "/api/v1/fleet-requalify", headers=self.bearer(self.people["alex-phone"]))
            response = connection.getresponse()
            raw = response.read().decode()
            connection.close()
        self.assertEqual(200, response.status, raw)
        self.assertNotIn(LOGIN, raw)
        self.assertIn("--actor '<your-name>'", raw)


if __name__ == "__main__":
    unittest.main()
