"""The words the queue request gives when the ledger refuses a confirmed environment for a reason with no words of its own.

The general refusal no longer says to draft and confirm again (that records the same environment); it names who to ask and what to look at.
A check that does not fit its repository gets its own words and the fix the ledger message already names.  Each case runs through ``environment_requests.execute``.
"""
from __future__ import annotations

import unittest
from unittest import mock

from forgecommand import environment_requests
from forgecommand.check_catalog import rename_words
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.test_px9_environment_confirm import ConfirmWorld

CHECK = "example/forgecommand/controller"
REPOSITORY = "example/forgecommand"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ExecuteFallbackTests(ConfirmWorld):
    def _refused(self, saga_id: str) -> str:
        with self.assertRaises(environment_requests.EnvironmentRequestRefused) as caught:
            environment_requests.execute(self.controller, {"saga_id": saga_id, "reason": "queue this environment"}, actor="tester")
        return str(caught.exception)

    def _refused_with(self, message: str) -> str:
        saga_id = self.confirmed()
        with mock.patch("forgecommand.contract_ledger.resolve_node_checks", side_effect=ConfigurationError(message)):
            text = self._refused(saga_id)
        self.assertEqual(0, self.state_rows()[2])
        return text

    def _assert_general_words(self, text: str) -> None:
        self.assertIn("nothing was queued", text)
        self.assertIn("administrator", text)
        self.assertIn("stored record", text)
        self.assertIn("forgecommand policy show", text)
        self.assertNotIn("draft and confirm", text.lower())
        self.assertNotIn("changed since", text)

    def test_an_unlisted_refusal_names_who_to_ask_and_what_to_look_at(self) -> None:
        self._assert_general_words(self._refused_with("environment check `example/x/y` names a member the environment does not have"))

    def test_a_check_not_for_the_repository_gets_its_own_words_and_the_named_fix(self) -> None:
        message = (f"check `{CHECK}` is not for the repository {REPOSITORY}; add one for it with "
                   f"`forgecommand policy set check {REPOSITORY}/controller -- PROGRAM [ARG ...]`")
        text = self._refused_with(message)
        self.assertIn("does not fit its repository, so nothing was queued", text)
        self.assertIn(f"`forgecommand policy set check {REPOSITORY}/controller -- PROGRAM [ARG ...]`", text)
        self.assertIn("will not help until the check is fixed", text)
        self.assertNotIn("Draft and confirm", text)
        self.assertNotIn("changed since", text)
        self.assertEqual(0, self.state_rows()[2])

    def test_a_check_that_cannot_be_used_carries_the_rename_words_from_the_message(self) -> None:
        fix = rename_words(CHECK, REPOSITORY)
        message = (f"check `{CHECK}` cannot be used: its short name 'forgecommand' matches the repository {REPOSITORY}, "
                   f"so the controller cannot tell which repository it is for. {fix}")
        text = self._refused_with(message)
        self.assertIn("does not fit its repository, so nothing was queued", text)
        self.assertIn(fix, text)
        self.assertIn("will not help until the check is fixed", text)
        self.assertNotIn("Draft and confirm", text)

    def test_a_message_with_similar_words_still_reaches_the_general_words(self) -> None:
        for message in (f"check `{CHECK}` is not for the repository, and nothing else is said about it",
                        f"check `{CHECK}` cannot be used because the disk is full",
                        f"the check `{CHECK}` is not for the repository {REPOSITORY}; add one for it with `forgecommand policy set check x -- y` and more",
                        "a check was found that cannot be used: its short name 'a' matches the repository b, so the controller cannot tell which repository it is for. Rename it."):
            with self.subTest(message=message):
                text = self._refused_with(message)
                self._assert_general_words(text)
                self.assertNotIn("does not fit its repository", text)


if __name__ == "__main__":
    unittest.main()
