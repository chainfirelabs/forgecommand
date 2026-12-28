"""Every no-factor message says what each kind of account can do, and no kind is told to do what it cannot.

Password account: it has a factor, so it is never given a no-factor message.
Identity-provider account: has no password or authenticator here and cannot be given one, so it is sent to the workstation command line.
No-password account with its own sign-in: can ask an administrator for a setup code and choose a password with it.
"""
from __future__ import annotations

import unittest

from forgecommand import step_up as step_up_module

MESSAGES = {
    "skills": (step_up_module.NO_FACTOR, "forgecommand skill approve-command", "Nothing was approved."),
    "check catalog": (step_up_module.POLICY_NO_FACTOR, "forgecommand policy set check", "Nothing was changed."),
    "gate": (step_up_module.GATE_NO_FACTOR, "forgecommand policy set gate", "Nothing was changed."),
    "profile": (step_up_module.PROFILE_NO_FACTOR, "forgecommand policy set repo-profile", "Nothing was changed."),
    "publication": (step_up_module.PUBLICATION_NO_FACTOR, "forgecommand environment approve-local", "Nothing was approved."),
    "adapter": (step_up_module.ADAPTER_NO_FACTOR, "forgecommand adapter enable", "Nothing was enabled or restarted."),
    "plan release": (step_up_module.PLAN_RELEASE_NO_FACTOR, "forgecommand plan release-hold", "Nothing was released."),
    "finalize": (step_up_module.TASK_FINALIZE_NO_FACTOR, "forgecommand task finalize-candidate", "Nothing was finalized."),
}


class NoFactorWordingTests(unittest.TestCase):
    def test_a_password_account_has_a_factor_so_it_is_never_given_these_words(self) -> None:
        self.assertEqual("password", step_up_module.method_of(True, False))
        self.assertEqual("password+authenticator", step_up_module.method_of(True, True))
        self.assertIsNone(step_up_module.method_of(False, False))

    def test_an_identity_provider_account_is_not_told_to_turn_on_an_authenticator(self) -> None:
        for kind, (said, command, _nothing) in MESSAGES.items():
            with self.subTest(kind):
                self.assertNotIn("turn on an authenticator", said)
                self.assertIn("identity provider", said)
                self.assertIn("cannot be given a password or an authenticator here", said)
                self.assertIn(command, said)

    def test_a_no_password_account_is_told_how_to_get_a_password(self) -> None:
        for kind, (said, _command, _nothing) in MESSAGES.items():
            with self.subTest(kind):
                self.assertIn("one-time setup code", said)
                self.assertIn("choose a password with it on the sign-in page", said)

    def test_each_message_still_says_nothing_was_done(self) -> None:
        for kind, (said, _command, nothing) in MESSAGES.items():
            with self.subTest(kind):
                self.assertTrue(said.endswith(nothing), said)

    def test_the_rules_table_uses_the_same_words(self) -> None:
        self.assertEqual(step_up_module.NO_FACTOR, step_up_module.RULES[step_up_module.SKILLS].no_factor)


if __name__ == "__main__":
    unittest.main()
