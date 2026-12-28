"""FC-29 F2: ``looks_secret`` sees through invisible characters, compatibility forms and a token split across lines, and a long hex value is a secret only when a key word names it."""
import unittest

from forgecommand.security import looks_secret


class DisguisedSecretTests(unittest.TestCase):
    def test_disguises_that_are_folded_away_are_still_seen(self) -> None:
        for name, text in (
                ("zero-width space inside ghp_", "ghp_abcdefghij​klmnopqrstuvwxyz0123"),
                ("word joiner inside glpat-", "glpat-⁠abcdefghijklmnopqrstuvwx"),
                ("soft hyphen inside a key=value", "pass­word=hunter2hunter2"),
                ("fullwidth prefix", "ｇｈｐ_abcdefghijklmnopqrstuvwxyz0123"),
                ("a token split across a newline", "my token is ghp_abcdefghijklmn\nopqrstuvwxyz0123456 thanks"),
                ("a token split across spaces", "glpat- abcdefghij klmnopqrst uvwxyz12"),
                ("a fine-grained token split across a newline", "github_pat_abcdefghij\nklmnopqrstuvwxyz0123"),
                ("a private key header split over lines", "-----BEGIN\nPRIVATE KEY-----")):
            with self.subTest(name):
                self.assertTrue(looks_secret(text), text)

    def test_a_long_hex_value_is_a_secret_only_when_a_key_word_names_it(self) -> None:
        for text in ("key: " + "a1" * 20, 'The api_key = "' + "0f" * 16 + '"', "client_secret=" + "ab12" * 10, "passwd: " + "cd" * 20):
            with self.subTest(text[:24]):
                self.assertTrue(looks_secret(text))

    def test_a_cyrillic_lookalike_in_a_key_word_is_a_documented_limit(self) -> None:
        # NFKC does not map a Cyrillic letter to its Latin lookalike, so a spelling like this is not recognised as a key word (security._normalised says so).
        self.assertFalse(looks_secret("pаssword=hunter2hunter2"))
        self.assertTrue(looks_secret("password=hunter2hunter2"))

    def test_commit_ids_and_ordinary_prose_stay_allowed(self) -> None:
        for text in ("fixed in commit " + "a1b2c3d4e5" * 4, "sha: " + "ab" * 20, "git rev-parse gives " + "ab" * 20 + " on main", "digest " + "0f" * 32,
                     "Please use the blue theme and keep the sidebar narrow.", "What task-based approach should the key points follow? A token of appreciation.",
                     "The token\nis fine", "Use the key from the project settings.", "line one\nline two\nline three"):
            with self.subTest(text[:30]):
                self.assertFalse(looks_secret(text), text)


if __name__ == "__main__":
    unittest.main()
