"""RC-ORIGIN-SLASH: a dashboard address typed the way a browser shows it (one trailing slash) is accepted where a person types it, the stored form stays strict, a
refused answer is asked again, and a long wizard question wraps inside the step frame.  Temporary roots, no network."""
from __future__ import annotations

import re
import unittest

from forgecommand import setup_wizard as sw, workstation_setup as ws
from forgecommand.errors import ConfigurationError
from tests.test_fc_nofile_nf3a_setting import World

KEY = "api_allow_origins"
NOTE = "the trailing / is not part of a dashboard address"


class TypedOrigin(unittest.TestCase):
    def test_one_trailing_slash_is_taken_off_and_reported(self) -> None:
        self.assertEqual(("https://host.example.lan", True), ws.typed_origin("https://host.example.lan/"))
        self.assertEqual(("https://host.example.lan:8443", True), ws.typed_origin(" HTTPS://Host.Example.lan:8443/ "))
        self.assertEqual(("https://host.example.lan", False), ws.typed_origin("https://host.example.lan"))

    def test_the_stored_form_stays_strict(self) -> None:
        for bad in ("https://host.example.lan/", "https://host.example.lan/dashboard", "https://host.example.lan//"):
            with self.subTest(bad):
                with self.assertRaises(ConfigurationError):
                    ws.normalize_api_origin(bad)
                with self.assertRaises(ConfigurationError):
                    ws.validate_api_allow_origins([bad])

    def test_any_other_path_query_or_fragment_names_the_part_to_remove(self) -> None:
        for typed, part in (("https://host.example.lan/dashboard", "/dashboard"), ("https://host.example.lan/dashboard/", "/dashboard/"), ("https://host.example.lan//", "//"),
                            ("https://host.example.lan/?x=1", "/?x=1"), ("https://host.example.lan#top", "#top"), ("https://host.example.lan:8443/a/b", "/a/b")):
            with self.subTest(typed):
                with self.assertRaises(ConfigurationError) as raised:
                    ws.typed_origin(typed)
                words = str(raised.exception)
                self.assertIn(f"Remove {part}: type https://host.example.lan", words)

    def test_the_other_refusals_keep_their_words(self) -> None:
        for bad in ("*", "null", "", "ftp://host.example.lan", "host.example.lan", "https://user@host.example.lan/"):
            with self.subTest(bad):
                with self.assertRaises(ConfigurationError) as raised:
                    ws.typed_origin(bad)
                self.assertNotIn("Remove ", str(raised.exception))


class Setter(World):
    def test_the_setter_takes_one_trailing_slash_off_and_says_what_was_saved(self) -> None:
        plan = self.plan(KEY, "--add", "https://host.example.lan/")
        self.assertEqual(["https://host.example.lan"], plan["changes"][KEY]["after"])
        self.assertEqual(f"Saved as https://host.example.lan ({NOTE}).", plan["note"])
        status, done = self.run_cli("setup", "setting", KEY, "--add", "https://host.example.lan/", "--confirm", plan["digest"])
        self.assertEqual((0, "SETTING_CHANGED"), (status, done["status"]), done)
        self.assertEqual(["https://host.example.lan"], self.body()[KEY])
        self.assertIsNone(self.plan(KEY, "--add", "https://other.example.lan").get("note"))

    def test_the_setter_refuses_a_path_and_shows_the_corrected_form(self) -> None:
        status, refused = self.run_cli("setup", "setting", KEY, "--add", "https://host.example.lan/dashboard")
        self.assertNotEqual(0, status)
        self.assertIn("Remove /dashboard: type https://host.example.lan", " ".join(str(refused).split()))


class Frame(unittest.TestCase):
    QUESTION = "Where the sign-in listener answers on this machine (127.0.0.1:PORT; your proxy forwards to it) [127.0.0.1:8766]: "

    def test_a_long_question_wraps_inside_the_frame_and_leaves_room_for_the_answer(self) -> None:
        for columns in [*range(40, 121), 80, 100]:
            with self.subTest(columns=columns):
                look = sw.Look(styled=True, width=columns, columns=columns)
                rows, last, trailing = look.prompt_rows(self.QUESTION)
                plain = [re.sub(r"\x1b\[[0-9;]*m", "", row) for row in rows.split("\n")]
                self.assertTrue(all(len(row) <= columns for row in plain[:-1]), plain)
                self.assertLessEqual(len(last) + trailing, look.inner - sw.ANSWER_ROOM if " " in last else look.inner, plain)
                self.assertTrue(last.endswith("[127.0.0.1:8766]:"), plain)       # the default stays on the answer's row

    def test_a_typed_answer_fits_in_the_row_after_the_prompt_at_80_and_100_columns(self) -> None:
        for columns in (80, 100):
            look = sw.Look(styled=True, width=columns, columns=columns)
            _rows, last, trailing = look.prompt_rows(self.QUESTION)
            self.assertGreaterEqual(look.inner - len(last) - trailing, len("https://host.example.lan"))


if __name__ == "__main__":
    unittest.main()
