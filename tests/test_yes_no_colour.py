"""FC-49r4d2 (R4-10b): the letter to type in a ``[y/N]`` confirm is bold orange on a colour terminal; the capital default is never marked; plain output is unchanged."""
from __future__ import annotations

import io
import unittest
from unittest import mock

from forgecommand import qualification_run as qr
from forgecommand import setup_wizard as sw

ORANGE = "\x1b[1;38;5;208m"
RESET = "\x1b[0m"
COLOUR_ENV = {"TERM": "xterm-256color"}


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class MarkYesNoTests(unittest.TestCase):
    def look(self, env: dict[str, str] | None = None, tty: bool = True) -> sw.Look:
        return sw.resolve_look(False, env if env is not None else COLOUR_ENV, _Tty() if tty else io.StringIO())

    def test_default_no_marks_y_only(self) -> None:
        self.assertEqual(self.look().mark_yes_no("Go on? [y/N]"), f"Go on? [{ORANGE}y{RESET}/N]")

    def test_default_yes_marks_n_only(self) -> None:
        self.assertEqual(self.look().mark_yes_no("Go on? [Y/n]"), f"Go on? [Y/{ORANGE}n{RESET}]")

    def test_sixteen_colours_use_bold_yellow(self) -> None:
        self.assertEqual(self.look({"TERM": "xterm"}).mark_yes_no("Ok? [y/N]"), "Ok? [\x1b[1;33my\x1b[0m/N]")

    def test_plain_rules_leave_it_unchanged(self) -> None:
        for env, tty in (({"TERM": "xterm-256color", "NO_COLOR": "1"}, True), ({"TERM": "dumb"}, True), ({}, True), (COLOUR_ENV, False)):
            with self.subTest(env=env, tty=tty):
                self.assertEqual(self.look(env, tty).mark_yes_no("Go on? [y/N]"), "Go on? [y/N]")

    def test_other_questions_unchanged(self) -> None:
        look = self.look()
        for question in ("Name of the machine?", "Pick [a/b]", "Continue (yes/no)?", "[y/N] first, then more words"):
            self.assertEqual(look.mark_yes_no(question), question)


class DefaultAskTests(unittest.TestCase):
    def ask(self, stderr: io.StringIO, env: dict[str, str]) -> str:
        stdin = io.StringIO("y\n")
        with mock.patch("sys.stdin", stdin), mock.patch("sys.stderr", stderr), mock.patch.dict("os.environ", env, clear=True):
            self.assertEqual(qr._default_ask("Delete it? [y/N]"), "y\n")
        return stderr.getvalue()

    def test_non_terminal_writes_question_exactly(self) -> None:
        self.assertEqual(self.ask(io.StringIO(), COLOUR_ENV), "Delete it? [y/N] ")

    def test_stderr_terminal_marks_the_letter(self) -> None:
        self.assertEqual(self.ask(_Tty(), COLOUR_ENV), f"Delete it? [{ORANGE}y{RESET}/N] ")

    def test_stderr_terminal_without_colour_is_unchanged(self) -> None:
        self.assertEqual(self.ask(_Tty(), {"TERM": "xterm-256color", "NO_COLOR": "1"}), "Delete it? [y/N] ")
        self.assertEqual(self.ask(_Tty(), {"TERM": "dumb"}), "Delete it? [y/N] ")


if __name__ == "__main__":
    unittest.main()
