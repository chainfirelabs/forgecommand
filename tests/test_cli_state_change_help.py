"""ECO-D-538 item 2: a command that changes state says in its own --help what it changes, what it leaves alone and how to undo it."""
from __future__ import annotations

import io
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout

from forgecommand import cli

# command words -> the words that must appear as the undo statement
UNDO = {
    ("pause",): "forgecommand resume",
    ("resume",): "forgecommand pause",
    ("emergency-stop",): "forgecommand clear-emergency-stop",
    ("clear-emergency-stop",): "forgecommand emergency-stop",
    ("recover",): "Nothing undoes it",
    ("gc", "apply"): "cannot be undone",
    ("upgrade", "apply"): "forgecommand restore apply",
    ("restore", "apply"): "delete the new folder",
    ("workers", "drain"): "forgecommand workers resume",
    ("workers", "resume"): "forgecommand workers drain",
}


def help_text(*argv: str) -> str:
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        try:
            cli.main([*argv, "--help"])
        except SystemExit:
            pass
    return " ".join(out.getvalue().split())


def description_of(words: tuple[str, ...]) -> str:
    parser = cli.build_parser()
    for word in words:
        holder = next(action for action in parser._actions if hasattr(action, "choices") and isinstance(action.choices, dict) and word in action.choices)  # noqa: SLF001
        parser = holder.choices[word]
    return " ".join((parser.description or "").split())


class StateChangeHelpTests(unittest.TestCase):
    def test_each_state_changing_command_says_how_to_undo_it(self) -> None:
        for words, undo in UNDO.items():
            with self.subTest(command=" ".join(words)):
                self.assertIn(undo, help_text(*words))

    def test_each_description_is_two_or_three_sentences(self) -> None:
        for words in UNDO:
            with self.subTest(command=" ".join(words)):
                description = description_of(words)
                sentences = [part for part in re.split(r"(?<=[.!?])\s+", description) if part]
                self.assertIn(len(sentences), (2, 3), description)
                self.assertIn(description, help_text(*words))


if __name__ == "__main__":
    unittest.main()
