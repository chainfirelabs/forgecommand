"""FUN-02: every argument has help written for it, not the filler sentence made from its name."""
from __future__ import annotations

import unittest

from forgecommand import cli


def _flag(action) -> str:
    return "/".join(action.option_strings) or action.dest


class ArgumentHelpTests(unittest.TestCase):
    def setUp(self) -> None:
        cli.build_parser()
        self.arguments = cli.recorded_arguments()

    def test_there_are_arguments_to_check(self) -> None:
        self.assertGreater(len(self.arguments), 100)

    def test_every_argument_has_help(self) -> None:
        missing = sorted(f"{command} :: {_flag(action)}" for command, action in self.arguments if not (action.help or "").strip())
        self.assertEqual([], missing, "arguments without help:\n" + "\n".join(missing))

    def test_no_argument_keeps_the_filler_help(self) -> None:
        filler = sorted(f"{command} :: {_flag(action)}" for command, action in self.arguments
                        if action.help == "the " + cli._words_from_name(action.dest))  # noqa: SLF001
        self.assertEqual([], filler, "arguments with only the filler help:\n" + "\n".join(filler))


if __name__ == "__main__":
    unittest.main()
