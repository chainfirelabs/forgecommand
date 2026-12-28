"""RC-RUN-COMMAND item 2: no argument of `run` or `serve` keeps the generated placeholder help ("the <words from its name>").

Scoped to these two commands; other commands still carry placeholders and are widened in a later slice."""
from __future__ import annotations

import unittest

import forgecommand.cli as cli


class RunServeHelpTests(unittest.TestCase):
    def test_no_placeholder_help_on_run_or_serve(self) -> None:
        cli.build_parser()
        arguments = [(prog, action) for prog, action in cli.recorded_arguments() if prog.split(" ", 1)[-1] in {"run", "serve"} and prog.count(" ") == 1]
        self.assertTrue(arguments, "found no argument of run or serve")
        self.assertEqual({"run", "serve"}, {prog.split(" ", 1)[1] for prog, _ in arguments})
        bad = [f"{prog} {action.dest}: {action.help!r}" for prog, action in arguments if not action.help or action.help == f"the {cli._words_from_name(action.dest)}"]  # noqa: SLF001
        self.assertEqual([], bad)


if __name__ == "__main__":
    unittest.main()
