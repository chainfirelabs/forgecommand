"""USE-04: the top-level help lists the commands in plain groups, sorted, one line each, without the internal plumbing."""
from __future__ import annotations

import argparse
import io
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout

from forgecommand import cli

EXPECTED_HEADINGS = ["Start and status", "Work and review", "Models and Fleet", "Machines", "Administration"]


def run_main(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            status = cli.main(list(argv))
        except SystemExit as exit_:
            status = int(exit_.code or 0)
    return status, out.getvalue(), err.getvalue()


def all_commands() -> set[str]:
    names: set[str] = set()
    for action in cli.build_parser()._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            names |= set(action.choices)
    return names


def listed_groups(text: str) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in text.splitlines():
        if line in EXPECTED_HEADINGS:
            current = groups.setdefault(line, [])
        elif current is not None and re.match(r"^  \S", line):
            current.append(line.split()[0])
        elif not line.strip():
            current = None
    return groups


class TopLevelHelpTests(unittest.TestCase):
    def setUp(self) -> None:
        status, out, _err = run_main("--help")
        self.assertEqual(0, status)
        self.text = out
        self.groups = listed_groups(out)

    def test_the_groups_are_present_in_order(self) -> None:
        self.assertEqual(EXPECTED_HEADINGS, list(self.groups))
        positions = [self.text.index(heading) for heading in EXPECTED_HEADINGS]
        self.assertEqual(sorted(positions), positions)

    def test_each_group_is_sorted(self) -> None:
        for heading, names in self.groups.items():
            with self.subTest(group=heading):
                self.assertEqual(sorted(names), names)

    def test_every_listed_command_has_a_one_line_description(self) -> None:
        for _heading, commands in cli._COMMAND_GROUPS:  # noqa: SLF001
            for name, text in commands:
                with self.subTest(command=name):
                    self.assertTrue(text.strip())
                    self.assertIn(f"  {name} ", self.text)
                    self.assertLessEqual(len(f"  {name:<22}{text}"), 80)

    def test_every_visible_command_is_in_exactly_one_group(self) -> None:
        listed = [name for names in self.groups.values() for name in names]
        self.assertEqual(len(listed), len(set(listed)), "a command is in two groups")
        missing = sorted(all_commands() - cli._HIDDEN_COMMANDS - set(cli._MORE_COMMANDS) - set(listed))  # noqa: SLF001
        self.assertEqual([], missing, "add each of these to cli._COMMAND_GROUPS, or hide it in cli._HIDDEN_COMMANDS on purpose")
        self.assertEqual([], sorted(set(listed) - all_commands()), "a grouped name is not a command")

    def test_benchmark_and_health_are_on_the_more_commands_line(self) -> None:
        listed = {name for names in self.groups.values() for name in names}
        self.assertEqual(set(), listed & {"benchmark", "health"})
        self.assertIn("More commands: benchmark, health.", self.text.splitlines())
        for name in ("qualification", "endpoint", "work-projects", "override", "completion"):
            self.assertIn(name, listed)
        for name in ("benchmark", "health"):
            self.assertIn(name, all_commands())

    def test_hidden_commands_are_not_listed_but_still_have_help(self) -> None:
        listed = {name for names in self.groups.values() for name in names}
        for name in sorted(cli._HIDDEN_COMMANDS):  # noqa: SLF001
            with self.subTest(command=name):
                self.assertNotIn(name, listed)
                self.assertIn(name, all_commands())
                status, out, err = run_main(name, "--help")
                self.assertEqual(0, status, err[:300])
                self.assertIn("usage: forgecommand", out)

    def test_a_hidden_name_is_not_in_a_group(self) -> None:
        grouped = {name for _heading, commands in cli._COMMAND_GROUPS for name, _text in commands}  # noqa: SLF001
        self.assertEqual(set(), grouped & cli._HIDDEN_COMMANDS)  # noqa: SLF001


if __name__ == "__main__":
    unittest.main()
