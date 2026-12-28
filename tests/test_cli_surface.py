"""G1 (FR-45): every command the CLI exposes is described, and every command the documentation shows actually parses."""
from __future__ import annotations

import argparse
import contextlib
import io
import re
import shlex
import unittest
from pathlib import Path

from forgecommand.cli import INTERNAL_COMMANDS, OLD_FORMS, build_parser
from forgecommand.skill_cli import split_program

DOCS = Path(__file__).resolve().parents[1] / "docs"

# Documented commands that do not parse today.  Each is a documentation defect to be fixed in the docs; when one is fixed this test
# fails until its entry is deleted, so the list can only shrink.  It is empty: every documented command parses.
KNOWN_DOC_DEFECTS: set[str] = set()
_PLACEHOLDER = re.compile(r"[<>|\\\[;]|&&|\.\.\.|\$\(")


def undescribed_subcommands(parser: argparse.ArgumentParser, path: tuple[str, ...] = ("forgecommand",)) -> list[str]:
    """Subcommands registered without ``help=`` (argparse lists only those that have it)."""
    missing: list[str] = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            described = {pseudo.dest for pseudo in action._choices_actions}
            described_parsers = {id(child) for name, child in action.choices.items() if name in described}   # an alias (`machines` for `machine`) is the described parser under a second name
            for name, child in action.choices.items():
                if name not in described and id(child) not in described_parsers:
                    missing.append(" ".join((*path, name)))
                missing.extend(undescribed_subcommands(child, (*path, name)))
    return missing


def documented_commands() -> list[tuple[str, int, str]]:
    found = []
    for markdown in sorted(DOCS.rglob("*.md")):
        relative = markdown.relative_to(DOCS)
        if relative.parts[0] in {"state", "implementation", "product", "reference"}:  # history and target specifications, not operator documentation
            continue
        inside = False
        for number, line in enumerate(markdown.read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith("```"):
                inside = not inside
                continue
            command = line.strip().removeprefix("$ ")
            if inside and command.startswith("forgecommand ") and not _PLACEHOLDER.search(command):
                found.append((str(relative), number, command))
    return found


def parses(command: str) -> bool:
    try:
        words = shlex.split(command)[1:]
    except ValueError:
        return True  # not a shell-parsable line; nothing to check
    if "--" in words:       # exactly what `cli.main` does first: `mcp add|edit ... -- program arguments` is split off before parsing (any other command is left whole)
        words, _program = split_program(words)
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
        try:
            build_parser().parse_args(words)
        except SystemExit as exit_:
            return exit_.code in (0, None)
    return True


class CliSurfaceTests(unittest.TestCase):
    def test_every_subcommand_has_a_help_line(self) -> None:
        # The old forms (FC-37.8 D6) are hidden from help on purpose: their own --help names the form that replaces them.
        hidden = {"forgecommand " + " ".join(old) for old in OLD_FORMS}
        # Internal commands (INTERNAL_COMMANDS: the Helm chart's legacy init step) are parseable, have no help= and are kept out of --help on purpose;
        # the exemption is exactly that named set, and test_internal_commands_are_not_listed proves they stay unlisted.
        hidden |= {"forgecommand " + name for name in INTERNAL_COMMANDS}
        missing = [name for name in undescribed_subcommands(build_parser()) if name not in hidden]
        self.assertEqual([], missing, "add help= to each of these so `forgecommand <group> --help` explains it")

    def test_internal_commands_are_not_listed(self) -> None:
        self.assertEqual({"migrate-with-backup"}, set(INTERNAL_COMMANDS), "a new internal command needs a deliberate decision here")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            build_parser().print_help()
        for name in INTERNAL_COMMANDS:
            self.assertNotIn(name, out.getvalue())
            build_parser().parse_args([name])   # still parseable

    def test_the_guard_finds_a_subcommand_without_help(self) -> None:
        parser = argparse.ArgumentParser(prog="x")
        sub = parser.add_subparsers()
        sub.add_parser("described", help="has help")
        sub.add_parser("bare")
        self.assertEqual(["forgecommand bare"], undescribed_subcommands(parser))

    def test_documented_commands_parse(self) -> None:
        if not DOCS.is_dir():
            self.skipTest("the documentation is not installed")
        commands = documented_commands()
        self.assertGreater(len(commands), 50, "the scan should find the documented commands")
        broken = sorted(f"{path}:{number}: {command}" for path, number, command in commands if command not in KNOWN_DOC_DEFECTS and not parses(command))
        self.assertEqual([], broken, "a documented command does not match the CLI; fix the documentation (or the CLI)")

    def test_the_known_documentation_defects_are_still_defects(self) -> None:
        if not DOCS.is_dir():
            self.skipTest("the documentation is not installed")
        shown = {command for _path, _number, command in documented_commands()}
        for command in sorted(KNOWN_DOC_DEFECTS):
            with self.subTest(command=command):
                self.assertFalse(parses(command), "this command parses now: delete it from KNOWN_DOC_DEFECTS")
                if command not in shown:
                    self.fail("the documentation no longer shows this command: delete it from KNOWN_DOC_DEFECTS")

    def test_the_parser_rejects_a_missing_required_argument(self) -> None:
        self.assertFalse(parses("forgecommand adapter conformance --type assistant"))
        self.assertTrue(parses("forgecommand status"))

    def test_a_program_after_a_double_dash_is_split_off_for_mcp_add_and_edit_only(self) -> None:
        self.assertTrue(parses('forgecommand mcp add --id example-tools --name "Example tools" --kind managed-stdio --plan -- example-program --stdio'))
        self.assertTrue(parses("forgecommand mcp edit example-tools --plan -- example-program --json"))
        self.assertFalse(parses("forgecommand mcp add --id example-tools --name X --kind managed-stdio --plan --stdio"))      # (no split without the double dash)
        self.assertFalse(parses("forgecommand status -- --bogus"))                                                          # (no other command gets the split)


if __name__ == "__main__":
    unittest.main()
