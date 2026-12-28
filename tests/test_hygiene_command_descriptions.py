"""USE-10 and USE-05: every command's own --help says what the command does, and a command made of actions lists them one per line."""
from __future__ import annotations

import argparse
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from forgecommand import cli

# Old spellings kept for scripts: they have a description that points at the new form but no line of their own in a parent's list.
OLD_SPELLINGS_WITHOUT_LISTING = {"repos", "tasks", "workers-drain", "workers-resume", "machines", "migrate-with-backup", "change"}


def walk(parser: argparse.ArgumentParser, path: str):
    """Yield (command path, parser, action that holds its sub-commands or None, names with a listed help line) for every parser."""
    holders = [action for action in parser._actions if isinstance(action, argparse._SubParsersAction)]  # noqa: SLF001
    yield path, parser, holders
    for holder in holders:
        seen: set[int] = set()
        for name, child in holder.choices.items():
            if id(child) in seen:
                continue            # an alias names the same parser
            seen.add(id(child))
            yield from walk(child, f"{path} {name}")


def help_text(*argv: str) -> str:
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        try:
            cli.main(list(argv))
        except SystemExit:
            pass
    return out.getvalue()


class CommandDescriptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parsers = list(walk(cli.build_parser(), "forgecommand"))

    def test_every_command_and_sub_command_group_has_a_description(self) -> None:
        missing = [path for path, parser, _holders in self.parsers if path != "forgecommand" and not (parser.description or "").strip()]
        self.assertEqual([], missing, "these commands print no sentence after the usage line: " + ", ".join(missing))

    def test_a_description_starts_like_a_sentence(self) -> None:
        bad = [path for path, parser, _holders in self.parsers
               if path != "forgecommand" and (parser.description or "").strip()[:1].islower()]
        self.assertEqual([], bad, "these descriptions start with a lower-case letter: " + ", ".join(bad))

    def test_every_listed_action_has_a_help_line(self) -> None:
        missing = []
        for path, _parser, holders in self.parsers:
            for holder in holders:
                listed = {choice.dest for choice in holder._choices_actions}  # noqa: SLF001
                missing += [f"{path} {name}" for name in holder.choices if name not in listed and name not in OLD_SPELLINGS_WITHOUT_LISTING]
        self.assertEqual([], missing, "these sub-commands have no one-line help in their parent's list: " + ", ".join(missing))

    def test_help_prints_the_description_after_the_usage_line(self) -> None:
        for argv in (("pause",), ("gc", "apply"), ("account", "create"), ("backup",), ("migrate-with-backup",)):
            with self.subTest(command=" ".join(argv)):
                text = help_text(*argv, "--help")
                parser = next(parser for path, parser, _holders in self.parsers if path == " ".join(("forgecommand", *argv)))
                flat = " ".join(text.split())
                first_words = " ".join(parser.description.split()[:6])
                self.assertIn(first_words, flat)
                self.assertLess(flat.index("usage:"), flat.index(first_words))
                self.assertLess(flat.index(first_words), flat.index("options:"))

    def test_backup_lists_its_actions_as_sub_commands(self) -> None:
        text = help_text("backup", "--help")
        for action in ("create", "verify", "schedule"):
            self.assertRegex(text, rf"(?m)^\s+{action}\s+\S")
        self.assertNotIn("backup_args", text)
        schedule = help_text("backup", "schedule", "--help")
        for action in ("plan", "apply", "list", "remove"):
            self.assertRegex(schedule, rf"(?m)^\s+{action}\s+\S")
        for flag in ("--every", "--at", "--confirm"):
            self.assertIn(flag, schedule)
        self.assertNotIn("--include-config", schedule)

    def test_the_old_backup_spellings_still_parse(self) -> None:
        parser = cli.build_parser()
        legacy = parser.parse_args(["backup", "copy.db"])
        self.assertEqual(["copy.db"], cli._backup_words(legacy))  # noqa: SLF001
        before = parser.parse_args(["backup", "--dest", "folder", "create"])
        self.assertEqual((["create"], "folder"), (cli._backup_words(before), before.dest))  # noqa: SLF001
        after = parser.parse_args(["backup", "create", "--dest", "folder", "--include-config"])
        self.assertEqual((["create"], "folder", True), (cli._backup_words(after), after.dest, after.include_config))  # noqa: SLF001
        bare = parser.parse_args(["backup", "--keep", "3"])
        self.assertEqual(([], 3), (cli._backup_words(bare), bare.keep))  # noqa: SLF001
        schedule = parser.parse_args(["backup", "schedule", "plan", "--every", "weekly", "--at", "04:30"])
        self.assertEqual((["schedule", "plan"], "weekly", "04:30"), (cli._backup_words(schedule), schedule.every, schedule.at))  # noqa: SLF001
        verify = parser.parse_args(["backup", "verify", "some/path"])
        self.assertEqual(["verify", "some/path"], cli._backup_words(verify))  # noqa: SLF001


if __name__ == "__main__":
    unittest.main()
