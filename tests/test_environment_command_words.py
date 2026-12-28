"""Every command a person is told to run in the environment words must exist in the real command line parser and name its required flags.

The commands are found in the words by pattern, never listed by hand, and read with ``forgecommand.cli.build_parser()``.
"""
from __future__ import annotations

import argparse
import re
import unittest

from forgecommand import contract_ledger, environment_app, environment_requests
from forgecommand.cli import build_parser

BACKTICKED = re.compile(r"`(forgecommand [^`\n]+)`")
PLAIN = re.compile(r"(?<!`)\b(forgecommand(?: [a-z][a-z-]*)+(?: [A-Z][A-Z_]*)?)")
PLACEHOLDER = re.compile(r"^[A-Z][A-Z_]*$")

# Commands whose required flags (or positional) are given by the sentence in prose, not in the command. Each one is a known, reviewed case.
PROSE_ONLY = {
    "forgecommand policy set check": {"ID"},
    "forgecommand environment execute SAGA_ID": {"--actor", "--reason"},
    "forgecommand qualification run --activate": {"--endpoint", "--actor", "--reason"},   # the flags are named in the words after the command
}


def _sources() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for code, words in environment_app.BLOCKED_WORDS.items():
        found.append((f"BLOCKED_WORDS[{code}]", str(words)))
    for module in (environment_requests, contract_ledger):
        for name, value in vars(module).items():
            if name.isupper() and isinstance(value, str) and "forgecommand" in value and not name.startswith("_"):
                found.append((f"{module.__name__}.{name}", value))
    for command in (False, True):
        for execution_id in (None, "SAGA_ID"):
            recorded = contract_ledger.EnvironmentPlanRecorded(saga_id="SAGA_ID", execution_id=execution_id, matches=True)
            found.append((f"already_recorded_words(command={command}, execution_id={execution_id})", environment_requests.already_recorded_words(recorded, command=command)))
    return found


def _commands() -> dict[str, set[str]]:
    """The command text found -> where it was found."""
    out: dict[str, set[str]] = {}
    for where, text in _sources():
        for pattern in (BACKTICKED, PLAIN):
            for match in pattern.finditer(text):
                command = match.group(1).strip()
                out.setdefault(command, set()).add(where)
    return out


def _walk(parser: argparse.ArgumentParser, tokens: list[str]) -> tuple[argparse.ArgumentParser, list[str], list[str]]:
    """Follow the subcommand words; return the leaf parser, the path words and the tokens after them."""
    path: list[str] = []
    rest = list(tokens)
    while True:
        sub = next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)  # noqa: SLF001
        if sub is None or not rest or rest[0] not in sub.choices:
            return parser, path, rest
        path.append(rest[0])
        parser = sub.choices[rest.pop(0)]


def _missing(command: str) -> tuple[list[str], set[str]]:
    """The path words that do not exist, and the required things the command does not name."""
    tokens = command.split()
    assert tokens[0] == "forgecommand"
    leaf, path, rest = _walk(build_parser(), tokens[1:])
    sub = next((a for a in leaf._actions if isinstance(a, argparse._SubParsersAction)), None)  # noqa: SLF001
    if sub is not None:
        return ["<a further subcommand>"], set()
    flags: set[str] = set()
    positionals = 0
    by_flag = {opt: a for a in leaf._actions for opt in a.option_strings}  # noqa: SLF001
    index = 0
    while index < len(rest):
        token = rest[index]
        if token == "--" or token.startswith("["):
            break
        if token.startswith("--"):
            flags.add(token)
            action = by_flag.get(token)
            if action is not None and action.nargs != 0 and index + 1 < len(rest) and not rest[index + 1].startswith("--"):
                index += 1
        else:
            positionals += 1
        index += 1
    unknown = [flag for flag in flags if flag not in by_flag]
    missing = {a.option_strings[0] for a in leaf._actions if a.option_strings and a.required and not set(a.option_strings) & flags}  # noqa: SLF001
    needed = [a for a in leaf._actions if not a.option_strings and a.nargs is None and a.dest != "help"]  # noqa: SLF001
    for action in needed[positionals:]:
        missing.add(action.metavar or action.dest)
    return unknown, missing


class EnvironmentCommandWordsTests(unittest.TestCase):
    def test_the_words_hold_commands(self) -> None:
        self.assertGreaterEqual(len(_commands()), 4)

    def test_every_command_resolves_to_a_real_subcommand(self) -> None:
        for command, where in _commands().items():
            tokens = command.split()[1:]
            leaf, path, _ = _walk(build_parser(), tokens)
            self.assertTrue(path, f"`{command}` names no subcommand ({sorted(where)})")
            unknown, _missing_flags = _missing(command)
            self.assertEqual(unknown, [], f"`{command}` names a flag or subcommand the parser does not have ({sorted(where)})")

    def test_every_required_flag_is_named_or_listed_as_prose_only(self) -> None:
        gaps = {command: missing for command in _commands() if (missing := _missing(command)[1])}
        self.assertEqual(gaps, PROSE_ONLY, "a command in the words does not name what the parser requires (or PROSE_ONLY lists one that is now complete)")

    def test_the_requalify_command_names_endpoint_actor_and_reason(self) -> None:
        words = environment_app.BLOCKED_WORDS["NO_FRESH_EXACT_QUALIFICATION"]
        self.assertIn("`forgecommand qualification run --activate`, adding the model server's endpoint id (--endpoint), your name (--actor) and the reason (--reason)", words)
        self.assertEqual(_missing("forgecommand qualification run --activate"), ([], {"--endpoint", "--actor", "--reason"}))

    def test_the_machine_unreachable_command_names_the_machine(self) -> None:
        words = environment_app.BLOCKED_WORDS["MACHINE_UNREACHABLE"]
        self.assertIn("`forgecommand machine readiness --machine-id MACHINE_ID`", words)


if __name__ == "__main__":
    unittest.main()
