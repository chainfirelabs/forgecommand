"""Every ``forgecommand ...`` and ``forgecommand-worker ...`` command in any product string must name a real subcommand path and only flags that leaf accepts.

The source files are read with ``ast`` (string constants and f-strings, with each formatted field replaced by a placeholder). A ``forgecommand`` command is
read with ``forgecommand.cli.build_parser()`` and a ``forgecommand-worker`` command with ``forgecommand.worker.main.build_parser()``. Required flags are not
checked here; the environment and gate word tests do that for the words they cover.
"""
from __future__ import annotations

import argparse
import ast
import difflib
import functools
import re
import unittest
from pathlib import Path
from typing import NamedTuple

from forgecommand.cli import build_parser
from forgecommand.worker.main import build_parser as build_worker_parser
from tests._command_walk import walk

SRC = Path(__file__).resolve().parent.parent / "src" / "forgecommand"
WORKER = "forgecommand-worker"
BACKTICKED = re.compile(r"`(forgecommand(?:-worker)? [^`\n]+)`")
FIELD = "PLACEHOLDER"  # what a formatted field becomes when a string is read

# Command text -> why it is right on purpose but cannot parse. Each entry must still appear in the source and must still fail to parse.
ALLOW: dict[str, str] = {
    "forgecommand check runner": "the start of a one-line error the check runner writes to its own error stream; it names the program, it is not a command to run",
    "forgecommand migrate": "the start of an error line from the database upgrade; it names the program, it is not a command to run",
    "forgecommand migrate failed": "the start of an error line from the database upgrade; it names the program, it is not a command to run",
    "forgecommand candidate PLACEHOLDER": "the subject line of a commit the controller makes; it is a label, it is not a command to run",
}


@functools.lru_cache(maxsize=2)
def _parser(program: str = "forgecommand") -> argparse.ArgumentParser:
    return build_worker_parser() if program == WORKER else build_parser()


def _strings(tree: ast.AST) -> list[tuple[int, str]]:
    """Every string constant and f-string in the tree as (line, text); a formatted field becomes PLACEHOLDER."""
    inside_fstring: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for child in ast.walk(node):
                if child is not node:
                    inside_fstring.add(id(child))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if id(node) in inside_fstring:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.append((node.lineno, node.value))
        elif isinstance(node, ast.JoinedStr):
            parts = [v.value if isinstance(v, ast.Constant) else "PLACEHOLDER" for v in node.values]
            found.append((node.lineno, "".join(str(p) for p in parts)))
    return found


def _problems(command: str) -> list[str]:
    """What is wrong with the command: a missing path word or an unknown flag, each with the nearest real one."""
    program, *tokens = command.split()
    out: list[str] = []
    for found in walk(tokens, _parser(program), program, marker=FIELD):  # a field in a path word's place ends the walk: the real word is only known when the page is built
        near = difflib.get_close_matches(found.word, list(found.options), n=1)
        nearest = near[0] if near else "none"
        if found.kind == "flag":
            out.append(f"unknown flag `{found.word}` for `{found.where}`; nearest: {nearest}")
        else:
            out.append(f"missing path word `{found.word}` after `{found.where}`; nearest: {nearest} (real: {', '.join(found.options)})")
    return out


class _Skip(NamedTuple):
    word: str
    reason: str


# The word after "forgecommand" in prose that names the product, not a command.
PROSE_WORDS = (
    _Skip("is", "a sentence about the product"),
    _Skip("cannot", "a sentence about what the product cannot do"),
    _Skip("does", "a sentence about what the product does"),
    _Skip("will", "a sentence about what the product will do"),
    _Skip("has", "a sentence about what the product has"),
    _Skip("and", "two product names joined in a sentence"),
    _Skip("to", "a sentence that begins with the product name"),
    _Skip("at", "a sentence that begins with the product name"),
    _Skip("on", "a sentence that begins with the product name, or with the worker program's name (\"the worker program on the machine\")"),
)
# A command also starts after a pipe, as in the enrollment line that pipes the one-time code in.
PLAIN_COMMAND = re.compile(r"(?:(?<=: )|(?<=run )|(?<=with: )|(?<=\| )|^\s*)(forgecommand(?:-worker)? [^\n]+)")
SENTENCE_END = ".,;:)'\""
# A plain word that continues the sentence ends the command text; no subcommand or flag is spelled this way.
SENTENCE_WORDS = ("and", "or", "then", "which", "so", "because", "if", "when")


def _plain_text(text: str) -> str:
    """The text with each backticked span removed, so a command is not read twice."""
    return BACKTICKED.sub(" ", text)


def _plain_command(raw: str) -> str:
    """The command words from a plain string: each token loses trailing sentence marks, and the command ends at the first token that had one."""
    tokens: list[str] = []
    for token in raw.split():
        bare = token.lstrip("'\"(")
        if bare in SENTENCE_WORDS or token.startswith("("):
            break
        clean = bare.rstrip(SENTENCE_END)
        if clean:
            tokens.append(clean)
        if clean != bare:
            break
    return " ".join(tokens)


def _joined_lists(tree: ast.AST) -> list[tuple[int, str]]:
    """Every list or tuple whose first element is a program name (forgecommand or forgecommand-worker), joined with spaces; a field that is not a string becomes PLACEHOLDER.

    A list that holds only the program name is not a command line, so it is left out.
    """
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
            first = node.elts[0]
            if isinstance(first, ast.Constant) and first.value in ("forgecommand", WORKER) and len(node.elts) > 1:
                found.append((node.lineno, " ".join(e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else "PLACEHOLDER" for e in node.elts)))
    return found


def _plain_commands(strings: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Every command written without backticks in the strings as (line, command), prose names of the product left out."""
    found: list[tuple[int, str]] = []
    skipped = {item.word for item in PROSE_WORDS}
    for line, text in strings:
        for match in PLAIN_COMMAND.finditer(_plain_text(text)):
            command = _plain_command(match.group(1))
            words = command.split()
            if len(words) < 2 or words[1] in skipped:
                continue
            found.append((line, command))
    return found


def _scan(program: str | None = None) -> tuple[int, list[tuple[str, int, str, list[str]]]]:
    """The number of commands scanned, and every broken one as (file, line, command, problems); backticked and plain commands both count.

    With a program name, only that program's commands are counted and returned.
    """
    scanned = 0
    broken: list[tuple[str, int, str, list[str]]] = []
    for path in sorted(SRC.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        seen: set[tuple[int, str]] = set()
        strings = _strings(tree)
        commands = [(line, m.group(1).strip()) for line, text in strings for m in BACKTICKED.finditer(text)]
        commands += _plain_commands(strings) + _joined_lists(tree)
        for line, command in commands:
            if (line, command) in seen or (program is not None and command.split()[0] != program):
                continue
            seen.add((line, command))
            scanned += 1
            problems = _problems(command)
            if problems:
                broken.append((path.name, line, command, problems))
    return scanned, broken


class CommandPathGuardTests(unittest.TestCase):
    maxDiff = None

    def test_every_backticked_command_in_the_source_parses(self) -> None:
        scanned, broken = _scan()
        self.assertGreater(scanned, 20)
        loud = [f"{name}:{line} `{command}`: {'; '.join(problems)}" for name, line, command, problems in broken if command not in ALLOW]
        self.assertEqual(loud, [], "a command shown to people names a path word or a flag the parser does not have")

    def test_every_allow_entry_is_still_broken_and_still_present(self) -> None:
        _, broken = _scan()
        still_broken = {command for _name, _line, command, _problems in broken}
        for command, reason in ALLOW.items():
            self.assertTrue(reason.strip(), f"`{command}` has no reason")
            self.assertIn(command, still_broken, f"`{command}` is allowed but now parses or no longer appears in the source; remove it from ALLOW")

    def test_the_guard_bites_on_a_made_up_path_and_flag(self) -> None:
        tree = ast.parse("WORDS = f'run `forgecommand machine frobnicate --machine-id {x}` or `forgecommand machine readiness --no-such-flag X`'")
        commands = [m.group(1) for _line, text in _strings(tree) for m in BACKTICKED.finditer(text)]
        self.assertEqual(len(commands), 2)
        path_problems = _problems(commands[0])
        flag_problems = _problems(commands[1])
        self.assertTrue(any("missing path word `frobnicate`" in p for p in path_problems), path_problems)
        self.assertTrue(any("unknown flag `--no-such-flag`" in p for p in flag_problems), flag_problems)
        self.assertEqual(_problems("forgecommand machine readiness --machine-id MACHINE_ID"), [])

    def test_the_guard_bites_on_a_plain_command_and_skips_prose(self) -> None:
        source = (
            "A = 'To look, run forgecommand machine frobnicate --machine-id X.'\n"
            "B = 'forgecommand machine readiness --no-such-flag X and then wait'\n"
            "C = 'forgecommand is the name of the product'\n"
            "D = ['forgecommand', 'machine', 'frobnicate', str(1)]\n"
            "E = 'Next step: forgecommand machine readiness --machine-id X.'\n"
        )
        tree = ast.parse(source)
        found = _plain_commands(_strings(tree)) + _joined_lists(tree)
        commands = [command for _line, command in found]
        self.assertEqual(len(commands), 4, commands)
        problems = [_problems(command) for command in commands]
        self.assertTrue(any("missing path word `frobnicate`" in p for item in problems for p in item), problems)
        self.assertTrue(any("unknown flag `--no-such-flag`" in p for item in problems for p in item), problems)
        self.assertEqual(sum(1 for item in problems if not item), 1, problems)
        self.assertFalse(any("forgecommand is" in command for command in commands))

    def test_the_guard_reads_worker_commands_and_bites_on_a_made_up_word_and_flag(self) -> None:
        source = (
            "A = 'run `forgecommand-worker frobnicate` there'\n"
            "B = 'run `forgecommand-worker enroll --no-such-flag X --controller HOST`'\n"
            "C = \"printf '%s' '{code}' | forgecommand-worker enroll --controller {address} --code -\"\n"
            "D = 'Note: forgecommand-worker on the machine.'\n"
            "E = ['forgecommand-worker']\n"
            "F = 'image registry.example.test/forgecommand-worker@sha256:<64 hex digits> and /etc/forgecommand-worker/services.json'\n"
            "G = 'run `forgecommand-worker self-test` there'\n"
        )
        tree = ast.parse(source)
        strings = _strings(tree)
        commands = [m.group(1) for _line, text in strings for m in BACKTICKED.finditer(text)]
        commands += [command for _line, command in _plain_commands(strings) + _joined_lists(tree)]
        self.assertEqual(len(commands), 4, commands)
        self.assertTrue(all(command.startswith(WORKER) for command in commands), commands)
        found = {command: _problems(command) for command in commands}
        self.assertTrue(any("missing path word `frobnicate`" in p for p in found["forgecommand-worker frobnicate"]), found)
        self.assertTrue(any("unknown flag `--no-such-flag`" in p for p in found["forgecommand-worker enroll --no-such-flag X --controller HOST"]), found)
        self.assertEqual(found["forgecommand-worker enroll --controller {address} --code -"], [])
        self.assertEqual(found["forgecommand-worker self-test"], [])

    def test_the_source_has_worker_commands_and_all_of_them_parse(self) -> None:
        scanned, broken = _scan(WORKER)
        self.assertGreater(scanned, 8)
        loud = [f"{name}:{line} `{command}`: {'; '.join(problems)}" for name, line, command, problems in broken if command not in ALLOW]
        self.assertEqual(loud, [])


if __name__ == "__main__":
    unittest.main()
