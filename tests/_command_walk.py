"""One walk of a ``forgecommand ...`` command through a real argument parser, shared by the guide check and the product-string check.

Each checker reads its own text (guide code spans, source strings) and words its own messages.  This module owns the rules that decide whether a
word is a subcommand, a flag, a flag value, a placeholder or the end of the command.  It never runs the parser, it only reads its tables.

Rules, one each:

* A placeholder is ``<...>``, or an upper-case word (letters, digits, ``_``, ``.``, ``-``) that starts with a letter.  A placeholder stands for any value.
* The command ends at ``--`` (what follows belongs to another program), at ``...`` or ``…`` (the rest is left out), and at a word holding ``|`` or ``>``
  (a pipe or a redirect), and at a word with a bracket inside it (a character class, not a word).  An optional-group bracket at the start or
  end of a word is dropped and the walk goes on.
* Trailing ``. , ; : )`` are sentence marks and are dropped from every word.
* ``--json`` is skipped when the program is ``forgecommand``: ``cli._json_requested`` removes it before the parser runs.  The worker parser is read as it is.
* A flag takes the next word as its value when the parser says it takes one, there is no ``=``, and the next word does not start with ``--``.
* A word where a subcommand belongs must name one, unless it is a placeholder.  A leaf parser has no subcommands, so its words are values and are not read.
"""
from __future__ import annotations

import argparse
import re
from typing import Any, NamedTuple

PLACEHOLDER = re.compile(r"<[^>]*>|[A-Z][A-Z0-9_.-]*")
SENTENCE_MARKS = ".,;:)"
END_WORDS = ("--", "...", "…")
JSON_FLAG = "--json"
PROGRAM = "forgecommand"


class Problem(NamedTuple):
    """``kind`` is ``flag`` or ``word``; ``where`` is the program and path so far; ``options`` is what the parser has there (flags sorted, subcommands in parser order)."""
    kind: str
    word: str
    where: str
    options: tuple[str, ...]


def subcommands(parser: Any) -> dict[str, Any] | None:
    """The subcommand names of the parser and their parsers, or None when it is a leaf."""
    for action in parser._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return dict(action.choices)
    return None


def _flag_action(parser: Any, flag: str) -> Any:
    return next((a for a in parser._actions if flag in a.option_strings), None)  # noqa: SLF001


def _flags(parser: Any) -> tuple[str, ...]:
    return tuple(sorted({opt for a in parser._actions for opt in a.option_strings}))  # noqa: SLF001


def is_placeholder(word: str) -> bool:
    return bool(PLACEHOLDER.fullmatch(word)) or word.startswith("<")


def walk(tokens: list[str], parser: Any, program: str, *, marker: str | None = None) -> list[Problem]:
    """What does not match the parser's tables, in order; ``tokens`` are the words after the program name.

    An unknown flag is recorded and the walk goes on.  A word that is not a subcommand ends it.  ``marker`` is a word the reading puts where a
    formatted field stood; a word that holds it in a subcommand place also ends the walk, because the real word is only known later.
    """
    problems: list[Problem] = []
    path: list[str] = []
    index = 0
    while index < len(tokens):
        raw = tokens[index]
        index += 1
        if raw in END_WORDS or (not is_placeholder(raw) and ("|" in raw or ">" in raw)):
            break
        token = raw.strip("[]").rstrip(SENTENCE_MARKS)
        if "[" in token or "]" in token:
            break
        if marker is not None and marker in token and not token.startswith("-"):
            choices = subcommands(parser)
            if choices is not None and token not in choices:
                break
        if not token or is_placeholder(token):
            continue
        where = " ".join([program, *path])
        if token.startswith("-") and token != "-":
            flag = token.split("=", 1)[0]
            if flag == JSON_FLAG and program == PROGRAM:
                continue
            action = _flag_action(parser, flag)
            if action is None:
                problems.append(Problem("flag", flag, where, _flags(parser)))
            elif action.nargs != 0 and "=" not in token and index < len(tokens) and not tokens[index].startswith("--"):
                index += 1
            continue
        choices = subcommands(parser)
        if choices is None:
            continue
        if token in choices:
            path.append(token)
            parser = choices[token]
        else:
            problems.append(Problem("word", token, where, tuple(choices)))
            break
    return problems
