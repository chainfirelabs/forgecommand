"""The guides and the argparse metavars use one agreed word for each of a few flags.

Every inline span of a covered guide that gives one of these flags a capital word is checked twice: the product metavar
must be the agreed word, and the word in the guide must be the agreed word.  A pair that is right on purpose is listed
in :data:`ALLOW` with the metavar it must still have.
"""
from __future__ import annotations

import argparse
import re
import shlex
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import test_guide_proof as g  # noqa: E402
from forgecommand import cli  # noqa: E402


def _subparser_choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return dict(action.choices)
    return {}


AGREED = {
    "--actor": "NAME",
    "--reason": "TEXT",
    "--cluster-id": "ID",
    "--machine-id": "ID",
    "--endpoint": "ENDPOINT_ID",
    "--attempt": "ATTEMPT",
    "--text": "WORDS",
    "--model-host": "IP",
    "--add": "FOLDER_OR_ADDRESS",
    "--remove": "FOLDER_OR_ADDRESS",
}
# These two flags are agreed only on this command; elsewhere the same flag name is not checked.
ONLY_ON = {"--add": "setup setting", "--remove": "setup setting"}
# The guide word may differ for a guide span when it is right on purpose.  A key is (doc, flag, a piece of the span
# text), so the entry stays with its line when guide edits above it move the line.  The piece must match exactly one
# line of that doc.  The value is the metavar the product must still have, and why.
ALLOW = {
    ("docs/operations/certificates.md", "--endpoint", "cluster-pin"): (
        "ADDRESS:PORT", "a real address and port, not an endpoint id"),
    ("docs/guides/sign-in.md", "--add", "api_allow_origins --add"): (
        "FOLDER_OR_ADDRESS", "names the kind for the one setting"),
}
WORD = re.compile(r"[A-Z][A-Z0-9_]*(?::[A-Z][A-Z0-9_]*)?")


def _pairs() -> list[tuple[str, str, str, str, str, str]]:
    """(doc:line, span, path, flag, guide word, metavar) for each checked flag in each covered span."""
    parser = cli.build_parser()
    rows = []
    for doc in g.covered_documents():
        for line, span in g.inline_spans((ROOT / doc).read_text(encoding="utf-8")):
            try:
                toks = shlex.split(span)
            except ValueError:
                toks = span.split()
            cur, path, i = parser, [], 1
            while i < len(toks):
                tok = toks[i].strip("[]").rstrip(",;")
                if tok == "--":
                    break
                if tok.startswith("-"):
                    act = next((a for a in cur._actions if tok in a.option_strings), None)
                    nxt = toks[i + 1].strip("[]").rstrip(",;") if i + 1 < len(toks) else ""
                    if act is not None and act.nargs != 0 and WORD.fullmatch(nxt):
                        here = " ".join(path)
                        if tok in AGREED and ONLY_ON.get(tok, here) == here:
                            mv = act.metavar if act.metavar else act.dest.upper()
                            rows.append((f"{doc}:{line}", span, here, tok, nxt, str(mv)))
                        i += 2
                        continue
                else:
                    choices = _subparser_choices(cur)
                    if choices and tok in choices:
                        cur = choices[tok]
                        path.append(tok)
                i += 1
    return rows


PAIRS = _pairs()


def allowance(allow: dict, rows: list) -> tuple[dict[int, tuple[str, str]], list[str]]:
    """Match each allow key to rows by doc, flag and span text.

    Returns (row index -> allow value, problems).  A key that matches no line, or more than one line of its doc, is a
    problem; a key that matches the same line twice (two spans on one line) is still one line.
    """
    allowed: dict[int, tuple[str, str]] = {}
    problems: list[str] = []
    for key, value in allow.items():
        doc, flag, text = key
        hits = [i for i, row in enumerate(rows) if row[0].rsplit(":", 1)[0] == doc and row[3] == flag and text in row[1]]
        lines = sorted({rows[i][0] for i in hits})
        if not lines:
            problems.append(f"allow key {key} matches no line")
        elif len(lines) > 1:
            problems.append(f"allow key {key} matches more than one line: {', '.join(lines)}")
        for i in hits:
            allowed[i] = value
    return allowed, problems


def metavar_problems(rows: list, allowed: dict, flag: str) -> list[str]:
    bad = []
    for i, (where, span, _path, f, _word, mv) in enumerate(rows):
        if f != flag:
            continue
        wanted = allowed[i][0] if i in allowed else AGREED[f]
        if mv != wanted:
            bad.append(f"{where}: `{span}` {f}: metavar got {mv}, wanted {wanted}")
    return bad


def word_problems(rows: list, allowed: dict, flag: str) -> list[str]:
    bad = []
    for i, (where, span, _path, f, word, _mv) in enumerate(rows):
        if f != flag or i in allowed:
            continue
        if word != AGREED[f]:
            bad.append(f"{where}: `{span}` {f}: guide word got {word}, wanted {AGREED[f]}")
    return bad


ALLOWED, ALLOW_PROBLEMS = allowance(ALLOW, PAIRS)


class PlaceholderWords(unittest.TestCase):
    def test_pairs_found(self) -> None:
        self.assertLessEqual({row[3] for row in PAIRS}, set(AGREED))      # (--attempt, --text and --remove were only in the removed access reference; their agreed words stay for when a guide shows them again)
        self.assertGreaterEqual(len({row[3] for row in PAIRS}), 6)

    def test_allow_keys_match_exactly_one_line(self) -> None:
        self.assertEqual(ALLOW_PROBLEMS, [])

    def test_allow_entries_differ_from_agreed(self) -> None:
        for i, (where, _span, _path, flag, word, _mv) in enumerate(PAIRS):
            if i in ALLOWED and word == AGREED[flag]:
                self.fail(f"{where} {flag}: the guide word is already {word}; drop the allow entry")


def _make(flag: str) -> None:
    def metavar_test(self: unittest.TestCase) -> None:
        bad = metavar_problems(PAIRS, ALLOWED, flag)
        if bad:
            self.fail("wrong argparse metavar\n" + "\n".join(bad))

    def word_test(self: unittest.TestCase) -> None:
        bad = word_problems(PAIRS, ALLOWED, flag)
        if bad:
            self.fail("wrong guide word\n" + "\n".join(bad))

    key = flag.lstrip("-").replace("-", "_")
    setattr(PlaceholderWords, f"test_metavar_{key}", metavar_test)
    setattr(PlaceholderWords, f"test_guide_word_{key}", word_test)


for _flag in AGREED:
    _make(_flag)


class AllowKeysAreText(unittest.TestCase):
    """The allowance lookup, tried on made-up rows: a key is a doc, a flag and a piece of the span text."""

    KEY = ("docs/a.md", "--add", "widgets --add")
    VALUE = ("FOLDER_OR_ADDRESS", "names the kind for the one setting")

    @staticmethod
    def _row(doc: str, line: int, span: str, word: str = "FOLDER", mv: str = "FOLDER_OR_ADDRESS") -> tuple:
        return (f"{doc}:{line}", span, "setup setting", "--add", word, mv)

    def test_a_moved_line_is_still_allowed(self) -> None:
        for line in (10, 500):
            rows = [self._row("docs/a.md", line, "tool setup widgets --add FOLDER")]
            allowed, problems = allowance({self.KEY: self.VALUE}, rows)
            self.assertEqual(problems, [])
            self.assertEqual(word_problems(rows, allowed, "--add"), [])
            self.assertEqual(metavar_problems(rows, allowed, "--add"), [])

    def test_a_new_placeholder_still_fails(self) -> None:
        rows = [
            self._row("docs/a.md", 10, "tool setup widgets --add FOLDER"),
            self._row("docs/a.md", 20, "tool setup gadgets --add PLACE"),
        ]
        allowed, problems = allowance({self.KEY: self.VALUE}, rows)
        self.assertEqual(problems, [])
        found = word_problems(rows, allowed, "--add")
        self.assertEqual(len(found), 1)
        self.assertIn("docs/a.md:20", found[0])

    def test_an_ambiguous_key_fails(self) -> None:
        rows = [
            self._row("docs/a.md", 10, "tool setup widgets --add FOLDER"),
            self._row("docs/a.md", 20, "tool setup widgets --add FOLDER --note"),
        ]
        _allowed, problems = allowance({self.KEY: self.VALUE}, rows)
        self.assertEqual(len(problems), 1)
        self.assertIn("more than one", problems[0])

    def test_a_key_that_matches_nothing_fails(self) -> None:
        rows = [self._row("docs/a.md", 10, "tool setup gadgets --add FOLDER")]
        _allowed, problems = allowance({self.KEY: self.VALUE}, rows)
        self.assertEqual(len(problems), 1)
        self.assertIn("no line", problems[0])

    def test_the_same_text_in_another_doc_is_not_matched(self) -> None:
        rows = [self._row("docs/b.md", 10, "tool setup widgets --add FOLDER")]
        _allowed, problems = allowance({self.KEY: self.VALUE}, rows)
        self.assertEqual(len(problems), 1)


if __name__ == "__main__":
    unittest.main()
