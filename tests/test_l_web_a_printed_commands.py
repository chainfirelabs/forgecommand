"""L-WEB-a: every `forgecommand ...` command the controller prints names a real subcommand path."""
from __future__ import annotations

import contextlib
import io
import re
import shlex
import unittest
from pathlib import Path

from forgecommand.cli import build_parser

SRC = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
FILES = ("fleet_requalify.py", "qualification_run.py", "environment_app.py", "doctor.py")
_COMMAND = re.compile(r"`(forgecommand [a-z][^`]*)`")


def _structural_error(tokens: list[str]) -> str | None:
    """Return the parser's complaint when the subcommand path itself is wrong (missing subcommand, bad choice)."""
    err = io.StringIO()
    parser = build_parser()
    try:
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            parser.parse_args(tokens)
    except SystemExit:
        text = err.getvalue()
        if "invalid choice" in text or "_command" in text or "required: command" in text:
            return text.strip().splitlines()[-1]
    return None


class PrintedCommandsParse(unittest.TestCase):
    def test_printed_commands_name_real_subcommands(self) -> None:
        bad = []
        seen = 0
        for name in FILES:
            for match in _COMMAND.finditer((SRC / name).read_text(encoding="utf-8")):
                text = match.group(1)
                if any(ch in text for ch in "{<>[]…") or "..." in text:
                    continue
                try:
                    tokens = shlex.split(text)[1:]
                except ValueError:
                    continue
                seen += 1
                problem = _structural_error(tokens)
                if problem:
                    bad.append(f"{name}: `{text}` -> {problem}")
        self.assertGreater(seen, 5)
        self.assertEqual(bad, [])

    def test_setup_is_never_printed_bare(self) -> None:
        for name in ("fleet_requalify.py", "qualification_run.py"):
            self.assertNotIn("`forgecommand setup` ", (SRC / name).read_text(encoding="utf-8"), name)


if __name__ == "__main__":
    unittest.main()
