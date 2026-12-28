"""FC-37.8 D8: nothing ForgeCommand prints from src/ uses a deprecated command form (token-aware guard)."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Paths scanned, relative to the repository root; the exclusion list below applies inside scanned directories.  FC-37.8d
# widened this to all of docs/ and the shipped copy once phase4/fc-40.2 and phase4/fc-ui were both in main (M2-INT6).
# docs/state/ stays out for good: it holds dated records of what the CLI was.
SCANNED = ["src", "README.md", "docs"]
EXCLUDED_PREFIXES = ["docs/state/", "src/forgecommand/docs_shipped/docs/state/"]
TEXT_SUFFIXES = {".py", ".js", ".html", ".json", ".md", ".txt", ".css"}

# The alias table in cli.py is the one place the old forms are named on purpose.
ALLOWED_LINES = {"src/forgecommand/cli.py": re.compile(r"OLD_FORMS")}

OLD_FORM = re.compile(
    r"forgecommand\s+(?:"
    r"(?:repos|tasks)(?![\w-])(?:(?=\s+-)|(?=[\s`'\"\).,;:!?\]\}]*$)|(?=[`'\"\).,;:!?\]\}]))"
    r"|workers(?![\w-])(?!\s+(?:list|drain|resume)\b)(?:(?=\s+-)|(?=[\s`'\"\).,;:!?\]\}]*$)|(?=[`'\"\).,;:!?\]\}]))"
    r"|workers-drain(?![\w-])|workers-resume(?![\w-])"
    r"|models\s+change(?![\w-])"
    r")",
    re.MULTILINE,
)


def old_forms_in(text: str) -> list[str]:
    return [m.group(0) for line in text.splitlines() for m in OLD_FORM.finditer(line)]


def _files():
    for entry in SCANNED:
        base = ROOT / entry
        paths = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file())
        for path in paths:
            rel = path.relative_to(ROOT).as_posix()
            # A file named in SCANNED is always read; the exclusions apply inside scanned directories.
            if path.suffix in TEXT_SUFFIXES and (base.is_file() or not any(rel.startswith(x) for x in EXCLUDED_PREFIXES)):
                yield rel, path


class MatcherSelfTest(unittest.TestCase):
    def test_flagged(self):
        for sample in ("forgecommand repos", "run `forgecommand tasks`.", "forgecommand tasks --json", "(forgecommand workers)",
                       "forgecommand workers --json", "forgecommand workers-drain", "forgecommand workers-resume.",
                       "forgecommand models change x --model y", "forgecommand repos,"):
            self.assertTrue(old_forms_in(sample), sample)

    def test_not_flagged(self):
        for sample in ("forgecommand workers list", "forgecommand workers drain", "forgecommand workers resume", "forgecommand repo list",
                       "forgecommand task list", "forgecommand models edit x", "forgecommand model change x", "the tasks table",
                       "the workers table", "forgecommand tasks-extra", "forgecommand repository list", "forgecommand workers listing"):
            self.assertFalse(old_forms_in(sample), sample)


class PrintedFormsGuard(unittest.TestCase):
    def test_no_deprecated_form_is_printed(self):
        found = []
        for rel, path in _files():
            allowed = ALLOWED_LINES.get(rel)
            for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if allowed and allowed.search(line):
                    continue
                found.extend(f"{rel}:{number}: {hit}" for hit in old_forms_in(line))
        self.assertEqual([], found, "a deprecated command form is printed; use the new form (FC-37.8 D8)")


if __name__ == "__main__":
    unittest.main()
