"""The living documents outside ``docs/guides`` are written in American English.

Historical records keep their words, and code blocks, inline code and link targets are not prose.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
#: Documents at the repository root, and the changelog history, are scanned too.
ROOT_DOCUMENTS = ("README.md", "THIRD-PARTY-NOTICES.md", "CHANGELOG.md", "docs/development/changelog-history.md")
#: Covered elsewhere, or records whose words are evidence.
NOT_LIVING = ("guides/", "implementation/", "state/", "reference/", "development/prompts/", "validation.md",
              "development/schema-upgrade-history.md", "testing/guide-manual-runs.md")
OTHER_SPELLINGS = re.compile(
    r"\b(colour\w*|behaviour\w*|\w*licence[sd]?|cancell(?:ed|ing)|labell(?:ed|ing)|modell(?:ed|ing)|catalogue[sd]?|grey\w*|whilst|amongst"
    r"|centre[sd]?|(?:recogn|organ|initial|author|normal|serial|summar|priorit|custom|optim|synchron|categor)is(?:e[sd]?|ing|ation\w*)"
    r"|unauthoris\w*|favour\w*|honour\w*|neighbour\w*|artefact\w*|judgement\w*|acknowledgement\w*|afterwards|towards|straight away"
    r"|enrolment\w*|burnt|learnt)\b",
    re.IGNORECASE,
)
#: Words a document quotes exactly as the program prints them: (document, the quoted words).
QUOTED: tuple[tuple[str, str], ...] = ()


def prose(text: str) -> str:
    """The text without fenced blocks, inline code and link targets, with the line count kept."""
    lines: list[str] = []
    fence = ""
    for line in text.split("\n"):
        mark = re.match(r"\s*(```+|~~~+)", line)
        if not fence and mark:
            fence = mark.group(1)
            lines.append("")
        elif fence:
            if line.strip().startswith(fence):
                fence = ""
            lines.append("")
        else:
            lines.append(re.sub(r"\]\([^)]*\)", "]", re.sub(r"`[^`]*`", "", line)))
    return "\n".join(lines)


class AmericanDocsTests(unittest.TestCase):
    def test_the_living_documents_use_american_spelling(self) -> None:
        found: list[str] = []
        for path in sorted(DOCS.rglob("*.md")):
            name = path.relative_to(DOCS).as_posix()
            if name.startswith(NOT_LIVING):
                continue
            text = prose(path.read_text(encoding="utf-8"))
            for document, words in QUOTED:
                if document == name:
                    text = text.replace(words, "")
            for number, line in enumerate(text.split("\n"), 1):
                found += [f"docs/{name}:{number}: {match.group(0)}" for match in OTHER_SPELLINGS.finditer(line)]
        self.assertEqual([], found, "\n".join(found))

    def test_the_root_documents_use_american_spelling(self) -> None:
        found: list[str] = []
        for name in ROOT_DOCUMENTS:
            text = prose((ROOT / name).read_text(encoding="utf-8"))
            for number, line in enumerate(text.split("\n"), 1):
                found += [f"{name}:{number}: {match.group(0)}" for match in OTHER_SPELLINGS.finditer(line)]
        self.assertEqual([], found, "\n".join(found))

    def test_the_guides_use_american_spelling_outside_code(self) -> None:
        found: list[str] = []
        for path in sorted((DOCS / "guides").rglob("*.md")):
            text = prose(path.read_text(encoding="utf-8"))
            for number, line in enumerate(text.split("\n"), 1):
                found += [f"docs/guides/{path.name}:{number}: {match.group(0)}" for match in OTHER_SPELLINGS.finditer(line)]
        self.assertEqual([], found, "\n".join(found))


class KubernetesGuideTests(unittest.TestCase):
    def test_a_ready_release_opens_the_pod_wizard_at_a_terminal(self) -> None:
        text = (DOCS / "guides" / "install-kubernetes.md").read_text(encoding="utf-8")
        self.assertNotIn('When the release is ready the wizard says "Not complete"', text)
        self.assertNotIn('When the host wizard prints "Not complete" and `forgecommand setup kubernetes --resume`, the release is installed and ready', text)
        self.assertIn("The pod's own setup wizard then opens at your terminal", text)


if __name__ == "__main__":
    unittest.main()
