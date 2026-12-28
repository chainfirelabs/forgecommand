"""RC-S6: the guides and the Admin Fleet card say where skills go and where tool connections stay.

A skill's text goes to a machine an administrator marked managed whose worker reports skills.  Callable tool connections stay on this machine in 1.0.0, and a step that needs one
waits for this machine.  Shared folders keep their old words.  Reads files only.  No controller, port or network.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = ROOT / "src/forgecommand/docs_shipped"
CARD = ROOT / "src/forgecommand/templates/admin.js"

SKILL_SENTENCE = {
    "docs/guides/skills.md": "A skill's text goes to a machine that an administrator marked managed and whose worker reports the skills feature.",
    "docs/guides/machines.md": "A machine you marked `managed` gets a step's skill text when its worker reports the `skills` feature.",
    "docs/machine-registry.md": "A machine an administrator marked managed gets a step's skill text when its worker reports the skills feature.",
    "docs/security-model/README.md": "Skill text goes to a managed machine that reports skills, as read-only files the worker checks against the frozen digests.",
    "docs/guides/admin-page.md": "A machine marked managed gets skill text once its worker reports skills;",
}
TOOL_SENTENCE = {
    "docs/guides/skills.md": "Callable tool connections stay on this machine in this release. A step that needs one waits for this machine and is never sent to another machine.",
    "docs/guides/machines.md": "Callable tool connections stay on this machine in this release. A step that needs one waits for this machine and is never sent to another.",
    "docs/machine-registry.md": "Callable tool connections stay on this machine in this release, and a step that needs one waits for this machine.",
    "docs/operations/README.md": "Callable tool connections stay on this machine in this release, so a step that needs one waits for this machine.",
    "docs/security-model/README.md": "Callable tool connections stay on this machine in this release, so a step that needs one waits for this machine.",
    "docs/guides/admin-page.md": "Tool connections stay on the controller machine, and a step that needs one waits for it.",
}
FLAG_LINK = {"docs/guides/skills.md": "machines.md#clear-a-machines-skills-flag", "docs/guides/machines.md": "## Clear a machine's skills flag\n"}
CARD_WORDS = (
    "A machine an administrator marked managed gets skill text once its worker reports skills (a cluster once its image has reported them).",
    "update the worker to a build that reports skills",
    "so a step with a skill waits for or runs on the controller machine.",
    "Tool connections stay on the controller machine, and a step that needs one waits for it.",
    "Shared folders reach a managed machine that reports folders as a read-only copy when the folder allows remote use. Otherwise a step that needs one waits for the controller machine, and stops before it starts if the controller machine cannot take it.",
    "only if that machine is marked managed and its worker reports skills; otherwise the step waits for or runs on the controller machine.",
)
NEGATION = re.compile(r"\b(never|not|no|cannot|stay|stays|waits?|wait)\b", re.I)
ANOTHER = re.compile(r"\b(another|other|remote)\s+machines?\b", re.I)
SKILLS_ONLY_HERE = re.compile(r"\bskills?\b[^.]{0,80}\b(reach|reaches|given|placed|sent|run|runs)\b[^.]{0,40}\bonly\b[^.]{0,60}(controller machine|this machine|same machine as the controller)", re.I)


def flat(text: str) -> str:
    return " ".join(text.split())


def guide_paths() -> list[Path]:
    found = [ROOT / "docs" / name for name in ("machine-registry.md",)]
    for folder in ("guides", "operations", "security-model"):
        found.extend(sorted((ROOT / "docs" / folder).glob("*.md")))
    return found


def sentences(text: str) -> list[str]:
    return [piece for piece in re.split(r"(?<=[.!?])\s+", flat(text)) if piece]


class SentenceTests(unittest.TestCase):
    def test_each_guide_says_skill_text_goes_to_a_managed_machine_that_reports_skills(self) -> None:
        for relative, words in SKILL_SENTENCE.items():
            with self.subTest(guide=relative):
                self.assertIn(words, flat((ROOT / relative).read_text(encoding="utf-8")))

    def test_each_guide_says_tool_connections_stay_here_and_the_step_waits(self) -> None:
        for relative, words in TOOL_SENTENCE.items():
            with self.subTest(guide=relative):
                self.assertIn(words, flat((ROOT / relative).read_text(encoding="utf-8")))

    def test_the_skills_guide_names_the_four_cases_and_links_the_flag(self) -> None:
        text = flat((ROOT / "docs/guides/skills.md").read_text(encoding="utf-8"))
        for words in ("The skill has approved scripts.", "The machine is not marked managed.", "Update the worker to a build that reports skills.", "flagged after two skill mismatches in a row"):
            self.assertIn(words, text)
        for relative, link in FLAG_LINK.items():
            self.assertIn(link, (ROOT / relative).read_text(encoding="utf-8"), relative)

    def test_the_machines_guide_keeps_the_folders_words(self) -> None:
        text = flat((ROOT / "docs/guides/machines.md").read_text(encoding="utf-8"))
        self.assertIn("gets a read-only copy of a shared directory when the directory allows remote use", text)
        self.assertIn("A step that needs a shared directory then waits for the controller machine, and stops as BLOCKED before it starts if the controller machine cannot take it", text)

    def test_the_fleet_card_line(self) -> None:
        source = CARD.read_text(encoding="utf-8")
        for words in CARD_WORDS:
            with self.subTest(words=words[:40]):
                self.assertIn(words, source)
        self.assertNotIn("skills reach only the controller machine", source)


class ForbiddenClaimTests(unittest.TestCase):
    def test_no_guide_sends_a_tool_connection_to_another_machine(self) -> None:
        for path in guide_paths():
            for sentence in sentences(path.read_text(encoding="utf-8")):
                if re.search(r"tool connections?", sentence, re.I) and ANOTHER.search(sentence) and not NEGATION.search(sentence):
                    self.fail(f"{path.name}: {sentence}")

    def test_no_guide_says_skills_reach_only_the_controller_machine(self) -> None:
        for path in guide_paths():
            for sentence in sentences(path.read_text(encoding="utf-8")):
                if SKILLS_ONLY_HERE.search(sentence):
                    self.fail(f"{path.name}: {sentence}")

    def test_the_check_itself_catches_the_old_claims(self) -> None:
        self.assertTrue(SKILLS_ONLY_HERE.search("A skill is given only to work that runs on the same machine as the controller."))
        self.assertTrue(SKILLS_ONLY_HERE.search("Skills reach only the controller machine."))
        bad = "A tool connection runs on another machine."
        self.assertTrue(re.search(r"tool connections?", bad, re.I) and ANOTHER.search(bad) and not NEGATION.search(bad))

    def test_the_shipped_copies_match(self) -> None:
        for relative in set(SKILL_SENTENCE) | set(TOOL_SENTENCE):
            shipped = SHIPPED / relative
            if shipped.exists():
                with self.subTest(guide=relative):
                    self.assertEqual((ROOT / relative).read_text(encoding="utf-8"), shipped.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
