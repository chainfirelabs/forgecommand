"""ECO-D-419 B (R70), RC-S6: the guides warn that shared directories do not reach another machine.

A step that needs one and would run on another machine stops as BLOCKED before it starts (dispatch.py, the remote checks).
Skill words are pinned in test_rc_s6_skills_words.  The warning was missing from the machine guides once; this keeps it in each of them.  Reads files only.  No controller, port or network.
"""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = ROOT / "src/forgecommand/docs_shipped"
WARNING = "gets a read-only copy of a shared directory when the directory allows remote use"
GUIDES = ("docs/machine-registry.md", "docs/guides/machines.md", "docs/guides/skills.md", "docs/operations/README.md")
SHIPPED_GUIDES = ("docs/guides/machines.md", "docs/guides/skills.md")


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def flat(text: str) -> str:
    return " ".join(text.split())


class WarningTests(unittest.TestCase):
    def test_each_guide_carries_the_warning(self) -> None:
        for relative in GUIDES:
            with self.subTest(guide=relative):
                self.assertIn(WARNING, flat(read(relative)))

    def test_each_guide_says_the_step_stops_as_blocked_before_it_starts(self) -> None:
        for relative in ("docs/machine-registry.md", "docs/guides/machines.md", "docs/guides/skills.md"):
            with self.subTest(guide=relative):
                self.assertIn("stops as BLOCKED before it starts", flat(read(relative)))

    def test_the_machine_guides_say_what_to_do(self) -> None:
        for relative in ("docs/machine-registry.md", "docs/guides/machines.md"):
            text = flat(read(relative))
            with self.subTest(guide=relative):
                for words in ("Run the step on this machine", "unassign the skill or the tool connection", "revoke the directory", "prefers this machine"):
                    self.assertIn(words.lower(), text.lower())

    def test_the_machines_guide_has_the_section_and_a_problems_entry(self) -> None:
        text = read("docs/guides/machines.md")
        self.assertIn("## What stays on this machine\n", text)
        problems = text.split("## If something goes wrong\n", 1)[1]
        self.assertIn("(#what-stays-on-this-machine)", problems)

    def test_the_shipped_copies_match(self) -> None:
        for relative in SHIPPED_GUIDES:
            with self.subTest(guide=relative):
                self.assertEqual(read(relative), (SHIPPED / relative).read_text(encoding="utf-8"))


class StaleLineTests(unittest.TestCase):
    def test_the_registry_no_longer_says_work_never_leaves_this_machine(self) -> None:
        text = flat(read("docs/machine-registry.md"))
        self.assertNotIn("never dispatches work to another machine", text)
        self.assertIn("Work also goes to other machines", text)

    def test_operations_no_longer_says_connections_never_block(self) -> None:
        text = flat(read("docs/operations/README.md"))
        self.assertNotIn("are never a cause of BLOCKED", text)
        self.assertIn("Callable tool connections stay on this machine in this release, so a step that needs one waits for this machine", text)


if __name__ == "__main__":
    unittest.main()
