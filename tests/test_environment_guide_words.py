"""ECO-D-236, ECO-D-238, ECO-D-239: the Environments guide, the page's admin rule and the workstation refusal describe withdrawing and canceling one part.

Reads files only.  No controller, port or network.
"""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs/guides/environments.md"


class GuideTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guide = GUIDE.read_text(encoding="utf-8")

    def test_the_guide_names_the_withdraw_command_and_button(self) -> None:
        for words in ("forgecommand environment withdraw", "**Withdraw the request**", "nothing was started"):
            self.assertIn(words, self.guide)
        self.assertNotIn("the page cannot withdraw it", self.guide)

    def test_the_guide_says_canceling_one_part_keeps_the_environment_running(self) -> None:
        for words in ("The environment keeps running", "Canceled because a part it depends on was canceled.", "The whole environment was canceled."):
            self.assertIn(words, self.guide)
        self.assertNotIn("Canceling one part marks the whole environment", self.guide)
        self.assertNotIn("| Canceled | One of its parts was canceled. |", self.guide)

    def test_the_guide_says_a_held_dependent_waits_for_someone_to_cancel_it(self) -> None:
        # ECO-D-293 D2: a held dependent is skipped, so the environment cannot finish until someone cancels it.
        section = self.guide.split("## Cancel one part\n", 1)[1].split("\n## ", 1)[0]
        for words in ("whose task is held", "cannot finish until someone cancels", "Cancel the task in its menu", "`forgecommand task cancel`"):
            self.assertIn(words, section)
        shipped = (ROOT / "src/forgecommand/docs_shipped/docs/guides/environments.md").read_text(encoding="utf-8")
        self.assertEqual(self.guide, shipped)

    def test_the_guide_says_each_part_receives_the_description(self) -> None:
        # R23-ENV-DESCRIPTION item 2 (ECO-D-241): the description goes to every part and is kept with the plan.
        for words in ("Each part receives it with its task", "replaced before the text is kept", "keeps the description with the plan you confirm", "To change it, draft the plan again."):
            self.assertIn(words, self.guide)
        for old in ("The parts do not receive it", "keeps no copy of the text", "drops that fingerprint"):
            self.assertNotIn(old, self.guide)

    def test_the_guide_names_the_finished_some_canceled_state(self) -> None:
        # R23-ENV-DESCRIPTION item 1 (ECO-D-292).
        self.assertIn("| Finished, some canceled | Every part has finished, and at least one was canceled. Nothing more will start. |", self.guide)
        section = self.guide.split("## Cancel one part\n", 1)[1].split("\n## ", 1)[0]
        for words in ("**Finished, some canceled**", "The other parts have finished, so nothing more will start.", "`FINISHED_SOME_CANCELED`", "keeps the environment **Started**"):
            self.assertIn(words, section)

    def test_the_guide_names_the_cancel_field_and_the_actor_label(self) -> None:
        # R23-ENV-DESCRIPTION item 3 (ECO-D-294 a, b).
        for words in ("`DEPENDENCY_CANCELED`", "`PART_CANCELED`", "`canceled_because_of`", "Canceled because the part it waited on, a-api, was canceled."):
            self.assertIn(words, self.guide)
        self.assertIn("`NAME` is only a label, kept in its own audit entry. The withdrawal is recorded as the account that owns the controller's state folder", self.guide)

    def test_the_guide_says_start_ready_parts_needs_a_started_environment(self) -> None:
        self.assertIn("starts only parts that are queued", self.guide)


    def test_the_list_section_names_the_never_queued_line_and_needs_nothing_done(self) -> None:
        # R56 item 1: the line under the list for confirmations that can never be queued.
        section = self.guide.split("## Your environments", 1)[1].split("\n## ", 1)[0]
        for words in ("can never be queued", "so they are not listed","without a check catalog", "Nothing needs doing about it."):
            self.assertIn(words, section)

    def test_the_roadmap_backlog_no_longer_lists_the_blocked_queue_waiting_count_row(self) -> None:
        # R56 item 2 was a backlog row: a blocked queue after a catalog change stayed in the waiting count. RC-ENV-WAIT-COUNT fixed it
        # (tests/test_environment_catalog_changed.py), so the row left the backlog and no row may say the gap is still open.
        roadmap = (ROOT / "ROADMAP.md").read_text(encoding="utf-8")
        for row in roadmap.split("\n"):
            self.assertFalse("check catalog changed" in row and "waiting count" in row, row)


class QueuedPartCommandTests(unittest.TestCase):
    def test_the_queued_part_text_names_the_requalify_and_readiness_commands(self) -> None:
        # R57 item 1: the waiting-part text gives both commands, so a reader can act without the page.
        guide = GUIDE.read_text(encoding="utf-8")
        text = "A queued part can also say why it is waiting:" + guide.split("A queued part can also say why it is waiting:", 1)[1].split("\n## ", 1)[0]
        for command in (
            "`forgecommand qualification run --endpoint ENDPOINT_ID --actor NAME --reason TEXT --activate`",
            "`forgecommand machine readiness --machine-id ID`",
        ):
            self.assertIn(command, text)

    def test_the_queued_part_text_is_three_paragraphs_with_the_requalify_sentence_first(self) -> None:
        # R58: the Requalify sentence is one form, the machine paragraph stops at the machine, and the four general sentences are their own paragraph.
        guide = GUIDE.read_text(encoding="utf-8")
        text = "A queued part can also say why it is waiting:" + guide.split("A queued part can also say why it is waiting:", 1)[1].split("\n## ", 1)[0]
        paragraphs = text.strip().split("\n\n")
        self.assertIn(
            "For a model server with no current qualification, use Requalify on the Status page, or run `forgecommand qualification run --endpoint ENDPOINT_ID --actor NAME --reason TEXT --activate` with the model server's endpoint id, your name and the reason.",
            text,
        )
        self.assertTrue(
            any(p.startswith("If the page has no words for the reason") and p.endswith("until its part has started.") for p in paragraphs),
            paragraphs,
        )
        machine = [p for p in paragraphs if p.startswith("A part can also wait on the machine")]
        self.assertEqual(len(machine), 1)
        for moved in (
            "If the page has no words for the reason",
            "For a removed check, add it back",
            "If the part says the stored records disagree",
            "Keep each repository on its confirmed commit",
        ):
            self.assertNotIn(moved, machine[0])


class WordsTests(unittest.TestCase):
    def test_the_page_admin_rule_names_withdrawing(self) -> None:
        rule = "Drafting, editing, confirming, queuing, starting and withdrawing each need an admin session."
        for name in ("environments.html", "environments.js"):
            self.assertIn(rule, (ROOT / "src/forgecommand/templates" / name).read_text(encoding="utf-8"), name)

    def test_the_workstation_refusal_names_withdrawing(self) -> None:
        self.assertIn("Drafting, confirming or starting an environment, or withdrawing its waiting start request, is done by a signed-in administrator on a device", (ROOT / "src/forgecommand/admin.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
