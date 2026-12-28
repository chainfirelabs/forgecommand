"""RC-X-WAIT-WORDS: a step that waits for this machine says it is waiting, not that it was refused.

The serve loop records the wait as a deferral whose reason starts with the wait sentence.  The step card, the status line and the attention list
read that record, so each says the step starts by itself once a capability here is free, offers no Cancel and puts nothing in front of the person.
A refusal with no wait in it keeps its old words.
"""
from __future__ import annotations

import unittest

from forgecommand import attention, operator_state as ops, queue_reason
from forgecommand.dispatch import FOLDER_NEEDS_THIS_MACHINE, FOLDER_WAIT_WORDS
from forgecommand.errors import ConductorError
from forgecommand.task_refusals import LINES
from tests import fast_fixtures
from tests.test_rc_fb_fallback import FOLDER, FallbackWorld

NEXT_STEP = LINES["waits_for_this_machine"]
OLD_WORDS = "The controller refused to start this task and will keep refusing until something changes. Cancel it, or read the reason and fix its cause."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WaitWordsWorld(FallbackWorld):
    def wait_here(self) -> str:
        """A folder step kept here while a capability here is busy: the real refusal, recorded as the serve loop records it."""
        self.unassign("skill:needed", "deployment")
        attempt = self.prepared_remote()
        self.freeze_folder(attempt, FOLDER)
        self.offer(self.busy_local(), self.remote)
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(self.task_id)
        self.controller._record_dispatch_deferral(self.task_id, str(caught.exception))  # noqa: SLF001 - RC-X-WAIT-WORDS: the serve loop's own call, with the real refusal
        return str(caught.exception)

    def card(self) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            return queue_reason.for_task(connection, self.task_id, settings=self.controller.settings)

    def status_item(self) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = ops.operator_view(connection, settings=self.controller.settings)
        return next(item for item in items if item["subject"] == f"task:{self.task_id}")

    def attention_items(self) -> list:
        return [item for item in attention.list_items(self.controller) if item.task == self.task_id]

    def shown(self) -> str:
        card = self.card()
        status = self.status_item()
        return (f"card words: {card['words']}\ncard forever: {card.get('forever')}\ncard code: {card.get('code')}\ncard action: {card.get('action')}\n"
                f"card evidence: {card.get('evidence')}\nstatus state: {status['state']}\nstatus words: {status['reason']}\nstatus auto_recoverable: {status['auto_recoverable']}\n"
                f"attention items: {[(item.title, [choice.label for choice in item.choices], dict(item.facts)) for item in self.attention_items()]}")


class WaitWordsTests(WaitWordsWorld):
    def test_the_step_card_says_it_is_waiting_for_this_machine(self) -> None:
        self.wait_here()
        card = self.card()
        shown = self.shown()
        self.assertIn("waits for this machine", card["words"], shown)
        self.assertIn(FOLDER_WAIT_WORDS, card["words"], shown)
        self.assertTrue(card["words"].endswith(NEXT_STEP), shown)
        self.assertFalse(card["forever"], shown)
        self.assertNotIn("refused", card["words"].lower(), shown)
        self.assertNotIn("cancel", card["words"].lower(), shown)
        self.assertIsNone(card["action"], shown)

    def test_the_evidence_keeps_the_id_the_wait_sentence_pushed_out(self) -> None:
        message = self.wait_here()
        evidence = self.card()["evidence"]
        self.assertNotIn(FOLDER_WAIT_WORDS, evidence)
        self.assertIn("remote-cap", evidence)
        self.assertIn(FOLDER_NEEDS_THIS_MACHINE, evidence)
        self.assertIn(message[:60], evidence)

    def test_the_status_line_is_waiting_and_the_attention_list_has_no_decision(self) -> None:
        self.wait_here()
        shown = self.shown()
        status = self.status_item()
        self.assertEqual(ops.WAITING, status["state"], shown)
        self.assertTrue(status["auto_recoverable"], shown)
        self.assertIn(FOLDER_WAIT_WORDS, status["reason"], shown)
        self.assertTrue(status["reason"].endswith(NEXT_STEP), shown)
        self.assertNotIn("keep refusing", status["reason"], shown)
        self.assertEqual([], self.attention_items(), shown)

    def test_the_words_for_the_attention_item_say_the_same(self) -> None:
        self.wait_here()
        with self.controller.db.transaction(immediate=False) as connection:
            _capacity, deferral = ops.latest_refusals(connection, self.task_id)
        plain = ops.refusal_words(str(deferral["reason"]))
        self.assertFalse(plain["forever"])
        self.assertIn(FOLDER_WAIT_WORDS, plain["words"])
        self.assertTrue(plain["words"].endswith(NEXT_STEP))
        self.assertNotIn("refused", plain["words"].lower())


class PlainRefusalTests(WaitWordsWorld):
    def test_a_refusal_with_no_wait_in_it_keeps_the_old_words(self) -> None:
        self.controller._record_dispatch_deferral(self.task_id, "dispatch of task t was refused for another reason")  # noqa: SLF001 - RC-X-WAIT-WORDS: the serve loop's own call
        card = self.card()
        shown = self.shown()
        self.assertEqual(OLD_WORDS, card["words"], shown)
        self.assertTrue(card["forever"], shown)
        self.assertIn("another reason", card["evidence"], shown)
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, self.status_item()["state"], shown)
        items = self.attention_items()
        self.assertEqual(1, len(items), shown)
        self.assertTrue(any("ancel" in choice.label for choice in items[0].choices), shown)
        self.assertEqual(OLD_WORDS, dict(items[0].facts)["What this means"], shown)


if __name__ == "__main__":
    unittest.main()
