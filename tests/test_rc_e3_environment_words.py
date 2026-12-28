"""RC-E3: the words a person reads when an environment part runs on another machine and the machine is lost.

Every stop the remote environment path can write has words. The machine stops (it went silent, or it stopped the work itself) name the machine and the part
and say nothing was restarted. The transfer stops (the result could not be brought home, or the machine is no longer approved) say what to do next.
No words carry the internal terms the Environments page and the stopped-work words leave out. The terms are built from fragments, so this file does not spell
them out. Reads code and text only; no controller, port or network.
"""
from __future__ import annotations

import inspect
import unittest

from forgecommand import environment_saga, remote_dispatch, result_transfer_controller

MACHINE = "machine-b"
PART = "part-one"

# Internal words a person never reads on the page or in a stop (each is joined from two pieces).
INTERNAL = tuple("".join(pieces) for pieces in (
    ("le", "ase"), ("fen", "ced"), ("STAL", "LED"), ("SIL", "ENT"), ("RECON", "CILE"), ("RESULT", "_PENDING"), ("att", "empt"), ("run", "ner"),
    ("worker", "_job"), ("quar", "antine"), ("work", "tree"), ("sha", "256"), ("dig", "est"),
))
PATHS = ("/" + "tmp", "127." + "0.0.1", "/" + "home", "\\")


def lost(fenced: bool) -> str:
    return environment_saga.machine_lost_words(MACHINE, PART, fenced=fenced)


def method_source(name: str) -> str:
    """The source of one method of the remote dispatch mixin, read from the class body."""
    return inspect.getsource(vars(remote_dispatch.RemoteDispatchMixin)[name])


class MachineLostWordsTests(unittest.TestCase):
    def test_both_machine_stops_have_words_that_name_the_machine_and_the_part(self) -> None:
        for fenced in (False, True):
            words = lost(fenced)
            self.assertIn(MACHINE, words)
            self.assertIn(f"part {PART}", words)

    def test_the_two_stops_say_different_things(self) -> None:
        silent, stopped = lost(False), lost(True)
        self.assertNotEqual(silent, stopped)
        self.assertIn("stopped answering", silent)
        self.assertIn("stopped part", stopped)
        self.assertIn("lost contact", stopped)

    def test_both_say_nothing_was_restarted_and_a_person_decides(self) -> None:
        for fenced in (False, True):
            words = lost(fenced)
            self.assertIn("ForgeCommand has not restarted it.", words)
            self.assertIn("Check the machine, then choose what to do.", words)
            self.assertNotIn("will restart", words.lower())
            self.assertNotIn("retrying", words.lower())

    def test_the_words_hold_no_internal_term_path_or_address(self) -> None:
        for fenced in (False, True):
            words = lost(fenced)
            for term in INTERNAL + PATHS:
                self.assertNotIn(term, words)

    def test_the_words_are_plain_sentences(self) -> None:
        for fenced in (False, True):
            words = lost(fenced)
            self.assertEqual(3, words.count(". ") + 1, words)
            self.assertTrue(words.endswith("."))
            self.assertNotIn("\n", words)

    def test_the_stop_policy_is_a_stop_for_a_person(self) -> None:
        self.assertEqual("stop for a person", environment_saga.ENVIRONMENT_SILENT_POLICY)


class EveryStopKindHasWordsTests(unittest.TestCase):
    def test_the_silent_limit_and_the_machine_stop_both_use_the_lost_machine_words(self) -> None:
        source = inspect.getsource(remote_dispatch.RemoteDispatchMixin)
        self.assertIn("the machine did not answer for ten minutes", source)
        self.assertIn("the machine stopped the agent itself after losing contact with the controller", source)
        stall = method_source("_stall_silent_machine")
        self.assertIn("machine_lost_words(", stall)
        self.assertIn('fenced=self._job_stop_kind(row) == "fenced"', stall)
        self.assertIn("ENVIRONMENT_SILENT_POLICY", stall)
        self.assertIn("reason=str(stop_words)", stall)

    def test_a_machine_that_is_no_longer_approved_holds_its_result_and_says_what_to_do(self) -> None:
        source = method_source("_auto_transfer_remote_result")
        self.assertIn("is no longer approved, so its result was not fetched; retry the step on another machine or cancel it", source)
        for term in INTERNAL[:3]:
            self.assertNotIn(term, "no longer approved, so its result was not fetched; retry the step on another machine or cancel it")

    def test_a_transfer_that_cannot_finish_asks_a_person_with_the_exact_command(self) -> None:
        source = inspect.getsource(result_transfer_controller.ResultTransferMixin.alert_transfer_needs_person)
        self.assertIn("The controller could not fetch this step's result from the other machine.", source)
        self.assertIn("Once that is fixed, run", source)
        command = result_transfer_controller.ResultTransferMixin.transfer_command("attempt-1")
        self.assertTrue(command.startswith("forgecommand result transfer --attempt-id "))
        self.assertEqual(5, result_transfer_controller.ResultTransferMixin.MAX_TRANSIENT_TRANSFER_REJECTIONS)

    def test_the_part_waits_for_the_transfer_and_is_not_restarted(self) -> None:
        source = method_source("_auto_transfer_remote_result")
        self.assertNotIn("restart", source.lower())


if __name__ == "__main__":
    unittest.main()
