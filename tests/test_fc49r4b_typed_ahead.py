"""FC-49r4b (VM run 4, R4-2): a key pressed while setup was working must never answer the next question."""
from __future__ import annotations

import io
import os
import time
import unittest
from unittest.mock import patch

from forgecommand import setup_wizard
from forgecommand.terminal_input import confirm, discard_typed_ahead, terminal_ask
from tests import test_worker_setup_service as service_tests


class ConfirmTests(unittest.TestCase):
    def run_confirm(self, replies, **kw):
        queue = list(replies)
        asked: list[str] = []
        said: list[str] = []

        def ask(question: str) -> str:
            asked.append(question)
            if not queue:
                raise EOFError
            reply = queue.pop(0)
            if isinstance(reply, BaseException):
                raise reply
            return reply
        return confirm(ask, said.append, "Q? [y/N] ", **kw), asked, said

    def test_blank_then_y_is_yes_after_one_reask(self) -> None:
        result, asked, said = self.run_confirm(["", "y"])
        self.assertTrue(result)
        self.assertEqual(2, len(asked))
        self.assertEqual(["Please type y or n."], said)

    def test_n_and_no_are_no_and_yes_is_yes(self) -> None:
        self.assertFalse(self.run_confirm(["n"])[0])
        self.assertFalse(self.run_confirm(["No"])[0])
        self.assertTrue(self.run_confirm([" YES "])[0])

    def test_three_blanks_is_no(self) -> None:
        result, asked, _said = self.run_confirm(["", "", "", "y"])
        self.assertFalse(result)
        self.assertEqual(3, len(asked))

    def test_end_of_input_is_no(self) -> None:
        self.assertFalse(self.run_confirm([])[0])
        self.assertFalse(self.run_confirm(["", EOFError()])[0])


class DiscardTests(unittest.TestCase):
    def test_a_non_tty_is_a_no_op(self) -> None:
        with patch("termios.tcflush") as flush:
            self.assertTrue(discard_typed_ahead(io.StringIO("typed")))
        flush.assert_not_called()

    def test_an_os_error_is_false(self) -> None:
        class Fake:
            def isatty(self) -> bool:
                return True

            def fileno(self) -> int:
                return 99
        with patch("termios.tcflush", side_effect=OSError("no")):
            self.assertFalse(discard_typed_ahead(Fake()))

    def test_a_pty_with_pending_bytes_is_discarded(self) -> None:
        master, slave = os.openpty()
        try:
            stream = os.fdopen(slave, "r", closefd=False)
            os.write(master, b"\n\n")
            time.sleep(0.05)
            self.assertTrue(discard_typed_ahead(stream))
            os.set_blocking(slave, False)
            with self.assertRaises(BlockingIOError):
                os.read(slave, 10)
        finally:
            os.close(master)
            os.close(slave)

    def test_terminal_ask_discards_first(self) -> None:
        order: list[str] = []
        with patch("forgecommand.terminal_input.discard_typed_ahead", lambda *a, **k: order.append("discard") or True), \
                patch("builtins.input", lambda q: order.append("input") or "y"):
            self.assertEqual("y", terminal_ask("Q? "))
        self.assertEqual(["discard", "input"], order)


class WizardAskTests(unittest.TestCase):
    def test_ask_discards_typed_ahead_before_the_prompt_is_written(self) -> None:
        out = io.StringIO()
        order: list[str] = []
        session = setup_wizard.Session.__new__(setup_wizard.Session)
        session.answers, session.interactive, session.read_line, session.out = None, True, None, out
        session.back_enabled = False
        session._draw_prompt = lambda prompt: ""
        session._redraw_prompt = lambda *a: None
        with patch.object(setup_wizard, "discard_typed_ahead", lambda *a, **k: order.append("discard" + str(len(out.getvalue())))), \
                patch.object(setup_wizard.sys, "stdin", io.StringIO("yes\n")):
            self.assertEqual("yes", session.ask("Name: "))
        self.assertEqual(["discard0"], order)
        self.assertEqual("Name: ", out.getvalue())


class DeclineTextTests(service_tests.ServiceStepTests):
    def test_a_no_leads_with_how_to_record_the_service(self) -> None:
        self.service_answer = "n"
        self.assertEqual(1, self.go(["1", "192.0.2.1:9443"]))
        text = self.text
        lead = text.index("Not confirmed, so no service was recorded yet.")
        self.assertLess(lead, text.index("Type the name of the service"))
        self.assertNotIn("by hand", text)

    def test_an_unclear_service_asks_for_the_name_and_does_not_say_the_service_was_declined(self) -> None:
        from forgecommand.worker.service_lookup import LookupRefused
        self.go(["1", "192.0.2.1:9443"], lookup=self.lookup(LookupRefused("Two programs listen there.")))
        self.assertIn("Type the name of the service", self.text)
        self.assertNotIn("Not confirmed, so no service", self.text)
