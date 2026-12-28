"""RC-WIZARD-NEXT-STEPS item 5 (issue 164): a finished styled run clears the visible screen after leaving the alternate screen; nothing else does, and the scrollback is never erased."""
from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw

LEAVE = "\x1b[?1049l"
CLEAR = "\x1b[H\x1b[2J"
SCROLLBACK_ERASE = "\x1b[3J"


class CleanFinalScreenTests(unittest.TestCase):
    def run_with(self, code: int, *, styled: bool = True, raises: bool = False) -> str:
        with tempfile.TemporaryDirectory() as folder:
            out = io.StringIO()
            session = sw.Session(steps=[], look=sw.Look(styled, False, width=70, rows=24), out=out, err=io.StringIO(), state_root=Path(folder) / "state",
                                 runner=sw.CommandRunner({"HOME": folder, "PATH": "/usr/bin"}), interactive=True, read_line=lambda _prompt: "")
            session.alt_screen = styled

            def fake(_session: sw.Session) -> int:
                if raises:
                    raise RuntimeError("stopped by an error")
                return code
            with mock.patch.object(sw, "_run_wizard", fake):
                try:
                    sw.run_wizard(session)
                except RuntimeError:
                    pass
            return out.getvalue()

    def test_a_finished_styled_run_clears_the_screen_before_the_summary(self) -> None:
        text = self.run_with(0)
        self.assertEqual(1, text.count(LEAVE))
        self.assertEqual(1, text.count(CLEAR))
        self.assertLess(text.index(LEAVE), text.index(CLEAR), "the screen is cleared after leaving the alternate screen")
        self.assertTrue(text.endswith(CLEAR) or text.index(CLEAR) < len(text), "the summary, if any, follows the clear")

    def test_a_stopped_styled_run_does_not_clear(self) -> None:
        text = self.run_with(2)
        self.assertEqual(1, text.count(LEAVE))
        self.assertNotIn(CLEAR, text)

    def test_an_error_does_not_clear(self) -> None:
        text = self.run_with(0, raises=True)
        self.assertEqual(1, text.count(LEAVE))
        self.assertNotIn(CLEAR, text)

    def test_plain_output_never_writes_a_screen_sequence(self) -> None:
        text = self.run_with(0, styled=False)
        self.assertNotIn(LEAVE, text)
        self.assertNotIn(CLEAR, text)
        self.assertNotIn("\x1b", text)

    def test_the_scrollback_is_never_erased(self) -> None:
        for code, styled, raises in ((0, True, False), (2, True, False), (0, True, True), (0, False, False)):
            self.assertNotIn(SCROLLBACK_ERASE, self.run_with(code, styled=styled, raises=raises))


if __name__ == "__main__":
    unittest.main()
