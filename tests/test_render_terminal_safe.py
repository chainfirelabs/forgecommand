"""P10-07: rendered command output and refusals never carry terminal control sequences to the operator's terminal."""
from __future__ import annotations

import unittest

from forgecommand import render

HOSTILE = "ok\x1b[2J\x1b[31mred\x1b[0m\x1b]0;owned\x07\x07bell\rback\x9b1Abidi‮evil\x00end"


class TerminalSafeTest(unittest.TestCase):
    def assert_clean(self, text: str) -> None:
        for bad in ("\x1b", "\x07", "\r", "\x9b", "‮", "\x00"):
            self.assertNotIn(bad, text)

    def test_filter_removes_sequences_and_keeps_layout(self) -> None:
        cleaned = render.terminal_safe(HOSTILE + "\n\tnext line")
        self.assertEqual(cleaned, "okredbellbackbidievilend\n\tnext line")
        self.assertNotIn("owned", cleaned)          # an OSC title-setting sequence goes whole, not just its ESC
        self.assertNotIn("[2J", cleaned)

    def test_render_scalar_dict_and_list(self) -> None:
        for result in (HOSTILE, {"title": HOSTILE, "items": [HOSTILE]}, [{"message": HOSTILE}]):
            text = render.render(("task", "show"), result)
            self.assert_clean(text)

    def test_render_error_message(self) -> None:
        text = render.render_error("TASK_UNKNOWN", HOSTILE)
        self.assert_clean(text)
        self.assertTrue(text.startswith("Refused: "))
        text = render.render_error("DATABASE_MISSING", "no database\x1b[8m")
        self.assert_clean(text)
        self.assertIn("\nWhat to do next:\n", text)

    def test_plain_text_unchanged(self) -> None:
        plain = "Task 7 is waiting for review.\n\tNext: forgecommand task show 7 — café ✓"
        self.assertEqual(render.terminal_safe(plain), plain)


if __name__ == "__main__":
    unittest.main()
