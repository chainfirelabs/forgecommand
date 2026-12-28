"""The conversation on a project page is its own scroll area (issue 179).

The old rules gave the project view only a minimum height, so the column grew with its messages, the conversation never overflowed, the mouse wheel did nothing
inside it and the page scrolled instead, with the sticky message box over the newest message.  These tests read the real style sheet and script and pin the rules
the fix depends on: a content column exactly one window tall while a project shows, a conversation that takes the leftover height and scrolls, a wheel and touch
drag that stop at its ends, a key handler that does the same, a message box that does not float over it, and a newest message that is always laid out whole.
"""
from __future__ import annotations

import re
import unittest
from importlib.resources import files

TEMPLATES = files("forgecommand").joinpath("templates")
CSS = TEMPLATES.joinpath("dashboard.css").read_text(encoding="utf-8")
JS = TEMPLATES.joinpath("dashboard.js").read_text(encoding="utf-8")

SHOWING = "#project-view:not([hidden])"
COLUMN = ".content:has(#project-view:not([hidden]))"


def body_of(selector: str, last: bool = False) -> str:
    """The declarations of the first (or last) rule whose selector list is exactly this text, anywhere in the style sheet (inside a media block too)."""
    found = re.findall(r"(?:^|[{}])\s*" + re.escape(selector) + r"\s*\{([^{}]*)\}", CSS, re.MULTILINE)
    if not found:
        return ""
    return found[-1] if last else found[0]


class ColumnIsOneWindowTallTests(unittest.TestCase):
    def test_the_content_column_is_one_window_tall_while_a_project_shows(self) -> None:
        body = body_of(COLUMN)
        self.assertIn("block-size:100vh;block-size:100dvh", body, "vh first as the fallback, then dvh")
        self.assertIn("min-block-size:0", body, "the old 100vh minimum must not keep the column taller")

    def test_main_takes_what_the_heads_leave_and_the_project_view_fills_it(self) -> None:
        main = body_of(COLUMN + ">main")
        self.assertIn("flex:1 1 0", main)
        self.assertIn("display:flex", main)
        self.assertIn("flex-direction:column", main)
        view = body_of(SHOWING, last=True)
        self.assertIn("flex:1 1 auto", view)
        self.assertIn("min-block-size:0", view, "no window-sized minimum on the view: that was the cause")

    def test_the_old_window_minimum_is_overridden_not_kept_as_the_last_word(self) -> None:
        old = CSS.index(SHOWING + "{display:flex;flex-direction:column;min-block-size:max(calc(100vh - 7rem),38rem)")
        new = CSS.index(SHOWING + "{flex:1 1 auto;min-block-size:0}")
        self.assertGreater(new, old, "the later rule wins at equal specificity")


class ConversationScrollsTests(unittest.TestCase):
    def test_the_panel_takes_the_leftover_height_with_a_floor(self) -> None:
        body = body_of(SHOWING + ">.thread-panel", last=True)
        self.assertIn("flex:1 1 0", body, "a zero basis, so its messages do not size the page")
        self.assertIn("min-block-size:12rem", body)

    def test_the_pane_is_a_scroll_area_that_keeps_its_scrolling_to_itself(self) -> None:
        pane = body_of(".thread")
        self.assertIn("overflow-y:auto", pane)
        self.assertIn("overscroll-behavior:contain", pane)
        self.assertIn("overscroll-behavior-y:contain", CSS)

    def test_the_floor_is_the_same_on_the_wrap_and_the_pane(self) -> None:
        body = body_of(SHOWING + " .thread-panel>.thread-wrap," + SHOWING + " .thread")
        self.assertIn("min-block-size:12rem", body)

    def test_a_phone_keeps_a_taller_floor(self) -> None:
        self.assertRegex(CSS, r"@media \(max-width:39\.99rem\)\{" + re.escape(SHOWING) + r">\.thread-panel,[^{}]*\.thread\{min-block-size:14rem\}")


class NothingCoversTheNewestMessageTests(unittest.TestCase):
    def test_the_message_box_is_not_stuck_over_the_conversation_in_a_short_window(self) -> None:
        self.assertIn("@media (max-height:57.99rem){" + SHOWING + " .compose-area{position:static}}", CSS)

    def test_the_message_box_sits_after_the_conversation_on_a_phone(self) -> None:
        self.assertRegex(CSS, r"@media \(max-width:39\.99rem\)\{[^@]*" + re.escape(SHOWING) + r" \.compose-area\{position:static\}\}")

    def test_the_newest_message_is_always_laid_out_whole(self) -> None:
        self.assertIn(".thread-items>.msg:last-child{content-visibility:visible}", CSS)


class KeysStayInTheConversationTests(unittest.TestCase):
    def test_the_key_handler_is_wired_to_the_pane(self) -> None:
        self.assertIn("thread.addEventListener('keydown',holdThreadKeys)", JS)

    def test_the_handler_stops_scroll_keys_only_at_an_end_of_a_pane_that_scrolls(self) -> None:
        start = JS.index("function holdThreadKeys(event){")
        body = JS[start:JS.index("async function backToNewest", start)]
        for key in ("PageDown", "End", "ArrowDown", "PageUp", "Home", "ArrowUp"):
            self.assertIn(f"'{key}'", body)
        self.assertIn("event.target!==box", body, "a key typed in a button or link inside the pane is left alone")
        self.assertIn("box.scrollHeight<=box.clientHeight+1", body, "a pane that does not scroll leaves the key to the page")
        self.assertIn("bottomGap()<=1", body)
        self.assertIn("box.scrollTop<=0", body)
        self.assertIn("event.preventDefault()", body)


if __name__ == "__main__":
    unittest.main()
