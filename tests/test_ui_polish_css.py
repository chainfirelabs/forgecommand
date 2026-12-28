"""UI polish: the Status page health summary button and the selected page in the Docs document list.

The button under the Health cards is smaller than the page-level buttons and takes the default (filled) button colours, with no colour of its own.  The
selected document in the Docs list is marked by its fill, its weight and aria-current, and carries no edge: no border, outline, shadow or pseudo-element.
Under forced colours or more contrast the selection keeps a visible border, because the fill is not drawn there.
"""
from __future__ import annotations

import re
import unittest
from importlib.resources import files

TEMPLATES = files("forgecommand").joinpath("templates")
CSS = TEMPLATES.joinpath("dashboard.css").read_text(encoding="utf-8")
STATUS = TEMPLATES.joinpath("status.html").read_text(encoding="utf-8")
DOCS_HTML = TEMPLATES.joinpath("docs.html").read_text(encoding="utf-8")
DOCS_JS = TEMPLATES.joinpath("docs.js").read_text(encoding="utf-8")

MEDIA_HIGH_CONTRAST = "@media (prefers-contrast:more),(forced-colors:active){"


def plain_rules(selector_part: str) -> list[str]:
    """Bodies of the rules outside any @media block whose selector list contains the text (rules inside a block are matched with no leading brace)."""
    out = []
    for line in CSS.splitlines():
        if line.lstrip().startswith("@media"):
            continue
        out.extend(body for selectors, body in re.findall(r"([^{}]*)\{([^{}]*)\}", line) if selector_part in selectors)
    return out


def px(value: str) -> float:
    number = float(re.match(r"[\d.]+", value).group())
    return number * 16 if value.endswith("rem") else number


class HealthSummaryButtonTests(unittest.TestCase):
    def test_the_button_is_a_default_button_not_the_grey_secondary(self) -> None:
        tag = re.search(r'<button[^>]*id="health-others-open"[^>]*>', STATUS)
        self.assertIsNotNone(tag)
        self.assertNotIn("secondary", tag.group(0))

    def test_the_button_rule_makes_it_smaller_than_the_page_buttons(self) -> None:
        bodies = plain_rules(".health-others button")
        self.assertTrue(bodies, "no .health-others button rule")
        body = ";".join(bodies)
        height = re.search(r"min-block-size:([\d.]+(?:px|rem))", body)
        self.assertIsNotNone(height, "the rule does not lower min-block-size")
        self.assertLess(px(height.group(1)), 44)
        self.assertGreaterEqual(px(height.group(1)), 32, "a target below 32 px is too small to press")
        size = re.search(r"font-size:([\d.]+)rem", body)
        self.assertIsNotNone(size, "the rule does not lower the text size")
        self.assertLess(float(size.group(1)), 1)
        pad = re.search(r"padding:([\d.]+)rem ([\d.]+)rem", body)
        self.assertIsNotNone(pad)
        self.assertLess(float(pad.group(1)), 0.6)

    def test_the_button_rule_adds_no_colour_of_its_own(self) -> None:
        body = ";".join(plain_rules(".health-others button"))
        for prop in ("background", "color", "border"):
            self.assertNotIn(prop, body, f"the rule sets {prop}: the button takes the default button colours")
        self.assertNotRegex(body, r"#[0-9a-fA-F]{3,8}\b|rgb\(|hsl\(")

    def test_the_default_button_rule_is_unchanged(self) -> None:
        self.assertIn("button{min-block-size:44px;min-inline-size:44px;padding:.6rem 1rem;border:1px solid var(--primary);border-radius:var(--radius-sm);background:var(--primary);color:var(--on-primary)", CSS)


class DocsSelectedPageTests(unittest.TestCase):
    def selected_rules(self) -> list[str]:
        return plain_rules(".chap a[aria-current]")

    def test_the_selected_page_keeps_its_fill_and_weight(self) -> None:
        body = ";".join(self.selected_rules())
        self.assertIn("background:color-mix(in srgb,var(--primary) 20%,transparent)", body)
        self.assertIn("font-weight:700", body)

    def test_the_selected_page_has_no_edge(self) -> None:
        body = ";".join(self.selected_rules())
        for edge in ("border", "outline", "box-shadow", "inset", "background-image", "linear-gradient"):
            self.assertNotIn(edge, body)
        for selectors, _ in re.findall(r"([^{}\n]*)\{([^{}]*)\}", CSS):
            if ".chap" in selectors:
                self.assertNotIn("::before", selectors)
                self.assertNotIn("::after", selectors)

    def test_no_script_or_markup_draws_an_edge_on_the_list(self) -> None:
        for source in (DOCS_HTML, DOCS_JS):
            self.assertNotRegex(source, r"chap[^\n]{0,200}(border-left|border-inline-start|box-shadow)")
        self.assertNotIn("style=", re.search(r'<div id="docs-chapters"[^>]*>', DOCS_HTML).group(0))

    def test_aria_current_is_still_set_on_the_selected_page(self) -> None:
        self.assertIn("if(entry.id===D.current)link.setAttribute('aria-current','page')", DOCS_JS)

    def test_the_keyboard_focus_ring_sits_inside_the_scrolling_lists(self) -> None:
        """The list boxes scroll, so an outside ring is cut to a sliver along the left edge of the item; an inside ring stays whole and stays a focus indicator."""
        body = ";".join(plain_rules(".chap a:focus-visible"))
        self.assertIn("outline-offset:-3px", body)
        self.assertNotIn("outline:none", body)
        self.assertNotIn("outline:0", body)
        self.assertIn("a:focus-visible", CSS)

    def test_the_selection_stays_visible_under_forced_colors_and_more_contrast(self) -> None:
        self.assertIn(MEDIA_HIGH_CONTRAST + ".chap a[aria-current]{border:2px solid currentColor}", CSS)


if __name__ == "__main__":
    unittest.main()
