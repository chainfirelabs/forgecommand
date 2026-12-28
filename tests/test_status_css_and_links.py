"""R62-STATUS-CSS-AND-LINKS items 1 and 2: the stylesheet rules and the one markup line they depend on.

The Running now table keeps ordinary words whole; only the id-like cells may wrap anywhere.  The integration and publication records sit at the top of their
columns.  The administrator refusal page puts a normal gap between its two links.
"""
from __future__ import annotations

import re
import unittest
from importlib.resources import files

TEMPLATES = files("forgecommand").joinpath("templates")
CSS = TEMPLATES.joinpath("dashboard.css").read_text(encoding="utf-8")
REFUSAL = TEMPLATES.joinpath("admin-refusal.html").read_text(encoding="utf-8")


def rules(selector_part: str) -> list[str]:
    return [body for selectors, body in re.findall(r"([^{}\n]*)\{([^{}]*)\}", CSS) if selector_part in selectors]


class StatusCssTests(unittest.TestCase):
    def test_the_running_table_does_not_split_ordinary_words(self) -> None:
        mine = [body for body in rules("#running td") if "overflow-wrap:normal" in body]
        self.assertTrue(mine, "no #running td rule keeps ordinary words whole")

    def test_only_the_id_cells_of_the_running_table_wrap_anywhere(self) -> None:
        anywhere = [selectors for selectors, body in re.findall(r"([^{}\n]*)\{([^{}]*)\}", CSS) if "#running" in selectors and "overflow-wrap:anywhere" in body]
        self.assertTrue(anywhere, "a long unbroken id in the running table has no way to wrap")
        for selectors in anywhere:
            self.assertIn("data-label", selectors)

    def test_the_shared_table_rule_is_unchanged(self) -> None:
        self.assertIn(".table-wrap th,.table-wrap td{padding:.7rem;text-align:start;border-block-end:1px solid var(--border);vertical-align:top;overflow-wrap:break-word}", CSS)

    def test_the_two_column_split_keeps_each_column_at_the_top(self) -> None:
        self.assertTrue(any("align-items:start" in body for body in rules(".split{")) or re.search(r"\.split\{[^}]*align-items:start", CSS))


class RefusalLinksTests(unittest.TestCase):
    def test_the_two_links_sit_in_a_buttons_row(self) -> None:
        self.assertTrue(any("align-items:center" in body for body in rules("#refusal-links")), "the refusal links row is not centred")
        self.assertRegex(REFUSAL, r'<p id="refusal-links" class="buttons statement-actions"><a class="button-link" href="/work">Go to Work</a></p>')
        self.assertRegex(CSS, r"\.buttons\{display:flex;flex-wrap:wrap;gap:")


class StatementActionRowTests(unittest.TestCase):
    PAGES = ("admin-refusal.html", "projects-need-sign-in.html", "api-needs-sign-in.html", "api-not-found.html")

    def test_one_rule_centres_the_action_row_of_every_message_card(self) -> None:
        named = [selectors.strip() for selectors, _ in re.findall(r"([^{}\n]*)\{([^{}]*)\}", CSS) if ".statement-actions" in selectors]
        self.assertEqual([".statement-actions .button-link", ".statement-actions"], named, "one shared rule for the action row, and the phone width of its button")
        bodies = [body for selectors, body in re.findall(r"([^{}\n]*)\{([^{}]*)\}", CSS) if selectors.strip() == ".statement-actions"]
        self.assertIn("justify-content:center", bodies[0])
        self.assertIn("flex-direction:column", bodies[0], "the link sits under the button (ECO-D-576)")
        self.assertIn("flex-wrap:nowrap", bodies[0], "a wrapping column would put the link beside the button")
        self.assertIn("align-items:center", bodies[0])
        self.assertNotIn("text-align", bodies[0], "the card text stays left-aligned")

    def test_on_a_phone_the_button_keeps_the_full_card_width(self) -> None:      # ECO-D-576: the approved 390 look, the link centred under it
        self.assertIn("@media (max-width:39.99rem){.button-link{flex:1 1 100%}.statement-actions .button-link{align-self:stretch}", CSS)

    def test_the_rule_sits_beside_the_statement_rules_not_at_the_end(self) -> None:
        self.assertLess(CSS.index(".statement-actions{"), CSS.index(".methods{"))
        self.assertGreater(CSS.index(".statement-actions{"), CSS.index(".signin-wrap.statement{"))

    def test_each_message_card_marks_its_action_row_and_none_is_a_form_row(self) -> None:
        for name in self.PAGES:
            text = TEMPLATES.joinpath(name).read_text(encoding="utf-8")
            self.assertEqual(1, text.count("statement-actions"), name)
            self.assertRegex(text, r'<p [^>]*class="buttons statement-actions"[^>]*>\s*<a class="button-link"', name)
        self.assertNotIn("statement-actions", TEMPLATES.joinpath("sign-in.html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
