"""FC-37.12: every dropdown shows the same arrow, drawn once by the stylesheet."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
CSS = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
START = CSS.index("FC-37.12:")
RULE = CSS[START:CSS.index("/* FC-31.6a:", START)]      # (the rule only: later packages' styles sit below it)
KINDS = ("summary", "button.card-toggle", "button.projects-toggle", ".queued-toggle:not([disabled])", "button.fold-toggle")


class FoldArrowTests(unittest.TestCase):
    def test_one_rule_names_every_kind_closed_and_open(self) -> None:
        for kind in KINDS:
            with self.subTest(kind):
                self.assertIn(kind, next(line for line in RULE.split("\n") if "::before{content" in line))                       # the closed rule
        self.assertIn("transform:rotate(-45deg)", RULE)
        self.assertIn("transform:rotate(45deg)", RULE)
        self.assertIn("details[open]>summary", RULE)
        self.assertIn("[aria-expanded=true]", RULE)
        self.assertIn('content:""', RULE)
        self.assertIn("flex:none", RULE)
        self.assertIn("align-self:center", RULE)
        self.assertIn("border-inline-end:2px solid currentColor", RULE)
        self.assertIn("summary::-webkit-details-marker{display:none}", RULE)
        self.assertIn("list-style:none", RULE)
        self.assertIn("@media (prefers-reduced-motion:reduce)", RULE)
        self.assertFalse(re.search(r"#[0-9a-fA-F]{3,8}(?![\w-])|rgb\(|hsl\(|var\(--", RULE), "no colour or token of its own")

    def test_no_chevron_is_left(self) -> None:
        for path in sorted(TEMPLATES.iterdir()):
            if path.suffix in {".html", ".js", ".css"}:
                with self.subTest(path.name):
                    self.assertNotIn("card-chevron", path.read_text(encoding="utf-8"))
                    self.assertNotIn("projects-chevron", path.read_text(encoding="utf-8"))

    def test_every_summary_site_is_covered_by_the_rule(self) -> None:
        # a <summary> or el/make('summary') anywhere is matched by the bare `summary` selector; list the sites so a new kind is noticed
        sites = []
        for path in sorted(TEMPLATES.iterdir()):
            if path.suffix in {".html", ".js"}:
                text = path.read_text(encoding="utf-8")
                sites += [(path.name, m) for m in re.findall(r"<summary|el\('summary'|make\('summary'", text)]
        self.assertEqual({"admin.js", "agent-map.html", "dashboard.html", "dashboard.js", "fleet.js", "review.js", "sidebar.js", "sign-in.html"}, {name for name, _ in sites})      # (FC-31.8b: review.js draws each list card's closed Technical details, contract item 3; review.js, account.js and skills.js drew a plain Technical details fallback, FC-31.6f1/f2; FC-31.6f4 removed it)

    def test_text_toggles_carry_the_fold_class_and_menus_do_not(self) -> None:
        dash = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        review = (TEMPLATES / "review.js").read_text(encoding="utf-8")
        self.assertEqual(2, dash.count("'secondary fold-toggle'"))
        self.assertEqual(1, review.count("'secondary fold-toggle'"))
        for excluded in ("plus-button", "proj-menu", "info-toggle", "menu-button"):
            self.assertNotIn(excluded, RULE)

    def test_queued_toggle_buttons_are_not_given_a_second_marker(self) -> None:
        html = (TEMPLATES / "dashboard.html").read_text(encoding="utf-8")
        for ident in ("dirs-toggle", "activity-toggle", "queued-toggle"):
            self.assertRegex(html, rf'id="{ident}" type="button" class="[^"]*queued-toggle')


if __name__ == "__main__":
    unittest.main()
