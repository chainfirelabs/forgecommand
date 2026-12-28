"""A long command scrolls inside its Docs code box, and the scrollbar wears the box's colors."""

import re
import unittest
from pathlib import Path

CSS = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "forgecommand"
    / "templates"
    / "dashboard.css"
)
SELECTOR = ".prose .code-block pre"
QUERY = "@media (prefers-contrast:more),(forced-colors:active){"


def pre_rules(text):
    pattern = r"(?:^|[{};/])\s*" + re.escape(SELECTOR) + r"\{([^}]*)\}"
    return re.findall(pattern, text, re.M)


class CodeScrollbarTests(unittest.TestCase):
    def setUp(self):
        self.text = CSS.read_text(encoding="utf-8")

    def test_the_box_scrollbar_uses_the_box_colors(self):
        bodies = [
            b
            for b in pre_rules(self.text)
            if "scrollbar-color:var(--line) var(--code-bg)" in b
        ]
        self.assertEqual(len(bodies), 1)

    def test_contrast_and_forced_colors_keep_the_system_scrollbar(self):
        self.assertIn(QUERY + SELECTOR + "{scrollbar-color:auto}}", self.text)

    def test_the_first_root_rule_keeps_its_tokens(self):
        root = re.search(r":root\{[^}]*\}", self.text).group(0)
        self.assertIn("color-scheme:dark", root)
        self.assertIn("--stage-bg", root)

    def test_new_colors_are_tokens_from_the_first_root_rule(self):
        root = re.search(r":root\{[^}]*\}", self.text).group(0)
        values = re.findall(r"scrollbar-color:([^;}]*)", self.text)
        self.assertEqual(len(values), 2)
        for value in values:
            if value == "auto":
                continue
            self.assertNotRegex(value, r"#|rgb|hsl")
            names = re.findall(r"var\((--[\w-]+)\)", value)
            self.assertEqual(len(names), 2, value)
            for name in names:
                self.assertIn(name + ":", root)


if __name__ == "__main__":
    unittest.main()
