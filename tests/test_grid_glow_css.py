"""The ECO-D-567 grid and glow block sits last in both stylesheets and switches off for contrast, forced colours and print."""

import re
import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent.parent / "src" / "forgecommand" / "templates"
MARKER = "/* ECO-D-567"
OFF_QUERY = "@media (prefers-contrast:more),(forced-colors:active),print{"


def read_block(name):
    text = (TEMPLATES / name).read_text(encoding="utf-8")
    assert text.count(MARKER) == 1, name
    return text, text[text.index(MARKER):]


class GridGlowTests(unittest.TestCase):
    def test_dashboard_block_is_last_and_complete(self):
        text, block = read_block("dashboard.css")
        for token in ("--glow-1", "--glow-2", "--glow-map", "--grid-line"):
            self.assertEqual(len(re.findall(token + r":", text)), 1, token)
        self.assertIn(".signin-wrap::after{", block)
        self.assertIn(".empty::after{", block)
        self.assertIn("body.bare .content{background:none}", block)
        self.assertIn("64px 64px", block)
        self.assertIn("32px 32px", block)
        self.assertEqual(block.count("z-index:-1"), 2)
        self.assertTrue(block.rstrip().endswith("}"))
        self.assertIn(OFF_QUERY, block)
        off = block[block.index(OFF_QUERY):]
        self.assertIn(".content{background:none}", off)
        self.assertIn(".signin-wrap::after,.empty::after{display:none}", off)
        self.assertEqual(off.count("@media"), 1)
        self.assertEqual(off.strip().count("\n"), 0, "the query must be the last rule")

    def test_map_block_is_last_and_complete(self):
        _text, block = read_block("agent-map.css")
        self.assertIn(".map-stage{background:radial-gradient(", block)
        self.assertIn("var(--glow-map)", block)
        self.assertEqual(block.count("64px 64px"), 2)
        self.assertIn(",var(--stage-bg)}", block)
        self.assertIn(OFF_QUERY + ".map-stage{background:var(--bg)}", block)
        self.assertEqual(block.strip().splitlines()[-1].startswith(OFF_QUERY), True)

    def test_map_shapes_let_the_stage_show(self):
        _text, block = read_block("agent-map.css")
        self.assertIn(".map-background{fill:transparent}", block)
        self.assertIn(".map-dot{opacity:.2}", block)

    def test_stage_bg_token_is_defined_once_in_the_root_rule(self):
        text, block = read_block("dashboard.css")
        self.assertEqual(text.count("--stage-bg:#121212"), 1)
        self.assertEqual(len(re.findall(r"--stage-bg:", text)), 1)
        # The raw colour sits in the first token rule: the FC-32.1a part of the file takes tokens only.
        root = re.search(r":root\{[^}]*\}", text).group(0)
        self.assertIn("--stage-bg:#121212", root)
        self.assertNotIn("#121212", block)

    def test_off_query_restores_the_map_shapes(self):
        _text, block = read_block("agent-map.css")
        last = block.strip().splitlines()[-1]
        self.assertTrue(last.startswith(OFF_QUERY))
        self.assertIn(".map-stage{background:var(--bg)}", last)
        self.assertIn(".map-background{fill:var(--bg)}", last)
        self.assertIn(".map-dot{opacity:.45}", last)

    def test_no_side_only_borders_in_either_block(self):
        for name in ("dashboard.css", "agent-map.css"):
            _text, block = read_block(name)
            self.assertNotRegex(block, r"border-(inline|left|right)")
            self.assertNotRegex(block, r"(?<![\w-])border:")

    def test_empty_box_keeps_its_own_box(self):
        _text, block = read_block("dashboard.css")
        rules = re.findall(r"\.empty\{[^}]*\}", block)
        self.assertEqual(rules, [".empty{position:relative;isolation:isolate}"])


if __name__ == "__main__":
    unittest.main()
