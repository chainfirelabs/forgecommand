"""R22-DASHBOARD-POLISH-1, part A (issue rows 74-77, 80, 81, 83, 86, 89): no private-information banner, no explanatory footer note, no colored left edge, and marked state names."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


def read(name: str) -> str:
    return (TEMPLATES / name).read_text(encoding="utf-8")


def sources(*suffixes: str) -> list[Path]:
    return sorted(path for path in TEMPLATES.iterdir() if path.suffix in suffixes)


def luminance(color: str) -> float:
    parts = [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]
    red, green, blue = [part / 12.92 if part <= 0.03928 else ((part + 0.055) / 1.055) ** 2.4 for part in parts]
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def contrast(first: str, second: str) -> float:
    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


class RemovedTextTests(unittest.TestCase):
    def test_no_page_shows_the_private_information_banner(self) -> None:
        for path in sources(".html", ".js"):
            self.assertNotIn("This page shows private information", path.read_text(encoding="utf-8"), path.name)
        self.assertEqual(["admin.html"], [path.name for path in sources(".html") if 'id="boundary"' in path.read_text(encoding="utf-8")])
        self.assertIn('<p id="boundary" class="boundary" role="status" aria-live="polite" hidden></p>', read("admin.html"))
        self.assertIn("Only the emergency administrator can sign in here.", read("admin.js"))      # the element is still used for this
        for name in ("dashboard.js", "status.js"):
            self.assertNotIn("X-ForgeCommand-Data-Boundary", read(name), name)

    def test_no_page_has_an_explanatory_footer_note_or_a_time_zone_line(self) -> None:
        for path in sources(".html", ".js", ".css"):
            source = path.read_text(encoding="utf-8")
            for gone in ("page-note", "clock-note", "clockNote", "Times on this page are in your time zone"):
                self.assertNotIn(gone, source, (path.name, gone))
        for path in sources(".html"):
            source = path.read_text(encoding="utf-8")
            if "<footer>" in source:
                self.assertIn('class="brand-footer"', source, path.name)


class LeftEdgeTests(unittest.TestCase):
    def test_only_the_contents_divider_draws_a_left_edge(self) -> None:
        found = []
        for path in sources(".css", ".html"):
            for rule in re.findall(r"([^{}]*)\{([^{}]*)\}", path.read_text(encoding="utf-8")):
                if re.search(r"border-(inline-start|left)(-[a-z]+)?\s*:", rule[1]):
                    found.append(rule[0].strip().splitlines()[-1])
        self.assertEqual([".toc"], found)

    def test_each_state_that_had_an_edge_still_says_itself_in_words(self) -> None:
        css = read("dashboard.css")
        for selector in (".safety-bar[data-level=red] .bar-health::before", ".card-summary[data-level=red]:not(:empty)::before"):
            self.assertIn(selector, css)
        self.assertIn("link.textContent='Health: '+word", read("shell.js"))
        self.assertIn("text(row.state_word)+' · '+(LEVEL_TEXT[row.level]||'Unknown')", read("status.js"))
        self.assertIn("(task.running?'Running now: ':'')+text(task.state_label)", read("dashboard.js"))
        self.assertIn("head.append(pill(spec[0],spec[1])", read("environments.js"))


class StateNameTests(unittest.TestCase):
    def test_the_cancellation_log_marks_each_state_name_with_one_class(self) -> None:
        html = read("status.html")
        self.assertNotIn("They are never mixed up.", html)
        marked = re.findall(r'<span class="state-name">([^<]+)</span>', html)
        self.assertEqual(["Canceled", "Failed", "Stopped", "Blocked", "Needs a person"], marked)
        self.assertNotRegex(html, r'class="state-name"[^>]*style=')

    def test_the_class_is_bold_italic_theme_orange_and_readable(self) -> None:
        css = read("dashboard.css")
        rule = re.search(r"\.state-name\{([^}]*)\}", css)
        self.assertIsNotNone(rule)
        for declaration in ("font-weight:700", "font-style:italic", "color:var(--accent-text)"):
            self.assertIn(declaration, rule.group(1))
        tokens = {name: re.search(r"--%s:(#[0-9a-f]{6})" % name, css).group(1) for name in ("accent-text", "surface", "bg")}
        for background in ("surface", "bg"):
            self.assertGreaterEqual(contrast(tokens["accent-text"], tokens[background]), 4.5, background)


class SkillsAndToolsNameTests(unittest.TestCase):      # part B, row 82
    def test_one_sidebar_entry_and_the_page_title_say_skills_and_tools(self) -> None:
        chrome = read("chrome.html")
        self.assertRegex(chrome, r'<a id="tab-skills" href="/skills" hidden><svg class="ic".*?</svg><span class="label">Skills and Tools</span></a>')
        for path in sources(".html", ".js"):
            self.assertNotIn("tab-connections", path.read_text(encoding="utf-8"), path.name)
        page = read("skills.html")
        self.assertIn("<title>ForgeCommand: Skills and Tools</title>", page)
        self.assertIn("<h1>Skills and Tools</h1>", page)
        self.assertIn('<section id="connections" class="panel" aria-labelledby="connections-heading">', page)
        self.assertIn(">Tool connections</h2>", page)


class DocsPageTextTests(unittest.TestCase):      # rows 84, 85, 87
    def test_the_docs_page_drops_its_style_claim_the_search_note_and_the_source_fold(self) -> None:
        page = read("docs.html")
        self.assertIn('<p class="quiet">The guides and operator reference that came with this release, and documents that were uploaded, synced or mounted.</p>', page)
        self.assertIn('<p id="docs-search-hint" class="quiet">Press / or Ctrl+K to search, and Escape to close the results.</p>', page)
        for gone in ("docs-tech", "Technical details", "Where the documents come from"):
            self.assertNotIn(gone, page)
        self.assertNotIn("docs-tech", read("docs.js"))

    def test_no_guide_claims_its_own_writing_style(self) -> None:
        root = TEMPLATES.parents[2]
        listed = [line for line in (root / "docs" / "USER-DOCS.txt").read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
        for name in [item for item in listed if item.startswith("docs/guides/")]:
            text = (root / name).read_text(encoding="utf-8")
            for found in re.findall(r"[^.\n]*\bplain(?:[- ]language| words| English)\b[^.\n]*", text):
                self.assertRegex(found, r"[Tt]ype what you want|[Dd]escribe ", name)


class SettingsVersionTests(unittest.TestCase):      # row 93
    def test_no_page_prints_the_stored_settings_version(self) -> None:
        for path in sources(".html", ".js"):
            source = path.read_text(encoding="utf-8")
            for gone in ("Settings version", "(settings version "):
                self.assertNotIn(gone, source, (path.name, gone))
        admin = read("admin.js")
        self.assertNotIn("techBlock('admin:agent-setup'", admin)
        self.assertEqual(2, admin.count("el('p','','The stored settings could not be read.')"))
        words = (TEMPLATES.parent / "settings_import_intent.py").read_text(encoding="utf-8")
        self.assertNotIn("(settings version {", words)


if __name__ == "__main__":
    unittest.main()
