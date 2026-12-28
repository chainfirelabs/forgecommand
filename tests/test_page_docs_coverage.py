"""R22: every page, card and sub-card title the product draws is a heading, in the same words, in a document the Docs page shows.

scripts/page_title_inventory.py lists the titles. ALLOWED holds the ones that have no guide yet: write the heading, then delete the line.
"""
from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Titles with no guide yet, one (page, title) per line, grouped by page.
ALLOWED: tuple[tuple[str, str], ...] = ()

# Titles whose words also head a section about another page. Each must be a heading in its own page's guide.
PINNED: dict[tuple[str, str], str] = {
    ("account", "Change your password"): "docs/guides/password-authenticator.md",
    ("sign-in", "Sign in with your password"): "docs/guides/sign-in.md",
    ("skills", "Approve a script"): "docs/guides/approve-a-script.md",
    ("skills", "Skills"): "docs/guides/skills.md",
    ("skills", "Skills and Tools"): "docs/guides/skills.md",
    ("status", "Fleet and qualification"): "docs/guides/read-status.md",
    ("status", "Status"): "docs/guides/read-status.md",
}


def load_inventory():
    spec = importlib.util.spec_from_file_location("page_title_inventory", ROOT / "scripts" / "page_title_inventory.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def words(title: str) -> tuple[str, ...]:
    """The words of a title or heading, without case or punctuation."""
    return tuple(re.findall(r"\w+(?:'\w+)*", title.casefold().replace("’", "'")))


def headings_in(markdown: str) -> set[tuple[str, ...]]:
    found: set[tuple[str, ...]] = set()
    fence = ""
    for line in markdown.splitlines():
        mark = re.match(r"\s{0,3}(`{3,}|~{3,})", line)
        if mark:
            if not fence:
                fence = mark.group(1)
            elif mark.group(1).startswith(fence):
                fence = ""
            continue
        heading = None if fence else re.match(r"\s{0,3}#{1,6}\s+(.*?)(?:\s+#+)?\s*$", line)
        if heading:
            text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading.group(1))      # a link counts by its words
            found.add(words(text.replace("`", "").replace("*", "")))
    return found


def documented_headings() -> set[tuple[str, ...]]:
    found: set[tuple[str, ...]] = set()
    for line in (ROOT / "docs" / "USER-DOCS.txt").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            found |= headings_in((ROOT / line.strip()).read_text(encoding="utf-8"))
    return found


def missing_titles(titles, headings, allowed) -> list[str]:
    return [f"{page}: {title}" for page, title in titles if words(title) not in headings and (page, title) not in allowed]


def outdated_allowances(titles, headings, allowed) -> list[str]:
    return [f"{page}: {title}" for page, title in allowed if (page, title) not in titles or words(title) in headings]


class PageDocsCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.titles = load_inventory().inventory(ROOT / "src" / "forgecommand" / "templates")
        cls.headings = documented_headings()

    def test_every_title_has_a_heading_in_a_shown_document(self) -> None:
        found = missing_titles(self.titles, self.headings, set(ALLOWED))
        if found:
            self.fail("\n" + "\n".join(found))

    def test_no_allowance_is_out_of_date(self) -> None:
        """An allowance line goes once its title has a heading, or once no page draws that title."""
        found = outdated_allowances(set(self.titles), self.headings, ALLOWED)
        if found:
            self.fail("\n" + "\n".join(found))

    def test_each_allowance_is_listed_once_and_grouped_by_page(self) -> None:
        self.assertEqual(len(ALLOWED), len(set(ALLOWED)))
        pages = [page for page, _title in ALLOWED]
        self.assertEqual(sorted(pages), pages)

    def test_a_pinned_title_has_a_heading_in_its_own_guide(self) -> None:
        for (page, title), guide in PINNED.items():
            with self.subTest(page=page, title=title):
                self.assertIn((page, title), self.titles)
                self.assertIn(words(title), headings_in((ROOT / guide).read_text(encoding="utf-8")))

    def test_negative_control_an_undocumented_title_is_reported(self) -> None:
        headings = headings_in("# Plan templates\n\n```\n# Zebra counters\n```\n")
        titles = [("admin", "Plan templates"), ("admin", "Zebra counters"), ("admin", "Plan")]
        self.assertEqual(["admin: Zebra counters", "admin: Plan"], missing_titles(titles, headings, set()))
        self.assertEqual(["admin: Plan"], missing_titles(titles, headings, {("admin", "Zebra counters")}))

    def test_braces_in_a_heading_are_plain_text(self) -> None:
        headings = headings_in("## Zebra counters\n### Cage {sizes}\n")
        self.assertEqual({("zebra", "counters"), ("cage", "sizes")}, headings)

    def test_negative_control_a_documented_or_vanished_allowance_is_reported(self) -> None:
        headings = headings_in("## What are [these](guide.md)? ##\n")
        titles = {("admin", "What are these?"), ("admin", "Zebra counters")}
        allowed = (("admin", "What are these?"), ("admin", "Zebra counters"), ("admin", "Gone card"))
        self.assertEqual(["admin: What are these?", "admin: Gone card"], outdated_allowances(titles, headings, allowed))


class PageTitleInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.script = load_inventory()
        cls.titles = cls.script.inventory(ROOT / "src" / "forgecommand" / "templates")

    def test_titles_from_markup_and_from_scripts_are_listed(self) -> None:
        for wanted in (("admin", "Admin"), ("admin", "Plan templates"), ("admin", "Adapters"), ("admin", "Network policy"),
                       ("admin", "Finished worker folders"), ("environments", "Environments"), ("environments", "Your environments"),
                       ("fleet", "Qualification of each role"), ("dashboard", "Decision needed"), ("admin", "About Skills and Tools")):
            self.assertIn(wanted, self.titles)
        self.assertEqual(sorted(set(self.titles)), self.titles)

    def test_placeholders_dialogs_and_hidden_headings_are_not_titles(self) -> None:
        page = ('<h1>Zoo</h1><h2 class="visually-hidden">Unseen</h2><section class="sheet"><h3>Confirm</h3></section>'
                '<h2 class="card-heading"><button><span class="card-title">Cages</span><span class="card-summary">3 open</span></button></h2>')
        self.assertEqual(["Zoo", "Cages"], self.script.scan_html("zoo", page))

    def test_a_title_built_from_data_is_left_out_and_literal_ones_stay(self) -> None:
        source = "function draw(row){card('Policy profile '+row.id,'x');card(row.on?'Switched on':'Switched off','x');infoCard('About '+'cages','a','b');}"
        self.assertEqual(["Switched on", "Switched off", "About cages"], self.script.scan_js("admin.js", source))

    def test_a_call_the_script_cannot_classify_stops_it(self) -> None:
        for name, source in (("admin.js", "function draw(){card(mystery,'x');}"),
                             ("admin.js", "function draw(row){card(row.title||'Cages','x');}"),
                             ("zoo.js", "function draw(box){box.append(el('h3','',label));}"),
                             ("zoo.js", "function draw(box){box.append(el('h3'));}"),
                             ("zoo.js", "function draw(){cardBox('a','Cages','x');}"),
                             ("zoo.js", "function draw(box){box.innerHTML='<h3>Cages</h3>';}")):
            with self.subTest(source=source), self.assertRaises(self.script.InventoryError):
                self.script.scan_js(name, source)

    def test_comments_strings_and_patterns_are_not_read_as_calls(self) -> None:
        source = "/* card(a) */\n// card(b)\nconst said='card(c)';const split=/['\"]card\\(/;\nfunction draw(){card('Cages','x');}"
        self.assertEqual(["Cages"], self.script.scan_js("admin.js", source))


if __name__ == "__main__":
    unittest.main()
