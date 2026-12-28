"""FC-32.1d tester probe: collapse and expand "Your projects" (verification gaps; not product tests).

Each test names the acceptance criterion or invariant it checks.  A failing test here is a finding, marked in its docstring.
"""
from __future__ import annotations

import json
import os
import re
import unittest
from pathlib import Path

from forgecommand import ui_layouts
from forgecommand.ui_layouts import clean_folders
from tests import fast_fixtures
from tests.test_sidebar_folders import PAGE, FolderWorld, folder
from tests.test_sidebar_folders_page import PROJECTS_OPEN, page
from tests.work_page_world import TEMPLATES
from tests.composed_pages import page_text

REPO = Path(__file__).resolve().parents[1]
STYLE = TEMPLATES / "dashboard.css"
DOCS = REPO / "docs"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ProbeIntentTests(FolderWorld):
    """Criterion 4 and the intent invariants of FC-32.1d."""

    def post_layout(self, device: str, page_name: str, params: dict) -> tuple[int, dict]:
        envelope = self.service.new_envelope("ui.layout.save", page_name, params, idempotency_key="fo-" + os.urandom(8).hex())
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_agent_map_refuses_projects_open_and_stores_nothing(self) -> None:
        """Criterion 4 (page scope): projects_open on the agent-map page is refused with 400 and nothing is stored."""
        before = self.sql("SELECT COUNT(*) FROM ui_layouts")
        status, body = self.post_layout("alice-phone", "agent-map", {"positions": {}, "expected_version": 0, "projects_open": False})
        self.assertEqual(400, status, body)
        self.assertIn("projects_open", json.dumps(body))
        self.assertEqual(before, self.sql("SELECT COUNT(*) FROM ui_layouts"))

    def test_non_boolean_values_are_refused_and_do_not_bump_the_version(self) -> None:
        """Criterion 4: null, "false", 1, 0, [] refused with 400; version unchanged; a valid save then succeeds on the same version."""
        self.must_save("alice-phone", [folder()], 0)
        before = self.stored()
        for value in (None, "false", 1, 0, []):
            with self.subTest(value=value):
                status, body = self.save("alice-phone", [folder()], 1, projects_open=value)
                self.assertEqual(400, status, body)
                self.assertEqual(before, self.stored())
        self.must_save_with("alice-phone", [folder()], 1, projects_open=False)
        self.assertEqual(2, self.folders("alice-phone")[1]["version"])

    def test_a_refused_folder_save_that_carries_projects_open_stores_neither_part(self) -> None:
        """Criterion 4: a folder save refused for a project the reader cannot read stores no folders and no projects_open."""
        self.must_save("alice-phone", [folder()], 0)
        before = self.stored()
        status, body = self.save("alice-phone", [folder(projects=[self.missing])], 1, projects_open=False)
        self.assertEqual(400, status, body)
        self.assertEqual(before, self.stored())
        self.assertNotIn("projects_open", self.folders("alice-phone")[1])

    def test_an_unknown_extra_top_level_param_next_to_projects_open_is_refused(self) -> None:
        """Criterion 4 (unknown key): an extra parameter beside a valid projects_open is refused and nothing is stored."""
        self.must_save("alice-phone", [folder()], 0)
        before = self.stored()
        status, body = self.save("alice-phone", [folder()], 1, projects_open=True, collapsed=True)
        self.assertEqual(400, status, body)
        self.assertEqual(before, self.stored())

    def test_a_save_without_the_key_after_a_collapse_keeps_the_stored_choice(self) -> None:
        """Invariant: an old page's save (no key) keeps the stored value, and the read still says so."""
        self.must_save_with("alice-phone", [folder()], 0, projects_open=False)
        self.must_save("alice-phone", [folder(name="Other")], 1)
        body = self.folders("alice-phone")[1]
        self.assertEqual((False, "Other"), (body.get("projects_open"), body["folders"][0]["name"]))

    def test_the_stored_document_keeps_projects_open_as_a_top_level_boolean_only(self) -> None:
        """Invariant: the document shape is the folders plus one optional boolean key; nothing else is written."""
        self.must_save_with("alice-phone", [folder(projects=[self.mine[0]])], 0, projects_open=True)
        self.assertEqual({"folders": [folder(projects=[self.mine[0]])], "projects_open": True}, json.loads(self.stored()[0][3]))

    def test_an_older_release_reads_the_folders_of_a_document_that_carries_the_key(self) -> None:
        """Invariant (older-release compatibility): the HEAD read path is clean_folders(doc.get("folders")); it must accept the document with projects_open and return the folders with their projects."""
        self.must_save_with("alice-phone", [folder(projects=[self.mine[0]])], 0, projects_open=False)
        document = json.loads(self.stored()[0][3])
        self.assertEqual([folder(projects=[self.mine[0]])], clean_folders(document.get("folders")))

    def test_a_projects_open_value_stored_by_hand_as_a_string_is_read_as_absent(self) -> None:
        """Invariant: a stored non-boolean reads as absent (open) and is not echoed."""
        self.must_save("alice-phone", [folder()], 0)
        self.raw("UPDATE ui_layouts SET layout_json=? WHERE page=?", json.dumps({"folders": [folder()], "projects_open": 0}), PAGE)
        body = self.folders("alice-phone")[1]
        self.assertNotIn("projects_open", body)
        self.assertEqual([folder()], body["folders"])


class ProbeDocsTests(unittest.TestCase):
    """Criterion 5 / docs: the one-sentence claims exist and match the code."""

    def read(self, relative: str) -> str:
        return (REPO / relative).read_text(encoding="utf-8")

    def test_the_contract_names_projects_open_in_the_read_and_the_save(self) -> None:
        text = self.read("docs/contracts/work-projects-v1.md")
        self.assertIn("`projects_open` (true or false; absent means open)", text)
        self.assertIn("projects_open must be true or false", self.read("src/forgecommand/ui_layouts.py"))

    def test_the_contract_doc_describes_the_key_and_its_400(self) -> None:
        text = self.read("docs/contracts/work-projects-v1.md")
        self.assertIn("one optional top-level key, `projects_open` (true or false; absent means open)", text)
        self.assertIn('`400` ("projects_open must be true or false...")', text)

    def test_the_work_page_guide_sentence_matches_the_list_contents(self) -> None:
        """Docs claim: the collapse covers the projects, New folder, folders, Archived and Recently deleted, and the badge counts projects with decisions waiting."""
        text = self.read("docs/guides/project-controls.md")
        self.assertIn("\"Your projects\" in the sidebar is a button.", text)
        js = self.read("src/forgecommand/templates/sidebar.js")
        for label in ("New folder", "Archived", "Recently deleted"):
            self.assertIn(label, js)
        self.assertIn("It collapses and expands the whole list: the projects, New folder, your folders, Archived and Recently deleted.", text)

    def test_the_module_docstring_names_the_key(self) -> None:
        text = self.read("src/forgecommand/ui_layouts.py")
        self.assertIn("``projects_open`` (true or false; absent means open)", text)


class ProbeMarkupTests(unittest.TestCase):
    """Criteria 1 and 6 and the invariants: identical markup on every page, tokens only."""

    def test_every_sidebar_page_carries_identical_toggle_markup(self) -> None:
        pattern = re.compile(r'<p class="group-label"><button type="button" id="nav-projects-toggle".*?</p>')
        found: dict[str, list[str]] = {}
        for path in sorted(TEMPLATES.glob("*.html")):
            html = page_text(path.name)
            if 'id="nav-project-list"' not in html:
                continue
            found[path.name] = pattern.findall(html)
        self.assertGreaterEqual(len(found), 6, sorted(found))
        for name, matches in found.items():
            with self.subTest(page=name):
                self.assertEqual(1, len(matches), "exactly one toggle per page")
        self.assertEqual(1, len({matches[0] for matches in found.values() if matches}), {name: matches for name, matches in found.items()})

    def test_the_new_css_block_uses_only_defined_tokens(self) -> None:
        """Invariant: every var(--x) in the FC-32.1d block is defined on :root; no named colour keyword in the block."""
        css = STYLE.read_text(encoding="utf-8")
        block = css[css.index("FC-32.1d: the"):]
        if "/* ECO-D-567" in block:
            block = block[:block.index("/* ECO-D-567")]
        root = css[css.index(":root{"):css.index("}", css.index(":root{"))]
        defined = set(re.findall(r"--([a-z0-9-]+):", root))
        used = set(re.findall(r"var\(--([a-z0-9-]+)\)", block))
        self.assertEqual(set(), used - defined, "undefined tokens")
        named = re.findall(r"(?<![-\w])(white|black|red|green|blue|gray|grey|silver|yellow|orange|purple|navy|teal|maroon|aqua|fuchsia|lime|olive)(?![-\w])", block, re.I)
        self.assertEqual([], named, "named colour keywords in the new block")


class ProbePageTests(unittest.TestCase):
    """Criteria 1 and 2 on the node harness.  NOTE: the harness's getElementById makes a generic div, so the element's tag is not checked here (the template markup is checked in ProbeMarkupTests); focus and state are."""

    def test_the_heading_is_a_real_button_and_focus_stays_on_it_through_toggles_and_a_failed_save(self) -> None:
        seen = page(self, PROJECTS_OPEN + r"""
FOLDERS=[];VERSION=1;
showOpen([PROJECT(1,{pending_decisions:1})]);await sleep(150);
const b=toggleButton();
b.focus();out.focusStart=doc.activeElement===b;
b.click();out.first={expanded:b.getAttribute('aria-expanded'),hidden:listBox().hidden,same:doc.getElementById('nav-projects-toggle')===b,active:doc.activeElement===b};
b.click();out.second={expanded:b.getAttribute('aria-expanded'),hidden:listBox().hidden,active:doc.activeElement===b};
REFUSE={status:500,body:{error:'server',message:'The controller could not save this. Try again.'}};
b.click();await fire(700);await sleep(80);out.failed={expanded:b.getAttribute('aria-expanded'),hidden:listBox().hidden,active:doc.activeElement===b};
""")
        self.assertTrue(seen["focusStart"])
        self.assertEqual({"expanded": "false", "hidden": True, "same": True, "active": True}, seen["first"])
        self.assertEqual({"expanded": "true", "hidden": False, "active": True}, seen["second"])
        self.assertEqual({"expanded": "false", "hidden": True, "active": True}, seen["failed"], "focus stays after a save that fails")

    def test_a_project_name_with_markup_is_text_while_collapsed(self) -> None:
        """Invariant: names are text, never markup, also in the collapsed list."""
        seen = page(self, PROJECTS_OPEN + r"""
FOLDERS=[];VERSION=1;
showOpen([PROJECT(1,{name:'<img src=x onerror="boom()"><b>Bold</b>',pending_decisions:1})]);await sleep(150);
toggleButton().click();
const list=listBox();out.labels=names(list);out.markup=all(list,x=>x.tag==='img'||x.tag==='b'||x.tag==='script').length;
out.badge=badgeBox().textContent;
""")
        self.assertEqual(['<img src=x onerror="boom()"><b>Bold</b>'], seen["labels"])
        self.assertEqual(0, seen["markup"])
        self.assertEqual(", 1 project has a decision waiting", seen["badge"], "a hidden separator keeps the button name readable")


if __name__ == "__main__":
    unittest.main()
