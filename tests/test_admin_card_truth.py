"""R22-ADMIN-TRUTH-2: what the Admin page's Plan templates card and the guides about the page say, checked against the controller's own judgement.

The card script is cut from ``admin.js`` and run under node with a tiny stand-in page.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from forgecommand.admin import AdminService
from tests import fast_fixtures
from tests.test_plan_templates import TemplateWorld
from tests.test_request_pages import TEMPLATES, parse

ROOT = Path(__file__).resolve().parents[1]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SHELL = r"""
const fs=require('fs');
const source=fs.readFileSync(process.argv[1],'utf8');
const part=source.slice(source.indexOf('/* ---- plan templates (PX-1d)'),source.indexOf('/* ---- end of plan templates'));
const items=JSON.parse(process.argv[2]);
const words=[],buttons=[],levels=[],summary=[];
const node=text=>{if(text)words.push(text);return {children:[],append(...kids){this.children.push(...kids);},replaceChildren(){},hidden:false};};
const target=node();
const stubs={A:{overview:{},mode:'token'},capsView:()=>({plan_templates:items}),groupsView:()=>({}),el:(tag,cls,text)=>node(text),card:(title,standing,opts)=>{levels.push(opts.level);return node(standing);},
  buttonRow:()=>node(),action:label=>{buttons.push(label);return node();},techBlock:()=>node(),mount:()=>{},plural:(n,one,many)=>n+' '+(n===1?one:many),when:value=>value,begin:()=>{},
  say:(key,text)=>{summary.push(text);},$:()=>target,openAction:()=>{},lines:()=>[]};
new Function(...Object.keys(stubs),part+'\nrenderPlanTemplates();')(...Object.values(stubs));
console.log(JSON.stringify({words,buttons,levels,summary}));
"""


def render(case: unittest.TestCase, items: list[dict]) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", SHELL, str(TEMPLATES / "admin.js"), json.dumps(items)], capture_output=True, text=True, timeout=90)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class PlanTemplateCardTests(TemplateWorld):
    def rows(self) -> list[dict]:
        return AdminService.plan_templates_overview(__import__("types").SimpleNamespace(db=self.db, _clock=self.clock))

    def test_a_template_with_a_usable_token_shows_in_force(self) -> None:
        self.confirm("dana-phone", self.spec())
        shown = render(self, self.rows())
        self.assertEqual(["1 template · 1 usable"], shown["summary"])
        self.assertIn("Plan template · usable", shown["words"])
        self.assertEqual([""], shown["levels"])
        self.assertEqual(["Change", "Revoke"], shown["buttons"])
        self.assertNotIn("has no active access token", " ".join(shown["words"]))

    def test_a_template_whose_principal_lost_its_token_does_not_show_in_force(self) -> None:
        made = self.confirm("dana-phone", self.spec())
        self.service.token_store.revoke(self.robot_token.split(".")[1], actor="test", reason="no longer used")
        with self.db.transaction() as connection:
            refusals = self.templates.judge(connection, made["template_id"], principal_id="example-automation", target=self.spec()["target"], risk="LOW")
        self.assertEqual(1, len(refusals), refusals)
        self.assertIn("has no active access token with the job:submit scope", refusals[0])      # the controller refuses every job under it
        rows = self.rows()
        self.assertEqual(("IN_FORCE", False), (rows[0]["standing"], rows[0]["principal_has_token"]))
        shown = render(self, rows)
        self.assertEqual(["1 template · 0 usable"], shown["summary"])
        self.assertNotIn("Plan template · usable", shown["words"])
        self.assertIn("Plan template · cannot start work: its principal has no usable job:submit token", shown["words"])
        self.assertEqual(["amber"], shown["levels"])
        self.assertIn("The principal example-automation has no active access token with the job:submit scope, so every job under this template is refused.", " ".join(shown["words"]))

    def test_a_revoked_template_offers_no_change_because_the_controller_refuses_it(self) -> None:
        made = self.confirm("dana-phone", self.spec())
        self.revoke("dana-phone", made["template_id"])
        self.assertIn("was revoked, so it cannot be changed", self.templates.refusal_for_state(made["template_id"], self.spec()))
        shown = render(self, self.rows())
        self.assertEqual([], shown["buttons"])
        self.assertIn("A revoked template cannot be changed. To allow this work again, select Add a plan template.", shown["words"])

    def test_a_template_for_a_repository_that_is_gone_does_not_speak_of_a_group(self) -> None:
        self.confirm("dana-phone", self.spec())
        row = {**self.rows()[0], "standing": "MEMBERS_CHANGED"}
        shown = render(self, [row])
        self.assertIn("Plan template · not usable: the repository is no longer registered", shown["words"])
        shown = render(self, [{**row, "target_kind": "group"}])
        self.assertIn("Plan template · not usable: the repositories in its group changed, so it needs confirming again", shown["words"])


class TabCountTests(unittest.TestCase):
    def test_the_guides_name_every_tab_the_page_has(self) -> None:
        html, collector = parse("admin.html")
        tabs = [attrs["data-tab"] for _tag, attrs in collector.tags if attrs.get("role") == "tab"]
        labels = re.findall(r'class="admin-tab"[^>]*><span class="admin-tab-label">([^<]+)</span>', html)
        self.assertEqual(len(tabs), len(labels))
        count = {5: "five", 6: "six", 7: "seven", 8: "eight"}[len(tabs)]
        for path, opening in (("docs/guides/admin-page.md", "The page is organized in " + count + " tabs:"),):
            text = (ROOT / path).read_text(encoding="utf-8")
            self.assertIn(opening, text, path)
            paragraph = " ".join(text[text.index(opening):].split("\n\n")[0].split())
            for label in labels:
                self.assertIn("**" + label + "**", paragraph, path)


if __name__ == "__main__":
    unittest.main()
