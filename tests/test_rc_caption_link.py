"""RC-CAPTION-LINK: the caption under a code box that our tests do not run ends with a link to the guide's "If something goes wrong" section.

The scenarios run docs.js under the same hand-rolled DOM as the other Docs page tests.  The link is only drawn when the guide's own section list has a section with the id `if-something-goes-wrong`; its text is that section's title.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from tests.test_docs_eye_status_views import run_node
from tests.test_request_pages import FAKE_DOM

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
CSS = TEMPLATES / "dashboard.css"

TESTED_BLOCK = "{type:'code',language:'bash',text:'ls'}"
CAPTIONED_BLOCK = "{type:'code',language:'bash',text:'docker ps',not_tested:'needs-docker',not_tested_reason:'needs Docker'}"
PROBLEMS = "{id:'if-something-goes-wrong',title:'If something goes wrong',blocks:[{type:'p',text:'Nothing here.'}]}"
OTHER = "{id:'other',title:'If something goes wrong',blocks:[{type:'p',text:'Not the id.'}]}"


def scenario(extra_sections: str) -> str:
    return FAKE_DOM + r"""
const DOCUMENT={id:'guide',title:'Guide',summary:'s',sections:[{id:'one',title:'One',blocks:[""" + CAPTIONED_BLOCK + "," + TESTED_BLOCK + r"""]}""" + extra_sections + r"""]};
function ser(n){return n.tag==='#text'?n._text:{tag:n.tag,cls:n.className,attrs:n.attrs,text:n._text,kids:n.kids.map(ser)};}
(async()=>{
  Object.keys(ids).forEach(k=>delete ids[k]);
  const w={location:{hash:''},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){},navigator:{}};
  const fetchImpl=async(url)=>{
    if(url==='/api/v1/docs')return response(200,{documents:[{id:'guide',title:'Guide',origin:'shipped',author:null}]});
    if(url==='/api/v1/docs/guide')return response(200,DOCUMENT);
    return response(404,{});};
  doc.getElementById('docs-results').hidden=true;doc.getElementById('docs-unavailable').hidden=true;
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  await sleep(40);
  const art=doc.getElementById('docs-article');
  const captions=all(art,n=>n.tag==='p'&&n.className==='code-caption').map(ser);
  const toc=all(art,n=>n.tag==='a'&&(n.attrs.href||'').startsWith('#guide/')).map(a=>({href:a.attrs.href,text:a.textContent}));
  console.log(JSON.stringify({captions:captions,toc:toc}));
  process.exit(0);
})();
"""


class CaptionLinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.with_problems = None
        cls.without = None
        cls.other_id = None

    def seen(self, name: str, sections: str) -> dict:
        cached = getattr(CaptionLinkTests, name)
        if cached is None:
            cached = run_node(self, scenario(sections), raw=True)
            setattr(CaptionLinkTests, name, cached)
        return cached

    def test_a_caption_in_a_guide_with_a_problems_section_ends_with_a_link_to_it(self) -> None:
        seen = self.seen("with_problems", "," + PROBLEMS)
        self.assertEqual(1, len(seen["captions"]))
        caption = seen["captions"][0]
        self.assertEqual("code-caption-text", caption["kids"][0]["cls"])
        link = caption["kids"][-2]
        self.assertEqual(("a", "doc-link", "If something goes wrong"), (link["tag"], link["cls"], link["text"]))
        self.assertEqual({"href": "#guide/if-something-goes-wrong"}, link["attrs"])
        self.assertIn("If it fails, see ", json.dumps(caption))
        self.assertEqual(".", caption["kids"][-1])
        self.assertIn({"href": "#guide/if-something-goes-wrong", "text": "If something goes wrong"}, seen["toc"])

    def test_a_guide_without_a_problems_section_gets_the_caption_and_no_link(self) -> None:
        seen = self.seen("without", "")
        self.assertEqual(1, len(seen["captions"]))
        caption = seen["captions"][0]
        self.assertEqual(["code-caption-text"], [kid["cls"] for kid in caption["kids"]])
        self.assertNotIn('"tag": "a"', json.dumps(caption))

    def test_a_section_with_the_same_title_but_another_id_gets_no_link(self) -> None:
        seen = self.seen("other_id", "," + OTHER)
        self.assertNotIn('"tag": "a"', json.dumps(seen["captions"][0]))

    def test_the_page_reads_the_section_list_and_hard_codes_no_guide(self) -> None:
        js = (TEMPLATES / "docs.js").read_text(encoding="utf-8")
        self.assertRegex(js, r"doc\.sections\.find\(\w+=>\w+\.id==='if-something-goes-wrong'\)")
        for guide in ("sign-in", "cloud-access", "adapters", "offline-bundle", "update-dependencies-offline", "administer-from-the-cli"):
            self.assertNotIn("'" + guide + "'", js, guide)

    def test_the_link_has_no_new_look_and_keeps_a_coarse_pointer_target_without_growing_the_caption(self) -> None:
        css = CSS.read_text(encoding="utf-8")
        rules = re.findall(r"[^{}]*code-caption a[^{}]*\{[^}]*\}", css)
        self.assertTrue(rules)
        for rule in rules:
            self.assertNotRegex(rule, r"border|color:|background|text-decoration")
        coarse = re.search(r"@media \(pointer:coarse\)\{\.prose \.code-caption a[^{}]*\{[^}]*\}\}", css)
        self.assertIsNotNone(coarse)
        self.assertRegex(coarse.group(0), r"min-block-size:44px|padding-block")
        self.assertRegex(coarse.group(0), r"margin-block:-")


if __name__ == "__main__":
    unittest.main()
