"""RC-DOCS-READER (DOC-19, page half): the Docs page draws list items with child blocks, a start number, table cells with runs, external links and images.

The scenarios run docs.js under the same hand-rolled DOM as the other Docs page tests.  Document text is data: nothing is built from markup.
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

SCENARIO = FAKE_DOM + r"""
const DOCUMENT={id:'reader',title:'Reader',summary:'s',sections:[{id:'one',title:'One',blocks:[
  {type:'steps',items:['First step.','Second step.'],start:3,item_blocks:[[{type:'p',text:'More about it.'},{type:'note',text:'Careful.'},{type:'code',language:'bash',text:'echo hi'}],[]]},
  {type:'list',items:['Alpha','Beta'],item_blocks:[[],[{type:'image',src:'images/sign-in.png',alt:'The sign-in page'}]]},
  {type:'table',header:['Name','Kind'],rows:[['plain','code']],header_runs:[null,[{t:'bold',text:'Kind'}]],row_runs:[[null,[{t:'code',text:'code'},{t:'text',text:' and '},{t:'link',text:'the site',href:'https://example.test/a',external:true}]]]},
  {type:'p',text:'See the site now.',runs:[{t:'text',text:'See '},{t:'link',text:'the site',href:'https://example.test/x',external:true},{t:'text',text:' and '},{t:'link',text:'bad one',href:'javascript:alert(1)',external:true},{t:'text',text:' and '},{t:'link',text:'plain http',href:'http://example.test/y',external:true},{t:'text',text:' and '},{t:'link',text:'ftp one',href:'ftp://example.test/z',external:true}]},
  {type:'image',src:'images/a-b.webp',alt:'Alt words'},
  {type:'image',src:'images/UPPER.png',alt:'no'},
  {type:'image',src:'https://example.test/remote.png',alt:'no'},
  {type:'image',src:'images/../secret.png',alt:'no'},
  {type:'image',src:'images/sub/x.png',alt:'no'},
  {type:'image',src:'images/x.svg',alt:'no'},
  {type:'image',src:'images/x.gif',alt:'no'},
  {type:'image',alt:'no'},
  {type:'list',items:['Outer'],item_blocks:[[{type:'list',items:['nested'],item_blocks:[[]]},{type:'heading',id:'h',text:'no'},{type:'table',header:['a'],rows:[]}]]},
  {type:'code',language:'bash',text:'docker ps',not_tested:'needs-docker',not_tested_reason:'needs Docker'},
  {type:'code',language:'bash',text:'ls'},
  {type:'code',language:'bash',text:'sudo ls',not_tested:'needs-admin'},
  {type:'code',language:'',text:' $ echo  "hi"\n\n\ttab  \n',not_tested_reason:'ignored without a slug'},
  {type:'code',language:'bash',text:'x',not_tested:'needs-docker',not_tested_reason:'r'.repeat(300)}
]}]};
const copied=[];let selected=null;let execResult=true;
const board={writeText:async t=>{copied.push(t);}};
function ser(n){return n.tag==='#text'?n._text:{tag:n.tag,cls:n.className,attrs:n.attrs,text:n._text,kids:n.kids.map(ser)};}
(async()=>{
  Object.keys(ids).forEach(k=>delete ids[k]);
  const w={location:{hash:''},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){},navigator:{clipboard:board},
    getSelection(){return {removeAllRanges(){selected=null;},addRange(r){selected=r.node;}};}};
  doc.createRange=()=>({selectNodeContents(n){this.node=n;}});
  doc.execCommand=cmd=>{copied.push('exec:'+cmd+':'+(selected?selected.textContent:'none'));return execResult;};
  const fetchImpl=async(url)=>{
    if(url==='/api/v1/docs')return response(200,{documents:[{id:'reader',title:'Reader',origin:'shipped',author:null}]});
    if(url==='/api/v1/docs/reader')return response(200,DOCUMENT);
    return response(404,{});};
  doc.getElementById('docs-results').hidden=true;doc.getElementById('docs-unavailable').hidden=true;
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  await sleep(40);
  const art=doc.getElementById('docs-article');
  const part=art.kids.find(k=>k.tag==='section');
  const input=doc.getElementById('docs-search');
  input.value='echo';(input.listeners.input||[]).forEach(f=>f());await sleep(40);
  const hits=all(doc.getElementById('docs-results'),n=>n.tag==='strong').length;
  const links=all(art,n=>n.tag==='a');
  let selectedAfterFail=null;
  const copyButtons=all(art,n=>n.tag==='button'&&n.className.includes('code-copy'));
  const buttonsBefore=copyButtons.map(b=>({text:b.textContent,type:b.attrs.type,label:b.attrs['aria-label'],cls:b.className}));
  const states=[];const state=b=>b.textContent+'|'+b.parent.kids.find(k=>k.attrs.role==='status').textContent;
  const press=async b=>{b.click();await sleep(20);};
  const docker=copyButtons[1],exact=copyButtons[4];
  await press(exact);states.push(state(exact));      /* clipboard path */
  await press(docker);states.push(state(docker));
  await sleep(2100);states.push(state(exact));      /* back to Copy after about 2 seconds */
  w.navigator={clipboard:{writeText:async()=>{throw new Error('refused');}}};
  await press(exact);states.push(state(exact));      /* refused: the older call */
  w.navigator={};execResult=false;
  await press(exact);states.push(state(exact));selectedAfterFail=selected&&selected.textContent;      /* no clipboard, older call fails: text stays selected */
  console.log(JSON.stringify({blocks:part.kids.filter(k=>k.tag!=='h3').map(ser),hits:hits,anchors:links.map(a=>a.attrs),images:all(art,n=>n.tag==='img').map(i=>i.attrs),
    copied:copied,states:states,selectedAfterFail:selectedAfterFail,buttons:buttonsBefore}));
  process.exit(0);
})();
"""


class PageScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.seen = None

    def setUp(self) -> None:
        if PageScenarioTests.seen is None:
            PageScenarioTests.seen = run_node(self, SCENARIO, raw=True)
        self.seen = PageScenarioTests.seen
        self.blocks = self.seen["blocks"]

    def test_a_steps_item_draws_its_child_blocks_inside_its_li_and_start_sets_the_ol(self) -> None:
        steps = self.blocks[0]
        self.assertEqual("ol", steps["tag"])
        self.assertEqual({"start": "3"}, steps["attrs"])
        first, second = steps["kids"]
        self.assertEqual(["li", "li"], [first["tag"], second["tag"]])
        self.assertEqual("First step.", first["text"])
        self.assertEqual([("p", ""), ("p", "note"), ("div", "code-block")], [(kid["tag"], kid["cls"]) for kid in first["kids"]])
        self.assertEqual("More about it.", first["kids"][0]["text"])
        self.assertEqual("Careful.", first["kids"][1]["text"])
        code = first["kids"][2]
        self.assertEqual(["div", "pre"], [kid["tag"] for kid in code["kids"]])
        self.assertEqual("echo hi", code["kids"][1]["kids"][0]["text"])
        self.assertEqual([], second["kids"])

    def test_a_list_without_a_start_has_no_start_attribute_and_an_item_can_hold_an_image(self) -> None:
        bullets = self.blocks[1]
        self.assertEqual(("ul", {}), (bullets["tag"], bullets["attrs"]))
        image = bullets["kids"][1]["kids"][0]
        self.assertEqual("img", image["tag"])
        self.assertEqual({"src": "/docs/images/sign-in.png", "alt": "The sign-in page", "loading": "lazy"}, image["attrs"])

    def test_table_cells_with_runs_use_the_run_helper_and_plain_cells_stay_text(self) -> None:
        table = self.blocks[2]
        self.assertEqual("table-wrap", table["cls"])
        head, body = table["kids"][0]["kids"]
        heads = head["kids"][0]["kids"]
        self.assertEqual(("Name", []), (heads[0]["text"], heads[0]["kids"]))
        self.assertEqual(["strong"], [kid["tag"] for kid in heads[1]["kids"]])
        self.assertEqual({"scope": "col"}, heads[1]["attrs"])
        plain, rich = body["kids"][0]["kids"]
        self.assertEqual(("plain", []), (plain["text"], plain["kids"]))
        self.assertEqual(["code", "#text", "a"], [kid["tag"] if isinstance(kid, dict) else "#text" for kid in rich["kids"]])
        self.assertEqual("code", rich["kids"][0]["text"])
        self.assertEqual("https://example.test/a", rich["kids"][2]["attrs"]["href"])

    def test_only_web_addresses_become_links_with_rel_and_no_target(self) -> None:
        paragraph = self.blocks[3]
        anchors = [kid for kid in paragraph["kids"] if isinstance(kid, dict)]
        self.assertEqual([("the site", "https://example.test/x"), ("plain http", "http://example.test/y")], [(a["text"], a["attrs"]["href"]) for a in anchors])
        for anchor in anchors:
            self.assertEqual("noopener noreferrer", anchor["attrs"]["rel"])
            self.assertNotIn("target", anchor["attrs"])
        shown = "".join(kid if isinstance(kid, str) else kid["text"] for kid in paragraph["kids"])
        self.assertEqual("See the site and bad one and plain http and ftp one", shown)      # (a refused address is still shown as its label, as text)
        for address in self.seen["anchors"]:
            self.assertRegex(address.get("href", ""), r"^https?://")

    def test_images_come_only_from_the_served_route_and_a_checked_file_name(self) -> None:
        sources = [attrs["src"] for attrs in self.seen["images"]]
        self.assertEqual(["/docs/images/sign-in.png", "/docs/images/a-b.webp"], sources)
        self.assertEqual("Alt words", self.seen["images"][1]["alt"])
        self.assertTrue(all(attrs["loading"] == "lazy" for attrs in self.seen["images"]))
        self.assertEqual("img", self.blocks[4]["tag"])
        self.assertEqual(11, len(self.blocks))      # (the steps, two lists, the table, the paragraph... and one image: every other image block drew nothing; then the outer list and five code blocks)

    def test_an_item_keeps_only_paragraph_note_code_and_image_children(self) -> None:
        # the nested list, the heading and the table inside an item draw nothing
        outer = self.blocks[5]
        self.assertEqual("ul", outer["tag"])
        self.assertEqual([], outer["kids"][0]["kids"])

    def test_a_block_with_a_reason_keeps_the_tag_in_the_header_and_the_sentence_is_a_caption_after_the_box(self) -> None:
        figure = self.blocks[6]
        self.assertEqual("code-figure", figure["cls"])
        box, caption = figure["kids"]
        self.assertEqual(("div", "code-block"), (box["tag"], box["cls"]))
        self.assertEqual(["div", "pre"], [kid["tag"] for kid in box["kids"]])
        self.assertEqual([("span", "code-lang quiet", "bash"), ("span", "code-tag quiet", "not tested"), ("button", "secondary code-copy", "Copy"), ("span", "visually-hidden", "")], [(kid["tag"], kid["cls"], kid.get("text")) for kid in box["kids"][0]["kids"]])
        self.assertNotIn("code-note", json.dumps(box))
        self.assertNotIn("Our tests", json.dumps(box))
        self.assertEqual(("p", "code-caption"), (caption["tag"], caption["cls"]))
        self.assertEqual([("span", "code-caption-text", "Our tests don't run this command, because it needs Docker. Check the result yourself when you run it.")], [(kid["tag"], kid["cls"], kid["text"]) for kid in caption["kids"]])

    def test_a_block_with_not_tested_and_no_reason_keeps_the_tag_and_no_caption_and_a_plain_block_has_neither(self) -> None:
        old, plain = self.blocks[8], self.blocks[7]
        self.assertEqual("code-block", old["cls"])
        self.assertEqual([("span", "code-lang quiet", "bash"), ("span", "code-tag quiet", "not tested"), ("button", "secondary code-copy", "Copy"), ("span", "visually-hidden", "")], [(kid["tag"], kid["cls"], kid.get("text")) for kid in old["kids"][0]["kids"]])
        self.assertEqual(["div", "pre"], [kid["tag"] for kid in old["kids"]])
        self.assertEqual("code-block", plain["cls"])
        self.assertNotIn("code-tag", json.dumps(plain))
        self.assertEqual([("span", "code-lang quiet"), ("button", "secondary code-copy"), ("span", "visually-hidden")], [(kid["tag"], kid["cls"]) for kid in plain["kids"][0]["kids"]])

    def test_a_reason_without_a_slug_is_dropped_and_a_long_one_is_cut_to_120(self) -> None:
        self.assertEqual("code-block", self.blocks[9]["cls"])
        self.assertNotIn("code-caption", json.dumps(self.blocks[9]))
        self.assertNotIn("code-tag", json.dumps(self.blocks[9]))
        self.assertEqual("Our tests don't run this command, because it " + "r" * 120 + ". Check the result yourself when you run it.", self.blocks[10]["kids"][1]["kids"][0]["text"])

    def test_every_code_block_has_a_real_copy_button_with_a_name(self) -> None:
        self.assertEqual(6, len(self.seen["buttons"]))
        for button in self.seen["buttons"]:
            self.assertEqual(("Copy", "button", "Copy the code"), (button["text"], button["type"], button["label"]))

    def test_the_button_copies_the_block_text_byte_for_byte_and_says_copied_then_copy(self) -> None:
        self.assertEqual([' $ echo  "hi"\n\n\ttab  \n', "docker ps"], self.seen["copied"][:2])
        self.assertEqual(["Copied|Copied", "Copied|Copied", "Copy|"], self.seen["states"][:3])

    def test_a_refused_clipboard_falls_back_to_selecting_and_copying_and_a_failure_says_so(self) -> None:
        self.assertEqual(['exec:copy: $ echo  "hi"\n\n\ttab  \n'] * 2, self.seen["copied"][2:])
        self.assertEqual(["Copied|Copied", "Select and copy|Select and copy"], self.seen["states"][3:])
        self.assertEqual(' $ echo  "hi"\n\n\ttab  \n', self.seen["selectedAfterFail"])      # (the text stays selected so the reader can copy it by hand)

    def test_search_still_finds_text_in_a_code_block_inside_an_item(self) -> None:
        self.assertGreaterEqual(self.seen["hits"], 1)


class ScriptRuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.js = (TEMPLATES / "docs.js").read_text(encoding="utf-8")

    def test_no_markup_is_built_from_document_text(self) -> None:
        for name in ("innerHTML", "insertAdjacentHTML", "outerHTML"):
            self.assertNotIn(name, self.js, name)

    def test_the_link_and_image_checks_are_in_the_page(self) -> None:
        self.assertIn(r"/^https?:\/\//.test(run.href)", self.js)
        self.assertIn("'noopener noreferrer'", self.js)
        self.assertNotIn("'target'", self.js)
        self.assertIn(r"/^[a-z0-9][a-z0-9-]{0,63}\.(png|jpg|jpeg|webp)$/", self.js)
        self.assertEqual(1, len(re.findall(r"'/docs/images/'", self.js)))

    def test_the_stylesheet_fits_images_and_keeps_the_code_looks(self) -> None:
        css = CSS.read_text(encoding="utf-8")
        self.assertRegex(css, r"\.prose img\.doc-image\{[^}]*max-inline-size:100%")
        self.assertIn(".prose li>.code-block", css)
        self.assertIn(".prose li>.code-figure", css)
        self.assertRegex(css, r"\.prose \.code-caption\{[^}]*font-size")
        self.assertNotRegex(css, r"\.prose \.code-caption\{[^}]*border")
        self.assertIn(".prose .table-wrap td code", css)
        self.assertNotRegex(css, r"\.prose \.table-wrap td code\{[^}]*#[0-9a-fA-F]{3,6}")      # (existing variables only, so both themes follow)


if __name__ == "__main__":
    unittest.main()
