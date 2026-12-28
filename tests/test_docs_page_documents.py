"""FC-40.1b3a: the Docs page draws the controller's documents (GET /api/v1/docs and /api/v1/docs/<id>) as text only.

A document whose every string holds markup and an unsafe address is drawn under the small hand-rolled DOM: the markup stays text, no script, image or on* attribute exists, no link leaves the page,
a run that points at another document opens it, and a search finds a word that only a non-guide document holds."""
from __future__ import annotations

import unittest

from tests.test_docs_eye_status_views import run_node
from tests.test_request_pages import FAKE_DOM

SCENARIO = FAKE_DOM + r"""
const HOSTILE=['<script>alert(1)</script>','<img src=x onerror=alert(1)>','javascript:alert(1)','&lt;b&gt;'];
const H=HOSTILE.join(' | ');
const runs=[{t:'text',text:HOSTILE[0]},{t:'code',text:HOSTILE[1]},{t:'bold',text:HOSTILE[2]},{t:'italic',text:HOSTILE[3]},
  {t:'doc',text:'the other document',doc:'ref-other',anchor:'deep'},{t:'doc',text:'a document that is not listed',doc:'ref-missing',anchor:''},
  {t:'text',text:' see https://example.test/page?a=1 (https://example.test/page?a=1)'}];
const START={id:'start',title:'Start '+H,summary:'Summary '+H,sections:[
  {id:'one',title:'One '+H,blocks:[
    {type:'p',text:H,runs:runs},{type:'note',text:H,runs:[{t:'text',text:H}]},
    {type:'list',items:[H,H],runs:[runs,[{t:'bold',text:H}]]},{type:'steps',items:[H]},
    {type:'heading',id:'sub',text:'Sub '+H},
    {type:'code',language:HOSTILE[1],text:H+'\n<script>alert(1)</script>'},
    {type:'table',header:[HOSTILE[0],HOSTILE[1]],rows:[[HOSTILE[2],HOSTILE[3]],[H,H]]}]}]};
const OTHER={id:'ref-other',title:'The other document',summary:'Only here.',sections:[
  {id:'deep',title:'Deep',blocks:[{type:'p',text:'A zebrafish swims here.'}]}]};
const DOCS=[START,OTHER];
const calls=[];
const scrolled=[];
Node_.prototype.scrollIntoView=function(){scrolled.push(this.id);};
const E=id=>doc.getElementById(id);
function boot(hash){
  Object.keys(ids).forEach(k=>delete ids[k]);doc.listeners={};
  const w={location:{hash:hash||''},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){}};
  const fetchImpl=async(url)=>{calls.push(url);
    if(url==='/api/v1/docs')return response(200,{source:'checkout',note:'Read from the repository.',documents:DOCS.map(d=>({id:d.id,title:d.title,path:'docs/'+d.id+'.md',origin:'shipped',author:null,lint:'clean',findings:0}))});
    const found=DOCS.find(d=>url==='/api/v1/docs/'+d.id);return found?response(200,found):response(404,{});};
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  return w;
}
const hashTo=(w,h)=>{w.location.hash=h;(w.listeners.hashchange||[]).forEach(f=>f());};
(async()=>{
  const out={};
  const w=boot('#start');await sleep(40);
  const article=E('docs-article');
  const nodes=all(doc.body,()=>true).concat(all(article,()=>true),all(E('docs-chapters'),()=>true),all(E('docs-toc'),()=>true));
  const tags=new Set(nodes.map(n=>n.tag));
  out.badTags=['script','img','iframe','style','object','embed'].filter(t=>tags.has(t));
  out.eventAttrs=nodes.filter(n=>Object.keys(n.attrs).some(k=>/^on/i.test(k))).length;
  out.tagsWithAngle=nodes.filter(n=>/[<>&]/.test(n.tag)).length;
  const anchors=all(E('docs-article'),n=>n.tag==='a').concat(all(E('docs-chapters'),n=>n.tag==='a'),all(E('docs-toc'),n=>n.tag==='a'));
  out.hrefs=anchors.map(a=>a.getAttribute('href'));
  const textOf=n=>n.textContent;
  out.shown=HOSTILE.map(p=>textOf(article).includes(p));
  out.tags=Array.from(new Set(all(article,()=>true).map(n=>n.tag))).sort();
  out.code=all(article,n=>n.tag==='code').map(n=>n.textContent);
  out.codeLabel=all(article,n=>n.className.indexOf('code-lang')>=0).map(n=>n.textContent);
  out.cells=all(article,n=>n.tag==='td'||n.tag==='th').map(n=>n.textContent);
  out.address=textOf(article).includes('(https://example.test/page?a=1)');
  out.docLinks=all(article,n=>n.tag==='a').map(a=>({text:a.textContent,href:a.getAttribute('href')}));
  out.calls=calls.slice();
  // a run that points at another document opens it, at the anchor
  const link=all(article,n=>n.tag==='a'&&n.textContent==='the other document')[0];
  link.click();hashTo(w,'#ref-other/deep');await sleep(40);
  out.opened={title:E('docs-article').children.find(n=>n.tag==='h2').textContent,scrolled:scrolled.slice(-1)[0],current:E('docs-chapters').children.filter(n=>n.getAttribute('aria-current')).map(n=>n.textContent)};
  // search covers a document that is not a guide and was never opened
  hashTo(w,'#start');await sleep(40);
  const before=calls.length;
  const input=E('docs-search');
  input.value='zebrafish';(input.listeners.input||[]).forEach(f=>f());await sleep(80);
  const results=all(E('docs-results'),n=>n.tag==='a');
  out.search={hidden:E('docs-results').hidden,hrefs:results.map(a=>a.getAttribute('href')),marks:all(E('docs-results'),n=>n.tag==='mark').map(n=>n.textContent)};
  out.noRefetch=calls.slice(before).filter(u=>u==='/api/v1/docs/ref-other').length;
  input.value='alert';(input.listeners.input||[]).forEach(f=>f());await sleep(80);
  out.hostileSearch=all(E('docs-results'),n=>n.tag==='a').length>0&&all(E('docs-results'),n=>n.tag==='script'||n.tag==='img').length===0;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class DocsPageDocumentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.seen = run_node(cls(), SCENARIO)

    def test_markup_and_unsafe_text_stay_text(self) -> None:
        seen = self.seen
        self.assertEqual([], seen["badTags"])
        self.assertEqual(0, seen["eventAttrs"])
        self.assertEqual(0, seen["tagsWithAngle"])
        self.assertEqual([True, True, True, True], seen["shown"])      # (each payload is in the page as characters)
        # (button: the Copy button the page adds to each code block, RC-DOCS-READER-2; its label is fixed text)
        self.assertEqual(["#text", "a", "button", "code", "div", "em", "h2", "h3", "h4", "li", "ol", "p", "pre", "section", "span", "strong", "table", "tbody", "td", "th", "thead", "tr", "ul"], seen["tags"])

    def test_code_and_table_cells_hold_the_text_and_the_language_is_a_label(self) -> None:
        seen = self.seen
        self.assertIn("<script>alert(1)</script>", " ".join(seen["code"]))
        self.assertIn("<img src=x onerror=alert(1)>", seen["code"])      # (a code run)
        self.assertEqual(["<img src=x onerror=alert(1)>"], seen["codeLabel"])
        self.assertEqual(["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "&lt;b&gt;",
                          "<script>alert(1)</script> | <img src=x onerror=alert(1)> | javascript:alert(1) | &lt;b&gt;", "<script>alert(1)</script> | <img src=x onerror=alert(1)> | javascript:alert(1) | &lt;b&gt;"], seen["cells"])

    def test_no_link_leaves_the_page_and_an_address_is_plain_text(self) -> None:
        seen = self.seen
        self.assertTrue(seen["hrefs"])
        self.assertTrue(all(href.startswith("#") for href in seen["hrefs"]), seen["hrefs"])
        self.assertTrue(seen["address"])      # (https://... exactly as the API gave it, as text)
        self.assertEqual([{"text": "the other document", "href": "#ref-other/deep"}] * 2, seen["docLinks"])      # (the unlisted document is text, not a link)

    def test_a_document_run_opens_the_other_document_at_its_anchor(self) -> None:
        self.assertEqual({"title": "The other document", "scrolled": "section-ref-other-deep", "current": ["The other document"]}, self.seen["opened"])

    def test_search_finds_a_word_only_a_non_guide_document_holds_and_reads_it_once(self) -> None:
        search = self.seen["search"]
        self.assertFalse(search["hidden"])
        self.assertEqual(["#ref-other/deep"], search["hrefs"])
        self.assertEqual(["zebrafish"], search["marks"])
        self.assertEqual(0, self.seen["noRefetch"])      # (a document read once is kept for the life of the page)
        self.assertTrue(self.seen["hostileSearch"])

    def test_only_the_two_routes_are_read(self) -> None:
        self.assertEqual(["/api/v1/docs", "/api/v1/docs/start"], self.seen["calls"])


if __name__ == "__main__":
    unittest.main()
