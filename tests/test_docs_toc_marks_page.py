"""FC-31.9e: the Docs page marks the section being read in "On this page", and an opened search result marks the searched words in the guide (text only; links kept; cleared with the search)."""
from __future__ import annotations

import unittest

from tests.test_docs_eye_status_views import run_node
from tests.test_request_pages import FAKE_DOM

SCENARIO = FAKE_DOM + r"""
const LONG=[{id:'one',title:'One',blocks:[{type:'p',text:'Alpha zebrafish here.'}]},
  {id:'two',title:'Two',blocks:[{type:'p',text:'See zebrafish notes and the other guide.',runs:[{t:'text',text:'See zebrafish notes and '},{t:'doc',text:'the zebrafish guide',doc:'other',anchor:''}]},
    {type:'list',items:['a zebrafish item'],runs:[[{t:'text',text:'a zebrafish item'}]]},{type:'code',language:'',text:'zebrafish code'}]},
  {id:'three',title:'Three',blocks:[{type:'p',text:'No match.'}]}];
const START={id:'start',title:'Start zebrafish',summary:'About a zebrafish.',sections:LONG};
const OTHER={id:'other',title:'Other',summary:'Nothing.',sections:[{id:'a',title:'A',blocks:[{type:'p',text:'Zebrafish swims.'}]}]};
const DOCS=[START,OTHER];
const E=id=>doc.getElementById(id);
let tops={};
Node_.prototype.getBoundingClientRect=function(){return {top:tops[this.id]===undefined?9999:tops[this.id]};};
function boot(hash){
  Object.keys(ids).forEach(k=>delete ids[k]);doc.listeners={};
  const w={location:{hash:hash||''},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){}};
  const fetchImpl=async(url)=>{
    if(url==='/api/v1/docs')return response(200,{source:'checkout',note:'n',documents:DOCS.map(d=>({id:d.id,title:d.title,path:'docs/'+d.id+'.md',origin:'shipped',author:null,lint:'clean',findings:0}))});
    const found=DOCS.find(d=>url==='/api/v1/docs/'+d.id);return found?response(200,found):response(404,{});};
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  return w;
}
const current=()=>all(E('docs-toc'),n=>n.tag==='a'&&n.getAttribute('aria-current')==='location').map(n=>n.textContent);
const marks=()=>all(E('docs-article'),n=>n.tag==='mark');
const search=async(q)=>{const i=E('docs-search');i.value=q;(i.listeners.input||[]).forEach(f=>f());await sleep(80);};
(async()=>{
  const out={};
  const w=boot('#start');await sleep(40);
  out.first=current();
  tops={'heading-start-one':-300,'heading-start-two':-20,'heading-start-three':400};
  (w.listeners.scroll||[]).forEach(f=>f());
  out.scrolled=current();
  tops={'heading-start-one':-900,'heading-start-two':-600,'heading-start-three':-10};
  (w.listeners.scroll||[]).forEach(f=>f());
  out.later=current();
  out.noMarksYet=marks().length;
  await search('zebra');
  const result=all(E('docs-results'),n=>n.tag==='a'&&n.getAttribute('href')==='#start')[0]||all(E('docs-results'),n=>n.tag==='a')[0];
  out.resultHref=result.getAttribute('href');
  result.click();
  const article=E('docs-article');
  out.marks=marks().map(n=>n.textContent);
  out.markClass=marks().every(n=>n.className==='doc-hit');
  out.markIn=Array.from(new Set(marks().map(n=>{let p=n.parent;while(p&&!['h2','h3','p','li'].includes(p.tag))p=p.parent;return p?p.tag:'?';}))).sort();
  const links=all(article,n=>n.tag==='a'&&n.getAttribute('href')==='#other');
  out.link={count:links.length,text:links.map(a=>a.textContent),marksInside:links.map(a=>all(a,n=>n.tag==='mark').length)};
  out.codeMarks=all(article,n=>n.tag==='pre'||n.className==='code-block').reduce((c,n)=>c+all(n,m=>m.tag==='mark').length,0);
  out.currentAfter=current().length;
  E('docs-search').value='zebra';
  (doc.listeners.keydown||[]).forEach(f=>f({key:'Escape',target:null,preventDefault(){}}));
  out.marksAfterEscape=marks().length;out.searchValue=E('docs-search').value;
  out.textKept=article.textContent.includes('See zebrafish notes and the zebrafish guide');
  out.linkKept=all(article,n=>n.tag==='a'&&n.getAttribute('href')==='#other').length;
  await search('zebra');all(E('docs-results'),n=>n.tag==='a')[0].click();out.again=marks().length>0;
  await search('');out.marksAfterEmpty=marks().length;
  // a result in another document marks it after it opens
  await search('zebra');
  const other=all(E('docs-results'),n=>n.tag==='a'&&n.getAttribute('href').indexOf('#other')===0)[0];
  other.click();w.location.hash='#other';(w.listeners.hashchange||[]).forEach(f=>f());await sleep(40);
  out.otherMarks=marks().length;out.otherCurrent=current();
  w.location.hash='#start';(w.listeners.hashchange||[]).forEach(f=>f());await sleep(40);
  out.backMarks=marks().length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class DocsTocMarksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.seen = run_node(cls(), SCENARIO)

    def test_exactly_one_entry_is_current_after_the_draw(self) -> None:
        self.assertEqual(["One"], self.seen["first"])

    def test_the_current_entry_follows_the_scroll_position(self) -> None:
        self.assertEqual(["Two"], self.seen["scrolled"])
        self.assertEqual(["Three"], self.seen["later"])

    def test_an_opened_result_marks_the_words_with_mark_doc_hit(self) -> None:
        seen = self.seen
        self.assertEqual(0, seen["noMarksYet"])
        self.assertEqual("#start", seen["resultHref"])
        self.assertTrue(seen["marks"])
        self.assertTrue(seen["markClass"])
        self.assertEqual(["h2", "li", "p"], seen["markIn"])      # (title, summary, paragraphs and list items; code is left alone)
        self.assertEqual(0, seen["codeMarks"])
        self.assertEqual(1, seen["currentAfter"])

    def test_a_link_run_keeps_its_link_with_the_marks_inside(self) -> None:
        link = self.seen["link"]
        self.assertEqual(1, link["count"])
        self.assertEqual(["the zebrafish guide"], link["text"])
        self.assertEqual([1], link["marksInside"])

    def test_clearing_the_search_removes_every_mark_and_keeps_the_text_and_link(self) -> None:
        seen = self.seen
        self.assertEqual(0, seen["marksAfterEscape"])
        self.assertEqual("", seen["searchValue"])
        self.assertTrue(seen["textKept"])
        self.assertEqual(1, seen["linkKept"])
        self.assertTrue(seen["again"])
        self.assertEqual(0, seen["marksAfterEmpty"])

    def test_marks_follow_the_opened_result_into_its_document_and_stop_elsewhere(self) -> None:
        self.assertGreater(self.seen["otherMarks"], 0)
        self.assertEqual(["A"], self.seen["otherCurrent"])
        self.assertEqual(0, self.seen["backMarks"])


if __name__ == "__main__":
    unittest.main()
