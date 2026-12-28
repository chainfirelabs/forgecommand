"""R22: a title typed as a page shows it is found by the Docs search, in the singular or the plural, and the words found are marked."""
from __future__ import annotations

import unittest

from tests.test_docs_eye_status_views import run_node
from tests.test_request_pages import FAKE_DOM

SCENARIO = FAKE_DOM + r"""
const doc1=(id,title,text)=>({id,title,summary:'',sections:[{id:'s',title:'Part',blocks:[{type:'p',text}]}]});
const DOCS=[doc1('one','Plan template','A plan template names the steps. One adapter reads it.'),
  doc1('many','Plan templates','Several adapters ship here. Retry policies and one box.'),
  doc1('asks','What are these','A single retry policy covers the boxes.'),
  doc1('none','Unrelated','The status of this class is unknown.')];
const E=id=>doc.getElementById(id);
function boot(){
  Object.keys(ids).forEach(k=>delete ids[k]);doc.listeners={};
  const w={location:{hash:'#none'},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){}};
  const fetchImpl=async(url)=>{
    if(url==='/api/v1/docs')return response(200,{source:'checkout',note:'n',documents:DOCS.map(d=>({id:d.id,title:d.title,path:'docs/'+d.id+'.md',origin:'shipped',author:null,lint:'clean',findings:0}))});
    const found=DOCS.find(d=>url==='/api/v1/docs/'+d.id);return found?response(200,found):response(404,{});};
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  return w;
}
const search=async(q)=>{const i=E('docs-search');i.value=q;(i.listeners.input||[]).forEach(f=>f());await sleep(80);
  const links=all(E('docs-results'),n=>n.tag==='a');
  return {docs:Array.from(new Set(links.map(a=>a.getAttribute('href').slice(1).split('/')[0]))),
    marks:Array.from(new Set(all(E('docs-results'),n=>n.tag==='mark').map(n=>n.textContent.toLowerCase()))).sort(),
    snippets:links.map(a=>all(a,n=>n.tag==='span')[0].textContent)};};
(async()=>{
  const out={};
  const w=boot();await sleep(40);
  out.plural=await search('Plan templates');
  out.singular=await search('plan template');
  out.adapter=await search('adapter');
  out.adapters=await search('Adapters');
  out.policy=await search('policy');
  out.policies=await search('Policies');
  out.boxes=await search('boxes');
  out.question=await search('What are these?');
  out.short=await search('ons');
  out.keeps=await search('classes status');
  out.nothing=await search('zebras');
  await search('adapters');
  const result=all(E('docs-results'),n=>n.tag==='a'&&n.getAttribute('href').indexOf('#one')===0)[0];
  out.inDocument=[];
  if(result){result.click();w.location.hash='#one';(w.listeners.hashchange||[]).forEach(f=>f());await sleep(60);
    out.inDocument=all(E('docs-article'),n=>n.tag==='mark').map(n=>n.textContent);}
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class DocsSearchFormsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.seen = run_node(cls(), SCENARIO)

    def test_a_plural_title_finds_the_singular_and_back(self) -> None:
        for typed in ("plural", "singular"):
            with self.subTest(typed=typed):
                self.assertEqual(["one", "many"], self.seen[typed]["docs"])
        for typed in ("adapter", "adapters"):
            with self.subTest(typed=typed):
                self.assertEqual(["one", "many"], self.seen[typed]["docs"])

    def test_words_ending_in_y_and_es_have_both_forms(self) -> None:
        for typed in ("policy", "policies", "boxes"):
            with self.subTest(typed=typed):
                self.assertEqual(["asks", "many"], self.seen[typed]["docs"])      # (DOC-07: the shorter text with the word ranks first, not the index order)

    def test_a_title_typed_with_its_question_mark_is_found(self) -> None:
        self.assertEqual(["asks"], self.seen["question"]["docs"])

    def test_both_forms_are_marked_and_the_whole_word_is_marked(self) -> None:
        self.assertEqual(["adapter", "adapters"], self.seen["adapters"]["marks"])
        self.assertEqual(["policies", "policy"], self.seen["policy"]["marks"])
        self.assertEqual(["plan", "template", "templates"], self.seen["plural"]["marks"])

    def test_the_snippet_and_the_opened_document_follow_the_other_form(self) -> None:
        self.assertTrue(any("retry policy" in text for text in self.seen["policies"]["snippets"]))
        self.assertEqual(["adapter"], self.seen["inDocument"])

    def test_short_words_and_words_that_end_in_ss_or_us_are_not_cut(self) -> None:
        self.assertEqual([], self.seen["short"]["docs"])
        self.assertEqual(["none"], self.seen["keeps"]["docs"])
        self.assertEqual(["class", "status"], self.seen["keeps"]["marks"])
        self.assertEqual([], self.seen["nothing"]["docs"])


if __name__ == "__main__":
    unittest.main()
