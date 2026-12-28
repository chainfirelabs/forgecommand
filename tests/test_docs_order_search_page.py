"""Issue row 88: the Docs page lists the documents A to Z by title, search ranks title matches before the cut to twelve results, and simple singular and plural forms find each other."""
from __future__ import annotations

import unittest

from tests.test_docs_eye_status_views import run_node
from tests.test_request_pages import FAKE_DOM

SCENARIO = FAKE_DOM + r"""
const doc_=(id,title,summary,sections)=>({id:id,title:title,summary:summary||'',sections:sections||[]});
const sec=(id,title,text)=>({id:id,title:title,blocks:[{type:'p',text:text}]});
const DOCS=[doc_('zebra','Zebra care','First in the index.',[sec('z-one','Feeding','A kubernetes note about feeding.')])];
for(let n=1;n<=13;n++)DOCS.push(doc_('filler-'+n,'Filler '+String(n).padStart(2,'0'),'Mentions kubernetes in passing.'));
DOCS.push(
  doc_('pear','pear notes','',[sec('p-one','Why Kubernetes','Nothing else.')]),
  doc_('kube','Install on Kubernetes','How to install.',[sec('k-one','Before you start','Read this on kubernetes.'),sec('k-two','Kubernetes values','Values.')]),
  doc_('apple','apple guide','One template and one policy in a box.',[sec('a-one','Fruit','The gas thing is in an inbox, as it was.')]),
  doc_('mango','Mango list','Several templates, policies and boxes.'),
  doc_('banana','Banana','The statute of this thing.'));
const E=id=>doc.getElementById(id);
function boot(){
  Object.keys(ids).forEach(k=>delete ids[k]);doc.listeners={};
  const w={location:{hash:''},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){}};
  const fetchImpl=async(url)=>{
    if(url==='/api/v1/docs')return response(200,{source:'checkout',note:'',documents:DOCS.map(d=>({id:d.id,title:d.title,origin:'shipped',author:null}))});
    const found=DOCS.find(d=>url==='/api/v1/docs/'+d.id);return found?response(200,found):response(404,{});};
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  return w;
}
(async()=>{
  const out={};
  boot();await sleep(60);
  out.list=all(E('docs-chapters'),n=>n.tag==='a').map(a=>a.textContent);
  out.opened=E('docs-article').children.find(n=>n.tag==='h2').textContent;
  const input=E('docs-search');
  const search=async value=>{input.value=value;(input.listeners.input||[]).forEach(f=>f());await sleep(120);
    return {hrefs:all(E('docs-results'),n=>n.tag==='a').map(a=>a.getAttribute('href')),marks:all(E('docs-results'),n=>n.tag==='mark').map(n=>n.textContent),text:E('docs-results').textContent};};
  out.kubernetes=await search('kubernetes');
  out.kuber=await search('Kuber');
  out.templates=await search('templates');
  out.template=await search('template');
  out.policies=await search('policies');
  out.policy=await search('policy');
  out.boxes=await search('boxes');
  out.gas=await search('gases');
  out.status=await search('status');
  out.this_=await search('this');
  out.as=await search('as');
  // the opened result marks the matched form in the document
  await search('policies');
  const w=boot();await sleep(60);
  const again=E('docs-search');again.value='policies';(again.listeners.input||[]).forEach(f=>f());await sleep(120);
  all(E('docs-results'),n=>n.tag==='a'&&n.getAttribute('href')==='#apple').forEach(a=>a.click());
  w.location.hash='#apple';(w.listeners.hashchange||[]).forEach(f=>f());await sleep(60);
  out.pageMarks=all(E('docs-article'),n=>n.tag==='mark').map(n=>n.textContent);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class DocsOrderAndSearchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.seen = run_node(cls(), SCENARIO)

    def test_the_list_is_a_to_z_by_title_ignoring_case(self) -> None:
        self.assertEqual(["apple guide", "Banana"] + [f"Filler {n:02d}" for n in range(1, 14)] + ["Install on Kubernetes", "Mango list", "pear notes", "Zebra care"],
                         [title.replace(" (From the mounted folder)", "") for title in self.seen["list"]])

    def test_the_document_opened_by_default_is_still_the_first_in_the_index(self) -> None:
        self.assertEqual("Zebra care", self.seen["opened"])

    def test_a_title_match_leads_before_the_cut_to_twelve(self) -> None:
        for query in ("kubernetes", "kuber"):
            hrefs = self.seen[query]["hrefs"]
            self.assertEqual(["#kube", "#kube/k-two", "#pear/p-one", "#kube/k-one", "#filler-1", "#filler-2"], hrefs[:6], query)      # (DOC-07: the document title, then section titles (the denser document first), then a section of a document with the word in its title, then body)
            self.assertEqual(12, len(hrefs))

    def test_plural_and_singular_find_each_other(self) -> None:
        for query in ("templates", "template", "policies", "policy", "boxes"):
            self.assertEqual({"#apple", "#mango"}, set(self.seen[query]["hrefs"]) & {"#apple", "#mango"}, query)

    def test_the_form_that_matched_is_marked(self) -> None:
        self.assertEqual({"template"}, {m for m in self.seen["templates"]["marks"] if m != "templates"})
        self.assertIn("templates", self.seen["templates"]["marks"])
        self.assertIn("policy", self.seen["policies"]["marks"])
        self.assertIn("box", self.seen["boxes"]["marks"])
        self.assertIn("policy", self.seen["pageMarks"])

    def test_a_shortened_form_matches_only_as_a_whole_word(self) -> None:
        self.assertNotIn("#apple/a-one", self.seen["boxes"]["hrefs"])      # ("inbox" is not "box")
        self.assertEqual(["#apple/a-one"], self.seen["gas"]["hrefs"])      # ("gases" finds the word "gas")
        self.assertEqual([], self.seen["status"]["hrefs"])      # ("statu" does not find "statute")
        self.assertNotIn("#apple/a-one", self.seen["this_"]["hrefs"])      # ("thi" does not find "thing")
        self.assertEqual({"as"}, {m.lower() for m in self.seen["as"]["marks"]})      # (a very short word gains no other form)


if __name__ == "__main__":
    unittest.main()
