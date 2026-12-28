"""DOC-07: the Docs page ranks search results.  Every served document is read as the controller serves it, and a node scenario types real queries into the page."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from tests.test_docs_eye_status_views import SOURCE, run_node
from tests.test_request_pages import FAKE_DOM

QUERIES = ["how do I add a model server", "port", "TLS", "what is a fleet", "upgrade", "backup", "how what is the", "a an the"]

SCENARIO = FAKE_DOM + r"""
const SERVED=JSON.parse(fs.readFileSync('SERVED','utf8')).documents;
const E=id=>doc.getElementById(id);
function boot(){
  Object.keys(ids).forEach(k=>delete ids[k]);doc.listeners={};
  const w={location:{hash:''},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){}};
  const fetchImpl=async(url)=>{
    if(url==='/api/v1/docs')return response(200,{source:'checkout',note:'',documents:SERVED.map(d=>({id:d.id,title:d.title,origin:'shipped',author:null}))});
    const found=SERVED.find(d=>url==='/api/v1/docs/'+d.id);return found?response(200,found):response(404,{});};
  doc.getElementById('docs-results').hidden=true;doc.getElementById('docs-unavailable').hidden=true;
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  return w;
}
(async()=>{
  const out={};
  boot();await sleep(400);
  const input=E('docs-search');
  for(const query of QUERIES){
    input.value=query;(input.listeners.input||[]).forEach(f=>f());await sleep(400);
    out[query]={hrefs:all(E('docs-results'),n=>n.tag==='a').map(a=>a.getAttribute('href')),
      heads:all(E('docs-results'),n=>n.tag==='strong').map(n=>n.textContent),text:E('docs-results').textContent};
  }
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def served_file() -> Path:
    from forgecommand import user_docs
    documents, findings = user_docs.lint_manifest(SOURCE)
    found = [{key: d[key] for key in ("id", "title", "summary", "sections")} for d in documents.values() if d is not None]
    path = Path(tempfile.gettempdir()) / f"fc-docs-served-{os.getpid()}.json"
    path.write_text(json.dumps({"documents": found}))
    return path


def run(case: unittest.TestCase, docs_js: Path | None = None) -> dict:
    served = served_file()
    case.addCleanup(served.unlink, missing_ok=True)
    scenario = SCENARIO.replace("QUERIES", json.dumps(QUERIES)).replace("'SERVED'", json.dumps(str(served)))
    if docs_js is not None:
        scenario = scenario.replace("'DOCS'", "'DOCS_X'").replace("'DOCS_X'", json.dumps(str(docs_js)))
    return run_node(case, scenario, raw=True)


class SearchRankTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        case = cls()
        cls.seen = run(case)
        case.doCleanups()

    def docs_of(self, query: str, count: int) -> list[str]:
        return [href.lstrip("#").split("/")[0] for href in self.seen[query]["hrefs"][:count]]

    def test_how_do_i_add_a_model_server_leads_with_the_guide_on_adding_one(self) -> None:
        self.assertEqual("model-server-changes", self.docs_of("how do I add a model server", 1)[0])

    def test_port_does_not_return_ask_for_work_in_the_first_twelve(self) -> None:
        hrefs = self.seen["port"]["hrefs"][:12]
        self.assertTrue(hrefs)
        self.assertNotIn("ask-for-work", [href.lstrip("#").split("/")[0] for href in hrefs])

    def test_tls_returns_the_certificates_document_first(self) -> None:
        self.assertEqual("ref-certificates", self.docs_of("TLS", 1)[0])

    def test_what_is_a_fleet_has_the_fleet_qualification_guide_in_the_first_three(self) -> None:
        self.assertIn("fleet-qualification", self.docs_of("what is a fleet", 3))

    def test_title_matches_still_come_first(self) -> None:
        for query in ("upgrade", "backup"):
            first = self.seen[query]["heads"][0].lower()
            self.assertIn(query, first, query)

    def test_a_query_of_only_stop_words_still_returns_results(self) -> None:
        for query in ("how what is the", "a an the"):
            self.assertTrue(self.seen[query]["hrefs"], query)

    def test_a_result_can_land_on_a_subsection(self) -> None:
        anchors = {href for query in self.seen for href in self.seen[query]["hrefs"] if href.count("/") == 1}
        self.assertTrue(anchors)


if __name__ == "__main__":
    # before/after helper: python3 tests/test_rc_docs_reader_search_rank.py OLD_DOCS_JS prints the top three per query
    case = unittest.TestCase()
    sys.path.insert(0, str(SOURCE / "src"))
    seen = run(case, Path(sys.argv[1]) if len(sys.argv) > 1 else None)
    case.doCleanups()
    print(json.dumps({q: seen[q]["heads"][:3] for q in seen}, indent=1))
