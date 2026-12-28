"""FC-31.9e2: an anchored Docs heading clears the sticky top bar even when the bar wraps taller than the page's scroll-padding (measured as Admin's clearStickyBar does), and "On this page" marks that heading's section."""
from __future__ import annotations

import unittest

from tests.test_docs_eye_status_views import run_node
from tests.test_request_pages import FAKE_DOM

SCENARIO = FAKE_DOM + r"""
const SECTIONS=[{id:'one',title:'One',blocks:[{type:'p',text:'a'}]},{id:'two',title:'Two',blocks:[{type:'p',text:'b'}]},{id:'three',title:'Three',blocks:[{type:'p',text:'c'}]}];
const START={id:'start',title:'Start',summary:'s',sections:SECTIONS};
const E=id=>doc.getElementById(id);
let tops={};
Node_.prototype.getBoundingClientRect=function(){if(this.bar)return {top:0,bottom:this.bar};return {top:tops[this.id]===undefined?9999:tops[this.id]};};
function boot(hash,barBottom,position,searchBottom,landing){
  Object.keys(ids).forEach(k=>delete ids[k]);doc.listeners={};
  const bar=doc.createElement('header');bar.bar=barBottom;bar.className='topbar';
  const search=doc.createElement('div');search.bar=searchBottom||0;search.className='searchbar';
  doc.documentElement={tag:'html'};doc.querySelectorAll=sel=>{const found=[];if(sel.indexOf('.topbar')>=0)found.push(bar);if(searchBottom&&sel.indexOf('.searchbar')>=0)found.push(search);return found;};
  const scrolls=[];
  /* the page as laid out after scrollIntoView: the section top sits on the 112 px scroll-padding line, its heading with it */
  tops={'section-start-one':-400,'heading-start-one':-400,'section-start-two':landing||112,'heading-start-two':landing||112,'section-start-three':700,'heading-start-three':700};
  const w={location:{hash:hash||''},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){},
    scrollBy(x,y){scrolls.push(y);Object.keys(tops).forEach(k=>{tops[k]-=y;});},
    getComputedStyle(node){return node===bar||node===search?{position:position}:node===doc.documentElement?{scrollPaddingBlockStart:'112px'}:{position:'static'};}};
  const fetchImpl=async(url)=>{
    if(url==='/api/v1/docs')return response(200,{source:'checkout',note:'n',documents:[{id:'start',title:'Start',path:'docs/start.md',origin:'shipped',author:null,lint:'clean',findings:0}]});
    return url==='/api/v1/docs/start'?response(200,START):response(404,{});};
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  return {w,scrolls};
}
const current=()=>all(E('docs-toc'),n=>n.tag==='a'&&n.getAttribute('aria-current')==='location').map(n=>n.textContent);
(async()=>{
  const out={};
  let r=boot('#start/two',123,'sticky');await sleep(40);
  out.wrapped={scrolls:r.scrolls,top:tops['heading-start-two'],current:current()};
  r=boot('#start/two',64,'sticky');await sleep(40);
  out.short={scrolls:r.scrolls,top:tops['heading-start-two'],current:current()};
  r=boot('#start/two',123,'static');await sleep(40);
  out.notSticky={scrolls:r.scrolls,current:current()};
  /* issue 162: below 900 px the sticky search bar sits under a 64 px mobile bar and ends at 161 px, past the 144 px scroll-padding line */
  r=boot('#start/two',64,'sticky',161,144);await sleep(40);
  out.search={scrolls:r.scrolls,top:tops['heading-start-two'],current:current()};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class DocsStickyBarTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.seen = run_node(cls(), SCENARIO)

    def test_a_wrapped_bar_taller_than_the_scroll_padding_is_cleared(self) -> None:
        seen = self.seen["wrapped"]
        self.assertEqual([-19], seen["scrolls"])          # 123 px bar + 8 px gap - 112 px top
        self.assertEqual(131, seen["top"])

    def test_a_sticky_search_bar_under_the_mobile_bar_is_cleared(self) -> None:
        seen = self.seen["search"]
        self.assertGreaterEqual(seen["top"], 161)         # heading top at or below the search bar bottom
        self.assertEqual(["Two"], seen["current"])

    def test_the_anchored_section_is_the_current_entry_below_a_wrapped_bar(self) -> None:
        self.assertEqual(["Two"], self.seen["wrapped"]["current"])

    def test_a_bar_shorter_than_the_scroll_padding_moves_nothing(self) -> None:
        self.assertEqual([], self.seen["short"]["scrolls"])
        self.assertEqual(["Two"], self.seen["short"]["current"])

    def test_a_bar_that_is_not_sticky_is_not_measured(self) -> None:
        self.assertEqual([], self.seen["notSticky"]["scrolls"])
        self.assertEqual(["Two"], self.seen["notSticky"]["current"])


if __name__ == "__main__":
    unittest.main()
