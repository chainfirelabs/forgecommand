"""The fake page of ``tests/work_page_world.py`` itself: a click travels through it the way it travels through a browser page.

A handler that redraws part of the page while a click is being delivered leaves later listeners holding a target that is no longer in the page.  The fake page has to deliver the
click to those listeners, or a test cannot see what they then do.
"""
from __future__ import annotations

import unittest

from tests.work_page_world import run_scenario

TREE = r"""
const out={order:[]};
const outer=doc.getElementById('main'),middle=doc.createElement('div'),leaf=doc.createElement('button');
middle.append(leaf);outer.append(middle);
const seen=[];
const note=name=>event=>{out.order.push(name);seen.push(event);};
const pageWindow=win('/work');
const listen=()=>{
  leaf.addEventListener('click',note('target'));middle.addEventListener('click',note('parent'));outer.addEventListener('click',note('ancestor'));
  doc.addEventListener('click',note('document'));if(pageWindow.addEventListener)pageWindow.addEventListener('click',note('window'));
};
"""
EVERY_STOP = ["target", "parent", "ancestor", "document", "window"]


class ClickPathTests(unittest.TestCase):
    def test_a_click_reaches_the_target_its_ancestors_the_document_and_the_window(self) -> None:
        seen = run_scenario(self, TREE + r"""
const targets=[];listen();doc.addEventListener('click',event=>targets.push(event.target===leaf));
leaf.click();out.targets=targets;
console.log(JSON.stringify(out));process.exit(0);
""")
        self.assertEqual(EVERY_STOP, seen["order"])
        self.assertEqual([True], seen["targets"])

    def test_a_keydown_on_a_child_reaches_a_handler_on_its_parent_like_a_click(self) -> None:
        seen = run_scenario(self, TREE + r"""
leaf.addEventListener('keydown',note('target'));middle.addEventListener('keydown',note('parent'));outer.addEventListener('keydown',note('ancestor'));
doc.addEventListener('keydown',note('document'));
const sent=key(leaf,'Escape');out.keyTarget=sent.target===leaf;
console.log(JSON.stringify(out));process.exit(0);
""")
        self.assertEqual(["target", "parent", "ancestor", "document"], seen["order"])
        self.assertTrue(seen["keyTarget"])

    def test_an_input_change_submit_and_pointerdown_on_a_child_reach_its_ancestors_and_the_document(self) -> None:
        seen = run_scenario(self, TREE + r"""
for(const type of ['input','change','submit','pointerdown']){
  leaf.addEventListener(type,note(type+':target'));middle.addEventListener(type,note(type+':parent'));outer.addEventListener(type,note(type+':ancestor'));
  doc.addEventListener(type,note(type+':document'));
  fire(leaf,type,{});
}
console.log(JSON.stringify(out));process.exit(0);
""")
        expected = [f"{kind}:{stop}" for kind in ("input", "change", "submit", "pointerdown") for stop in ("target", "parent", "ancestor", "document")]
        self.assertEqual(expected, seen["order"])

    def test_the_path_is_fixed_when_the_click_is_sent_even_if_a_handler_removes_the_target(self) -> None:
        seen = run_scenario(self, TREE + r"""
leaf.addEventListener('click',()=>{outer.replaceChildren();middle.replaceChildren();});listen();
doc.addEventListener('click',event=>{out.target=event.target===leaf;out.stillThere=outer.contains(event.target);const path=event.composedPath?event.composedPath():[];out.path=[leaf,middle,outer,doc,pageWindow].map(stop=>path.indexOf(stop));});
leaf.click();
console.log(JSON.stringify(out));process.exit(0);
""")
        self.assertEqual(EVERY_STOP, seen["order"])
        self.assertEqual((True, False), (seen["target"], seen["stillThere"]))
        self.assertEqual([0, 1, 2, 3, 4], seen["path"])

    def test_stop_propagation_ends_the_path_after_the_node_that_called_it(self) -> None:
        seen = run_scenario(self, TREE + r"""
middle.addEventListener('click',event=>{if(event.stopPropagation)event.stopPropagation();});listen();
leaf.click();
console.log(JSON.stringify(out));process.exit(0);
""")
        self.assertEqual(["target", "parent"], seen["order"])

    def test_a_node_that_is_not_in_the_page_does_not_reach_the_document(self) -> None:
        seen = run_scenario(self, TREE + r"""
listen();
const loose=doc.createElement('button');loose.addEventListener('click',note('loose'));loose.click();out.loose=out.order.splice(0);
const underBody=doc.createElement('button');doc.body.append(underBody);underBody.click();out.underBody=out.order.splice(0);
const moved=doc.getElementById('msg-send');middle.append(moved);moved.remove();moved.addEventListener('click',note('moved'));moved.click();out.moved=out.order.splice(0);
console.log(JSON.stringify(out));process.exit(0);
""")
        self.assertEqual(["loose"], seen["loose"])
        self.assertEqual(["document", "window"], seen["underBody"])
        self.assertEqual(["moved"], seen["moved"])


if __name__ == "__main__":
    unittest.main()
