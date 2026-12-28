"""Issue row 99: the Work page's + menu, driven the way a browser drives it.  The real dashboard.html and dashboard.js run on the parsed page of ``modal_world``, whose events
keep the path they had when they were sent and bubble to the document, so a menu that is redrawn during a click is seen by the outside-click listener as it is in a browser."""
from __future__ import annotations

import unittest

from tests.modal_world import run_scenario
from tests.test_modal_sheets import BASE

BOOT = BASE + r"""
const CAPS={schema_version:'1.0',attachments:{work_requests:{available:true,max_files:20,max_file_bytes:10485760,max_total_bytes:26214400},messages:{available:true,max_files:20,max_file_bytes:10485760,max_total_bytes:26214400}},
  image_analysis:{available:false,reason:''},skills:{available:true,items:[{name:'Example skill',description:'A first example.'},{name:'Other skill',description:'A second example.'}]}};
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/capabilities/deployment'))return [200,CAPS];
  if(url.startsWith('/api/v1/requests'))return [200,{requests:[]}];
  if(url.startsWith('/api/v1/attention'))return [200,{items:[]}];
  if(url.startsWith('/api/v1/repositories'))return [200,{data:[{repository_id:'example/repository'}]}];
  return common(url,method,body);};
boot(['shell.js','sidebar.js','dashboard.js']);await sleep(500);
const items=()=>select($('plus-menu'),'[role=menuitem]');
const named=name=>items().find(n=>n.textContent===name);
const skillNames=()=>items().filter(n=>n.attrs['data-skill']==='1').map(n=>n.textContent);
const state=()=>({hidden:!!$('plus-menu').hidden,expanded:$('plus-button').getAttribute('aria-expanded'),skills:skillNames()});
const open=async()=>{$('plus-button').click();await sleep(20);};
// a browser turns Enter and Space on a focused button into a click, unless a key listener used the key
const activate=async key=>{const e=press(key);if(!e.defaultPrevented)doc.activeElement.click();await sleep(20);};
"""


class PlusMenuInABrowsersEventPathTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_scenario(self, "dashboard.html", "/work", BOOT + body)

    def test_a_click_on_the_skills_entry_lists_the_skills_and_a_click_on_one_picks_it(self) -> None:
        seen = self.scenario(r"""
          await open();out.entries=items().map(n=>n.textContent);
          named(out.entries[2]).click();await sleep(20);out.listed=state();
          const pick=named('Example skill');if(pick){pick.click();await sleep(20);}
          out.after=state();out.value=$('msg-text').value;
        """)
        self.assertEqual(["Files", "Images", "Skills"], seen["entries"])
        self.assertEqual({"hidden": False, "expanded": "true", "skills": ["Example skill", "Other skill"]}, seen["listed"])
        self.assertEqual('Use the skill "Example skill".', seen["value"])
        self.assertEqual({"hidden": True, "expanded": "false", "skills": []}, seen["after"])

    def test_the_arrows_with_enter_or_space_list_the_skills_too(self) -> None:
        for key in ("Enter", " "):
            with self.subTest(key=key):
                seen = self.scenario(r"""
                  await open();press('ArrowDown');press('ArrowDown');
                  await activate(KEY);out.listed=state();out.focus=doc.activeElement.textContent;
                  press('ArrowDown');await activate(KEY);out.value=$('msg-text').value;out.after=state();
                """.replace("KEY", repr(key)))
                self.assertEqual({"hidden": False, "expanded": "true", "skills": ["Example skill", "Other skill"]}, seen["listed"])
                self.assertEqual("Example skill", seen["focus"])
                self.assertEqual('Use the skill "Other skill".', seen["value"])
                self.assertTrue(seen["after"]["hidden"])

    def test_a_second_click_folds_the_list_and_a_click_outside_closes_the_menu(self) -> None:
        seen = self.scenario(r"""
          await open();items()[2].click();await sleep(20);items()[2].click();await sleep(20);out.folded=state();
          items()[2].click();await sleep(20);fire(doc.body,'click');await sleep(20);out.outside=state();
        """)
        self.assertEqual({"hidden": False, "expanded": "true", "skills": []}, seen["folded"])
        self.assertEqual({"hidden": True, "expanded": "false", "skills": []}, seen["outside"])


if __name__ == "__main__":
    unittest.main()
