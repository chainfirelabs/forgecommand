"""FC-31.4: the Status page's "Qualify..." button next to a job row that says an agent command-line connection must be qualified (again), run under node against a tiny fake DOM.

* The button is on the row of an agent command-line connection only, and only for a device that may use ``jobs.qualify``; a local-model row, a row without the fact and a device that can
  only look keep the command text.
* It opens a small menu with one checkbox per job the connection is listed in (the jobs that need it are checked); the menu is keyboard-operable (arrows move, Space is the checkbox's
  own, Escape closes and focus returns) and the page is not redrawn under it.
* "Qualify selected" shows what will be asked (it calls the cloud route and runs one job after another), and one ``jobs.qualify`` intent with ``jobs`` is sent.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest

from tests import fast_fixtures
from tests.script_rules import page_script
from tests.test_request_pages import TEMPLATES
from tests.test_status_pages import SHELL_DOM


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


MENU = SHELL_DOM + r"""
Node_.prototype.focus=function(){doc.activeElement=this;};
const jobRow=(name,label,state,sentence,qualify,command)=>({area:'job_'+name,label:label+' job',state:state,state_word:state==='HEALTHY'?'Healthy':'Needs attention soon',level:state==='HEALTHY'?'ok':'amber',sentence:sentence,
  action:state==='HEALTHY'?null:'Requalify it before it stops being used: '+command,command:state==='HEALTHY'?null:command,facts:Object.assign({job:name,work_waiting:false,entries:[]},qualify?{qualify:qualify}:{})});
const MENUFACTS={connection_id:'tool-one',label:'Tool one',jobs:[{job:'planner',title:'Planner',state:'NOT_QUALIFIED',needs:true},{job:'reviewer',title:'Reviewer',state:'QUALIFIED',needs:false},{job:'answerer',title:'Answerer',state:'EXPIRED',needs:true}]};
const ROWS=[
  jobRow('planner','Planner','DEGRADED','Planner: Tool two is in use, but Tool one needs to be qualified again.',MENUFACTS,'forgecommand jobs qualify tool-one planner'),
  jobRow('reviewer','Reviewer','DEGRADED','Reviewer: Local one needs to be qualified again.',null,'forgecommand qualification requalify-fleet'),
  jobRow('answerer','Answerer','HEALTHY','Answerer: Tool one is in use.',null,null)];
const HEALTHROWS=()=>Object.assign({},OKHEALTH({rows:ROWS.slice()}));
const E=id=>doc.getElementById(id);
const PREVIEW_OK=()=>({schema_version:'1.0',intent_type:'jobs.qualify',target:'tool-one',precondition_digest:'c'.repeat(64),preview:{title:'Qualify tool-one for 2 jobs: planner and answerer',
  changes:['Ask Tool one a few synthetic questions for each of these jobs, using the account the tool is signed in with. This calls the cloud route, and the jobs run one after another, never at the same time:','1. Planner','2. Answerer'],
  warnings:[],blocked:null,ends_your_session:false,confirm_label:'Qualify the selected jobs'}});
let PREVIEWBODY=PREVIEW_OK;const previews=[];
function mboot(actions){
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;previews.length=0;
  const routes={'/api/v1/session':SESSION(actions),'/api/v1/health-summary':HEALTHROWS(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':{data:{events:[],kinds:[],has_more:false},meta:{}},'/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}},
    '/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},
    '/api/v1/job-lists':{schema_version:'1.0',jobs:null},
    '/api/v1/admin/preview':(url)=>{previews.push(decodeURIComponent(url));return response(200,PREVIEWBODY());}};
  return boot(['SHELL','STATUS'],'/status',routes);
}
const rowsBox=()=>E('health-rows');
const qualifyButtons=()=>buttons(rowsBox()).filter(b=>b.textContent==='Qualify…');
const checks=()=>all(rowsBox(),n=>n.tag==='input');
const keydown=(node,key,target)=>(node.listeners.keydown||[]).forEach(f=>f({key:key,target:target||node,preventDefault(){}}));
const menuNode=()=>all(rowsBox(),n=>(n.className||'').includes('qualify-menu'))[0];
const sheetNode=()=>all(rowsBox(),n=>(n.className||'').includes('qualify-sheet'))[0];
"""

BUTTON = MENU + r"""
(async()=>{
  const out={};
  mboot(['jobs.qualify']);await sleep(300);
  out.operator={buttons:qualifyButtons().length,text:rowsBox().textContent,rows:all(rowsBox(),n=>n.tag==='article'||(n.className||'').includes('health-row')).length};
  const owner=qualifyButtons()[0];out.attrs={expanded:owner.getAttribute('aria-expanded'),popup:owner.getAttribute('aria-haspopup'),area:owner.dataset.qualifyFor};
  mboot(['jobs.assign']);await sleep(300);
  out.noPermission={buttons:qualifyButtons().length,text:rowsBox().textContent};
  mboot([]);await sleep(300);
  out.readOnly={buttons:qualifyButtons().length};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

MENU_OPEN = MENU + r"""
(async()=>{
  const out={};
  mboot(['jobs.qualify']);await sleep(300);
  qualifyButtons()[0].click();await sleep(20);
  const boxes=checks();
  out.choices=boxes.map(b=>({job:b.value,checked:!!b.checked}));
  out.labels=all(menuNode(),n=>n.tag==='label').map(n=>n.textContent);
  out.expanded=qualifyButtons()[0].getAttribute('aria-expanded');
  out.group=menuNode().getAttribute('role')+'|'+menuNode().getAttribute('aria-label');
  out.firstFocus=doc.activeElement===boxes[0];
  const go=buttons(menuNode()).find(b=>b.textContent==='Qualify selected');
  out.goEnabled=!go.disabled;
  boxes.forEach(b=>{b.checked=false;(b.listeners.change||[]).forEach(f=>f({target:b}));});
  out.goDisabledWhenNoneChosen=go.disabled;
  boxes[1].checked=true;(boxes[1].listeners.change||[]).forEach(f=>f({target:boxes[1]}));
  out.goEnabledAgain=!go.disabled;
  out.posts=posts.length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

KEYBOARD = MENU + r"""
(async()=>{
  const out={};
  mboot(['jobs.qualify']);await sleep(300);
  qualifyButtons()[0].click();await sleep(20);
  const boxes=checks();const menu=menuNode();const close=buttons(menu).find(b=>b.textContent==='Close');const go=buttons(menu).find(b=>b.textContent==='Qualify selected');
  const order=[boxes[0],boxes[1],boxes[2],go,close];const at=()=>order.indexOf(doc.activeElement);
  out.start=at();
  keydown(menu,'ArrowDown',boxes[0]);out.down=at();
  keydown(menu,'ArrowDown',boxes[1]);keydown(menu,'ArrowDown',boxes[2]);out.toGo=at();
  keydown(menu,'ArrowDown',go);out.toClose=at();
  keydown(menu,'ArrowDown',close);out.wrapsToFirst=at();
  keydown(menu,'ArrowUp',boxes[0]);out.wrapsToLast=at();
  keydown(menu,'End',boxes[0]);out.end=at();keydown(menu,'Home',boxes[2]);out.home=at();
  // Escape closes and focus returns to the new button
  keydown(menu,'Escape',boxes[0]);await sleep(10);
  out.menuGone=menuNode()===undefined;
  const fresh=qualifyButtons()[0];out.focusBack=doc.activeElement===fresh;out.expanded=fresh.getAttribute('aria-expanded');
  out.posts=posts.length;
  // the Close button does the same
  fresh.click();await sleep(10);buttons(menuNode()).find(b=>b.textContent==='Close').click();await sleep(10);
  out.closeButton={gone:menuNode()===undefined,focus:doc.activeElement===qualifyButtons()[0]};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

NOT_REDRAWN = MENU + r"""
(async()=>{
  const out={};
  const win=mboot(['jobs.qualify']);await sleep(300);
  qualifyButtons()[0].click();await sleep(20);
  const before=menuNode();const boxes=checks();boxes[1].checked=true;
  await win.ForgeShell.refreshNow();await sleep(150);                      // the page reads the controller again while the menu is open
  out.sameMenu=menuNode()===before;out.keptChoice=checks()[1].checked===true;out.stillOne=all(rowsBox(),n=>(n.className||'').includes('qualify-menu')).length;
  keydown(menuNode(),'Escape',checks()[0]);await sleep(10);
  out.redrawnAfter=qualifyButtons().length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

CONFIRM = MENU + r"""
(async()=>{
  const out={};
  mboot(['jobs.qualify']);await sleep(300);
  qualifyButtons()[0].click();await sleep(20);
  buttons(menuNode()).find(b=>b.textContent==='Qualify selected').click();await sleep(80);
  const sheet=sheetNode();
  out.menuReplaced=menuNode()===undefined;out.title=all(sheet,n=>n.tag==='h3')[0].textContent;out.text=sheet.textContent;out.preview=previews[0]||'';
  out.focusOnTitle=doc.activeElement===all(sheet,n=>n.tag==='h3')[0];
  const confirm=buttons(sheet).find(b=>b.textContent==='Qualify the selected jobs');out.confirmEnabled=!!confirm&&!confirm.disabled;out.postsBefore=posts.length;
  confirm.click();await sleep(100);
  out.posts=posts.length;out.post=posts[0]||null;out.sheetGone=sheetNode()===undefined;out.note=rowsBox().textContent;out.focusBack=doc.activeElement===qualifyButtons()[0];
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

BLOCKED = MENU + r"""
(async()=>{
  const out={};
  mboot(['jobs.qualify']);await sleep(300);
  PREVIEWBODY=()=>({schema_version:'1.0',precondition_digest:'c'.repeat(64),preview:{title:'x',changes:['Nothing has been asked of the tool yet.'],warnings:[],blocked:'Tool one is an agent command-line tool, which is a cloud route, and cloud connections are off, so it was not asked anything.',confirm_label:'Qualify the selected jobs'}});
  qualifyButtons()[0].click();await sleep(20);
  buttons(menuNode()).find(b=>b.textContent==='Qualify selected').click();await sleep(80);
  const sheet=sheetNode();
  out.text=sheet.textContent;out.confirmDisabled=buttons(sheet).filter(b=>b.textContent!=='Cancel').every(b=>b.disabled);
  buttons(sheet).filter(b=>b.textContent!=='Cancel').forEach(b=>b.click());await sleep(40);out.posts=posts.length;
  buttons(sheet).find(b=>b.textContent==='Cancel').click();await sleep(10);
  out.cancelled={posts:posts.length,gone:sheetNode()===undefined,focus:doc.activeElement===qualifyButtons()[0]};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

REFOCUS = MENU + r"""
(async()=>{
  const out={};
  const win=mboot(['jobs.qualify']);await sleep(300);
  const before=qualifyButtons()[0];before.focus();
  await win.ForgeShell.refreshNow();await sleep(150);
  const after=qualifyButtons()[0];
  out.redrawn=after!==before;out.focusKept=doc.activeElement===after;      // (FC-37.6b2: a row with the same data is not drawn again, so the same button keeps the keyboard)
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

TWO_MENUS = MENU + r"""
(async()=>{
  const out={};
  const second={connection_id:'tool-two',label:'Tool two',jobs:[{job:'planner',title:'Planner',state:'EXPIRED',needs:true}]};
  ROWS[0].facts.qualify_more=[second];
  mboot(['jobs.qualify']);await sleep(300);
  out.buttons=buttons(rowsBox()).filter(b=>b.textContent.startsWith('Qualify')).map(b=>b.textContent+'|'+b.dataset.qualifyFor);
  const two=buttons(rowsBox()).find(b=>b.textContent==='Qualify… tool-two');two.click();await sleep(20);
  out.menuFor=all(menuNode(),n=>n.tag==='label').map(n=>n.textContent);out.aria=menuNode().getAttribute('aria-label');
  keydown(menuNode(),'Escape',checks()[0]);await sleep(10);
  out.focusBack=doc.activeElement&&doc.activeElement.textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

ESCAPE_SHEET = MENU + r"""
(async()=>{
  const out={};
  mboot(['jobs.qualify']);await sleep(300);
  qualifyButtons()[0].click();await sleep(20);
  buttons(menuNode()).find(b=>b.textContent==='Qualify selected').click();await sleep(80);
  keydown(sheetNode(),'Escape');await sleep(10);
  out.gone=sheetNode()===undefined;out.focusBack=doc.activeElement===qualifyButtons()[0];out.posts=posts.length;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def run_status(test: unittest.TestCase, scenario: str) -> dict:
    node = shutil.which("node")
    if node is None:
        test.skipTest("node is not installed")
    body = scenario.replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js")))
    done = subprocess.run([node, "-e", body], capture_output=True, text=True, timeout=60)
    test.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class ButtonTests(unittest.TestCase):
    def test_the_button_is_on_an_agent_connection_row_only_and_only_with_the_permission(self) -> None:
        seen = run_status(self, BUTTON)
        self.assertEqual(1, seen["operator"]["buttons"])                              # the planner row; the local-model row and the healthy row have none
        self.assertIn("forgecommand jobs qualify tool-one planner", seen["operator"]["text"])       # the command text stays beside it
        self.assertIn("forgecommand qualification requalify-fleet", seen["operator"]["text"])         # a local model keeps its Fleet fix
        self.assertEqual({"expanded": "false", "popup": "true", "area": "job_planner"}, seen["attrs"])
        self.assertEqual(0, seen["noPermission"]["buttons"])
        self.assertIn("forgecommand jobs qualify tool-one planner", seen["noPermission"]["text"])
        self.assertEqual(0, seen["readOnly"]["buttons"])


    def test_a_redraw_of_the_page_keeps_the_keyboard_on_the_button(self) -> None:
        seen = run_status(self, REFOCUS)
        self.assertEqual({"redrawn": False, "focusKept": True}, seen)


    def test_a_row_naming_two_tools_has_a_button_and_a_menu_for_each(self) -> None:
        seen = run_status(self, TWO_MENUS)
        self.assertEqual(["Qualify… tool-one|job_planner", "Qualify… tool-two|job_planner/tool-two"], seen["buttons"])
        self.assertEqual(["Planner (needs it now)"], seen["menuFor"])
        self.assertEqual("Jobs to qualify tool-two for", seen["aria"])
        self.assertEqual("Qualify… tool-two", seen["focusBack"])


class MenuTests(unittest.TestCase):
    def test_one_checkbox_per_job_with_the_needing_jobs_ticked(self) -> None:
        seen = run_status(self, MENU_OPEN)
        self.assertEqual([{"job": "planner", "checked": True}, {"job": "reviewer", "checked": False}, {"job": "answerer", "checked": True}], seen["choices"])
        self.assertEqual(["Planner (needs it now)", "Reviewer (qualified)", "Answerer (needs it now)"], seen["labels"])
        self.assertEqual("true", seen["expanded"])
        self.assertEqual("group|Jobs to qualify tool-one for", seen["group"])
        self.assertTrue(seen["firstFocus"])
        self.assertTrue(seen["goEnabled"])
        self.assertTrue(seen["goDisabledWhenNoneChosen"])                            # nothing chosen, nothing to send
        self.assertTrue(seen["goEnabledAgain"])
        self.assertEqual(0, seen["posts"])                                           # opening and ticking send nothing

    def test_arrow_keys_move_escape_closes_and_focus_returns(self) -> None:
        seen = run_status(self, KEYBOARD)
        self.assertEqual(0, seen["start"])
        self.assertEqual([1, 3, 4, 0, 4], [seen["down"], seen["toGo"], seen["toClose"], seen["wrapsToFirst"], seen["wrapsToLast"]])
        self.assertEqual([4, 0], [seen["end"], seen["home"]])
        self.assertEqual((True, True, "false", 0), (seen["menuGone"], seen["focusBack"], seen["expanded"], seen["posts"]))
        self.assertEqual({"gone": True, "focus": True}, seen["closeButton"])

    def test_the_page_is_not_redrawn_under_an_open_menu(self) -> None:
        seen = run_status(self, NOT_REDRAWN)
        self.assertEqual((True, True, 1), (seen["sameMenu"], seen["keptChoice"], seen["stillOne"]))
        self.assertEqual(1, seen["redrawnAfter"])


class ConfirmationTests(unittest.TestCase):
    def test_the_sheet_says_what_is_asked_and_one_intent_with_the_chosen_jobs_is_sent(self) -> None:
        seen = run_status(self, CONFIRM)
        self.assertTrue(seen["menuReplaced"])
        self.assertEqual("Qualify tool-one for 2 jobs", seen["title"])
        for words in ("calls the cloud route", "one job after another", "never at the same time", "No repository data is sent", "1. Planner", "2. Answerer"):
            self.assertIn(words, seen["text"])
        self.assertIn("type=jobs.qualify&target=tool-one", seen["preview"])
        self.assertIn('"jobs":["planner","answerer"]', seen["preview"])
        self.assertTrue(seen["focusOnTitle"])
        self.assertEqual((True, 0), (seen["confirmEnabled"], seen["postsBefore"]))
        self.assertEqual(1, seen["posts"])                                           # one intent, however many jobs
        post = seen["post"]
        self.assertEqual(("jobs.qualify", "tool-one", {"jobs": ["planner", "answerer"]}, "c" * 64), (post["intent_type"], post["target"], post["params"], post["precondition_digest"]))
        self.assertNotIn("job", post["params"])
        self.assertTrue(seen["sheetGone"])
        self.assertIn("Asking tool-one now, one job after another (2 jobs)", seen["note"])
        self.assertTrue(seen["focusBack"])

    def test_a_blocked_request_says_why_and_cannot_be_confirmed(self) -> None:
        seen = run_status(self, BLOCKED)
        self.assertIn("cloud connections are off", seen["text"])
        self.assertTrue(seen["confirmDisabled"])
        self.assertEqual(0, seen["posts"])
        self.assertEqual({"posts": 0, "gone": True, "focus": True}, seen["cancelled"])

    def test_escape_closes_the_sheet_and_sends_nothing(self) -> None:
        seen = run_status(self, ESCAPE_SHEET)
        self.assertEqual((True, True, 0), (seen["gone"], seen["focusBack"], seen["posts"]))


class ScriptAndStyleRules(unittest.TestCase):
    def test_the_script_sends_only_jobs_qualify_with_jobs_and_shows_text_as_text(self) -> None:
        js = (TEMPLATES / "status.js").read_text()
        self.assertIn("buildEnvelope('jobs.qualify',q.connection_id,state.sent,state.digest,state.key)", js)
        self.assertEqual(1, len(re.findall(r"sendIntent\(door\.act\.buildEnvelope\('jobs\.qualify'", js)))
        for forbidden in ("eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "document.cookie"):
            self.assertNotIn(forbidden, page_script(js), forbidden)

    def test_the_menu_fits_a_phone_keeps_a_visible_focus_and_adds_no_motion(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        rules = "\n".join(line for line in css.splitlines() if "qualify-" in line)
        self.assertIn(".qualify-choice{", rules)
        self.assertIn("min-block-size:44px", rules)                                  # a touch-sized row
        self.assertRegex(rules, r"@media \(max-width:39\.99rem\)\{[^}]*\.qualify-menu")  # the phone layout (360 px sits well under it)
        self.assertIn(":focus-visible{outline:3px solid", rules)
        for motion in ("transition", "animation", "@keyframes"):
            self.assertNotIn(motion, rules)


if __name__ == "__main__":
    unittest.main()
