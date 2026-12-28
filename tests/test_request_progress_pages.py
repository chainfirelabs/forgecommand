"""F-072: the request card says what is happening (headline, steps done, running step, liveness, Updated N s ago), checked under node with a fake DOM.

The page only renders the words the controller computed; every string is rendered as text.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from tests import fast_fixtures
from tests.test_request_pages import FAKE_DOM, TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCENARIO = FAKE_DOM + r"""
const base={created_at:'2026-10-12T10:00:00+00:00',age_seconds:120,server_time:'2026-10-12T10:02:00+00:00',risk:'LOW',repository_id:'local/notes',new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'QUESTION',tasks:[],review:null,result:null,next_steps:[],needs_choice:null,kind:'WORK',kind_label:'Planning as work',kind_source:'model',sort_reason:null};
const taskBase={age_seconds:60,can_cancel:true,approved:false,node_id:'n',role:'implementation',attempt:0,attempts_allowed:3,waiting:null,liveness:null,running:false};
const paused=Object.assign({},base,{request_id:'rq-aaaaaaaaaaaaaaaa',text:'Build a memory reporter',state:'WORKING',state_label:'Waiting to start: new work is paused',steps_done:'0 of 3 steps done',
  state_detail:'New work is paused since 2026-10-12 14:18 UTC (12 min ago), so nothing new starts. This task starts by itself when new work is resumed.',
  tasks:[Object.assign({},taskBase,{task_id:'T-1',title:'Implement it <img src=x onerror=alert(1)>',state:'QUEUED',state_label:'Queued: waiting for its turn',step:1,step_count:3,
      waiting:{code:'NEW_WORK_PAUSED',forever:false,words:'New work is paused since 2026-10-12 14:18 UTC (12 min ago), so nothing new starts. This task starts by itself when new work is resumed.',
               action:{intent:'controller.resume',label:'Resume dispatch',command:'forgecommand resume'}}}),
    Object.assign({},taskBase,{task_id:'T-2',title:'Test it',state:'QUEUED',state_label:'Queued: waiting for its turn',step:2,step_count:3,
      waiting:{code:'WAITING_FOR_DEPENDENCIES',forever:false,words:'Waits for: Implement it (waiting to start). It starts by itself once they are accepted.',blockers:[{task_id:'T-1',title:'Implement it',state:'QUEUED',state_words:'waiting to start'}]}}),
    Object.assign({},taskBase,{task_id:'T-3',title:'Document it',state:'QUEUED',state_label:'Queued: waiting for its turn',step:3,step_count:3,
      waiting:{code:'WAITING_FOR_DEPENDENCIES',forever:false,words:'Waits for: Implement it (waiting to start), Test it (waiting to start). It starts by itself once they are accepted.'}})]});
const running=Object.assign({},base,{request_id:'rq-bbbbbbbbbbbbbbbb',text:'Tidy the docs',state:'WORKING',state_label:'Working on step 2 of 3: Test it',steps_done:'1 of 3 steps done',can_direct:true,can_interrupt:true,
  tasks:[Object.assign({},taskBase,{task_id:'T-4',title:'Implement it',state:'ACCEPTED',state_label:'Done: accepted',step:1,step_count:3}),
    Object.assign({},taskBase,{task_id:'T-5',title:'Test it',state:'RUNNING',state_label:'Being worked on',step:2,step_count:3,running:true,attempt:1,
      liveness:{role:'implementation',attempt:1,attempts_allowed:3,started_seconds:1700,last_activity_seconds:840,stale:true,stale_after_seconds:600,activity_recorded:true,
        words:'Attempt 1 of 3, implementation role. Started 28 min ago. The agent last reported progress 14 min ago.',advice:'No progress from the agent for 14 min, so it may be stuck. Use Add direction (and stop the running step) to steer it, or Cancel task to stop it. Nothing already produced is deleted.',actions:['request.direction','task.cancel']}}),
    Object.assign({},taskBase,{task_id:'T-6',title:'Document it',state:'QUEUED',state_label:'Queued: waiting for its turn',step:3,step_count:3,
      waiting:{code:'WAITING_FOR_DEPENDENCIES',forever:false,words:'Waits for: Test it (running). It starts by itself once they are accepted.'}})]});
const ACTIONS=ACTIONS_PLACEHOLDER;
const routes={
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:true,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:ACTIONS},
 '/api/v1/requests':{requests:[paused,running]},
 '/api/v1/attention':{items:[]},
 '/api/v1/repositories':{data:[]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{state:'WORKING',directions:0}},
};
(async()=>{
  const barClicks=[];
  const bar=doc.getElementById('bar-resume');bar.hidden=false;bar.addEventListener('click',()=>barClicks.push('resume'));
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const cards=all(ids.requests,n=>n.className.includes('request-card'));
  const pausedCard=cards.find(c=>c.textContent.includes('Build a memory reporter'));
  const runningCard=cards.find(c=>c.textContent.includes('Tidy the docs'));
  const out={cardCount:cards.length,pausedText:pausedCard.textContent,runningText:runningCard.textContent,
    pausedButtons:buttons(pausedCard).map(b=>b.textContent),runningButtons:buttons(runningCard).map(b=>b.textContent),
    images:all(ids.requests,n=>n.tag==='img').length,
    runningRows:all(runningCard,n=>n.className.includes('task-running')).length,
    pausedRunningRows:all(pausedCard,n=>n.className.includes('task-running')).length,
    updated:all(pausedCard,n=>n.className.includes('elapsed')&&(n.dataset.prefix||'')==='Updated ').map(n=>n.textContent)};
  const resume=labelled(pausedCard,'Resume dispatch');
  if(resume){resume.click();await sleep(30);}
  out.barClicks=barClicks.length;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


# R24-CANNOT-START-SHORT: a task no model server can take.  The shell here is a stand-in holding the REAL code helpers cut from shell.js, with a clock that
# rewrites one time, so that both are seen to work on the same sentence.
CANNOT_START = SCENARIO.split("(async()=>{")[0] + r"""
const shell=fs.readFileSync(process.argv[2],'utf8');
const helpers=/^function codeInto\(.*\nfunction codeText\(.*$/m.exec(shell);if(!helpers)throw new Error('the code helpers were not found in shell.js');
const el=(tag,cls,value)=>{const n=doc.createElement(tag);if(cls)n.className=cls;if(value!==undefined&&value!==null)n.textContent=String(value);return n;};
const real=new Function('document','el',helpers[0]+'\nreturn {codeInto:codeInto,codeText:codeText};')(doc,el);
const FORGE=Object.assign({sentenceTime:(words,field)=>field?words.replace(field.text,'LOCAL-TIME'):words},real);
const plainWin=win;win=path=>Object.assign(plainWin(path),WITH_SHELL?{ForgeShell:FORGE}:{});
const GUIDE='/docs#administer-from-the-cli/when-no-model-server-can-take-a-task';
const WORDS='No model here can take this task since 2026-10-12 14:18 UTC. Raise its tier: `forgecommand setup setting capability_tier --endpoint model-server-1 --set advanced`. Or cancel it with `forgecommand task cancel T-7`.';
const AT={at:'2026-10-12T14:18:00+00:00',text:'2026-10-12 14:18 UTC'};
const stuck=Object.assign({},base,{request_id:'rq-cccccccccccccccc',text:'Repair a test',state:'WORKING',state_label:'Needs attention',state_detail:WORDS,state_detail_time:AT,
  tasks:[Object.assign({},taskBase,{task_id:'T-7',title:'Repair it',state:'READY',state_label:'Ready to start',step:1,step_count:2,waiting:{code:'DISPATCH_REFUSED',forever:true,words:WORDS,sentence_time:AT,guide:GUIDE}}),
    Object.assign({},taskBase,{task_id:'T-8',title:'Check it',state:'QUEUED',state_label:'Queued',step:2,step_count:2,waiting:{code:'WAITING_FOR_DEPENDENCIES',forever:false,words:'Waits for: Repair it.'}})]});
const ITEM={kind:'OTHER',subject:'task:T-7',title:'Repair it is not moving and needs a decision',state:'NEEDS_OPERATOR_ACTION',facts:[{label:'What this means',value:WORDS}],evidence:[],command:'forgecommand task show T-7',guide:GUIDE,
  choices:[{key:'c',label:'Cancel the task',effect:'The task is canceled.',intent:'task.cancel',target:'T-7',params:{},precondition_digest:'f'.repeat(64)}]};
const OTHER={kind:'OTHER',subject:'database',title:'Database needs attention',state:'BLOCKED',facts:[{label:'What',value:'The schema does not match.'}],evidence:[],command:'forgecommand doctor',choices:[]};
routes['/api/v1/requests']={requests:[stuck]};
routes['/api/v1/attention']={items:[ITEM,OTHER]};
const codes=n=>all(n,x=>x.tag==='code').map(x=>x.textContent);
const guides=n=>all(n,x=>x.tag==='a'&&String(x.getAttribute('href')||x.href||'').startsWith('/docs#')).map(x=>[x.textContent,x.getAttribute('href')]);
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const rows=all(card,n=>n.getAttribute('role')==='listitem');
  const detail=all(card,n=>n.tag==='p'&&n.textContent.startsWith('No model here'))[0];
  const needs=all(ids['needs-you'],n=>n.tag==='article');
  const out={rowText:rows[0].textContent,rowCode:codes(rows[0]),rowGuides:guides(rows[0]),otherGuides:guides(rows[1]),detailText:detail?detail.textContent:null,detailCode:detail?codes(detail):[],
    needText:needs[0].textContent,needCode:codes(needs[0]),needGuides:guides(needs[0]),plainGuides:guides(needs[1])};
  labelled(needs[0],'Cancel the task').click();await sleep(60);
  out.sheetText=ids['sheet-body'].textContent;out.sheetCode=codes(ids['sheet-body']);
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""
COMMANDS = ["forgecommand setup setting capability_tier --endpoint model-server-1 --set advanced", "forgecommand task cancel T-7"]
GUIDE = ["Open the guide: When no model server can take a task", "/docs#administer-from-the-cli/when-no-model-server-can-take-a-task"]


class CannotStartCardTests(unittest.TestCase):
    def run_node(self, with_shell: bool) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        scenario = CANNOT_START.replace("ACTIONS_PLACEHOLDER", json.dumps(["task.cancel"])).replace("WITH_SHELL", json.dumps(with_shell))
        done = subprocess.run([node, "-e", scenario, str(TEMPLATES / "dashboard.js"), str(TEMPLATES / "shell.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2000:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_commands_are_drawn_as_code_and_the_guide_is_linked_only_for_this_case(self) -> None:
        seen = self.run_node(True)
        for place in ("row", "detail", "need"):
            self.assertEqual(COMMANDS, seen[place + "Code"], place)
            self.assertNotIn("`", seen[place + "Text"], place)
        self.assertEqual(COMMANDS, seen["sheetCode"])
        self.assertNotIn("`", seen["sheetText"])
        for place in ("rowText", "detailText"):
            self.assertIn("since LOCAL-TIME.", seen[place], place)      # the time is still rewritten
        self.assertEqual([GUIDE], seen["rowGuides"])
        self.assertEqual([GUIDE], seen["needGuides"])
        self.assertEqual(([], []), (seen["otherGuides"], seen["plainGuides"]))
        self.assertEqual(1, seen["needText"].count("No model here can take this task"))

    def test_without_the_shell_the_words_stay_as_text(self) -> None:
        seen = self.run_node(False)
        self.assertEqual([], seen["rowCode"])
        self.assertIn("`forgecommand task cancel T-7`", seen["rowText"])
        self.assertIn("`forgecommand task cancel T-7`", seen["needText"])


class RequestCardWordsTests(unittest.TestCase):
    def run_node(self, actions: list[str]) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        scenario = SCENARIO.replace("ACTIONS_PLACEHOLDER", json.dumps(actions))
        done = subprocess.run([node, "-e", scenario, str(TEMPLATES / "dashboard.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2000:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_the_card_says_what_is_happening_and_offers_resume_to_people_who_may(self) -> None:
        seen = self.run_node(["work.submit", "controller.resume", "request.direction", "task.cancel"])
        self.assertEqual(2, seen["cardCount"])
        text = seen["pausedText"]
        for phrase in ("Where it stands: ", "Waiting to start: new work is paused", "0 of 3 steps done", "This task starts by itself when new work is resumed.",
                       "Step 1 of 3", "Waits for: Implement it (waiting to start). It starts by itself once they are accepted.", "Updated 0 s ago"):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("Working", text)   # the headline is no longer the bare word
        self.assertEqual(0, seen["images"], "controller text is rendered as text, never as markup")
        self.assertIn("<img src=x onerror=alert(1)>", text)
        self.assertIn("Resume dispatch", seen["pausedButtons"])
        self.assertEqual(1, seen["barClicks"], "the card's button opens the safety bar's own audited Resume flow")
        self.assertEqual(0, seen["pausedRunningRows"])

    def test_the_running_step_is_marked_and_shows_liveness_and_the_stuck_warning(self) -> None:
        seen = self.run_node(["work.submit", "controller.resume", "request.direction", "task.cancel"])
        text = seen["runningText"]
        for phrase in ("Working on step 2 of 3: Test it", "1 of 3 steps done", "Running now: Being worked on", "Step 2 of 3",
                       "Attempt 1 of 3, implementation role. Started 28 min ago. The agent last reported progress 14 min ago.",
                       "No progress from the agent for 14 min, so it may be stuck", "Waits for: Test it (running)."):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(1, seen["runningRows"])
        for label in ("Add direction", "Cancel the task"):
            self.assertIn(label, seen["runningButtons"], label)
        self.assertTrue(all(value.startswith("Updated ") for value in seen["updated"]))

    def test_a_reader_without_the_resume_action_gets_the_words_but_no_button(self) -> None:
        seen = self.run_node(["work.submit"])
        self.assertNotIn("Resume dispatch", seen["pausedButtons"])
        self.assertIn("starts by itself when new work is resumed", seen["pausedText"])
        self.assertNotIn("Add direction", seen["runningButtons"])
        self.assertEqual(0, seen["barClicks"])


if __name__ == "__main__":
    unittest.main()
