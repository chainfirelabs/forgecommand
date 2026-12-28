"""FC-37.15f (f2): what a person sees of a cancelled task's assessment runs: the Work page's ``stopping`` step and the words after the cancel, and the command line's words.

Every answer here is a real one: a task whose step was sent to the local stand-in service, cancelled through ``cancel_task``, then read through ``task_view`` (the step) as the Work page reads it.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from forgecommand import assessment_runs
from forgecommand.render import render
from tests.test_assessment_cancel_stop import CancelWorld, setUpModule  # noqa: F401  (setUpModule is run by unittest)
from tests.test_request_pages import FAKE_DOM, TEMPLATES

SCENARIO = FAKE_DOM + r"""
const payload=JSON.parse(process.argv[2]);
const can={read:true,edit:true,review:false,approve:false};
const view={request_id:'rq-aaaaaaaaaaaaaaaa',created_at:'2026-10-08T10:00:00+00:00',age_seconds:75,server_time:'2026-10-08T10:01:15+00:00',risk:'MEDIUM',repository_id:'local/notes',new_project:null,reason:null,
  questions:null,answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'WORK',review:null,result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null,
  text:'Add the feature',state:'WORKING',state_label:'Working',kind:'WORK',kind_label:'Planning as work',finished:false,can_clear:false,cleared:false,cleared_at:null,cleared_by:null,
  access:{level:'edit',mine:true,shared:false,can:can},
  tasks:[{task_id:'T-1',title:'Do it',state:'VERIFIED',state_label:'Being checked',age_seconds:5,can_cancel:true,waiting:null,assessments:payload.steps}]};
const table={
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'alice-phone',scopes:['read'],actions:['task.cancel'],account:{name:'Alice',role:'operator',state:'active'},accounts_in_use:true,admin:false,device:'the phone'},
 '/api/v1/requests':{requests:[view]},'/api/v1/attention':{items:[]},'/api/v1/repositories':{data:[]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{task_id:'T-1',state:'VERIFIED',current_attempt:1}},
};
(async()=>{
  const source=fs.readFileSync(process.argv[1],'utf8');
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'){posts.push(JSON.parse(options.body));return response(200,{outcome:'SUCCEEDED',result:payload.answer});}
    const key=Object.keys(table).find(k=>url===k||url.startsWith(k));
    return key?response(200,table[key]):response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,win('/dashboard'),fetchImpl,setTimeout,clearTimeout);
  await sleep(150);
  const spans=all(ids.requests,n=>n.tag==='span'&&n.className.includes('step-stopping'));
  const out={stopping:spans.map(n=>[n.textContent,n.className]),steps:all(ids.requests,n=>n.tag==='li').map(n=>n.textContent)};
  labelled(ids.requests,'Cancel the task').click();await sleep(100);
  ids['sheet-reason'].value='Not needed any more';ids['sheet-confirm'].click();await sleep(150);
  out.said=ids['action-status'].textContent;out.posted=posts.map(p=>p.intent_type);
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


def run_page(case: unittest.TestCase, steps: list, answer: dict) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", SCENARIO, str(TEMPLATES / "dashboard.js"), json.dumps({"steps": steps, "answer": answer}, default=str)], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class CancelPageTests(CancelWorld):
    STOPPING_WORDS = "stopping: the task was canceled; waiting for the assessment service to confirm"

    def test_a_step_being_stopped_shows_stopping_in_the_running_style_and_the_cancel_says_how_many_runs_are_being_stopped(self) -> None:
        self.sent()
        answer = self.cancel()
        steps = assessment_runs.task_view(self.controller, self.task_id)["steps"]
        seen = run_page(self, steps, answer)
        self.assertEqual([["stopping", "running-now step-stopping"]], seen["stopping"])
        self.assertTrue(any(f": stopping. {self.STOPPING_WORDS}" in line for line in seen["steps"]), seen["steps"])
        self.assertEqual(["task.cancel"], seen["posted"])
        self.assertEqual("Cancel requested. The worktree and any result already produced are kept. " + answer["assessment_words"], seen["said"])
        self.assertIn("1 security-assessment run is being stopped", seen["said"])

    def test_a_cancel_with_no_run_under_way_keeps_the_plain_words_and_a_pending_step_has_no_stopping_style(self) -> None:
        self.verified_task()
        answer = self.cancel()
        steps = assessment_runs.task_view(self.controller, self.task_id)["steps"]
        seen = run_page(self, steps, answer)
        self.assertEqual([], seen["stopping"])
        self.assertEqual("Cancel requested. The worktree and any result already produced are kept.", seen["said"])


class CommandLineWordsTests(CancelWorld):
    def test_task_cancel_prints_the_stopping_words_not_the_raw_keys_and_points_to_the_runs(self) -> None:
        self.sent()
        answer = json.loads(json.dumps(self.cancel(), default=str))
        shown = render(("task", "cancel"), answer)
        self.assertIn(f"Task {self.task_id}: canceled.", shown)
        self.assertIn("Its 1 security-assessment run is being stopped; the step shows as stopping until the service confirms.", shown)
        self.assertNotIn("assessment_runs_stopping", shown)
        self.assertNotIn("assessment_words", shown)
        self.assertIn(f"forgecommand assessments runs --task {self.task_id}", shown)

    def test_task_cancel_with_nothing_to_stop_says_only_what_became_of_the_task(self) -> None:
        self.verified_task()
        shown = render(("task", "cancel"), json.loads(json.dumps(self.cancel(), default=str)))
        self.assertIn(f"Task {self.task_id}: canceled.", shown)
        self.assertNotIn("being stopped", shown)
        self.assertNotIn("assessments runs", shown)

    def test_task_cancel_of_a_running_task_still_says_its_worktree_is_kept(self) -> None:
        answer = {"task_id": "T-9", "attempt_id": "a-9", "state": "CANCELED", "worktree": "/work/T-9", "worktree_preserved": True,
                  "partial_state": {"head_sha": "abc123", "capture_error": "git status failed"}, "result_capture": None,
                  "assessment_runs_stopping": 0}
        shown = render(("task", "cancel"), answer)
        self.assertIn("Its worktree is kept with the work done so far (at commit abc123): /work/T-9", shown)
        self.assertIn("The worktree's state could not be recorded: git status failed", shown)

    def test_assessments_runs_shows_a_step_as_stopping_with_its_words(self) -> None:
        self.sent()
        self.cancel()
        view = assessment_runs.task_view(self.controller, self.task_id)["steps"][0]
        shown = render(("assessments", "runs"), {"task": self.task_id, "steps": [{**view, "task_id": self.task_id}]})
        self.assertIn("is stopping", shown)
        self.assertIn("stopping: the task was canceled; waiting for the assessment service to confirm", shown)


if __name__ == "__main__":
    unittest.main()
