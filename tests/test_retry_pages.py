"""RC-RETRY-197 (pages): "Retry with directions" beside "Plan again with directions", the suggested direction in the box, each attempt listed, the same-cause line and "0 of 3".

The real dashboard and review scripts run under node with the hand-rolled DOM the stopped-page tests use.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest

from tests.test_request_pages import TEMPLATES
from tests import test_stopped_pages as base

EXTRA = r"""
stopped.actions=[{key:'d',label:'Plan again with directions',intent:'task.retry_with_directions',target:'T-9',needs_directions:true,effect:'plan'},
  {key:'r',label:'Retry with directions',intent:'task.retry_with_directions',target:'T-9',needs_directions:true,extra_round:true,suggested_direction:'Run the failing check first.',effect:'one more round'},
  {key:'c',label:'Cancel the task',intent:'task.cancel',target:'T-9',effect:'y'}];
stopped.retry.repeated_cause=process.env.REPEATED!=='0';
stopped.attempt_rows=[{number:1,cause:'a check failed',failing_check:'pytest -q',output_tail:'<b>boom</b> '+'x'.repeat(300),worker_said:'I fixed it'},
  {number:2,cause:'a check failed',failing_check:'pytest -q',output_tail:'second tail',worker_said:null}];
"""
ATTEMPT = r"""
function pick(scope,label){return all(scope,n=>n.tagName==='BUTTON'||n.tagName==='button').find(b=>b.textContent===label);}
"""
DASH_CHOICES = r"""
item.details={...item.details,attempt_rows:[{number:1,cause:'the worker was blocked',failing_check:null,output_tail:null,worker_said:'I could not start'},
  {number:2,cause:'the worker was blocked',failing_check:null,output_tail:'needs card tail',worker_said:null}],...(process.env.REPEATED!=='0'?{repeated_cause:true}:{})};
item.choices=[{key:'d',label:'Plan again with directions',effect:'plan',intent:'task.retry_with_directions',target:'T-9',human_only:true,needs_directions:true,needs_reason:false,precondition_digest:'e'.repeat(64),params:{}},
  {key:'r',label:'Retry with directions',effect:'one more round',intent:'task.retry_with_directions',target:'T-9',human_only:true,needs_directions:true,needs_reason:false,precondition_digest:'e'.repeat(64),params:{extra_round:true},suggested_direction:'Run the failing check first.'},
  {key:'c',label:'Cancel the task',effect:'z',intent:'task.cancel',target:'T-9',human_only:false,precondition_digest:'c'.repeat(64),params:{}}];
"""
REVIEW_CHOICES = r"""
data.tasks[0].choices=[{key:'d',label:'Plan again with directions',effect:'plan',intent:'task.retry_with_directions',target:'T-9',human_only:true,needs_directions:true,needs_reason:false,precondition_digest:'p'.repeat(64),params:{}},
  {key:'r',label:'Retry with directions',effect:'one more round',intent:'task.retry_with_directions',target:'T-9',human_only:true,needs_directions:true,needs_reason:false,precondition_digest:'p'.repeat(64),params:{extra_round:true},suggested_direction:'Run the failing check first.'}];
"""
DASH = (base.DASHBOARD.replace(base.STOPPED, base.STOPPED + EXTRA, 1).replace("const ACTIONS=", DASH_CHOICES + "const ACTIONS=", 1)
        .split("(async()=>{")[0]) + ATTEMPT + r"""
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(150);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const out={needsText:ids['needs-you'].textContent,text:ids.requests.textContent,labels:buttons(card).map(b=>b.textContent),html:all(ids.requests,n=>n.className==='attempt-tail').map(n=>n.textContent)};
  buttons(card).find(b=>b.textContent==='Retry with directions').click();await sleep(60);
  out.prefill=ids['sheet-directions'].value;
  ids['sheet-directions'].value='';ids['sheet-confirm'].click();await sleep(60);out.emptyError=ids['sheet-error'].textContent;
  ids['sheet-directions'].value='edited direction';ids['sheet-confirm'].click();await sleep(60);
  out.post=posts.find(p=>p.intent_type==='task.retry_with_directions')||null;
  buttons(card).find(b=>b.textContent==='Plan again with directions').click();await sleep(60);
  out.planPrefill=ids['sheet-directions'].value;ids['sheet-directions'].value='new plan please';ids['sheet-confirm'].click();await sleep(60);
  out.planPost=posts.filter(p=>p.intent_type==='task.retry_with_directions')[1]||null;
  buttons(ids['needs-you']).find(b=>b.textContent==='Retry with directions').click();await sleep(60);
  out.needsPrefill=ids['sheet-directions'].value;ids['sheet-confirm'].click();await sleep(60);
  out.needsPost=posts.filter(p=>p.intent_type==='task.retry_with_directions')[2]||null;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""
REVIEW = base.REVIEW.replace(base.STOPPED, base.STOPPED + EXTRA, 1).replace("const routes=", REVIEW_CHOICES + "const routes=", 1).split("(async()=>{")[0].replace("summary:null,stopped", "summary:{goal:'Write the script',attempt:null,attempts_allowed:3,files:[],files_total:0,checks:[],checks_total:0},stopped") + ATTEMPT + r"""
(async()=>{
  run(process.argv[1],'/review/'+RID,routes);
  await sleep(120);
  const out={tasks:ids.tasks.textContent,labels:buttons(ids.tasks).map(b=>b.textContent)};
  buttons(ids.tasks).find(b=>b.textContent==='Retry with directions').click();await sleep(60);
  out.prefill=ids['sheet-directions'].value;
  ids['sheet-confirm'].click();await sleep(60);
  out.post=posts.find(p=>p.intent_type==='task.retry_with_directions')||null;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def run_node(scenario: str, script: str, repeated: bool = True) -> dict:
    node = shutil.which("node")
    if node is None:
        raise unittest.SkipTest("node is not installed")
    done = subprocess.run([node, "-e", scenario, str(TEMPLATES / script)], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "READ_ONLY": "0", "REPEATED": "1" if repeated else "0"})
    if done.returncode != 0:
        raise AssertionError(done.stderr[-2000:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class RetryPagesTests(unittest.TestCase):
    def test_both_buttons_are_on_the_card_and_the_review_page(self) -> None:
        for scenario, script, key in ((DASH, "dashboard.js", "labels"), (REVIEW, "review.js", "labels")):
            seen = run_node(scenario, script)
            self.assertIn("Retry with directions", seen[key])
            self.assertIn("Plan again with directions", seen[key])

    def test_the_extra_round_sheet_sends_extra_round_and_the_plain_one_does_not(self) -> None:
        seen = run_node(DASH, "dashboard.js")
        self.assertIs(True, seen["post"]["params"]["extra_round"])
        self.assertEqual("edited direction", seen["post"]["params"]["directions"])
        self.assertNotIn("extra_round", seen["planPost"]["params"])
        self.assertEqual("new plan please", seen["planPost"]["params"]["directions"])
        review = run_node(REVIEW, "review.js")
        self.assertIs(True, review["post"]["params"]["extra_round"])

    def test_the_directions_box_holds_the_suggestion_and_stays_required(self) -> None:
        seen = run_node(DASH, "dashboard.js")
        self.assertEqual("Run the failing check first.", seen["prefill"])
        self.assertEqual("", seen["planPrefill"])
        self.assertEqual("Run the failing check first.", seen["needsPrefill"])
        self.assertIs(True, seen["needsPost"]["params"]["extra_round"])
        self.assertNotEqual("", seen["emptyError"])
        self.assertEqual("Run the failing check first.", run_node(REVIEW, "review.js")["prefill"])

    def test_each_attempt_is_listed_with_its_cause_check_tail_and_worker_words(self) -> None:
        for scenario, script, key in ((DASH, "dashboard.js", "text"), (REVIEW, "review.js", "tasks")):
            text = run_node(scenario, script)[key]
            for phrase in ("Attempt 1: a check failed. Check: pytest -q.", "Attempt 2: a check failed.", "second tail", "The worker said: \"I fixed it\"", "<b>boom</b>"):
                self.assertIn(phrase, text, phrase)

    def test_the_work_needs_you_card_draws_the_attempts_the_attention_list_serves(self) -> None:
        line = "The last two attempts stopped for the same reason"
        text = run_node(DASH, "dashboard.js")["needsText"]
        for phrase in ("What each attempt did", "Attempt 1: the worker was blocked.", "The worker said: \"I could not start\"", "needs card tail", line):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn(line, run_node(DASH, "dashboard.js", repeated=False)["needsText"])

    def test_server_text_is_never_put_in_as_html(self) -> None:
        for name in ("dashboard.js", "review.js"):
            source = (TEMPLATES / name).read_text(encoding="utf-8")
            start = source.index("function attemptRowsBlock")
            block = source[start:source.index("function retryWithDirections", start)]
            self.assertNotIn("innerHTML", block)
            self.assertNotIn("insertAdjacentHTML", block)
        self.assertIn("overflow:auto", (TEMPLATES / "dashboard.css").read_text(encoding="utf-8").split("pre.attempt-tail")[1][:200])

    def test_the_same_cause_line_shows_only_when_the_server_says_so(self) -> None:
        line = "The last two attempts stopped for the same reason, so another retry is likely to fail the same way. Plan again is the better choice."
        self.assertIn(line, run_node(DASH, "dashboard.js")["text"])
        self.assertIn(line, run_node(REVIEW, "review.js")["tasks"])
        self.assertNotIn(line, run_node(DASH, "dashboard.js", repeated=False)["text"])

    def test_no_attempt_yet_reads_0_of_3_and_the_last_attempt_sentence_is_there(self) -> None:
        self.assertIn("attempt:null", REVIEW)
        shown = run_node(REVIEW, "review.js")["tasks"]
        self.assertIn("0 of 3", shown)
        self.assertNotIn("null of", shown)
        self.assertIn("After the last attempt the step stops here and you choose: another round of attempts with directions on the same plan, a new plan with directions, or cancel.", shown)
        self.assertNotIn("[truncated]", (TEMPLATES / "review.js").read_text(encoding="utf-8") + (TEMPLATES / "dashboard.js").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
