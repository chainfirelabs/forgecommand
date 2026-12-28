"""FC-31.6e3b (D-125): the status pills on the review page, under node with the fake DOM and the REAL pill helper (cut from shell.js).

Tone comes from the stored state by exact match, never from the label; an unknown value is neutral; nothing is green by default.  The record's own label is the pill's word.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from tests.test_request_pages import FAKE_DOM, TEMPLATES

SCENARIO = FAKE_DOM + r"""
const realPill=(()=>{const text=fs.readFileSync('__SHELL_JS__','utf8');const found=/const PILL_GLYPH[\s\S]*?\n  return target;\n}/.exec(text);if(!found)throw new Error('the pill helper was not found in shell.js');return new Function('document',found[0]+';return pill;')(doc);})();
const RID='rq-0123456789abcdef';
const isPill=n=>/(^| )pill( |$)/.test(n.className);
const mark=n=>[n.className,n.kids[0]?n.kids[0].textContent:null,n.kids[1]?n.kids[1].textContent:null];
async function load(data,status){
  const w=win('/review/'+RID);w.ForgeShell={pill:realPill};
  const fetchImpl=async(url,options)=>{
    if(url.indexOf('/api/v1/session')===0)return response(200,{principal_id:'phone',scopes:['read'],actions:[]});
    if(url.indexOf('/review')>0)return status?response(status,{message:'The review could not be shown.'}):response(200,data);
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(60);
}
const request=over=>Object.assign({request_id:RID,text:'Fix the bug',state:'READY_FOR_REVIEW',state_label:'Ready for your review',state_attention:false,risk:'MEDIUM',repository_id:'local/notes',new_project:null},over||{});
const summaryOf=over=>Object.assign({goal:'Fix',repository_id:'local/notes',branch:'b',risk:'LOW',attempt:1,attempts_allowed:3,files:[],files_total:0,files_truncated:false,lines_available:false,checks:[],checks_total:0,review:null,notes:[],diff_available:false},over||{});
const task=over=>Object.assign({task_id:'T-1',title:'Step',state:'RUNNING',state_label:'Being worked on',approved:false,repository_id:'local/notes',can_cancel:false,waiting:null,summary:null,choices:[],publication:null,stopped:null},over||{});
const data=(req,tasks)=>({request:req,result:null,tasks:tasks||[],next_steps:[]});
const labelsOf=n=>all(n,x=>x.className==='item-label').map(x=>x.textContent);
const summarySnap=()=>({pills:all(ids['summary-pills'],isPill).map(mark),count:ids['summary-pills'].kids.length,labels:labelsOf(ids.summary),text:ids.summary.textContent});
const taskSnaps=()=>all(ids.tasks,n=>n.className==='panel review-task').map(section=>{
  const head=section.kids.find(k=>k.className==='pill-head');const marks=head?all(head,isPill).map(mark):null;
  return {head:!!head,h2:head?head.kids[0].tag:null,title:head?head.kids[0].textContent:null,pills:marks,labels:section.kids.filter(k=>k.className!=='tech-rule').flatMap(labelsOf),      /* (the visible rows only: the Technical details lines, FC-31.6f1, are not rows) */
    empty:section.kids.filter(k=>k.className==='collection'&&k.kids.length===0).length,facts:section.kids.filter(k=>k.className==='collection').length};});
async function once(req,tasks){for(const key of Object.keys(ids))delete ids[key];await load(data(req,tasks));return {summary:summarySnap(),tasks:taskSnaps()};}
"""
SCENARIO = SCENARIO.replace("__SHELL_JS__", str(TEMPLATES / "shell.js"))

REQUEST_ROWS = SCENARIO + r"""
(async()=>{
  const out={};
  const states=['APPROVED','PUBLISHED','ANSWERED','NEEDS_CHOICE','NEEDS_ANALYSIS_CHOICE','PLAN_READY','READY_FOR_REVIEW','REJECTED','EXPIRED','FAILED','SORTING','ANSWERING','PLANNING','CONFIRMED','WORKING','CHECKING',
    'CANCELLED','NEEDS_ANALYSIS','MYSTERY','approved','',undefined,null,7];
  out.states=[];
  for(const state of states){const r=await once(request({state:state,state_label:'Label for '+String(state)}));out.states.push([state===undefined?'undefined':state,r.summary.pills[0]]);}
  // the label never sets the tone: a calm label on a bad state, and a bad-sounding label on a good one
  out.labels=[];
  for(const [state,label] of [['FAILED','Done: approved'],['APPROVED','Could not finish'],['WORKING','Needs attention'],['MYSTERY','Done']]){const r=await once(request({state:state,state_label:label}));out.labels.push(r.summary.pills[0]);}
  // an empty label reads Not recorded
  out.empty=(await once(request({state:'APPROVED',state_label:''}))).summary.pills[0];
  // attention: only a real true turns a working request warn, first
  out.attention=[];
  for(const flag of [true,false,'true',1,undefined,null]){out.attention.push((await once(request({state:'WORKING',state_label:'Needs attention: a step cannot continue',state_attention:flag}))).summary.pills[0]);}
  out.attentionOnOther=(await once(request({state:'APPROVED',state_label:'Done: approved',state_attention:true}))).summary.pills[0];
  out.risks=[];
  for(const risk of ['LOW','MEDIUM','HIGH','CRITICAL','low','Low','MYSTERY','',undefined,null,3]){out.risks.push((await once(request({risk:risk}))).summary.pills[1]);}
  const one=await once(request({risk:'HIGH',state:'FAILED',state_label:'Could not finish'}));
  out.order=one.summary.pills;out.summaryLabels=one.summary.labels;out.summaryText=one.summary.text;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

TASK_ROWS = SCENARIO + r"""
(async()=>{
  const out={};
  const states=['ACCEPTED','READY_FOR_MANUAL_PUBLICATION','HUMAN_APPROVAL_REQUIRED','PUBLICATION_REVIEW_REQUIRED','REWORK','STALLED','BLOCKED','BLOCKED_REMOTE_CONNECTIVITY','POLICY_BLOCKED','REMOTE_DIVERGENCE',
    'RECONCILE_PENDING','FAILED','QUEUED','READY','LEASED','RUNNING','RESULT_PENDING','VERIFYING_CODE','CODE_VALID','DOC_IMPACT_CHECK','DOCUMENTING','VERIFYING_DOCS','READY_FOR_INTEGRATION','AUTOMATED_REVIEW',
    'INTEGRATING','CANCELED','CANCEL_REQUESTED','MYSTERY','running','',undefined];
  out.states=[];
  for(const state of states){const r=await once(request(),[task({state:state,state_label:'Label for '+String(state)})]);out.states.push([state===undefined?'undefined':state,r.tasks[0].pills[0]]);}
  // approved first: an approved step is ok under its own label, whatever its state
  out.approved=[];
  for(const [state,flag] of [['HUMAN_APPROVAL_REQUIRED',true],['PUBLICATION_REVIEW_REQUIRED',true],['HUMAN_APPROVAL_REQUIRED',false],['HUMAN_APPROVAL_REQUIRED','true'],['HUMAN_APPROVAL_REQUIRED',1],['HUMAN_APPROVAL_REQUIRED',undefined],['FAILED',true]]){
    out.approved.push((await once(request(),[task({state:state,approved:flag,state_label:'Done: approved, ready for you to publish'})])).tasks[0].pills[0]);}
  out.labelNotTone=(await once(request(),[task({state:'FAILED',state_label:'Done: accepted'})])).tasks[0].pills[0];
  // with a summary: a risk pill follows the state pill; without one there is none; the rows left the facts
  const withSummary=await once(request(),[task({state:'ACCEPTED',state_label:'Done: accepted',summary:summaryOf({risk:'CRITICAL'})}),task({task_id:'T-2',summary:null}),task({task_id:'T-3',summary:summaryOf({risk:'odd'})}),task({task_id:'T-4',summary:summaryOf({risk:undefined})})]);
  out.withSummary=withSummary.tasks;
  // no repository and no summary: no empty facts collection is left behind
  out.noFacts=(await once(request(),[task({repository_id:null,summary:null})])).tasks[0];
  out.repositoryOnly=(await once(request(),[task({repository_id:'local/notes',summary:null})])).tasks[0];
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

REDRAW = SCENARIO + r"""
(async()=>{
  const out={};
  for(const key of Object.keys(ids))delete ids[key];
  await load(data(request({risk:'HIGH',state:'FAILED',state_label:'Could not finish'}),[task()]));
  out.first=summarySnap();
  await load(data(request({risk:'LOW',state:'APPROVED',state_label:'Done: approved'}),[task()]));       // the same page elements drawn again
  out.second=summarySnap();
  await load(null,500);                                                                                // a review that fails to load
  out.failed={pills:ids['summary-pills'].kids.length,summary:ids.summary.textContent,state:ids.state.textContent};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def run(case: unittest.TestCase, scenario: str) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", scenario, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


OK, WARN, ERR, INFO, NEUTRAL = ("pill ok", "✓"), ("pill warn", "⚠"), ("pill err", "⚠"), ("pill info", ""), ("pill", "")


def mark(tone: tuple[str, str], word: str) -> list[str]:
    return [tone[0], tone[1], word]


class RequestPillTests(unittest.TestCase):
    def test_every_request_state_has_its_tone_and_the_records_own_label_and_an_unknown_one_is_neutral(self) -> None:      # FC-31.6e3b (D-125)
        seen = run(self, REQUEST_ROWS)
        tones = {"APPROVED": OK, "PUBLISHED": OK, "ANSWERED": OK, "NEEDS_CHOICE": WARN, "NEEDS_ANALYSIS_CHOICE": WARN, "PLAN_READY": WARN, "READY_FOR_REVIEW": WARN, "REJECTED": WARN, "EXPIRED": WARN,
                 "FAILED": ERR, "SORTING": INFO, "ANSWERING": INFO, "PLANNING": INFO, "CONFIRMED": INFO, "WORKING": INFO, "CHECKING": INFO}
        expected = [[state, mark(tones.get(state, NEUTRAL), "Label for " + state)] for state in ("APPROVED", "PUBLISHED", "ANSWERED", "NEEDS_CHOICE", "NEEDS_ANALYSIS_CHOICE", "PLAN_READY", "READY_FOR_REVIEW",
                    "REJECTED", "EXPIRED", "FAILED", "SORTING", "ANSWERING", "PLANNING", "CONFIRMED", "WORKING", "CHECKING", "CANCELLED", "NEEDS_ANALYSIS", "MYSTERY", "approved", "")]
        expected += [["undefined", mark(NEUTRAL, "Label for undefined")], [None, mark(NEUTRAL, "Label for null")], [7, mark(NEUTRAL, "Label for 7")]]
        self.assertEqual(expected, seen["states"])
        self.assertEqual([mark(ERR, "Done: approved"), mark(OK, "Could not finish"), mark(INFO, "Needs attention"), mark(NEUTRAL, "Done")], seen["labels"])     # the tone is from the state, never the label
        self.assertEqual(mark(OK, "Not recorded"), seen["empty"])

    def test_an_attention_headline_is_warn_only_for_a_real_true_and_only_on_a_working_request_or_any_state(self) -> None:      # FC-31.6e3b (D-125)
        seen = run(self, REQUEST_ROWS)
        words = "Needs attention: a step cannot continue"
        self.assertEqual([mark(WARN, words)] + [mark(INFO, words)] * 5, seen["attention"])
        self.assertEqual(mark(WARN, "Done: approved"), seen["attentionOnOther"])             # the flag is the controller's word: it wins whatever the state

    def test_risk_is_a_pill_by_exact_match_and_the_rows_left_the_summary(self) -> None:      # FC-31.6e3b (D-125)
        seen = run(self, REQUEST_ROWS)
        expected = [mark(OK, "Low risk"), mark(WARN, "Medium risk"), mark(ERR, "High risk"), mark(ERR, "Critical risk")] + [mark(NEUTRAL, "Risk not recorded")] * 7
        self.assertEqual(expected, seen["risks"])
        self.assertEqual([mark(ERR, "Could not finish"), mark(ERR, "High risk")], seen["order"])      # DES-02: state first, then risk, as on the list and in the step block
        self.assertEqual(["You asked for", "Repository"], seen["summaryLabels"])
        self.assertNotIn("Where it stands", seen["summaryText"])
        self.assertNotIn("high", seen["summaryText"])


class TaskPillTests(unittest.TestCase):
    def test_every_task_state_has_its_tone_and_an_unknown_one_is_neutral(self) -> None:      # FC-31.6e3b (D-125)
        seen = run(self, TASK_ROWS)
        ok = {"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION"}
        warn = {"HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED", "REWORK", "STALLED", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "POLICY_BLOCKED", "REMOTE_DIVERGENCE", "RECONCILE_PENDING"}
        info = {"QUEUED", "READY", "LEASED", "RUNNING", "RESULT_PENDING", "VERIFYING_CODE", "CODE_VALID", "DOC_IMPACT_CHECK", "DOCUMENTING", "VERIFYING_DOCS", "READY_FOR_INTEGRATION", "AUTOMATED_REVIEW", "INTEGRATING"}
        got = {state: pill for state, pill in seen["states"]}
        self.assertEqual(31, len(seen["states"]))
        for state, pill in seen["states"]:
            tone = OK if state in ok else WARN if state in warn else ERR if state == "FAILED" else INFO if state in info else NEUTRAL
            self.assertEqual(mark(tone, "Label for " + state), pill, state)
        for state in ("CANCELED", "CANCEL_REQUESTED", "MYSTERY", "running", "", "undefined"):
            self.assertEqual(mark(NEUTRAL, "Label for " + state), got[state], state)
        self.assertEqual(mark(ERR, "Done: accepted"), seen["labelNotTone"])                     # the label never sets the tone

    def test_an_approved_step_is_ok_under_its_own_label_and_only_a_real_true_counts(self) -> None:      # FC-31.6e3b (D-125)
        seen = run(self, TASK_ROWS)
        label = "Done: approved, ready for you to publish"
        self.assertEqual([mark(OK, label), mark(OK, label), mark(WARN, label), mark(WARN, label), mark(WARN, label), mark(WARN, label), mark(OK, label)], seen["approved"])

    def test_the_task_heading_holds_the_state_pill_and_a_risk_pill_only_with_a_summary_and_the_rows_left(self) -> None:      # FC-31.6e3b (D-125)
        seen = run(self, TASK_ROWS)
        rows = seen["withSummary"]
        self.assertEqual([True] * 4, [row["head"] for row in rows])
        self.assertEqual(["h2"] * 4, [row["h2"] for row in rows])
        self.assertEqual([[mark(OK, "Done: accepted"), mark(ERR, "Critical risk")], [mark(INFO, "Being worked on")],
                          [mark(INFO, "Being worked on"), mark(NEUTRAL, "Risk not recorded")], [mark(INFO, "Being worked on"), mark(NEUTRAL, "Risk not recorded")]], [row["pills"] for row in rows])
        for row in rows:
            self.assertNotIn("Where it stands", row["labels"])
            self.assertNotIn("Risk", row["labels"])
            self.assertEqual(0, row["empty"])
        self.assertIn("Repository", rows[0]["labels"])
        self.assertIn("Goal", rows[0]["labels"])
        self.assertEqual((0, 0), (seen["noFacts"]["empty"], seen["noFacts"]["facts"]))           # no repository, no summary: nothing to list, and no empty box
        self.assertEqual(["Repository"], seen["repositoryOnly"]["labels"])


class RedrawTests(unittest.TestCase):
    def test_the_summary_pills_are_drawn_again_without_leaving_old_ones_and_a_failed_load_empties_them(self) -> None:      # FC-31.6e3b (D-125)
        seen = run(self, REDRAW)
        self.assertEqual((2, [mark(ERR, "Could not finish"), mark(ERR, "High risk")]), (seen["first"]["count"], seen["first"]["pills"]))
        self.assertEqual((2, [mark(OK, "Done: approved"), mark(OK, "Low risk")]), (seen["second"]["count"], seen["second"]["pills"]))
        self.assertEqual(0, seen["failed"]["pills"])
        self.assertEqual("The review could not be shown.", seen["failed"]["state"])
        self.assertEqual("Not shown: the review could not be read.", seen["failed"]["summary"])      # FC-31.6e2c: the sentence stays once, in the state line


class MarkupTests(unittest.TestCase):
    def test_the_summary_heading_holds_the_pills_container_and_the_stylesheet_has_the_rule(self) -> None:      # FC-31.6e3b (D-125)
        html = (TEMPLATES / "review.html").read_text()
        self.assertIn('<h2 id="summary-heading">Summary</h2></div><div id="summary-pills" class="pills"></div></div>', html)
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn(".pills{display:inline-flex;flex-wrap:wrap;", css)

    def test_a_long_state_pill_wraps_inside_the_summary_pills_container_at_a_phone_width(self) -> None:      # FC-31.6e3b repair 1 (D-125)
        css = (TEMPLATES / "dashboard.css").read_text()
        pills_rule = next(line for line in css.splitlines() if line.startswith(".pills{"))
        pill_rule = next(line for line in css.splitlines() if line.startswith(".pills .pill{"))
        self.assertIn("max-width:100%", pills_rule)
        self.assertIn("white-space:normal", pill_rule)
        self.assertIn("overflow-wrap:anywhere", pill_rule)


if __name__ == "__main__":
    unittest.main()
