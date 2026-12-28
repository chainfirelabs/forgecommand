"""Stage 16f (D-029): the dashboard side of requalifying the Fleet.

Three kinds of check, as for the Status page in Stage 16c: the one read route through a real throwaway listener (scope, bounds, no write
path, plain refusals); the HTML structure of the new controls; and, where node is installed, the real scripts against a tiny hand-rolled DOM:
the button's visibility by permission and eligibility, the progress of each model, the results sheet with Activate and Not now, Cancel, and
the Work page's button on the qualification notice.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.intents import DASHBOARD_ACTIONS, IntentService
from forgecommand.service import CONTENT_SECURITY_POLICY
from tests.script_rules import page_script
from tests import fast_fixtures
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.test_request_pages import FAKE_DOM, TEMPLATES, parse
from tests.test_status_pages import SHELL_DOM

FLEET_ACTIONS = ("fleet.requalify", "fleet.activate_requalified", "fleet.requalify_cancel")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ---------------------------------------------------------------------------------------------------- the read route
class RouteTests(ActionWorld):
    def setUp(self) -> None:
        super().setUp()
        self.reader, _ = self.token_principal("reader", "human", "read")
        self.nobody, _ = self.token_principal("nobody", "human", "control:switch")  # no read scope

    def fetch(self, path: str, token: str | None = None, method: str = "GET") -> tuple[int, dict, dict | bytes]:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), method, path, headers=headers)

    def test_the_route_needs_the_read_scope_and_is_read_only(self) -> None:
        path = "/api/v1/fleet-requalify"
        self.assertEqual(401, self.fetch(path)[0])
        self.assertEqual(403, self.fetch(path, self.nobody)[0])
        status, headers, body = self.fetch(path, self.reader)
        self.assertEqual(200, status, body)
        self.assertEqual("no-store", headers["cache-control"])
        self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
        self.assertEqual({"schema_version", "eligibility", "job"}, set(body))
        self.assertIsNone(body["job"])
        self.assertFalse(body["eligibility"]["eligible"])
        self.assertEqual("NO_ACTIVE_FLEET", body["eligibility"]["code"])  # this root has no active Fleet: the reason and the guided steps are in words
        self.assertTrue(body["eligibility"]["reason"] and body["eligibility"]["steps"])
        counts = self.counts()
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            self.assertIn(self.fetch(path, self.phone, method)[0], {404, 405}, method)
        self.assertEqual(counts, self.counts())

    def test_restore_steps_are_only_in_the_answer_to_a_device_that_can_act(self) -> None:
        """R21-MODEL-RESTORE-GUIDE: the steps name files and containers, so a device that can only look is not sent them."""
        steps = {"local-primary": ["Put the configuration files back: /srv/example/server.env"]}
        with patch("forgecommand.model_change.pending_restore_guides", return_value=steps):
            status, _headers, looking = self.fetch("/api/v1/fleet-requalify", self.reader)
            self.assertEqual(200, status, looking)
            self.assertEqual({"schema_version", "eligibility", "job"}, set(looking))
            self.assertNotIn("server.env", json.dumps(looking))
            status, _headers, acting = self.fetch("/api/v1/fleet-requalify", self.phone)
            self.assertEqual(200, status, acting)
            self.assertEqual(steps, acting["restore_guides"])
            self.assertNotIn("server.env", json.dumps(self.fetch("/api/v1/fleet?limit=50", self.phone)[2]))
        real = IntentService.session
        with patch("forgecommand.model_change.pending_restore_guides", return_value=steps), \
                patch.object(IntentService, "session", autospec=True, side_effect=lambda service, who: {**real(service, who), "admin": False}):
            status, _headers, operator = self.fetch("/api/v1/fleet-requalify", self.phone)
            self.assertEqual(200, status, operator)
            self.assertNotIn("restore_guides", operator, "able to act but not an administrator")
        status, _headers, none = self.fetch("/api/v1/fleet-requalify", self.phone)
        self.assertNotIn("restore_guides", none, "nothing to restore: the answer is unchanged")

    def test_the_agent_tool_state_is_only_in_the_answer_when_asked_for(self) -> None:
        """FC-48g1: the plain read (the Status page polls it) never reads the agent tool; agent_tool=1 adds it; any other value is refused in words."""
        plain = self.fetch("/api/v1/fleet-requalify", self.reader)[2]
        self.assertNotIn("agent_tool", plain)
        status, _headers, asked = self.fetch("/api/v1/fleet-requalify?agent_tool=1", self.reader)
        self.assertEqual(200, status, asked)
        self.assertEqual(set(plain) | {"agent_tool"}, set(asked))
        self.assertEqual({"active", "candidate", "previous", "previous_note", "rollback_command"}, {"active", "candidate", "previous", "previous_note", "rollback_command"} & set(asked["agent_tool"]))
        self.assertIn("candidate_eligibility", asked["agent_tool"])   # FC-48f6
        self.assertEqual({"eligible", "code", "reason", "fleet_id", "steps"}, set(asked["agent_tool"]["candidate_eligibility"]))
        for bad in ("0", "", "yes", "1&agent_tool=1"):
            status, _headers, _refusal = self.fetch(f"/api/v1/fleet-requalify?agent_tool={bad}", self.reader)
            self.assertEqual(400, status, bad)

    def test_the_route_takes_no_query_and_the_only_write_door_is_the_intents_route(self) -> None:
        self.assertEqual(400, self.fetch("/api/v1/fleet-requalify?limit=1", self.reader)[0])
        self.assertEqual(400, self.fetch("/api/v1/fleet-requalify?x=1", self.reader)[0])
        for path in ("/api/v1/fleet-requalify/start", "/api/v1/fleet/requalify", "/api/v1/requalify"):
            self.assertIn(self.fetch(path, self.phone, "POST")[0], {404, 405}, path)

    def test_a_reader_never_sees_a_token_a_path_or_a_plan(self) -> None:
        text = json.dumps(self.fetch("/api/v1/fleet-requalify", self.reader)[2])
        for needle in ("fct1.", "Bearer", "/home/", "plan_json", "token_sha256"):
            self.assertNotIn(needle, text)

    def test_the_actions_need_the_new_scope_and_say_why_when_refused(self) -> None:
        status, _headers, body = self.get("/api/v1/session")
        self.assertEqual(200, status)
        self.assertTrue(set(FLEET_ACTIONS) <= set(body["actions"]))
        status, _headers, session = self.get("/api/v1/session", self.reader)
        self.assertFalse(set(FLEET_ACTIONS) & set(session["actions"]))
        envelope = self.service.new_envelope("fleet.requalify", "workstation-001", {}, precondition_digest="a" * 64)
        status, _headers, refusal = self.post(envelope, self.reader)  # a read-only token cannot submit anything
        self.assertEqual(403, status)
        other, _ = self.token_principal("canceller", "human", "read", "task:cancel")
        status, _headers, refusal = self.post(envelope, other)  # a token that may act, but not for this
        self.assertEqual(403, status)
        self.assertIn("fleet:requalify", refusal["message"])

    def test_with_no_active_fleet_the_intent_fails_in_plain_words_and_changes_nothing(self) -> None:
        status, _headers, body = self.act("fleet.requalify", "workstation-001")
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
        message = body["error"]["message"]
        self.assertIn("No Fleet is active", message)
        self.assertIn("Next:", message)
        self.assertEqual({"paused": False, "workers_drain": False}, {key: self.flag(key) for key in ("paused", "workers_drain")})

    def test_every_fleet_action_is_a_dashboard_action(self) -> None:
        self.assertTrue(set(FLEET_ACTIONS) <= DASHBOARD_ACTIONS)


# ------------------------------------------------------------------------------------------------ the page markup
class MarkupTests(unittest.TestCase):
    def test_the_status_page_has_the_controls_without_a_new_section_or_inline_script(self) -> None:
        html, collector = parse("status.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("requalify", "rq-message", "rq-sheet", "rq-sheet-title", "rq-sheet-intro", "rq-sheet-body", "rq-sheet-error", "rq-confirm", "rq-cancel"):
            self.assertIn(needed, ids, needed)
        self.assertEqual(["Status", "Access token needed", "Health", "Health summary", "Cancellation log", "Fleet and qualification", "Jobs and their model lists", "Workers and capacity", "Recent events", "Detail unavailable", "Exact work counts",
                          "Active work", "Integration and publication"], collector.headings)  # the controls live inside "Fleet and qualification"
        sheet = re.search(r'<section id="rq-sheet"[^>]*>', html).group(0)
        self.assertIn('role="alertdialog"', sheet)
        self.assertIn("hidden", sheet)
        self.assertRegex(html, r'<button id="rq-confirm" type="button">')
        self.assertRegex(html, r'<button id="rq-cancel" type="button" class="secondary">')
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")

    def test_the_status_script_sends_nothing_by_itself_and_names_only_the_five_fleet_intents(self) -> None:
        js = (TEMPLATES / "fleet.js").read_text() + (TEMPLATES / "status.js").read_text()      # FC-43d2a: the Fleet code is the shared fleet.js, which the Status page loads before its own script
        self.assertNotIn("method:'POST'", js)
        self.assertNotIn("/api/v1/intents", js)
        self.assertEqual(["fleet.activate_requalified", "fleet.prepare_change", "fleet.release_hold", "fleet.requalify", "fleet.requalify_cancel"], sorted(set(re.findall(r"intent:'(fleet\.[a-z_]+)'", js))))  # FC-43e2 adds prepare and release
        self.assertIn("act.readPrecondition", js)  # every decision is bound to the state just read
        self.assertIn("act.sendIntent", js)
        for forbidden in ("eval(", "new Function", "innerHTML", "localStorage", "document.cookie", "WebSocket", "EventSource", "XMLHttpRequest"):
            self.assertNotIn(forbidden, page_script(js), forbidden)

    def test_the_shell_exposes_the_one_door_and_no_new_post(self) -> None:
        js = (TEMPLATES / "shell.js").read_text()
        self.assertEqual(1, len(re.findall(r"method:'POST'", js)))
        self.assertIn("act:{readPrecondition:readPrecondition,sendIntent:sendIntent", js)
        self.assertEqual(["controller.clear_emergency_stop", "controller.drain", "controller.emergency_stop", "controller.pause", "controller.resume", "controller.undrain"],
                         sorted(set(re.findall(r"intent:'(controller\.[a-z_]+)'", js))))


# --------------------------------------------------------------------------------------------- the scripts under node
COMMON = SHELL_DOM + r"""
const FLEETID='workstation-001',JOBID='rj-0123456789abcdef';
const ELIGIBLE=Object.assign({schema_version:'1.0',code:'EXPIRED',eligible:true,fleet_id:FLEETID,manifest_digest:'a'.repeat(64),endpoints:[{endpoint_id:'local-primary',capability_id:'cap-a',cause:'EXPIRED',expires_at:null,roles:['implementation']}],
  reason:'The qualification of local-primary has expired, so new work to it is refused. Requalifying renews it.',steps:[],digest:'b'.repeat(64)});
const BLOCKED=Object.assign({},ELIGIBLE,{code:'IDENTITY_CHANGED',eligible:false,reason:'A model server no longer matches the active Fleet (local-primary). A button cannot vouch for a different model, so it is not offered.',
  steps:['On the workstation, record the change and requalify it: forgecommand model change --endpoint ENDPOINT.']});
const model=(id,state,extra)=>Object.assign({endpoint_id:id,capability_id:'cap-'+id,cause:'EXPIRED',state:state,roles:[{role:'implementation',result:null},{role:'bounded_repair',result:null},{role:'documentation',result:null}],current_role:null,role_index:0,role_total:3,started_at:null,finished_at:null,reason:null,qualification:null},extra||{});
const QUAL=(roles)=>({qualification_id:'q1',payload_sha256:'c'.repeat(64),kind:'QUICK',roles:roles,expires_at:'2026-11-08T10:00:00+00:00'});
const JOB=(state,words,extra)=>Object.assign({schema_version:'1.0',job_id:JOBID,state:state,state_words:words,active:true,fleet_id:FLEETID,cause:'EXPIRED',actor:'phone',created_at:'2026-10-09T10:00:00+00:00',updated_at:'2026-10-09T10:02:00+00:00',
  finished_at:null,elapsed_seconds:125,message:'Requalifying local-primary (2 of 2).',endpoints:[],ready:null,cancel_requested:false,can_cancel:true,dispatch:{before:{},turned_on_by_this_job:['paused','workers_drain'],restored:false}},extra||{});
const HROWS=[{area:'controller',label:'Controller',state:'HEALTHY',state_word:'Healthy',level:'ok',sentence:'Controller version 0.1.0.',action:null,command:null,facts:{}},
  {area:'qualification',label:'Qualification',state:'NEEDS_OPERATOR_ACTION',state_word:'Needs you',level:'red',sentence:'local-primary has no valid qualification.',action:'Requalify the model, then activate the new qualification in the Fleet (operations guide).',command:'forgecommand qualification run --endpoint local-primary',facts:{qualifications:[]}}];
const QHEALTH=()=>OKHEALTH({level:'red',headline:'1 area needs attention: Qualification.',rows:HROWS});
const ACTIONS=['controller.pause','controller.resume','fleet.requalify','fleet.activate_requalified','fleet.requalify_cancel'];
function qboot(actions,requalify){
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;
  const routes={'/api/v1/session':SESSION(actions),'/api/v1/health-summary':QHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':{data:{events:[],kinds:[],has_more:false},meta:{}},
    '/api/v1/dashboard':{data:{local_integration:[],publications:[],work_counts:{},active_tasks:[]},meta:{collected_at:'t',audit_high_watermark:1}},'/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}}};
  if(requalify!==null)routes['/api/v1/fleet-requalify']=requalify;   // before '/api/v1/fleet', which is a prefix of it
  routes['/api/v1/fleet']={data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}};
  return boot(['SHELL','STATUS'],'/status',routes);
}
const labels=node=>buttons(node).map(b=>b.textContent);
"""

BUTTON_SCENARIO = COMMON + r"""
(async()=>{
  const out={};
  // 1. an operator's device and a notice one button can fix: the button is on the qualification row
  qboot(ACTIONS,{schema_version:'1.0',eligibility:ELIGIBLE,job:null});await sleep(150);
  out.row=ids['health-rows'].textContent;out.rowButtons=labels(ids['health-rows']);out.panelHidden=ids.requalify.hidden;
  labelled(ids['health-rows'],'Requalify and activate').click();await sleep(60);
  out.sheetShown=ids['rq-sheet'].hidden===false;out.sheetTitle=ids['rq-sheet-title'].textContent;out.sheetIntro=ids['rq-sheet-intro'].textContent;out.sheetBody=ids['rq-sheet-body'].textContent;out.confirmEnabled=ids['rq-confirm'].disabled===false;
  out.postsBefore=posts.length;
  ids['rq-confirm'].click();await sleep(80);
  out.post=posts[0]||null;out.sheetClosed=ids['rq-sheet'].hidden===true;out.message=ids['rq-message'].textContent;
  // 2. Cancel in the sheet sends nothing
  qboot(ACTIONS,{schema_version:'1.0',eligibility:ELIGIBLE,job:null});await sleep(150);
  labelled(ids['health-rows'],'Requalify and activate').click();await sleep(60);ids['rq-cancel'].click();await sleep(20);
  out.cancelPosts=posts.length;out.cancelClosed=ids['rq-sheet'].hidden===true;
  // 3. a read-only device sees why and no button
  qboot([],{schema_version:'1.0',eligibility:ELIGIBLE,job:null});await sleep(150);
  out.readOnlyText=ids['health-rows'].textContent;out.readOnlyButtons=labels(ids['health-rows']);
  // 4. a device that may act but a cause one button cannot fix: the reason and the guided steps, never a button
  qboot(ACTIONS,{schema_version:'1.0',eligibility:BLOCKED,job:null});await sleep(150);
  out.blockedText=ids['health-rows'].textContent;out.blockedButtons=labels(ids['health-rows']);
  // 5. an older controller without the route: the page still loads and says nothing about it
  qboot(ACTIONS,null);await sleep(150);
  out.oldState=ids.state.textContent;out.oldButtons=labels(ids['health-rows']);out.oldPanelHidden=ids.requalify.hidden;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

PROGRESS_SCENARIO = COMMON + r"""
(async()=>{
  const out={};
  const running=JOB('REQUALIFYING','Requalifying the models',{endpoints:[
    model('local-primary','PASSED',{roles:[{role:'implementation',result:'PASS'},{role:'bounded_repair',result:'PASS'},{role:'documentation',result:'PASS'}],qualification:QUAL(['implementation','bounded_repair','documentation'])}),
    model('local-small','RUNNING',{role_index:2,current_role:'bounded_repair',roles:[{role:'implementation',result:'PASS'},{role:'bounded_repair',result:null},{role:'documentation',result:null}]}),
    model('local-large','WAITING')]});
  qboot(ACTIONS,{schema_version:'1.0',eligibility:ELIGIBLE,job:running});await sleep(150);
  out.panelHidden=ids.requalify.hidden;out.panel=ids.requalify.textContent;out.row=ids['health-rows'].textContent;out.rowButtons=labels(ids['health-rows']);out.panelButtons=labels(ids.requalify);
  labelled(ids.requalify,'Cancel requalification').click();await sleep(60);
  out.sheetTitle=ids['rq-sheet-title'].textContent;ids['rq-confirm'].click();await sleep(80);
  out.cancelPost=posts[0]||null;
  // a failed model is said with its reason; a read-only device sees the progress and no Cancel
  const failed=JOB('FAILED','Failed',{active:false,can_cancel:false,finished_at:'2026-10-09T10:05:00+00:00',message:'local-small did not pass requalification (implementation: wrong answer). The previous Fleet is still active.',
    endpoints:[model('local-small','FAILED',{reason:'implementation: wrong answer',roles:[{role:'implementation',result:'FAIL'}]})]});
  qboot([],{schema_version:'1.0',eligibility:ELIGIBLE,job:failed});await sleep(150);
  out.failedPanel=ids.requalify.textContent;out.failedButtons=labels(ids.requalify);
  // a cancel that was asked for is shown as stopping, with no second Cancel
  qboot(ACTIONS,{schema_version:'1.0',eligibility:ELIGIBLE,job:Object.assign({},running,{cancel_requested:true,can_cancel:false})});await sleep(150);
  out.cancelling=ids.requalify.textContent;out.cancellingButtons=labels(ids.requalify);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

RESULTS_SCENARIO = COMMON + r"""
(async()=>{
  const out={};
  const ready=(extra)=>JOB('READY_TO_ACTIVATE','Passed, waiting for your decision',{message:'Every role passed for local-primary. Activate Fleet workstation-001 now? New work stays paused until you decide.',
    endpoints:[model('local-primary','PASSED',{roles:[{role:'implementation',result:'PASS'}],qualification:QUAL(['implementation'])})],
    ready:Object.assign({fleet_id:FLEETID,plan_digest:'d'.repeat(64),needs_workstation:null,expires_at:'2026-10-09T12:02:00+00:00',deployment_profile_id:'workstation',models:[{endpoint_id:'local-primary',qualification:QUAL(['implementation'])}]},extra||{})});
  qboot(ACTIONS,{schema_version:'1.0',eligibility:ELIGIBLE,job:ready()});await sleep(150);
  out.panel=ids.requalify.textContent;out.panelButtons=labels(ids.requalify);
  labelled(ids.requalify,'Activate Fleet workstation-001 now').click();await sleep(60);
  out.sheetTitle=ids['rq-sheet-title'].textContent;out.sheetBody=ids['rq-sheet-body'].textContent;out.confirmLabel=ids['rq-confirm'].textContent;
  ids['rq-confirm'].click();await sleep(80);
  out.activatePost=posts[0]||null;
  // Not now declines through the cancel intent
  qboot(ACTIONS,{schema_version:'1.0',eligibility:ELIGIBLE,job:ready()});await sleep(150);
  labelled(ids.requalify,'Not now').click();await sleep(60);out.declineTitle=ids['rq-sheet-title'].textContent;ids['rq-confirm'].click();await sleep(80);
  out.declinePost=posts[0]||null;
  // an activation that needs the workstation offers no Activate at all
  qboot(ACTIONS,{schema_version:'1.0',eligibility:ELIGIBLE,job:ready({needs_workstation:'Activating this Fleet also needs the PROFILE_CHANGE confirmation, which must be given at the workstation.'})});await sleep(150);
  out.workstationPanel=ids.requalify.textContent;out.workstationButtons=labels(ids.requalify);
  // a read-only device sees the results and cannot decide
  qboot([],{schema_version:'1.0',eligibility:ELIGIBLE,job:ready()});await sleep(150);
  out.readOnlyPanel=ids.requalify.textContent;out.readOnlyButtons=labels(ids.requalify);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

WORK_SCENARIO = FAKE_DOM + r"""
const item=(choices)=>({kind:'QUALIFICATION',subject:'qualification',title:'A model qualification needs action',state:'NEEDS_OPERATOR_ACTION',facts:[{label:'What',value:'local-primary has no valid qualification.'},
  {label:'Why one button can fix it',value:'The qualification of local-primary has expired.'},{label:'What the button does',value:'Pauses new work, lets running work finish (it is never stopped).'}],evidence:[],choices:choices,command:'forgecommand qualification run'});
const CHOICE={key:'requalify',label:'Requalify and activate',effect:'Starts requalifying the models of Fleet workstation-001. Nothing is activated until you confirm the results.',intent:'fleet.requalify',target:'workstation-001',human_only:true,needs_reason:false,default_reason:'',params:{},precondition_digest:'p'.repeat(64)};
function routes(actions,choices){return {
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:actions},'/api/v1/requests':{requests:[]},'/api/v1/attention':{items:[item(choices)]},'/api/v1/repositories':{data:[]},
 '/api/v1/intents/precondition':{precondition_digest:'f'.repeat(64),facts:{}}};}
(async()=>{
  const out={};
  run(process.argv[1],'/dashboard',routes(['fleet.requalify','work.submit'],[CHOICE]));await sleep(150);
  out.needs=ids['needs-you'].textContent;out.buttons=buttons(ids['needs-you']).map(b=>b.textContent);
  labelled(ids['needs-you'],'Requalify and activate').click();await sleep(60);
  out.sheetTitle=ids['sheet-title'].textContent;out.sheetIntro=ids['sheet-intro'].textContent;ids['sheet-confirm'].click();await sleep(80);
  out.post=posts.find(p=>p.intent_type==='fleet.requalify')||null;out.said=ids['action-status'].textContent;
  Object.keys(ids).forEach(k=>delete ids[k]);posts.length=0;
  run(process.argv[1],'/dashboard',routes(['work.submit'],[CHOICE]));await sleep(150);
  out.readOnlyButtons=buttons(ids['needs-you']).map(b=>b.textContent);out.readOnlyText=ids['needs-you'].textContent;
  Object.keys(ids).forEach(k=>delete ids[k]);
  run(process.argv[1],'/dashboard',routes(['fleet.requalify'],[]));await sleep(150);
  out.noChoiceButtons=buttons(ids['needs-you']).map(b=>b.textContent);out.noChoiceText=ids['needs-you'].textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class NodeSmokeTests(unittest.TestCase):
    def run_node(self, scenario: str, script: str = "status.js") -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        body = scenario.replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js")))
        done = subprocess.run([node, "-e", body, str(TEMPLATES / script)], capture_output=True, text=True, timeout=60, env=dict(os.environ, TZ="UTC"))      # FC-31.6g1: the zone is the test's own
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_the_button_follows_the_permission_and_the_cause(self) -> None:
        seen = self.run_node(BUTTON_SCENARIO)
        self.assertIn("Requalify and activate", seen["rowButtons"])
        self.assertIn("The qualification of local-primary has expired", seen["row"])
        self.assertTrue(seen["panelHidden"], "with no job there is no progress panel")
        # the button opens a sheet that reads the state first, then one confirmation sends the intent bound to the digest just read
        self.assertTrue(seen["sheetShown"])
        self.assertEqual("Requalify and activate", seen["sheetTitle"])
        self.assertIn("lets running work finish (it is never stopped)", seen["sheetIntro"])
        self.assertIn("Nothing is activated until you have seen the results and confirm", seen["sheetIntro"])
        for phrase in ("workstation-001", "local-primary"):
            self.assertIn(phrase, seen["sheetBody"])
        self.assertTrue(seen["confirmEnabled"])
        self.assertEqual(0, seen["postsBefore"], "opening the sheet sends nothing")
        post = seen["post"]
        self.assertEqual(("fleet.requalify", "workstation-001", "f" * 64, {}), (post["intent_type"], post["target"], post["precondition_digest"], post["params"]))
        self.assertRegex(post["idempotency_key"], r"^ui-[0-9a-f]{32}$")
        self.assertTrue(seen["sheetClosed"])
        self.assertIn("Requalification started", seen["message"])
        self.assertEqual((0, True), (seen["cancelPosts"], seen["cancelClosed"]))
        # a read-only device sees the notice and no button
        self.assertNotIn("Requalify and activate", seen["readOnlyButtons"])
        self.assertIn("can look but cannot act", seen["readOnlyText"])
        # a cause the button cannot fix: the reason and the guided steps, even for a device that may act
        self.assertNotIn("Requalify and activate", seen["blockedButtons"])
        for phrase in ("A button cannot vouch for a different model", "What to do", "forgecommand model change"):
            self.assertIn(phrase, seen["blockedText"], phrase)
        # an older controller without the route changes nothing about the page
        self.assertEqual("", seen["oldState"])      # FC-31.6e1 (D-121): a full read leaves the line empty
        self.assertNotIn("Requalify and activate", seen["oldButtons"])
        self.assertTrue(seen["oldPanelHidden"])

    def test_progress_shows_each_model_and_cancel_sends_the_cancel_intent(self) -> None:
        seen = self.run_node(PROGRESS_SCENARIO)
        self.assertFalse(seen["panelHidden"])
        panel = seen["panel"]
        for phrase in ("Requalify the Fleet", "Requalifying the models", "workstation-001", "Running for", "2 min 5 s",
                       "local-primary: Passed, all 3 role(s)", "local-small: Running, role 2 of 3 (bounded repair)", "implementation: passed", "bounded repair: not yet", "local-large: Waiting its turn"):
            self.assertIn(phrase, panel, phrase)
        self.assertNotIn("Requalify and activate", seen["rowButtons"])  # one job at a time: the row points at the progress instead
        self.assertIn("A requalification is in progress", seen["row"])
        self.assertEqual(["Cancel requalification"], seen["panelButtons"])
        self.assertEqual("Cancel requalification", seen["sheetTitle"])
        post = seen["cancelPost"]
        self.assertEqual(("fleet.requalify_cancel", "rj-0123456789abcdef", "f" * 64), (post["intent_type"], post["target"], post["precondition_digest"]))
        failed = seen["failedPanel"]
        for phrase in ("Failed", "local-small: Failed: implementation: wrong answer", "The previous Fleet is still active", "Took"):
            self.assertIn(phrase, failed, phrase)
        self.assertEqual([], seen["failedButtons"])
        self.assertIn("Canceling: the check in progress is being stopped.", seen["cancelling"])
        self.assertEqual([], seen["cancellingButtons"])

    def test_the_results_sheet_activates_or_declines_what_was_shown(self) -> None:
        seen = self.run_node(RESULTS_SCENARIO)
        panel = seen["panel"]
        for phrase in ("Activate Fleet workstation-001 now?", "Roles that passed: implementation", "Kind: QUICK", "Valid until 2026-11-08 10:00",
                       "Until you decide, new work runs on the current Fleet", "expires at 2026-10-09 12:02"):
            self.assertIn(phrase, panel, phrase)
        self.assertEqual(["Activate Fleet workstation-001 now", "Not now"], [label for label in seen["panelButtons"] if label != "Cancel requalification"])
        self.assertEqual("Activate Fleet workstation-001 now?", seen["sheetTitle"])
        self.assertIn("valid until 2026-11-08 10:00", seen["sheetBody"])
        self.assertEqual("Activate Fleet workstation-001", seen["confirmLabel"])
        post = seen["activatePost"]
        self.assertEqual(("fleet.activate_requalified", "rj-0123456789abcdef", "f" * 64, {"plan_digest": "d" * 64}), (post["intent_type"], post["target"], post["precondition_digest"], post["params"]))
        self.assertEqual("Not now", seen["declineTitle"])
        decline = seen["declinePost"]
        self.assertEqual(("fleet.requalify_cancel", "rj-0123456789abcdef"), (decline["intent_type"], decline["target"]))
        self.assertIn("PROFILE_CHANGE confirmation", seen["workstationPanel"])
        self.assertFalse([label for label in seen["workstationButtons"] if label.startswith("Activate") or label == "Not now"])
        self.assertIn("cannot decide", seen["readOnlyPanel"])
        self.assertFalse([label for label in seen["readOnlyButtons"] if label.startswith("Activate") or label == "Not now"])

    def test_the_work_page_offers_the_button_on_the_notice_to_a_device_that_may_act(self) -> None:
        seen = self.run_node(WORK_SCENARIO, "dashboard.js")
        self.assertIn("Why one button can fix it", seen["needs"])
        self.assertIn("lets running work finish (it is never stopped)", seen["needs"])
        self.assertIn("Requalify and activate", seen["buttons"])
        self.assertEqual("Requalify and activate: A model qualification needs action", seen["sheetTitle"])
        post = seen["post"]
        self.assertEqual(("fleet.requalify", "workstation-001", "p" * 64), (post["intent_type"], post["target"], post["precondition_digest"]))
        self.assertIn("Requalification started", seen["said"])
        self.assertNotIn("Requalify and activate", seen["readOnlyButtons"])  # the choice is in the item, but this device may not act
        self.assertIn("can read but not act", seen["readOnlyText"])
        self.assertNotIn("Requalify and activate", seen["noChoiceButtons"])


if __name__ == "__main__":
    unittest.main()


class FailureWarningTests(unittest.TestCase):
    """Operator decision 2026-10-09: before a requalification starts, say that a failure stops the model taking work."""

    def test_the_dashboard_and_the_command_line_both_warn_before_starting(self) -> None:
        from forgecommand import fleet_requalify as fr
        root = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
        self.assertIn(fr.FAILURE_NOTE, (root / "templates" / "fleet.js").read_text(encoding="utf-8"))
        cli = (root / "cli.py").read_text(encoding="utf-8")
        starts = [match.start() for match in re.finditer(r"requalifier\.start\(", cli)]
        self.assertTrue(starts)
        for start in starts:      # every start of a requalify job in the command line is preceded (in its own function) by the warning
            function = cli.rfind("\ndef ", 0, start)
            self.assertRegex(cli[function:start], r"(print|_say)\(fr\.FAILURE_NOTE", cli[start - 60:start + 40])      # _say: P10-07 passes CLI output through render.terminal_safe


class AgentToolCardSourceTests(unittest.TestCase):
    """FC-48g2: Admin asks for the agent tool state and offers 'Qualify this copy'; Status never asks."""

    def read(self, name: str) -> str:
        return (TEMPLATES / name).read_text(encoding="utf-8")

    def test_admin_asks_for_the_agent_tool_and_status_does_not(self) -> None:
        self.assertIn("/api/v1/fleet-requalify?agent_tool=1", self.read("admin.js"))
        self.assertNotIn("agent_tool", self.read("status.js"))

    def test_qualify_this_copy_posts_the_source_candidate_and_is_gated(self) -> None:
        fleet = self.read("fleet.js")
        self.assertIn("params:{agent_tool_candidates:{controller:'source'}}", fleet)
        self.assertIn("canAct('fleet.requalify')&&eligibility&&eligibility.eligible", fleet)
        self.assertIn("{agent_tool_machine:wanted[0]}", fleet)   # FC-48f6 R1: the sheet reads the candidate-aware precondition
        self.assertIn("view.candidate_eligibility", fleet)   # FC-48f6: the gate is the candidate's own eligibility, not the notice's
        self.assertIn("const eligibility=rqCandidateEligibility();const job=rqJob();", fleet)
        self.assertIn("A new copy is available, not qualified", fleet)
        self.assertNotIn("innerHTML", fleet)


class ActivateCardHeightTests(unittest.TestCase):
    """The card that asks to activate a requalified Fleet shows its whole message, because a person reads the commands for the workstation from it."""

    def test_no_style_rule_caps_or_scrolls_the_activate_card(self) -> None:
        script = (TEMPLATES / "fleet.js").read_text(encoding="utf-8")
        named = re.search(r"cardBox\('fleet/activate',[^;]*?className:'([^']+)'", script)
        classes = {*named.group(1).split(), "card"}                      # cardBox adds "card"
        css = re.sub(r"/\*.*?\*/", "", (TEMPLATES / "dashboard.css").read_text(encoding="utf-8"), flags=re.S)
        won: dict[str, tuple[int, int, str]] = {}                        # property -> (specificity, rule order, value)
        for order, (selectors, body) in enumerate(re.findall(r"([^{}]+)\{([^{}]*)\}", css)):
            for selector in selectors.split(","):
                found = re.fullmatch(r"(article)?((?:\.[\w-]+)+)", selector.strip())
                if not found or not set(found.group(2)[1:].split(".")) <= classes:
                    continue
                rank = found.group(2).count(".") * 10 + bool(found.group(1))
                for name, value in re.findall(r"(?:^|;)\s*(max-block-size|max-height|overflow(?:-y|-block)?)\s*:\s*([^;]+)", body):
                    if (rank, order) >= won.get(name, (0, 0, ""))[:2]:
                        won[name] = (rank, order, value.strip())
        for name, (_rank, _order, value) in won.items():
            with self.subTest(name):
                self.assertEqual("visible" if name.startswith("overflow") else "none", value)
