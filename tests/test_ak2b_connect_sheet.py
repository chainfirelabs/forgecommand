"""FC-ASSIST-KEY AK2b: the "Connect an assistant" sheet on Admin (contract FC-ASSIST-KEY-AK2b-UI), run under node against a tiny fake DOM and a fake controller.

The server half is test_ak2a_connect_steps.  Here: the provider choice, its labels and the offered set come from the adapter table through the overview (no provider word in the page); the address is
prefilled and follows the provider until it is edited; a full job list is shown disabled; the steps run in order, each its own request with its own idempotency key; a lost answer is retried
with the same key and a refusal with a new one; the key's value and the code are sent once, in the body of the first step only, and wiped; the sheet never offers the cloud toggle, and with cloud
off sends nothing to the host; the controller's command-line sentences never reach the page; the flow keeps its state in page memory only.
"""
from __future__ import annotations

import json
import re
import unittest

from forgecommand.adapter_builtins import ANTHROPIC_MESSAGES_API, GOOGLE_GEMINI_API, HOSTED_APIS, OPENAI_CHAT_API
from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import TEMPLATES, run_node
from tests.test_ak2a_connect_steps import StepWorld
from tests.test_key_admin_page import KEYS

SENTINEL = "sk-test-AK2B-SENTINEL-0123456789abcdef"
CODE = "246810"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# A stateful fake controller: the overview, the job lists, the previews and the intents the sheet sends.  A step's answer can be lost (the step ran, the answer did not come), refused, or blocked.
WORLD = r"""
const JOBS=[{job:'planner',title:'Planning',entries:[]},{job:'reviewer',title:'Review',entries:[]},{job:'summariser',title:'Summaries',entries:[1,2,3,4,5].map(n=>({connection_id:'old-'+n,position:n-1}))}];
const KINDS=[{kind:'local-model',words:'x',cloud_route:false,efforts:[]},{kind:'hosted-api',words:'A hosted API called with a stored key: a cloud route',cloud_route:true,efforts:[],apis:[
  {api:'openai-chat',words:'a chat-completions API',efforts:[],default_base_url:'https://api.example.test/v1',guided_label:'Compatible API',guided_address_editable:true},
  {api:'messages-api',words:'a messages API',efforts:[],default_base_url:'https://messages.example.test',guided_label:'Messages API',guided_address_editable:false},
  {api:'generate-api',words:'a generate-content API',efforts:[],default_base_url:'',guided_label:'',guided_address_editable:false}]}];
const W={cloud:'on',lock:false,keys:[],connections:[],version:3,jobs:JSON.parse(JSON.stringify(JOBS)),running:[],last:[],intents:[],seen:{},lose:{},refuse:{},blocked:{},ok:{},n:0,qualifyAfter:0,qualifyResult:true,noJobLists:false,qualifyFor:{}};
const SECRET='__SENTINEL__',CODE='__CODE__';
const overviewNow=()=>{const o=JSON.parse(JSON.stringify(WITHKEYS(true,'authenticator-code')));
  o.cloud={readable:true,connections:W.cloud,air_gapped_lock:W.lock,version:1,line:'Cloud connections are '+W.cloud+'.',repositories:[],new_projects_default:'local',can_remove_lock:false,how_to_remove_lock:'x'};
  o.keys.keys=W.keys;o.models.connections=W.connections;o.models.version=W.version;o.models.kinds=KINDS;return o;};
const DIGEST='d'.repeat(64);
const intentAnswer=(body)=>{
  const t=body.intent_type,p=body.params;
  if(W.refuse[t])return response(200,{outcome:'FAILED',error:{message:W.refuse[t]}});
  if(t==='admin.keys.add'){W.keys.push({name:body.target,source:'encrypted',hosts:p.hosts,version:'e1',users:[],status:'ok',status_words:'ok'});return response(200,{outcome:'SUCCEEDED',result:{key:{name:body.target}}});}
  if(t==='admin.models.add'){W.connections.push({id:body.target,kind:'hosted-api',label:body.target,api:p.api,base_url:p.base_url,model:p.model,key:p.key,description:'d',used_by:[]});W.version+=1;
    return response(200,{outcome:'SUCCEEDED',result:{connection:body.target,connection_digest:DIGEST,host:new URL(p.base_url).hostname,key_version:'e1',settings_version:W.version}});}
  if(t==='admin.models.test'){const ok=W.ok.test!==false;return response(200,{outcome:'SUCCEEDED',result:{ok:ok,found:ok,asked_a_model:false,words:ok?'Found, and the key was accepted: the provider lists the model.':(W.testWords||'The provider refused the stored key `x-key`. Replace it: forgecommand secrets rotate x-key')}});}
  if(t==='jobs.qualify'){p.jobs.forEach(job=>{W.running.push({connection_id:body.target,job:job,since:'t',waiting:false});});W.qualifyAt=W.n;
    return response(200,{outcome:'SUCCEEDED',result:{started:true,connection_id:body.target,jobs:p.jobs,words:'Asking'}});}
  if(t==='jobs.assign'){const job=W.jobs.find(j=>j.job===body.target);job.entries=p.entries.map((id,i)=>({connection_id:id,position:i}));return response(200,{outcome:'SUCCEEDED',result:{job:body.target,entries:p.entries}});}
  return response(404,{message:'unexpected '+t});
};
const listsNow=()=>{W.n+=1;
  if(W.running.length&&W.n>=(W.qualifyAt||0)+W.qualifyAfter){W.running.forEach(r=>{const good=W.qualifyFor[r.job]!==false&&W.qualifyResult;W.last.push({connection_id:r.connection_id,job:r.job,words:good?'Qualified.':'Not qualified: a case failed. Fix it: forgecommand jobs qualify x y',qualified:good});});W.running=[];}
  return W.noJobLists?{jobs:null}:{jobs:{settings_version:W.version,readable:true,cloud_state:W.cloud,connections:[],jobs:W.jobs,running:W.running,last:W.last,max_entries:5}};};
const FLOWROUTES=()=>ROUTES(overviewNow(),{
  '/api/v1/admin/overview':(u)=>overviewNow(),
  '/api/v1/job-lists':()=>listsNow(),
  '/api/v1/admin/preview':(url)=>{const type=new URL('https://x'+url).searchParams.get('type');
    return PREVIEW('Preview of '+type,['Plan '+type],{blocked:W.blocked[type]||null});},
  '/api/v1/intents':(url,method,body)=>{
    W.intents.push(JSON.parse(JSON.stringify(body)));
    const first=W.seen[body.idempotency_key];
    if(first)return response(200,Object.assign({},first,{idempotent_replay:true}));
    const answer=intentAnswer(body);
    if(answer.status===200){W.seen[body.idempotency_key]=answer.__body||null;}
    if(W.lose[body.intent_type]){delete W.lose[body.intent_type];throw new Error('the connection dropped');}
    return answer;}});
const opened=async()=>{boot(FLOWROUTES());await sleep(150);E('models-connect').click();await sleep(80);};
const f=id=>field('admin-field-'+id);
const fill=(over)=>{const v=Object.assign({name:'assistant-1',model:'model-one',value:SECRET,code:CODE},over||{});
  f('name').value=v.name;f('model').value=v.model;f('value').value=v.value;f('code').value=v.code;};
const review=async()=>{E('admin-review').click();await sleep(120);};
const confirmNow=async(ms)=>{E('admin-confirm').click();await sleep(ms||200);};
const bodyText=()=>JSON.stringify(ids['admin-sheet-body'].textContent);
const steps=()=>W.intents.map(i=>i.intent_type);
"""

# the real response helper of the fake DOM returns json(); keep the first body for replays
WORLD_FIX = r"""
const _response=response;
response=function(status,body){const r=_response(status,body);r.__body=body;return r;};
"""


def prelude() -> str:
    return ("const quickTimeout=(fn,ms)=>setTimeout(fn,Math.min(ms,5));\n" + ADMIN_NODE.replace("fetchImpl,setTimeout,clearTimeout)", "fetchImpl,quickTimeout,clearTimeout)")
            + KEYS + WORLD_FIX + WORLD.replace("__SENTINEL__", SENTINEL).replace("__CODE__", CODE))


class ConnectSheetPageTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, prelude() + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    # ---- entry, labels and the address
    def test_the_button_is_first_in_the_card_and_shown_only_when_keys_may_be_entered_here(self) -> None:
        seen = self.scenario("""
          boot(FLOWROUTES());await sleep(150);
          out.shown=E('models-connect').hidden;
          boot(ROUTES(WITHKEYS(false,null)));await sleep(150);
          out.hiddenWhenNot=E('models-connect').hidden;
        """)
        self.assertFalse(seen["shown"])
        self.assertTrue(seen["hiddenWhenNot"])
        html = (TEMPLATES / "admin.html").read_text()
        self.assertRegex(html, r'<div class="buttons"><button id="models-connect" type="button" hidden>Connect an assistant</button><button id="models-add-local"')

    def test_the_providers_are_the_ones_the_table_offers_in_table_order_with_the_tables_labels_and_no_provider_is_named_in_the_page(self) -> None:
        seen = self.scenario("""
          await opened();
          out.options=f('api').options?f('api').options.map(o=>o.textContent):all(f('api'),n=>n.tag==='option').map(o=>o.textContent);
          out.first=f('api').value;
        """)
        self.assertEqual(["Compatible API", "Messages API"], seen["options"])          # the third API has no guided label: not offered
        self.assertEqual("openai-chat", seen["first"])
        block = ConnectSourceTests.block()
        for word in ("openai", "anthropic", "gemini", "google", "claude", "codex", "gpt", "sonnet", "opus", "haiku"):
            self.assertNotIn(word, block.lower(), word)
        for api, info in HOSTED_APIS.items():                                      # the real table: only the two offered APIs carry a guided label, Gemini none
            self.assertEqual(api != GOOGLE_GEMINI_API, bool(info.guided_label), api)
        self.assertEqual("OpenAI-compatible API", HOSTED_APIS[OPENAI_CHAT_API].guided_label)
        self.assertEqual("Anthropic API", HOSTED_APIS[ANTHROPIC_MESSAGES_API].guided_label)
        self.assertEqual((True, False), (HOSTED_APIS[OPENAI_CHAT_API].guided_address_editable, HOSTED_APIS[ANTHROPIC_MESSAGES_API].guided_address_editable))

    def test_the_address_is_prefilled_follows_the_provider_until_edited_and_is_read_only_when_the_table_says_so(self) -> None:
        seen = self.scenario("""
          await opened();
          out.start={value:f('address').value,readOnly:f('address').readOnly};
          f('api').value='messages-api';trigger(f('api'),'change');
          out.switched={value:f('address').value,readOnly:f('address').readOnly};
          f('api').value='openai-chat';trigger(f('api'),'change');
          f('address').value='https://elsewhere.example.test/v1';trigger(f('address'),'input');
          out.kept=f('address').value;
          f('api').value='messages-api';trigger(f('api'),'change');
          out.fixed={value:f('address').value,readOnly:f('address').readOnly};
          f('api').value='openai-chat';trigger(f('api'),'change');
          out.back=f('address').value;
        """)
        self.assertEqual({"value": "https://api.example.test/v1", "readOnly": False}, seen["start"])
        self.assertEqual({"value": "https://messages.example.test", "readOnly": True}, seen["switched"])
        self.assertEqual("https://elsewhere.example.test/v1", seen["kept"])           # an address the person edited is not refilled while the provider's address is editable
        self.assertEqual({"value": "https://messages.example.test", "readOnly": True}, seen["fixed"])   # a fixed address is always the table's: a typed one never carries over to it
        self.assertEqual("https://api.example.test/v1", seen["back"])

    def test_a_full_list_is_shown_disabled_with_the_words_and_nothing_is_ticked(self) -> None:
        seen = self.scenario("""
          await opened();
          const boxes=f('jobs').boxes;
          out.boxes=boxes.map((b,i)=>({value:b.value,checked:b.checked,disabled:b.disabled===true}));
          out.labels=all(f('jobs'),n=>n.tag==='label').map(n=>n.textContent);
        """)
        self.assertEqual([("planner", False, False), ("reviewer", False, False), ("summariser", False, True)], [(b["value"], b["checked"], b["disabled"]) for b in seen["boxes"]])
        self.assertIn("Summaries - full (5): take one off this job's list on the Status page first", seen["labels"])

    def test_the_cloud_notice_is_read_from_the_overview_and_the_sheet_never_offers_the_toggle(self) -> None:
        seen = self.scenario("""
          await opened();out.on=ids['admin-sheet-intro'].textContent;E('admin-cancel').click();
          W.cloud='off';await opened();out.off=ids['admin-sheet-intro'].textContent;
          out.buttons=all(E('admin-sheet'),n=>n.tag==='button').map(b=>b.textContent);
        """)
        self.assertIn("the key and short fixed test cases are sent to the address's host", seen["on"])
        self.assertNotIn("Cloud connections are off on this controller", seen["on"])
        self.assertIn("Cloud connections are off on this controller (or locked), so this stores the key and adds the connection and sends nothing anywhere.", seen["off"])
        self.assertIn("turns cloud connections on in the Cloud card on this page", seen["off"])
        self.assertFalse([b for b in seen["buttons"] if "Turn cloud" in b])

    # ---- the steps
    def test_the_two_first_steps_run_in_order_each_its_own_request_and_the_key_goes_only_in_the_first(self) -> None:
        seen = self.scenario("""
          await opened();fill();await review();
          out.preview=log.filter(c=>c.url.indexOf('/admin/preview')>=0).map(c=>decodeURIComponent(c.url));
          out.plan=bodyText();out.label=E('admin-confirm').textContent;
          await confirmNow(300);
          out.steps=steps();out.posts=W.intents;
          out.fieldsAfter={value:f('value').value,code:f('code').value};
          out.page=bodyText();out.all=JSON.stringify(log.map(c=>[c.url,c.body]));
        """)
        self.assertEqual("Store the key and add the connection", seen["label"])
        self.assertEqual(["admin.keys.add", "admin.models.add"], seen["steps"])
        first, second = seen["posts"]
        self.assertEqual("assistant-1-key", first["target"])
        self.assertEqual({"source": "encrypted", "hosts": ["api.example.test"], "value": SENTINEL, "code": CODE}, {k: v for k, v in first["params"].items() if k != "plan_digest"})
        self.assertEqual("assistant-1", second["target"])
        self.assertEqual({"kind": "hosted-api", "api": "openai-chat", "base_url": "https://api.example.test/v1", "model": "model-one", "key": "assistant-1-key", "based_on": 3}, second["params"])
        self.assertNotEqual(first["idempotency_key"], second["idempotency_key"])
        self.assertNotIn(SENTINEL, json.dumps(second))
        self.assertEqual(1, seen["all"].count(SENTINEL))                              # in the one request body that carries it, nowhere else
        self.assertEqual(1, seen["all"].count(CODE))
        self.assertEqual({"value": "", "code": ""}, seen["fieldsAfter"])
        self.assertNotIn(SENTINEL, seen["page"] + seen["plan"])
        self.assertTrue(all("value" not in url and SENTINEL not in url for url in seen["preview"]))
        self.assertIn("Send to api.example.test", seen["page"])                       # the second confirmation names the host
        self.assertIn("one model-list call (no prompt)", seen["page"])

    def test_the_second_confirmation_tests_qualifies_and_puts_the_connection_first_with_the_digest_and_host_it_was_shown(self) -> None:
        seen = self.scenario("""
          await opened();fill();
          f('jobs').boxes[0].checked=true;f('jobs').boxes[1].checked=true;
          await review();await confirmNow(300);
          out.beforeSecond=steps();out.button=E('admin-confirm').textContent;out.text=bodyText();
          await confirmNow(600);
          out.steps=steps();out.posts=W.intents;out.page=bodyText();out.jobs=W.jobs.map(j=>[j.job,j.entries.map(e=>e.connection_id)]);
        """)
        self.assertEqual(["admin.keys.add", "admin.models.add"], seen["beforeSecond"])        # nothing is sent to the host before the second confirmation
        self.assertEqual("Send to api.example.test", seen["button"])
        self.assertIn("Send to api.example.test: one model-list call (no prompt), then the short test cases of: planning, review. Then put assistant-1 first in those jobs' lists.", seen["text"])
        self.assertEqual(["admin.keys.add", "admin.models.add", "admin.models.test", "jobs.qualify", "jobs.assign", "jobs.assign"], seen["steps"])
        _k, _c, test, qualify, assign_a, assign_b = seen["posts"]
        bound = {"expected_connection": "d" * 64, "consented_host": "api.example.test"}
        self.assertEqual(("assistant-1", bound), (test["target"], {k: v for k, v in test["params"].items() if k in bound}))
        self.assertEqual({"jobs": ["planner", "reviewer"], **bound}, {k: v for k, v in qualify["params"].items() if k != "plan_digest"})
        self.assertEqual(["planner", "reviewer"], [assign_a["target"], assign_b["target"]])
        for assign in (assign_a, assign_b):
            self.assertEqual("assistant-1", assign["params"]["connection"])
            self.assertEqual(["assistant-1"], assign["params"]["entries"])
            self.assertEqual(bound, {k: v for k, v in assign["params"].items() if k in bound})
        self.assertEqual(len({p["idempotency_key"] for p in seen["posts"]}), 6)
        self.assertEqual([["planner", ["assistant-1"]], ["reviewer", ["assistant-1"]], ["summariser", ["old-1", "old-2", "old-3", "old-4", "old-5"]]], seen["jobs"])
        self.assertIn("is connected and first in the lists of: planning, review", seen["page"])

    def test_with_no_job_ticked_the_second_step_is_the_test_alone_and_the_existing_list_stays_after_the_new_entry(self) -> None:
        seen = self.scenario("""
          await opened();fill();await review();await confirmNow(300);await confirmNow(400);
          out.steps=steps();
        """)
        self.assertEqual(["admin.keys.add", "admin.models.add", "admin.models.test"], seen["steps"])
        placed = self.scenario("""
          W.jobs[0].entries=[{connection_id:'old-a',position:0},{connection_id:'old-b',position:1}];
          await opened();fill();f('jobs').boxes[0].checked=true;await review();await confirmNow(300);await confirmNow(700);
          out.entries=W.intents.filter(i=>i.intent_type==='jobs.assign').map(i=>i.params.entries);
        """)
        self.assertEqual([["assistant-1", "old-a", "old-b"]], placed["entries"])

    def test_the_preflight_stops_the_assignment_of_a_list_that_filled_up_meanwhile(self) -> None:
        seen = self.scenario("""
          await opened();fill();f('jobs').boxes[0].checked=true;await review();await confirmNow(300);
          W.jobs[0].entries=[1,2,3,4,5].map(n=>({connection_id:'late-'+n,position:n-1}));
          await confirmNow(700);
          out.steps=steps();out.page=bodyText();
        """)
        self.assertNotIn("jobs.assign", seen["steps"])
        self.assertIn("full (5): take one off this job's list on the Status page first", seen["page"])
        self.assertIn("Try again from putting it first for planning", seen["page"])

    # ---- cloud off
    def test_with_cloud_off_the_key_and_the_connection_are_made_and_nothing_is_sent_to_the_host(self) -> None:
        seen = self.scenario("""
          W.cloud='off';await opened();fill();f('jobs').boxes[0].checked=true;await review();await confirmNow(300);
          out.steps=steps();out.text=bodyText();out.confirmHidden=E('admin-confirm').hidden;
          await confirmNow(200);
          out.stepsAfter=steps();out.keysAfter=W.keys.length;
        """)
        self.assertEqual(["admin.keys.add", "admin.models.add"], seen["steps"])
        self.assertEqual(seen["steps"], seen["stepsAfter"])
        self.assertIn("Cloud connections are off on this controller (or locked)", seen["text"])
        self.assertIn("then come back to Connect an assistant to continue", seen["text"])
        self.assertTrue(seen["confirmHidden"])
        self.assertNotIn("Turn cloud connections on", seen["text"].replace("turns cloud connections on", ""))

    def test_cloud_turned_off_after_the_overview_was_read_stops_at_the_test_with_the_cloud_words(self) -> None:
        seen = self.scenario("""
          await opened();fill();await review();await confirmNow(300);
          W.ok.test=false;W.testWords='A hosted API is a cloud route: cloud connections are off, so the provider was not asked and nothing was sent. Turn cloud connections on at the workstation to test it: forgecommand settings set cloud.connections on';
          W.cloud='off';
          await confirmNow(300);
          out.page=bodyText();out.steps=steps();
        """)
        self.assertNotIn("forgecommand", seen["page"])
        self.assertIn("Cloud connections are off on this controller", seen["page"])

    def test_a_failed_test_shows_the_controllers_words_without_any_command_line_sentence(self) -> None:
        seen = self.scenario("""
          await opened();fill();await review();await confirmNow(300);
          W.ok.test=false;
          await confirmNow(400);
          out.page=bodyText();out.steps=steps();
        """)
        self.assertIn("The provider refused the stored key `x-key`.", seen["page"])
        self.assertNotIn("forgecommand", seen["page"])
        self.assertNotIn("secrets rotate", seen["page"])
        self.assertIn("Try again from the test", seen["page"])

    # ---- progress, failure, retry and resume
    def test_a_refusal_stops_at_its_step_and_try_again_makes_a_new_key_for_that_step_only(self) -> None:
        seen = self.scenario("""
          await opened();fill();await review();await confirmNow(300);
          W.refuse['admin.models.test']='Something changed, review it: the model is not the one you saw.';
          await confirmNow(300);
          out.stopped=bodyText();const firstKey=W.intents.filter(i=>i.intent_type==='admin.models.test')[0].idempotency_key;
          delete W.refuse['admin.models.test'];
          const again=all(E('admin-sheet-body'),n=>n.tag==='button'&&/Try again from the test/.test(n.textContent))[0];
          again.click();await sleep(300);
          const tests=W.intents.filter(i=>i.intent_type==='admin.models.test');
          out.tests=tests.length;out.distinct=tests[0].idempotency_key!==tests[1].idempotency_key;
          out.once={k:steps().filter(s=>s==='admin.keys.add').length,c:steps().filter(s=>s==='admin.models.add').length};
        """)
        self.assertIn("Something changed, review it", seen["stopped"])
        self.assertEqual((2, True), (seen["tests"], seen["distinct"]))
        self.assertEqual({"k": 1, "c": 1}, seen["once"])                               # earlier done steps are not repeated

    def test_no_answer_retries_the_same_key_and_params_and_the_replay_counts_as_the_outcome(self) -> None:
        seen = self.scenario("""
          await opened();fill();await review();
          W.lose['admin.models.add']=true;
          await confirmNow(300);
          out.stopped=bodyText();
          const again=all(E('admin-sheet-body'),n=>n.tag==='button'&&/Try again from adding the connection/.test(n.textContent))[0];
          again.click();await sleep(300);
          const adds=W.intents.filter(i=>i.intent_type==='admin.models.add');
          out.adds=adds.length;out.same=JSON.stringify(adds[0])===JSON.stringify(adds[1]);out.connections=W.connections.length;
          out.after=bodyText();out.button=E('admin-confirm').textContent;
        """)
        self.assertIn("it is not known whether adding the connection was done", seen["stopped"])
        self.assertEqual((2, True, 1), (seen["adds"], seen["same"], seen["connections"]))
        self.assertEqual("Send to api.example.test", seen["button"])                  # the replay gave the digest the next step needs

    def test_a_key_whose_answer_was_lost_is_done_when_the_page_finds_it_otherwise_the_value_is_typed_again_with_a_new_key(self) -> None:
        seen = self.scenario("""
          await opened();fill();await review();
          W.lose['admin.keys.add']=true;
          await confirmNow(300);
          out.fieldsWiped={value:f('value').value,code:f('code').value};
          const again=()=>all(E('admin-sheet-body'),n=>n.tag==='button'&&/Try again from storing the key/.test(n.textContent))[0];
          again().click();await sleep(300);                      // the key is on the page (the first request did run): done, and the next steps go on
          out.steps=steps();
        """)
        self.assertEqual({"value": "", "code": ""}, seen["fieldsWiped"])
        self.assertEqual(["admin.keys.add", "admin.models.add"], seen["steps"])
        gone = self.scenario("""
          await opened();fill();await review();
          W.refuse['admin.keys.add']='The authenticator code was not accepted. Nothing was changed.';
          await confirmNow(300);
          out.stopped=bodyText();
          delete W.refuse['admin.keys.add'];
          const again=all(E('admin-sheet-body'),n=>n.tag==='button'&&/Try again from storing the key/.test(n.textContent))[0];
          again.click();await sleep(100);
          out.retype={fieldsHidden:E('admin-fields').hidden,name:f('name').disabled===true,value:f('value').disabled===true};
          f('value').value=SECRET;f('code').value=CODE;
          await confirmNow(500);
          out.keys=W.intents.filter(i=>i.intent_type==='admin.keys.add').map(i=>i.idempotency_key);
          out.steps=steps();
        """)
        self.assertIn("authenticator code was not accepted", gone["stopped"])
        self.assertEqual({"fieldsHidden": False, "name": True, "value": False}, gone["retype"])
        self.assertEqual(2, len(gone["keys"]))
        self.assertNotEqual(gone["keys"][0], gone["keys"][1])
        self.assertEqual(["admin.keys.add", "admin.keys.add", "admin.models.add"], gone["steps"])

    def test_a_qualification_is_watched_until_each_job_is_qualified_or_failed_and_only_a_qualified_job_is_assigned(self) -> None:
        seen = self.scenario("""
          W.qualifyAfter=2;W.qualifyFor={reviewer:false};
          await opened();fill();f('jobs').boxes[0].checked=true;f('jobs').boxes[1].checked=true;await review();await confirmNow(300);
          await confirmNow(900);
          out.page=bodyText();out.steps=steps();out.jobs=W.jobs.map(j=>[j.job,j.entries.length]);
        """)
        self.assertIn("Planning: qualified.", seen["page"])
        self.assertIn("Review: not qualified.", seen["page"])
        self.assertNotIn("forgecommand", seen["page"])
        self.assertEqual(["jobs.assign"], [s for s in seen["steps"] if s == "jobs.assign"])
        self.assertEqual([["planner", 1], ["reviewer", 0], ["summariser", 5]], seen["jobs"])
        self.assertIn("Try again from qualifying", seen["page"])

    def test_reopening_offers_to_continue_or_start_a_new_one_and_the_state_is_gone_after_a_reload(self) -> None:
        seen = self.scenario("""
          W.cloud='off';await opened();fill();await review();await confirmNow(300);
          E('admin-cancel').click();await sleep(30);
          E('models-connect').click();await sleep(100);
          out.resume=all(E('admin-sheet-body'),n=>n.tag==='button').map(b=>b.textContent);
          all(E('admin-sheet-body'),n=>n.tag==='button'&&/Start a new one/.test(n.textContent))[0].click();await sleep(150);
          out.fresh={name:f('name')&&f('name').value,value:f('value')&&f('value').value};
          boot(FLOWROUTES());await sleep(150);E('models-connect').click();await sleep(100);
          out.afterReload=f('name')?'form':'other';
        """)
        self.assertEqual(["Continue connecting assistant-1 (from the test)", "Start a new one"], seen["resume"])
        self.assertEqual({"name": "", "value": ""}, seen["fresh"])
        self.assertEqual("form", seen["afterReload"])

    def test_closing_the_sheet_wipes_the_key_and_the_code_and_the_value_is_nowhere_in_the_page(self) -> None:
        seen = self.scenario("""
          await opened();fill();
          E('admin-cancel').click();await sleep(30);
          out.wiped={value:f('value')?f('value').value:'(gone)',code:f('code')?f('code').value:'(gone)'};
          out.page=JSON.stringify(Object.values(ids).map(n=>n.textContent));
          out.requests=JSON.stringify(log.map(c=>[c.url,c.body]));
        """)
        self.assertIn(seen["wiped"]["value"], ("", "(gone)"))
        self.assertIn(seen["wiped"]["code"], ("", "(gone)"))
        self.assertNotIn(SENTINEL, seen["page"] + seen["requests"])


class ServerFieldsTests(StepWorld):
    def test_the_overview_carries_the_guided_label_and_whether_the_address_may_be_edited_from_the_table(self) -> None:
        self.make()
        hosted = [kind for kind in self.overview(self.device)[1]["models"]["kinds"] if kind["kind"] == "hosted-api"][0]
        apis = {item["api"]: item for item in hosted["apis"]}
        self.assertEqual(list(HOSTED_APIS), list(apis))                                       # table order
        for api, info in HOSTED_APIS.items():
            self.assertEqual((info.guided_label, info.guided_address_editable), (apis[api]["guided_label"], apis[api]["guided_address_editable"]))
        self.assertEqual("", apis[GOOGLE_GEMINI_API]["guided_label"])                         # not offered in the guided flow
        self.assertEqual(["OpenAI-compatible API", "Anthropic API"], [item["guided_label"] for item in hosted["apis"] if item["guided_label"]])

    def test_a_finished_qualification_is_reported_as_qualified_or_not_from_the_stored_record_and_a_removed_connection_is_not(self) -> None:
        fast_fixtures.real_job_status(self)                                                    # (the fast fixtures read every connection as qualified; this test is about the real record)
        self.make()
        self.add_connection()
        jobs = self.service.job_intents
        jobs._last[("hosted-a", "reviewer")] = "Qualified. It lasts until 2026-12-12."      # (words only: nothing was recorded, so the record says no)
        jobs._last[("gone", "reviewer")] = "Qualified."
        by_name = {item["connection_id"]: item["qualified"] for item in jobs.view_data()["last"]}
        self.assertEqual({"hosted-a": False, "gone": False}, by_name)


class ConnectSourceTests(unittest.TestCase):
    @staticmethod
    def block() -> str:
        js = (TEMPLATES / "admin.js").read_text()
        start = js.index("/* ---- connect an assistant (FC-ASSIST-KEY AK2b) ---- */")
        return js[start:js.index("/* ---- end of connect an assistant ---- */")]

    def test_the_flow_never_touches_the_browsers_storage_and_never_builds_markup(self) -> None:
        block = self.block()
        for forbidden in ("localStorage", "sessionStorage", "indexedDB", "document.cookie", "innerHTML", "eval(", "location.hash", "history."):
            self.assertNotIn(forbidden, block, forbidden)

    def test_the_flow_sends_the_secret_in_the_first_step_only_and_names_no_cloud_toggle(self) -> None:
        block = self.block()
        self.assertIn("const secret=step.id==='K'?held.secret:null;", block)          # only the first step is ever given the value and the code
        self.assertEqual(3, block.count("held.secret"))                                  # read once for the first step, cleared when sent, cleared when the run ends
        for intent in ("admin.cloud.set_connections", "admin.cloud.set_lock", "admin.settings.set", "admin.network.set"):
            self.assertNotIn(intent, block)
        self.assertEqual(["admin.keys.add", "admin.models.add", "admin.models.test", "jobs.qualify", "jobs.assign"], re.findall(r"'((?:admin|jobs)\.[a-z_.]+)'", block)[:5])


if __name__ == "__main__":
    unittest.main()
