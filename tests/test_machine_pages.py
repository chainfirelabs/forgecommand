"""Stage 18a: the Admin page's Machines section run under node against the tiny fake DOM and a fake controller.

The controller decides everything (see test_machine_admin.py).  Here the section is checked to show a machine's own evidence in words, offer only what applies to its state, ask the
controller for a preview and send each change bound to it, show a new enrollment code once with the command to run on the machine, and remove it when closed.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


MACHINES_NODE = ADMIN_NODE + r"""
const SELF_TEST_OK={sandbox:{ok:true,detail:'the sandbox starts'},network:{ok:true,detail:'verified'},read_only_root:{ok:true,detail:'read-only'}};
const MACHINES={readable:true,problem:null,repositories:['acme/second','example/forgecommand'],trust_zones:['restricted','managed'],
  trust_words:{restricted:'Restricted: works without the documents.',managed:'Managed: also given the documents.'},default_code_seconds:3600,
  worker_command:'forgecommand-worker enroll --controller 192.0.2.10:9443 --code <code>',worker_listener:{state:'running',words:'The command reaches this controller at 192.0.2.10:9443.'},words:'A machine joins with a one-time code.',
  codes:[{token_id:'abc123',machine_id:'example-machine-3',state:'ACTIVE',created_at:'2026-10-13T10:00:00+00:00',created_by:'local:uid:1000',expires_at:'2026-10-13T11:00:00+00:00'},
         {token_id:'zzz999',machine_id:'example-machine',state:'USED',created_at:'2026-10-13T09:00:00+00:00',created_by:'local:uid:1000',expires_at:'2026-10-13T10:00:00+00:00'}],
  machines:[
    {machine_id:'example-machine',state:'QUARANTINED',status:'waiting for approval',qualification:'NONE',health:'connected',health_words:'Connected.',last_contact:'12 seconds ago',running_jobs:0,
     certificate_expires_at:'2026-11-12T10:00:00+00:00',facts:{os:'linux',arch:'x86_64',cpu_cores:8,memory_mib:32768,gpu_count:0,worker_version:'0.1.0'},
     self_test:{sandbox:{ok:true,detail:'the sandbox starts'},network:{ok:false,detail:'the probe could not reach the relay'},read_only_root:{ok:true,detail:'read-only'}},
     endpoints:[{name:'local-model',model_identity:'example-provider/example-model',served_model_id:'example-model',healthy:true}],approval:null,qualification_evidence:null,running:[],events:[],repositories:[]},
    {machine_id:'example-machine-2',state:'APPROVED',status:'approved',qualification:'PASSED',health:'disconnected',health_words:'Disconnected: the controller has not heard from this machine for 14 minutes.',last_contact:'14 minutes ago',running_jobs:1,
     certificate_expires_at:'2026-11-12T10:00:00+00:00',trust_zone:'managed',concurrency:2,repositories:['acme/second'],facts:{},self_test:SELF_TEST_OK,endpoints:[],
     approval:{trust_zone:'managed',concurrency:2,repositories:['acme/second']},qualification_evidence:{summary:'the test job passed'},running:[{job_id:'dispatch-1',task_id:'T-9'}],events:[]},
    {machine_id:'example-machine-4',state:'REVOKED',status:'revoked',qualification:'PASSED',health:'revoked',health_words:'Revoked.',last_contact:'2 days ago',running_jobs:0,
     certificate_expires_at:null,facts:{},self_test:{},endpoints:[],approval:null,qualification_evidence:null,running:[],events:[],repositories:[]}]};
const WITH_MACHINES=Object.assign({},OVERVIEW,{machines:MACHINES});
const labelsIn=node=>buttons(node).map(b=>b.textContent);
const cardOf=(id,text)=>all(ids[id],n=>n.className==='item').find(n=>n.textContent.indexOf(text)===0);
"""


class MachinesSectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, MACHINES_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_section_says_what_each_machine_proved_and_offers_only_what_applies(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_MACHINES});
          await sleep(150);
          out.createHidden=E('machines-create').hidden;out.all=said_('machines');
          out.waiting=labelsIn(cardOf('machines','example-machine · waiting for approval'));
          out.approved=labelsIn(cardOf('machines','example-machine-2 · approved'));
          out.revoked=labelsIn(cardOf('machines','example-machine-4 · revoked'));
          out.codeButtons=labelsIn(cardOf('machines','Enrollment codes'));
        """)
        self.assertFalse(seen["createHidden"])
        for words in ("A machine joins with a one-time code.", "forgecommand-worker enroll --controller 192.0.2.10:9443 --code <code>", "The command reaches this controller at 192.0.2.10:9443.", "Connected · last heard from 12 seconds ago",
                      "FAILED · network (the probe could not reach the relay)", "Passed · sandbox (the sandbox starts)", "Model local-model: example-provider/example-model (answering)",
                      "linux · x86_64 · 8 cores · 32 GiB memory · worker 0.1.0", "Disconnected · last heard from 14 minutes ago", "Trust zone managed · up to 2 steps at once · repositories: acme/second",
                      "Test job: the test job passed", "Running: dispatch-1 (for a task)", "example-machine-3 · token abc123 · active", "example-machine · token zzz999 · used"):
            self.assertIn(words, seen["all"])
        self.assertEqual(["Approve", "Refuse", "Revoke"], seen["waiting"])
        self.assertEqual(["Revoke", "Forget project copies on this machine", "Declare its work lost"], seen["approved"])
        self.assertEqual(["Declare its work lost"], seen["revoked"])
        self.assertEqual(["Revoke the code"], seen["codeButtons"])                       # only the unused code can be revoked

    def test_the_forget_request_states_are_told_in_plain_words_on_the_card(self) -> None:
        """PX-11 W3-R2b: a busy machine keeps being sent the request (retrying), a pre-W3 machine has not been sent it (waiting), a W3 machine not yet carried it is not delivered yet."""
        seen = self.scenario("""
          const card=(state,extra)=>{const m=JSON.parse(JSON.stringify(MACHINES.machines[1]));
            m.project_copies={last_report:null,reported_now:null,requests:[Object.assign({command_id:1,requested_at:'2026-11-26T09:00:00+00:00',requested_by:'Alex',repository_ids:['repo-a'],state:state,detail:'',remaining:null,delivered:true},extra||{})]};
            return Object.assign({},OVERVIEW,{machines:Object.assign({},MACHINES,{machines:[m]})});};
          for(const [key,state,extra] of [['retrying','retrying',{remaining:['repo-a','repo-b'],detail:'send again'}],['waiting','waiting',{delivered:false}],['sent','sent',{delivered:false}],['delivered','sent',{}]]){
            boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':card(state,extra)});
            await sleep(150);out[key]=said_('machines');}
        """)
        self.assertIn("busy on the machine: not advertised or used, and sent again until the copies are deleted (still held: repo-a, repo-b)", seen["retrying"])
        self.assertNotIn("failed on the machine", seen["retrying"])
        self.assertIn("waiting: this machine's worker release does not take this request yet; it is sent once the machine runs this release with its project cache on", seen["waiting"])
        self.assertIn("not delivered yet", seen["sent"])
        self.assertNotIn("not delivered yet", seen["delivered"])
        self.assertIn("asked, waiting for the machine to answer", seen["delivered"])

    def test_the_space_guard_state_a_machine_reported_is_shown_on_its_card(self) -> None:
        """FC-PX-11 P3 (ECO-D-138; ui-reference/admin.png, the Machines card): DEGRADED and a released kept folder are told to the person, one warning line each."""
        seen = self.scenario("""
          const SG=JSON.parse(JSON.stringify(WITH_MACHINES));
          SG.machines.machines[1].space_guard={version:1,state:'degraded',words:'x',degraded_jobs:['job-stuck'],released:[{job_id:'job-kept',released_at:1800000000,why:'space guard'}]};
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':SG});
          await sleep(150);
          out.all=said_('machines');
          out.card=cardOf('machines','example-machine-2 · approved').textContent;
          out.other=cardOf('machines','example-machine · waiting for approval').textContent;
        """)
        self.assertIn("Space guard: DEGRADED.", seen["card"])
        self.assertIn("Jobs: job-stuck.", seen["card"])
        self.assertIn("Space guard released the kept folder of job job-kept", seen["card"])
        self.assertIn("its partial work was deleted", seen["card"])
        self.assertNotIn("Space guard", seen["other"], "a machine that said nothing shows nothing")

    def test_retained_folders_are_listed_with_a_release_button_that_is_off_while_the_group_is_live(self) -> None:
        """PX-R8 S5 (ECO-D-145, ECO-D-146; ui-reference/admin.png, the Machines card): each RETAINED folder shows its job id, time and reason with a Release button; a live or unreadable group or
        releasable false turns the button off and says why; the last release request is shown per folder; a release by an administrator shows its `by`."""
        seen = self.scenario("""
          const SG=JSON.parse(JSON.stringify(WITH_MACHINES));
          SG.machines.machines[1].space_guard={version:1,state:'ok',words:'',retained_count:3,retained_contract:2,
            retained:[{job_id:'job-free',retention_id:'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',retained_at:1795600000,reason:'found by the audited reset',group:'none',releasable:true},
                      {job_id:'job-live',retention_id:'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',retained_at:1795600001,reason:'found by the audited reset',group:'live',releasable:false},
                      {job_id:'job-held',retention_id:'cccccccccccccccccccccccccccccccc',retained_at:1795600002,reason:'held job',group:'empty',releasable:false}],
            released:[{job_id:'job-old',released_at:1795600500,why:'released by an audited per-folder release',by:'admin:alex',command_id:1000000007}]};
          SG.machines.machines[1].retained_releases=[{job_id:'job-free',retention_id:'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',retained_at:1795600000,requested_by:'alex',requested_at:'2026-11-25T10:00:00+00:00',state:'refused',detail:'the job group has live processes; nothing was deleted'}];
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':SG});
          await sleep(150);
          const card=cardOf('machines','example-machine-2 · approved');
          out.card=card.textContent;
          out.buttons=buttons(card).filter(b=>b.textContent==='Release').map(b=>b.disabled);
          buttons(card).find(b=>b.textContent==='Release'&&!b.disabled).click();await sleep(30);
          out.title=said_('admin-sheet-title');out.intro=said_('admin-sheet-intro');
        """)
        for words in ("job-free · retained", "found by the audited reset", "never replaces the command-line space-guard-reset", "never clears uncertain process identity", "never reopens admission",
                      "Cannot be released while its job group has live processes.", "The machine would refuse a release now", "Last release request by alex", "refused by the machine",
                      "released by admin:alex", "only that folder was deleted", "a job that exceeds its disk estimate can fill the worker disk"):
            self.assertIn(words, seen["card"])
        self.assertEqual([False, True, True], seen["buttons"])
        self.assertIn("job-free", seen["title"])
        self.assertIn("example-machine-2", seen["title"])
        self.assertIn("deletes only that folder", seen["intro"])

    def test_an_unqualified_stop_bound_is_told_on_the_card_and_a_qualified_one_is_not(self) -> None:
        """PX-R6 (ECO-D-143), ECO-D-157 (ui-reference/admin.png, the Machines card): the runtime stop guard is Preview, off by default.  Below its envelope the card says so in words with
        what was measured, never a stop time or a qualification; only fixed words are used for a reason (an unknown one is not echoed); a guard-off worker (``limits_unknown``) shows the
        Preview words, never the limits text; a qualified report is never shown as guard-qualified.  The fallback reasons are covered by test_px11_r9_process_group_optin (S7)."""
        cases = {"cpu": ("{qualified:false,reason:'cpu_below_minimum',cpus:1.5,memory_bytes:8589934592}", "because it has fewer CPUs than the minimum", "Measured: CPUs 1.5 vCPUs, memory 8 GiB."),
                 "memory": ("{qualified:false,reason:'memory_below_minimum',cpus:4,memory_bytes:2147483648}", "because it has less memory than the minimum", "Measured: CPUs 4 vCPUs, memory 2 GiB."),
                 "odd": ("{qualified:false,reason:'<img src=x>',cpus:'<b>2</b>',memory_bytes:null}", "because its limits could not be judged", "Measured: CPUs not known, memory not known.")}
        for name, (bound, reason, measured) in cases.items():
            with self.subTest(name):
                seen = self.scenario("""
                  const SG=JSON.parse(JSON.stringify(WITH_MACHINES));
                  SG.machines.machines[1].space_guard={version:1,state:'ok',words:'',signal_bound:%s};
                  SG.machines.machines[0].space_guard={version:1,state:'ok',words:'',signal_bound:{qualified:true,reason:null,cpus:2,memory_bytes:4294967296}};
                  boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':SG});
                  await sleep(150);
                  out.card=cardOf('machines','example-machine-2 · approved').textContent;
                  out.qualified=cardOf('machines','example-machine · waiting for approval').textContent;
                """ % bound)
                self.assertIn("Runtime stop guard (Preview, off by default): not within its measured envelope on this machine " + reason, seen["card"])
                self.assertIn(measured, seen["card"])
                for text in (seen["card"], seen["qualified"]):
                    self.assertNotIn("10.5", text)
                    self.assertNotIn("Qualified minimum", text)
                self.assertNotIn("<img", seen["card"])
                self.assertNotIn("<b>", seen["card"])
                self.assertNotIn("Space guard", seen["card"], "state ok says nothing else")
                self.assertIn("Runtime stop guard: Preview, off by default. It gives no stop guarantee and no qualification evidence.", seen["qualified"])

    def test_a_new_code_is_previewed_sent_bound_to_the_preview_shown_once_with_its_command_and_removed(self) -> None:
        seen = self.scenario("""
          const CODE='fcw1.abc123.'+'q'.repeat(16)+'.'+'f'.repeat(64);
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_MACHINES,
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Create an enrollment code for example-machine-5',['A one-time code for a machine called example-machine-5']);},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{machine_id:'example-machine-5',token_id:'def456',expires_at:'2026-10-13T11:00:00+00:00',secret_shown_once:true},
              once:{code:CODE,command:'forgecommand-worker enroll --controller 192.0.2.10:9443 --code '+CODE,expires_at:'2026-10-13T11:00:00+00:00',
                    commands:[{address:'192.0.2.10:9443',command:'forgecommand-worker enroll --controller 192.0.2.10:9443 --code '+CODE},
                              {address:'worker.example.test:9443',command:'forgecommand-worker enroll --controller worker.example.test:9443 --code '+CODE}],
                    command_words:"This controller's worker listener answers to 2 addresses. Use the one the machine reaches the controller by."}});}});
          await sleep(150);
          E('machines-create').click();await sleep(30);
          out.fields=all(E('admin-fields'),n=>n.tag==='input'||n.tag==='select').map(n=>n.id);
          out.lifetimes=all(field('admin-field-lifetime'),n=>n.tag==='option').map(n=>n.textContent);
          out.defaultLifetime=field('admin-field-lifetime').value;
          field('admin-field-machine').value='example-machine-5';
          out.confirmBeforeReview=E('admin-confirm').disabled;
          E('admin-review').click();await sleep(60);
          E('admin-confirm').click();await sleep(120);
          const panel=E('issued-panel');
          out.issued={hidden:panel.hidden,title:said_('issued-title'),body:said_('issued-body'),warning:said_('issued-warning'),copies:labelsIn(E('issued-body'))};
          E('issued-done').click();
          out.closed={hidden:panel.hidden,everywhere:JSON.stringify(Object.values(ids).map(n=>n.textContent)).includes('qqqqqqqq'),message:said_('admin-message')};
        """)
        self.assertEqual(["admin-field-machine", "admin-field-lifetime"], seen["fields"])
        self.assertEqual(["1 hour", "4 hours", "1 day"], seen["lifetimes"])
        self.assertEqual("3600", seen["defaultLifetime"])
        self.assertTrue(seen["confirmBeforeReview"])
        self.assertIn("admin.machines.create_code", seen["previewUrl"])
        self.assertIn("example-machine-5", seen["previewUrl"])
        self.assertIn('"ttl_seconds":3600', seen["previewUrl"])
        self.assertEqual(("admin.machines.create_code", "example-machine-5", "f" * 64), (seen["sent"]["intent_type"], seen["sent"]["target"], seen["sent"]["precondition_digest"]))
        self.assertEqual(3600, seen["sent"]["params"]["ttl_seconds"])
        self.assertFalse(seen["issued"]["hidden"])
        self.assertEqual("Enrollment code for example-machine-5", seen["issued"]["title"])
        self.assertIn("fcw1.abc123." + "q" * 16, seen["issued"]["body"])
        for address in ("192.0.2.10:9443", "worker.example.test:9443"):                       # P10-03: filled from the running listener, one command per address
            self.assertIn(f"forgecommand-worker enroll --controller {address} --code fcw1.abc123.", seen["issued"]["body"])
            self.assertIn(f"It reaches this controller at {address}.", seen["issued"]["body"])
        self.assertNotIn("PORT", seen["issued"]["body"])
        self.assertIn("Use the one the machine reaches the controller by.", seen["issued"]["body"])
        self.assertIn("Copy the command for worker.example.test:9443", seen["issued"]["copies"])
        self.assertIn("only time the code is shown", seen["issued"]["warning"])
        self.assertTrue(seen["closed"]["hidden"])
        self.assertFalse(seen["closed"]["everywhere"])
        self.assertIn("cannot be shown again", seen["closed"]["message"])

    def test_approving_needs_a_repository_and_sends_the_decision_the_operators_intent_bound_to_its_preview(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_MACHINES,
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Approve example-machine',['Machine example-machine: waiting for approval → approved after its test job passes']);},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{machine_id:'example-machine',qualification:'PENDING'}});}});
          await sleep(150);
          buttons(cardOf('machines','example-machine · waiting for approval')).find(b=>b.textContent==='Approve').click();await sleep(30);
          out.fields=all(E('admin-fields'),n=>n.tag==='input'||n.tag==='select').map(n=>n.id);
          out.zones=all(field('admin-field-zone'),n=>n.tag==='option').map(n=>n.textContent);
          out.defaultZone=field('admin-field-zone').value;out.defaultConcurrency=field('admin-field-concurrency').value;
          E('admin-review').click();await sleep(40);
          out.noRepository=said_('admin-sheet-error');out.previewsAsked=log.filter(c=>c.url.indexOf('preview')!==-1).length;
          const boxes=field('admin-field-repositories').boxes;boxes[1].checked=true;
          field('admin-field-concurrency').value='3';
          E('admin-review').click();await sleep(60);
          E('admin-confirm').click();await sleep(120);
          out.message=said_('admin-message');
        """)
        self.assertEqual(["admin-field-zone", "admin-field-concurrency"], [item for item in seen["fields"] if not item.startswith("admin-field-repositories-")])
        self.assertEqual(["Restricted: works without the documents.", "Managed: also given the documents."], seen["zones"])
        self.assertEqual(("restricted", "1"), (seen["defaultZone"], seen["defaultConcurrency"]))     # the safe defaults
        self.assertEqual("Choose at least one repository.", seen["noRepository"])
        self.assertEqual(0, seen["previewsAsked"])
        self.assertIn("machine.approve", seen["previewUrl"])
        self.assertIn('"repositories":["example/forgecommand"]', seen["previewUrl"])
        self.assertEqual(("machine.approve", "example-machine", "f" * 64), (seen["sent"]["intent_type"], seen["sent"]["target"], seen["sent"]["precondition_digest"]))
        self.assertEqual(("restricted", ["example/forgecommand"], 3), (seen["sent"]["params"]["trust_zone"], seen["sent"]["params"]["repositories"], seen["sent"]["params"]["concurrency"]))
        self.assertIn("test job runs next", seen["message"])

    def test_refusing_asks_why_and_revoking_names_that_it_cannot_be_undone(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_MACHINES,
            '/api/v1/admin/preview':(url)=>{(out.previews=out.previews||[]).push(decodeURIComponent(url));return PREVIEW('Change',['x']);},
            '/api/v1/intents':(url,method,body)=>{(out.sent=out.sent||[]).push(body);return response(200,{outcome:'SUCCEEDED',result:{}});}});
          await sleep(150);
          const waiting=()=>cardOf('machines','example-machine · waiting for approval');
          buttons(waiting()).find(b=>b.textContent==='Refuse').click();await sleep(30);
          E('admin-review').click();await sleep(30);
          out.noReason=said_('admin-sheet-error');
          field('admin-field-reason').value='not ours';
          E('admin-review').click();await sleep(60);E('admin-confirm').click();await sleep(120);
          buttons(cardOf('machines','example-machine-2 · approved')).find(b=>b.textContent==='Revoke').click();await sleep(30);
          out.revokeIntro=said_('admin-sheet-intro');
          E('admin-review').click();await sleep(60);E('admin-confirm').click();await sleep(120);
          buttons(cardOf('machines','example-machine-4 · revoked')).find(b=>b.textContent==='Declare its work lost').click();await sleep(30);
          E('admin-review').click();await sleep(60);E('admin-confirm').click();await sleep(120);
        """)
        self.assertEqual("Say why, in a few words.", seen["noReason"])
        self.assertIn("cannot be undone", seen["revokeIntro"])
        self.assertEqual(["machine.refuse", "admin.machines.revoke", "admin.machines.abandon"], [item["intent_type"] for item in seen["sent"]])
        self.assertEqual(["example-machine", "example-machine-2", "example-machine-4"], [item["target"] for item in seen["sent"]])
        self.assertEqual({"reason": "not ours"}, seen["sent"][0]["params"])

    def test_an_unreadable_or_missing_section_says_so_and_offers_no_button(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':Object.assign({},OVERVIEW,{machines:{readable:false,problem:'The machine records cannot be read.',codes:[],machines:[]}})});
          await sleep(150);
          out.text=said_('machines');out.hidden=E('machines-create').hidden;
        """)
        self.assertIn("The machine records cannot be read.", seen["text"])
        self.assertTrue(seen["hidden"])


class MachinesSectionStructureTests(unittest.TestCase):
    def test_the_page_has_the_section_and_sends_only_intents_the_controller_knows(self) -> None:
        import re
        from tests.test_request_pages import TEMPLATES
        html = page_text("admin.html")
        js = (TEMPLATES / "admin.js").read_text()
        self.assertIn('id="machines-heading"', html)
        self.assertIn('id="machines-create"', html)
        self.assertEqual({"admin.machines.create_code", "admin.machines.revoke_code", "admin.machines.revoke", "admin.machines.abandon", "admin.machines.release_retained_folder", "admin.machines.forget_projects", "admin.machines.set_process_group_optin", "admin.machines.revoke_process_group_optin",
                          "admin.machines.remove_folder_copy", "admin.machines.write_off_folder_copy", "admin.machines.clear_folders_flag"}, set(re.findall(r"intent:'(admin\.machines\.[a-z_]+)'", js)))
        self.assertEqual({"machine.approve", "machine.refuse"}, set(re.findall(r"intent:'(machine\.[a-z_]+)'", js)))
        from forgecommand.intents import IntentService
        self.assertTrue({"admin.machines.create_code", "admin.machines.revoke_code", "admin.machines.revoke", "admin.machines.abandon", "admin.machines.release_retained_folder", "admin.machines.forget_projects", "admin.machines.set_process_group_optin", "admin.machines.revoke_process_group_optin"} <= set(__import__("forgecommand.admin_machines", fromlist=["x"]).MACHINE_INTENTS))
        self.assertNotIn("innerHTML", js)


if __name__ == "__main__":
    unittest.main()
