"""Stage 18c: the Admin page's SSH machines and model services views, run under node against the tiny fake DOM and a fake controller.

The controller decides everything (see test_ssh_machines.py and test_service_restart.py).  Here the page is checked to show an SSH machine's pinned host key fingerprint, its session and its last
contact, a service's declaration, the machine's own list, the unit state and the held endpoint; to offer Restart and (to an administrator) Restart now only where a restart can be asked for; and to
send the intent a preview was shown for.  Also the backend's overview the page reads."""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from tests import fast_fixtures
from tests.test_admin_pages import run_node
from tests.test_admin_tabs import TABS_NODE
from tests.test_machine_pages import MACHINES_NODE


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SSH_NODE = MACHINES_NODE + r"""
const SSH=[
  {machine_id:'example-ssh',kind:'SSH',state:'APPROVED',host:'ssh.example.test',port:22,user:'forgecommand-worker',key:'ssh-key-one',host_key_type:'ssh-ed25519',host_key_fingerprint:'SHA256:'+'A'.repeat(43),
   configuration_version:2,last_check:{outcome:'PASSED',checked_at:'2026-10-14T10:00:00+00:00'},last_test:{outcome:'PASSED',checked_at:'2026-10-14T10:05:00+00:00'},ready:true,not_ready_because:[],
   session:{state:'CONNECTED',started_at:'2026-10-14T09:00:00+00:00',last_contact_at:'2026-10-14T10:06:00+00:00',words:null},steps_running:1,steps_waiting:0,limit:2},
  {machine_id:'example-ssh-2',kind:'SSH',state:'QUARANTINED',host:'ssh2.example.test',port:2222,user:'forgecommand-worker',key:'ssh-key-two',host_key_type:'ssh-ed25519',host_key_fingerprint:'SHA256:'+'B'.repeat(43),
   configuration_version:1,last_check:{outcome:'FAILED',checked_at:'2026-10-14T11:00:00+00:00'},last_test:null,ready:false,
   not_ready_because:['the machine showed a different host key than the one pinned, so no session is open (forgecommand ssh-machine change --machine-id example-ssh-2 --host-key \'...\')'],
   session:{state:'FAILED',started_at:'2026-10-14T11:00:00+00:00',last_contact_at:null,words:'host_key_changed: ssh2.example.test port 2222 showed a different host key'},steps_running:0,steps_waiting:0,limit:null}];
const SERVICES={enabled:true,switch_words:null,services:[
  {machine_id:'example-ssh',service:'model-a',endpoint:'local-model',declared_by:'local:uid:1000',declared_at:'2026-10-14T09:00:00+00:00',machine_lists_it:true,unit:'model-a.service',scope:'system',
   unit_state:{active:'active',main_pid:4242,since:'2026-10-14T08:00:00'},held:false,restart:null,can_restart:true,history:[]},
  {machine_id:'example-ssh-2',service:'model-b',endpoint:'other-model',declared_by:'local:uid:1000',declared_at:'2026-10-14T09:00:00+00:00',machine_lists_it:false,unit:null,scope:null,
   unit_state:null,held:true,restart:{restart_id:'r-0123456789abcdef',state:'KEPT_HELD',requested_by:'operator',requested_at:'2026-10-14T10:00:00+00:00',words:'the endpoint stays held',finished_at:'2026-10-14T10:05:00+00:00'},
   can_restart:false,history:[]}]};
const WITH_SSH=Object.assign({},OVERVIEW,{machines:Object.assign({},MACHINES,{ssh_machines:SSH,services:SERVICES})});
"""


class SshSectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, SSH_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_section_shows_each_ssh_machines_pinned_key_session_last_contact_and_checks(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_SSH});
          await sleep(150);
          out.all=said_('machines');
          out.box=labelsIn(cardOf('machines','SSH machines'));
        """)
        for words in ("SSH machines", "example-ssh · approved · forgecommand-worker@ssh.example.test:22", "Pinned host keyssh-ed25519 SHA256:" + "A" * 43, "Sign-in keyssh-key-one",      # (FC-31.6f3: behind Technical details)
                      "Session: connected since ", "last contact ", "Configuration version 2 · last check: passed ", "test job: passed ", "Steps: 1 running of at most 2 · 0 waiting to start", "Ready for work.",
                      "example-ssh-2 · quarantined · forgecommand-worker@ssh2.example.test:2222", "Session: failed since ", "host_key_changed: ssh2.example.test port 2222 showed a different host key",
                      "last check: did not pass ", "test job: none yet for this version", "Not ready: the machine showed a different host key than the one pinned"):
            self.assertIn(words, seen["all"])
        self.assertEqual([], seen["box"], "the details are read-only here; adding and changing is at the workstation")

    def test_an_ssh_machine_is_a_machine_card_too_with_its_approval_actions(self) -> None:
        seen = self.scenario("""
          const machines=WITH_SSH.machines.machines.concat([{machine_id:'example-ssh-2',kind:'SSH',state:'QUARANTINED',status:'waiting for approval',qualification:'NONE',health:'connected',health_words:'Connected.',
            last_contact:'3 seconds ago',running_jobs:0,certificate_expires_at:null,facts:{},self_test:{},endpoints:[],approval:null,qualification_evidence:null,running:[],events:[],repositories:[]}]);
          const view=Object.assign({},WITH_SSH,{machines:Object.assign({},WITH_SSH.machines,{machines:machines})});
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':view});
          await sleep(150);
          out.buttons=labelsIn(cardOf('machines','example-ssh-2 · waiting for approval'));
          out.text=cardOf('machines','example-ssh-2 · waiting for approval').textContent;
        """)
        self.assertEqual(["Approve", "Refuse", "Revoke"], seen["buttons"])
        self.assertIn("certificate none", seen["text"])

    def test_a_machine_whose_configuration_cannot_be_read_is_one_plain_line_and_hides_nothing_else(self) -> None:
        seen = self.scenario("""
          const broken=Object.assign({},WITH_SSH,{machines:Object.assign({},WITH_SSH.machines,{ssh_machines:SSH.concat([{machine_id:'example-ssh-3',unreadable:true,problem:'The configuration is not readable.'}])})});
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':broken});
          await sleep(150);
          out.all=said_('machines');
        """)
        self.assertIn("Configuration unreadable: The configuration is not readable.", seen["all"])
        self.assertIn("example-ssh · approved", seen["all"])

    def test_nothing_ssh_or_restartable_is_shown_on_a_fresh_controller(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_MACHINES});
          await sleep(150);
          out.all=said_('machines');
        """)
        self.assertNotIn("SSH machines", seen["all"])
        self.assertNotIn("Model services", seen["all"])


class ClosedMachineAttentionTests(unittest.TestCase):
    """A refused or revoked SSH machine has nothing left to approve or repair, so it must not stay under "needs you"; one that still holds running steps must."""

    def test_only_a_machine_a_person_can_act_on_is_counted_as_needing_you(self) -> None:
        seen = run_node(self, TABS_NODE + """
          const machine=(state,running)=>({machine_id:'example-ssh',kind:'SSH',state:state,host:'ssh.example.test',port:22,user:'forgecommand-worker',key:'ssh-key-one',host_key_type:'ssh-ed25519',
            host_key_fingerprint:'SHA256:AAAA',configuration_version:1,last_check:null,last_test:null,ready:false,not_ready_because:['the machine is '+state.toLowerCase()+'.'],session:null,steps_running:running,steps_waiting:0,limit:null});
          const view=(list)=>Object.assign({},OVERVIEW,{machines:{readable:true,words:'',codes:[],machines:[],clusters:[],ssh_machines:list,services:{enabled:false,services:[]},worker_listener:{}}});
          (async()=>{const out={};
          for(const [name,state,running] of [['none',null,0],['waiting','QUARANTINED',0],['refused','REFUSED',0],['revoked','REVOKED',0],['held','REVOKED',1]]){
            bootTabs(ROUTES(view(state?[machine(state,running)]:[])),'#models');await sleep(120);
            out[name]={badge:tabState().badges[2],text:E('machines').textContent};
          }
          console.log(JSON.stringify(out));process.exit(0);})();""", "admin.js")
        count = lambda name: int(seen[name]["badge"] or 0)  # noqa: E731
        self.assertEqual(count("none") + 1, count("waiting"))
        self.assertEqual(count("none"), count("refused"))
        self.assertEqual(count("none"), count("revoked"))
        self.assertEqual(count("none") + 1, count("held"))
        self.assertNotIn("Declare its work lost", seen["revoked"]["text"])
        self.assertIn("Steps still count as running. Once you know the machine has stopped them, or is gone, use Declare its work lost", seen["held"]["text"])


class CardStructureTests(unittest.TestCase):
    """The two views are collapsible cards of the shared helper (F-101), with what needs a person's attention shown under the header - not blocks drawn by hand."""

    def body(self, name: str) -> str:
        source = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "admin.js").read_text()
        start = source.index(f"function {name}(")
        end = re.search(r"^function ", source[start + 10:], re.M)
        return source[start:start + 10 + (end.start() if end else len(source))]

    def test_the_ssh_and_service_views_are_drawn_through_the_shared_card_helpers(self) -> None:
        for name in ("renderSshMachines", "renderServices"):
            body = self.body(name)
            for needed in ("infoCard(", "card(", "mount(box,item)", "mount(target,box)", "needsYou(item)", "needsYouIn("):
                self.assertIn(needed, body, f"{name} uses {needed}")
            self.assertNotIn("el('div','item", body)
            self.assertNotIn("target.append", body)
            self.assertNotIn("innerHTML", body)


class ServicesSectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, SSH_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_section_shows_the_declaration_the_machines_list_the_unit_state_and_the_held_endpoint(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_SSH});
          await sleep(150);
          out.all=said_('machines');
          out.first=labelsIn(cardOf('machines','Model services').children.find(n=>n.textContent.indexOf('example-ssh · model-a')===0));
          out.second=labelsIn(cardOf('machines','Model services').children.find(n=>n.textContent.indexOf('example-ssh-2 · model-b')===0));
        """)
        for words in ("Model services", "example-ssh · model-a · serves local-model", "The machine's own list allows it (model-a.service, system unit) · unit active since 2026-10-14T08:00:00",
                      "example-ssh-2 · model-b · serves other-model", "The machine's own list does not name it yet", "The model endpoint is held: it gets no new work.",
                      "Restart kept held · asked by operator", "the endpoint stays held"):
            self.assertIn(words, seen["all"])
        self.assertEqual(["Restart", "Restart now"], seen["first"])
        self.assertEqual([], seen["second"], "no restart can be asked for while the machine's own list does not allow it or the endpoint is held after a failed one")

    def test_the_switch_being_off_is_said_in_words_with_the_workstation_command(self) -> None:
        seen = self.scenario("""
          const off=Object.assign({},SERVICES,{enabled:false,switch_words:'Restarting model services is off on this controller. It is turned on only at the workstation: forgecommand settings set remote.service_restarts on'});
          const view=Object.assign({},WITH_SSH,{machines:Object.assign({},WITH_SSH.machines,{services:off})});
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':view});
          await sleep(150);
          out.all=said_('machines');
        """)
        self.assertIn("forgecommand settings set remote.service_restarts on", seen["all"])

    def test_restart_is_previewed_and_sends_the_intent_the_preview_was_for(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_SSH,
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Restart model-a on example-ssh',['From now on no new work goes to the model endpoint local-model on example-ssh.']);},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{restart_id:'r-1',state:'WAITING'}});}});
          await sleep(150);
          const item=cardOf('machines','Model services').children.find(n=>n.textContent.indexOf('example-ssh · model-a')===0);
          buttons(item).find(b=>b.textContent==='Restart').click();await sleep(30);
          out.title=said_('admin-sheet-title');
          field('admin-field-reason').value='the model server hung';
          E('admin-review').click();await sleep(60);
          out.body=said_('admin-sheet-body');
          E('admin-confirm').click();await sleep(120);
        """)
        self.assertEqual("Restart model-a on example-ssh", seen["title"])
        self.assertIn("type=machine.service.restart", seen["previewUrl"])
        self.assertIn("From now on no new work goes to the model endpoint local-model", seen["body"])
        self.assertEqual(("machine.service.restart", "example-ssh", "model-a", False, "the model server hung"),
                         (seen["sent"]["intent_type"], seen["sent"]["target"], seen["sent"]["params"]["service"], seen["sent"]["params"]["now"], seen["sent"]["params"]["reason"]))

    def test_restart_now_is_the_administrators_own_choice_and_is_sent_as_such(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_SSH,
            '/api/v1/admin/preview':(url)=>PREVIEW('Restart now',['x']),
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{}});}});
          await sleep(150);
          const item=cardOf('machines','Model services').children.find(n=>n.textContent.indexOf('example-ssh · model-a')===0);
          buttons(item).find(b=>b.textContent==='Restart now').click();await sleep(30);
          out.title=said_('admin-sheet-title');out.intro=said_('admin-sheet-intro');
          E('admin-review').click();await sleep(60);
          E('admin-confirm').click();await sleep(120);
        """)
        self.assertEqual("Restart now: model-a on example-ssh", seen["title"])
        self.assertIn("interrupted and started again", seen["intro"])
        self.assertTrue(seen["sent"]["params"]["now"])


if __name__ == "__main__":
    unittest.main()
