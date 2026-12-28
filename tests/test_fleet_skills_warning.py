"""R76, RC-S6: the Admin page tells a person which machines get skill text.

A managed machine that reports skills gets skill text; tool connections stay on the controller machine; shared folders keep their old words.  The Connected machines card says so on each
machine block (enrolled, SSH and Kubernetes), naming the skills that are on, and the Enable and Assign sheets of a skill say so when another machine can take work.  The page
decides nothing; it reads the machine and skill lists the controller already sends.  Without node the scenarios skip.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_admin_pages import run_node
from tests.test_cluster_pages import CLUSTERS_NODE


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


WARNING_NODE = CLUSTERS_NODE + r"""
const SSH_ONE=[{machine_id:'example-ssh',kind:'SSH',state:'APPROVED',host:'ssh.example.test',port:22,user:'forgecommand-worker',key:'ssh-key-one',host_key_type:'ssh-ed25519',host_key_fingerprint:'SHA256:'+'A'.repeat(43),
  configuration_version:2,last_check:{outcome:'PASSED',checked_at:'2026-10-14T10:00:00+00:00'},last_test:{outcome:'PASSED',checked_at:'2026-10-14T10:05:00+00:00'},ready:true,not_ready_because:[],
  session:{state:'CONNECTED',started_at:'2026-10-14T09:00:00+00:00',last_contact_at:'2026-10-14T10:06:00+00:00',words:null},steps_running:0,steps_waiting:0,limit:2}];
const SKILL=(id,name,status)=>({id:id,name:name,status:status,scope:'deployment',scope_words:'the whole deployment',version:'1.0',package:'030c9bc6b902',adapter_kinds:[],declared_tools:[],declared_executables:[],origin:'imported-file',
  check:{state:'not_checked',words:'not checked yet',verdicts:[]},assignments:[]});
const CAPS=skills=>({schema_version:'1.0',version:3,readable:true,problem:null,max_items:64,max_assignments:400,skills:skills,connections:[],assignments:[],
  workstation:{skill_words:'A skill folder is added at the workstation.',skill_command:'forgecommand skill add ./example-skill --id example-skill --name "Example skill" --plan',program_words:'',program_command:''}});
const MACH=(extra,list)=>Object.assign({},MACHINES,{machines:list,clusters:[],ssh_machines:[]},extra||{});
const PAGE=(machines,skills)=>Object.assign({},OVERVIEW,{machines:machines,capabilities:CAPS(skills)});
const ROUTES=overview=>({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':()=>overview,
  '/api/v1/admin/preview':()=>PREVIEW('Preview',['It would change one thing.'],{})});
const APPROVED=MACHINES.machines.filter(m=>m.machine_id==='example-machine-2');
const EXAMPLE_ON=[SKILL('example-skill','Example skill','enabled'),SKILL('second-skill','Second skill','enabled'),SKILL('idle-skill','Idle skill','registered')];
const blockOf=(root,text)=>all(root,n=>n.className==='item').find(n=>n.textContent.indexOf(text)>=0);
const capCard=title=>all(E('capabilities'),n=>n.className==='item'&&all(n,x=>x.tag==='h3').length>0&&all(n,x=>x.tag==='h3')[0].textContent===title)[0];
const pressed=(node,label)=>buttons(node).find(b=>b.textContent===label).click();
"""

REACH = ("A machine an administrator marked managed gets skill text once its worker reports skills (a cluster once its image has reported them). A machine not marked managed, "
         "an older worker that does not report skills (update the worker to a build that reports skills) and a machine flagged after two skill mismatches in a row get none, "
         "so a step with a skill waits for or runs on the controller machine. Tool connections stay on the controller machine, and a step that needs one waits for it. "
         "Shared folders reach a managed machine that reports folders as a read-only copy when the folder allows remote use. Otherwise a step that needs one waits for the controller machine, "
         "and stops before it starts if the controller machine cannot take it.")


class FleetSkillsWarningTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, WARNING_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_each_machine_block_says_skills_stay_on_the_controller_and_names_the_skills_that_are_on(self) -> None:
        seen = self.scenario("""
          const machines=MACH({clusters:CLUSTERS,ssh_machines:SSH_ONE},APPROVED);
          boot(ROUTES(PAGE(machines,EXAMPLE_ON)));await sleep(150);
          const box=E('machines');
          out.enrolled=blockOf(box,'example-machine-2 · approved').textContent;
          out.ssh=blockOf(box,'example-ssh').textContent;
          out.cluster=blockOf(box,'example-cluster').textContent;
        """)
        for key in ("enrolled", "ssh", "cluster"):
            self.assertIn(REACH, seen[key], key)
            self.assertIn("Skills on now: Example skill, Second skill.", seen[key], key)
            self.assertNotIn("Idle skill", seen[key], key)

    def test_the_line_says_no_skill_is_on_when_none_is_enabled_and_a_refused_machine_gets_no_line(self) -> None:
        seen = self.scenario("""
          const revoked=MACHINES.machines.filter(m=>m.machine_id==='example-machine-4');
          boot(ROUTES(PAGE(MACH({},APPROVED.concat(revoked)),[SKILL('idle-skill','Idle skill','registered')])));await sleep(150);
          out.approved=blockOf(E('machines'),'example-machine-2 · approved').textContent;
          out.revoked=blockOf(E('machines'),'example-machine-4 · revoked').textContent;
        """)
        self.assertIn(REACH, seen["approved"])
        self.assertIn("No skill is on now.", seen["approved"])
        self.assertNotIn(REACH, seen["revoked"])

    def test_nothing_is_said_when_the_skills_card_could_not_be_read(self) -> None:
        seen = self.scenario("""
          const overview=Object.assign({},OVERVIEW,{machines:MACH({},APPROVED),capabilities:null});
          boot(ROUTES(overview));await sleep(150);
          out.approved=blockOf(E('machines'),'example-machine-2 · approved').textContent;
        """)
        self.assertIn(REACH, seen["approved"])
        self.assertNotIn("on now", seen["approved"])

    def test_the_enable_and_assign_sheets_name_the_machines_that_can_take_work(self) -> None:
        seen = self.scenario("""
          const machines=MACH({clusters:CLUSTERS,ssh_machines:SSH_ONE},APPROVED);
          boot(ROUTES(PAGE(machines,EXAMPLE_ON.concat([SKILL('new-skill','New skill','registered')]))));await sleep(150);
          pressed(capCard('New skill'),'Enable');await sleep(70);out.enable=said_('admin-sheet-intro');
          pressed(capCard('Example skill'),'Disable');await sleep(70);out.disable=said_('admin-sheet-intro');
          pressed(capCard('Example skill'),'Assign');await sleep(70);out.assign=said_('admin-sheet-intro');
        """)
        line = ("A step with this skill can go to example-machine-2, example-ssh or example-cluster only if that machine is marked managed and its worker reports skills; "
                "otherwise the step waits for or runs on the controller machine.")
        self.assertIn(line, seen["enable"])
        self.assertIn(line, seen["assign"])
        self.assertNotIn("can go to", seen["disable"])

    def test_the_sheets_say_nothing_when_no_other_machine_can_take_work(self) -> None:
        seen = self.scenario("""
          const waiting=MACHINES.machines.filter(m=>m.machine_id==='example-machine');
          const machines=MACH({},waiting);
          boot(ROUTES(PAGE(machines,[SKILL('new-skill','New skill','registered')])));await sleep(150);
          pressed(capCard('New skill'),'Enable');await sleep(70);out.enable=said_('admin-sheet-intro');
          pressed(capCard('New skill'),'Assign');await sleep(70);out.assign=said_('admin-sheet-intro');
        """)
        for key in ("enable", "assign"):
            self.assertNotIn("can go to", seen[key], key)
            self.assertNotIn("runs on the controller machine", seen[key], key)


if __name__ == "__main__":
    unittest.main()
