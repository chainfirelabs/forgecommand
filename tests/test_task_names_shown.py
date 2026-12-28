"""Pages show a work item by its name, never by its raw task id: the real page scripts under node against the fake page.

The id stays where it does work (element ids, request targets, links), so the checks read only what a person sees or hears: text, tooltips and aria labels."""
from __future__ import annotations

import json
import re
import unittest

from tests import fast_fixtures
from tests.test_group_pages import REVIEW, choices_for, run_node
from tests.test_request_pages import FAKE_DOM, TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SEEN = r"""
const seen=n=>{const out=[];const visit=x=>{if(x.className==='tech-rule')return;if(x._text)out.push(x._text);['aria-label','title'].forEach(k=>{if(x.attrs&&x.attrs[k])out.push(x.attrs[k]);});if(x.title)out.push(x.title);(x.kids||[]).forEach(visit);};visit(n);return out.join('\n');};
"""

PAGE = REVIEW.split("(async()=>{")[0] + SEEN + r"""
data.tasks=[
  task('task-aaaa0001','acme/second','Update the second service',{can_cancel:true,declare_ended_runner:'run-1',summary:Object.assign(summary('acme/second'),{diff_available:true}),
    choices:[{key:'a',label:'Approve',effect:'x',intent:'task.approve',target:'task-aaaa0001',params:{},precondition_digest:'p'.repeat(64)}],
    publication:{state:'PENDING',posix:['git status'],commands:[],intent_id:'pi-1',commit:'c'.repeat(40),remote:'origin',remote_branch:'main'}}),
  task('task-aaaa0002','example/forgecommand','Update the first service',{summary:null,can_cancel:false,stopped:{cause_label:'Stopped',what:'It stopped.',why:'A check failed.',tried:[],help:[],details:null,retry:{words:'Try again.'},
    actions:[{intent:'task.retry_with_directions',label:'Retry with directions'},{intent:'task.retry',effect:'Queues a new attempt.'}],failed_runtime:{runner_id:'run-2'}}}),
  task('task-aaaa0003','example/forgecommand','',{summary:null,can_cancel:true,prepare_publication:{default_branch:'main'}}),
];
data.members=[{repository_id:'acme/second',task_ids:['task-aaaa0001']},{repository_id:'example/forgecommand',task_ids:['task-aaaa0002','task-aaaa0003']}];
data.set.members=data.set.members.map(m=>({repository_id:m.repository_id,steps:[]}));data.set.blocked=[{task_id:'task-aaaa0002',title:'Update the first service',repository_id:'example/forgecommand',state:'BLOCKED'}];
data.result.claims=[{task_id:'task-aaaa0001',label:'The worker\'s own summary (claim)',text:'I did it'}];
routes['/api/v1/session']={principal_id:'phone',scopes:['read'],actions:['task.approve','task.cancel','task.retry','task.retry_with_directions','runtime.declare_ended','runtime.acknowledge_failure','publication.attest','publication.verify','publication.approve_local']};
(async()=>{
  run(process.argv[1],'/review/'+RID,routes);
  await sleep(120);
  const out={page:seen(ids.tasks)+'\n'+seen(ids.summary),sheets:[]};
  for(const b of buttons(ids.tasks).filter(b=>/Cancel the task|Declare the run|Retry|Acknowledge|^Approve$|I have run them|Prepare for publishing/.test(b.textContent))){
    b.click();await sleep(60);
    out.sheets.push(b.textContent+': '+['sheet-title','sheet-intro','sheet-body','ps-intro'].map(id=>ids[id]?seen(ids[id]):'').join('\n'));
    if(ids['sheet-cancel'])ids['sheet-cancel'].click();
    if(ids['ps-cancel'])ids['ps-cancel'].click();
    if(ids['ps-intro'])ids['ps-intro'].textContent='';
  }
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

LIST = FAKE_DOM + SEEN + r"""
const view={request_id:'rq-0123456789abcdef',text:'Rename the field',risk:'LOW',repository_id:'acme/second',tasks:[{task_id:'task-aaaa0001',title:'Update the second service'},{task_id:'task-aaaa0002',title:''}],review:{available:false}};
(async()=>{
  run(process.argv[1],'/review',{'/api/v1/session':{principal_id:'phone',scopes:['read'],actions:[]},'/api/v1/requests':{requests:[view]},'/api/v1/requests/rq-0123456789abcdef/review':{__status:404,body:{}}});
  await sleep(150);
  const walkAll=n=>{const out=[];walk(n,x=>{if(x._text)out.push(x._text);});return out.join('\n');};
  console.log(JSON.stringify({page:walkAll(ids['review-cards'])}));process.exit(0);
})();
"""

ID = re.compile(r"task-aaaa\d+")


class ReviewPageNameTests(unittest.TestCase):
    def test_the_review_page_and_its_sheets_name_the_work_and_never_its_id(self) -> None:
        out = run_node(self, PAGE.replace("__CHOICES__", json.dumps(choices_for([]))).replace("__ACTIONS__", "[]"), "review.js")
        self.assertEqual([], ID.findall(out["page"]), out["page"])
        for sheet in out["sheets"]:
            self.assertEqual([], ID.findall(sheet), sheet)
        self.assertIn("A step needs you: Update the first service in example/forgecommand is blocked.", out["page"])
        self.assertIn("The worker's own summary (claim): Update the second service", out["page"])
        self.assertIn("Show the diff of Update the second service", out["page"])
        self.assertIn("Show details of the stopped task", out["page"])
        self.assertIn("This step", out["page"])
        joined = "\n".join(out["sheets"])
        for words in ("Approve: Update the second service", "Cancel the task: Update the second service", "Declare the run ended: Update the second service",
                      "Acknowledge the failed worker for Update the first service",
                      "Task: this step. You will see exactly what would be approved", "Cancel the task: this step"):
            self.assertIn(words, joined)

    def test_the_review_list_names_its_steps(self) -> None:
        out = run_node(self, LIST, "review.js")
        self.assertEqual([], ID.findall(out["page"]), out["page"])
        self.assertIn("Update the second service, Step 2", out["page"])


STATUS = FAKE_DOM + SEEN + r"""
const src=fs.readFileSync(process.argv[1],'utf8');
const take=name=>{if(name==='UNNAMED'&&!src.includes('const UNNAMED='))return '';const found=new RegExp('\\n(?:const|function) '+name+'\\b[^\\n]*(?:\\n[ \\t][^\\n]*)*(?:\\n\\})?').exec('\n'+src);if(!found)throw new Error('no '+name);return found[0];};
const code=['SAFE_LINK','UNNAMED','anon','workLink','threadLink','workItemNode','stuckTask','jbWaitLink'].map(take).join('\n');
const api=new Function('document','el','text','activityWords',code+'\nreturn {workItemNode,stuckTask,jbWaitLink};')(doc,(t,c,v)=>{const n=doc.createElement(t);if(c)n.className=c;if(v!==undefined)n.textContent=v;return n;},v=>v===null||v===undefined||v===''?'unknown':String(v),w=>w.quiet?'it may be stuck':'working');
const T='/work/pj-0123456789abcdef/m-0123456789abcdef';
const told=x=>typeof x==='string'?x:seen(x);
console.log(JSON.stringify({
  named:told(api.workItemNode({thread_link:T},'task-aaaa0001','Update the docs')),
  unnamed:told(api.workItemNode({link:'/work#needs-heading'},'task-aaaa0001',undefined)),
  running:told(api.stuckTask({task_id:'task-aaaa0001',display_name:'Update the docs',attempt_number:2})),
  stuck:told(api.stuckTask({task_id:'task-aaaa0001',display_name:'Update the docs',attempt_number:2,quiet:true,thread_link:T})),
  bare:told(api.stuckTask({task_id:'task-aaaa0001',attempt_number:1})),
  waiting:told(api.jbWaitLink({task_id:'task-aaaa0001',link:'/work'}))}));
"""


class StatusPageNameTests(unittest.TestCase):
    def test_work_items_are_named_without_their_id(self) -> None:
        out = run_node(self, STATUS, "status.js")
        for key, words in out.items():
            self.assertEqual([], ID.findall(words), (key, words))
        self.assertEqual("Update the docs\nopen the newest message about Update the docs in its thread", out["named"])
        self.assertIn("Unnamed request", out["unnamed"])
        self.assertEqual("Update the docs (attempt 2)", out["running"])
        self.assertIn("open Update the docs to cancel it", out["stuck"])
        self.assertIn("Unnamed request (attempt 1)", out["bare"])
        self.assertIn("a step", out["waiting"])
        script = (TEMPLATES / "status.js").read_text()
        self.assertIn("attempt.display_name", script)


class OtherPageNameTests(unittest.TestCase):
    def test_no_page_script_puts_a_task_id_into_visible_words_at_the_known_places(self) -> None:
        for name, old in (("dashboard.js", "title:'Retry task '"), ("dashboard.js", "'Cancel task '"), ("dashboard.js", "stepNote+text(task.task_id)"),
                          ("dashboard.js", "claim.label+' — '+claim.task_id"), ("dashboard.js", "task.title||task.task_id"), ("agent-map.js", "+' ('+task.task_id+')'"),
                          ("agent-map.js", "'Cancel requested for task '+action.task.task_id"), ("environments.js", "el('a','',node.task_id)"), ("admin.js", "' (task '+job.task_id")):
            self.assertNotIn(old, (TEMPLATES / name).read_text(), (name, old))


if __name__ == "__main__":
    unittest.main()
