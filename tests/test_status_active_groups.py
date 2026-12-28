"""The Status page's Active work card groups its tasks under the request they came from.

The real ``status.js`` runs under node against the fake page of ``tests/test_docs_eye_status_views.py``.  A group is named by ``request_link``; the last group holds every
task with no request link (no request, a request the reader cannot open, a row shown only as a shape).  The card says how many tasks and requests it lists.
"""
from __future__ import annotations

import unittest

from tests.test_docs_eye_status_views import STATUS_VIEWS, run_node
from tests.test_request_pages import TEMPLATES

LINK_A = "/work/pj-0123456789abcdef/m-0123456789abcdef"
LINK_B = "/work/pj-0123456789abcdef/m-fedcba9876543210"

GROUPED_PAGE = STATUS_VIEWS.split("(async()=>{")[0] + r"""
(async()=>{
  const row=(id,state,link,title)=>Object.assign({task_id:id,display_name:'Item '+id,repository_id:'example/one',state:state,current_attempt:0,attempt_limit:3},link?{request_link:link,request_title:title}:{});
  const LIST=[row('T-1','QUEUED',null),row('T-2','RUNNING','LINKA','First request'),row('T-3','QUEUED','LINKB','Second request'),row('T-4','RUNNING','LINKA','First request'),
    row('T-5','RUNNING','javascript:alert(1)','Unsafe request'),{anonymous:true,state:'QUEUED',updated_at:'t'}];
  ACTIVE.splice(0,ACTIVE.length,...LIST.map(r=>Object.assign({},r,{request_link:r.request_link==='LINKA'?'__A__':r.request_link==='LINKB'?'__B__':r.request_link})));
  const win=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':eventsFor,'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},
    '/api/v1/dashboard':{data:{local_integration:[],publications:[],work_counts:{READY:3},active_tasks:ACTIVE},meta:{collected_at:'t',audit_high_watermark:1}}});
  await sleep(150);
  win.ForgeCards.get('active').set(true);await sleep(80);
  const sections=all(ids.active,n=>n.tag==='section');
  const side=all(ids.active,n=>n.tag==='table').length;
  console.log(JSON.stringify({summary:win.ForgeCards.get('active').summaryNode.textContent,
    count:all(ids.active,n=>n.className==='active-count').map(n=>n.textContent),
    headings:sections.map(s=>all(s,n=>n.tag==='h3').map(h=>h.textContent)[0]),
    links:sections.map(s=>all(s,n=>n.tag==='h3').map(h=>all(h,n=>n.tag==='a').map(a=>a.getAttribute('href')))[0]),
    counts:sections.map(s=>all(s,n=>n.className&&n.className.indexOf('group-count')>=0).map(n=>n.textContent)[0]),
    tables:sections.map(s=>all(s,n=>n.tag==='table').length),
    names:sections.map(s=>all(s,n=>n.tag==='td'&&n.dataset.label==='Task').map(c=>c.textContent)),
    heads:sections.map(s=>all(s,n=>n.tag==='th').map(c=>c.textContent)),
    repos:sections.map(s=>all(s,n=>n.tag==='td'&&n.dataset.label==='Repository').map(c=>c.textContent)),
    wbrs:sections.map(s=>all(s,n=>n.tag==='td'&&n.dataset.label==='Repository').map(c=>all(c,w=>w.tag==='wbr').length)),
    tableCount:side}));process.exit(0);
})();
""".replace("__A__", LINK_A).replace("__B__", LINK_B)

SINGLE_PAGE = GROUPED_PAGE.replace("row('T-1','QUEUED',null),", "").replace("row('T-3','QUEUED','LINKB','Second request'),", "").replace("row('T-4','RUNNING','LINKA','First request'),", "").replace(
    "row('T-5','RUNNING','javascript:alert(1)','Unsafe request'),{anonymous:true,state:'QUEUED',updated_at:'t'}", "")
NONE_PAGE = GROUPED_PAGE.replace("row('T-2','RUNNING','LINKA','First request'),", "").replace("row('T-3','QUEUED','LINKB','Second request'),", "").replace("row('T-4','RUNNING','LINKA','First request'),", "")


class ActiveGroupTests(unittest.TestCase):
    def test_the_card_is_called_active_work_and_says_how_many_tasks_and_requests(self) -> None:
        html = (TEMPLATES / "status.html").read_text()
        self.assertIn('class="card-title">Active work</span>', html)
        self.assertIn('aria-label="Active work: needs you"', html)
        self.assertNotIn("Active requests", html)
        seen = run_node(self, GROUPED_PAGE)
        self.assertEqual(["6 tasks in 2 requests"], seen["count"])
        self.assertIn("6 tasks in 2 requests", seen["summary"])
        self.assertNotIn("active requests", seen["summary"])

    def test_the_count_line_uses_the_singular_and_the_no_request_form(self) -> None:
        self.assertEqual(["1 task in 1 request"], run_node(self, SINGLE_PAGE)["count"])
        self.assertEqual(["3 tasks, none from a request you can open"], run_node(self, NONE_PAGE)["count"])

    def test_each_request_has_one_heading_that_links_to_its_conversation_with_its_task_counts(self) -> None:
        seen = run_node(self, GROUPED_PAGE)
        self.assertEqual("First request", seen["headings"][0])
        self.assertEqual([LINK_A], seen["links"][0])
        self.assertEqual("2 tasks, 2 being worked on", seen["counts"][0])
        self.assertEqual("1 task, 0 being worked on", seen["counts"][1])

    def test_tasks_without_a_usable_link_form_the_last_group_with_a_heading_and_no_link(self) -> None:
        seen = run_node(self, GROUPED_PAGE)
        self.assertEqual(3, len(seen["headings"]))
        self.assertEqual("Not from a request you can open (added from the command line, or from a request not shared with you)", seen["headings"][2])
        self.assertEqual([], seen["links"][2])
        self.assertEqual(["Item T-1", "Item T-5", ANON_NAME], [n for n in seen["names"][2]])      # no request, an unsafe link and a shape

    def test_groups_follow_their_first_task_and_tasks_keep_their_order_and_the_request_column_is_gone(self) -> None:
        seen = run_node(self, GROUPED_PAGE)
        self.assertEqual(["First request", "Second request"], seen["headings"][:2])      # T-2 comes before T-3 in the list; the unlinked group is last although T-1 came first
        self.assertEqual([["Item T-2", "Item T-4"], ["Item T-3"]], seen["names"][:2])
        self.assertEqual(["Task", "Repository", "Controller state", "Retry position"], seen["heads"][0])

    def test_each_group_is_its_own_table_so_the_phone_layout_keeps_a_request_in_one_block(self) -> None:
        seen = run_node(self, GROUPED_PAGE)
        self.assertEqual([1, 1, 1], seen["tables"])
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn(".request-group{", css)
        self.assertNotIn("margin-inline-start:-", css.split(".request-group{")[1].split("}")[0])      # indent with padding, never a negative margin
        self.assertIn("padding-inline-start", css.split(".request-group .table-wrap{")[1].split("}")[0])

    def test_the_script_names_the_groups_by_the_request_link_and_counts_the_running_state(self) -> None:
        script = (TEMPLATES / "status.js").read_text()
        self.assertIn("row.request_link", script)
        self.assertIn("WORKING_STATES=['RUNNING']", script)
        self.assertIn("cell.colSpan=labels.length", script)
        self.assertNotIn("['Task','Request','Repository'", script)

    def test_on_a_phone_each_value_sits_under_its_label_at_one_left_edge_in_this_card_only(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        phone = [m.split("\n")[0] for m in css.split("@media (max-width:39.99rem){") if ".table-wrap td::before" in m.split("\n")[0]][0]
        rule = phone.split("#active .table-wrap td{")[1].split("}")[0]
        self.assertIn("flex-direction:column", rule)
        self.assertIn("align-items:flex-start", rule)
        self.assertIn("text-align:start", rule)
        shared = phone.split(".table-wrap td{")[1].split("}")[0]
        self.assertNotIn("flex-direction", shared)      # the other cards keep their side-by-side rows

    def test_a_repository_path_wraps_after_a_slash_and_never_inside_a_word(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        rule = css.split("#active .table-wrap td.repo-cell{")[1].split("}")[0]
        self.assertIn("overflow-wrap:normal", rule)
        self.assertIn("word-break:normal", rule)
        script = (TEMPLATES / "status.js").read_text()
        self.assertIn("createElement('wbr')", script)
        repo_code = script.split("function repoNode(")[1].split("\nfunction ")[0].split("\n/*")[0]
        self.assertNotIn("innerHTML", repo_code)
        self.assertNotIn("innerHTML", script.split("function taskTable(")[1].split("\n/* Words these")[0])
        seen = run_node(self, GROUPED_PAGE)
        self.assertEqual([["example/one", "example/one"], ["example/one"], ["example/one", "example/one", "not shown"]], seen["repos"])      # the text stays the same
        self.assertEqual([[1, 1], [1], [1, 1, 0]], seen["wbrs"])


ANON_NAME ="a task in a project not shared with you"

if __name__ == "__main__":
    unittest.main()
