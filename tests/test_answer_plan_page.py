"""RC-ANSWER-IN-THREAD, page side: the answer of a question and the plan inside a decision card.

The real ``dashboard.js`` runs under node against the fake page and fake controller the other Work page tests use. Nothing here reaches a network.

* An answer is drawn as text: markup in it never becomes an element, a code block and a list come out as a block and a list.
* The answerer's header names the connection and the model, and a cut answer says so.
* A plan card shows the plan above its options. Confirm is offered only for a plan that was read, is ready and has not expired.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_work_project_controls_page import CARDS, scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


ANSWERS = r"""
const BODY="Use a list:\n\n- one\n- two\n\nRun `make test` now.\n\n```\nprint('hello')\n  indented\n```\n\n<script>alert(1)</script>";
const answer=(over,refs)=>mkMessage(3,Object.assign({kind:'event',author:'answer:local-1',model_text:true,body:BODY,
  refs:Object.assign({request:'rq-aaaaaaaaaaaaaaaa',endpoint:'local-1',model:'example-model'},refs||{})},over||{}));
const node=()=>thread().children[2];
const open=async(over,refs)=>{as('collaborator');setMessages(3);world.messages[2]=answer(over,refs);start(process.argv[1],'/work/__PROJECT__');await sleep(200);};
"""


class AnswerMessageTests(unittest.TestCase):
    def test_markup_in_an_answer_is_text_and_no_script_element_is_made(self) -> None:
        """A script tag inside an answer shows as its own characters."""
        seen = scenario(self, ANSWERS + r"""
(async()=>{
 const out={};await open();
 out.scripts=all(thread(),x=>x.tag==='script').length;
 out.paragraphs=all(node(),x=>x.tag==='p').map(x=>x.textContent);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(0, seen["scripts"])
        self.assertIn("<script>alert(1)</script>", seen["paragraphs"])

    def test_a_code_block_and_a_list_are_drawn_and_inline_code_is_a_code_element(self) -> None:
        """The small Markdown subset gives a list, a code block that keeps its lines, and inline code."""
        seen = scenario(self, ANSWERS + r"""
(async()=>{
 const out={};await open();
 const body=node().children[1];
 out.items=all(body,x=>x.tag==='li').map(x=>x.textContent);out.list=all(body,x=>x.tag==='ul').length;
 out.pre=all(body,x=>x.tag==='pre').map(x=>[x.className,x.textContent]);
 out.inline=all(body,x=>x.tag==='code'&&x.parent.tag==='p').map(x=>x.textContent);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((["one", "two"], 1), (seen["items"], seen["list"]))
        self.assertEqual([["answer-code", "print('hello')\n  indented"]], seen["pre"])
        self.assertEqual(["make test"], seen["inline"])

    def test_the_header_names_the_answerer_the_connection_and_the_model(self) -> None:
        """The answerer line carries the connection and model the record names, and only those."""
        seen = scenario(self, ANSWERS + r"""
(async()=>{
 const out={};await open();out.header=node().children[0].children.map(x=>x.textContent);out.cls=node().className;
 await open({author:'answer'},{endpoint:undefined,model:undefined});out.plain=node().children[0].children.map(x=>x.textContent);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["The answerer", "Agent text", "Connection: local-1", "Model: example-model"], seen["header"][:4])
        self.assertEqual(["The answerer", "Agent text"], seen["plain"][:2])
        self.assertFalse([word for word in seen["plain"] if word.startswith(("Connection:", "Model:"))])
        self.assertIn("msg-answer", seen["cls"].split())      # an answer is drawn as a message, not as a centered event line
        self.assertNotIn("msg-event", seen["cls"].split())

    def test_a_cut_answer_says_so_and_a_whole_one_does_not(self) -> None:
        """The line about a cut answer shows only when the record says the answer was cut."""
        seen = scenario(self, ANSWERS + r"""
(async()=>{
 const out={};await open({}, {truncated:'yes'});out.cut=all(node(),x=>x.className.includes('answer-cut')).map(x=>x.textContent);
 await open();out.whole=all(node(),x=>x.className.includes('answer-cut')).length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["The model cut this answer short, so the end may be missing."], seen["cut"])
        self.assertEqual(0, seen["whole"])


PLANS = CARDS + r"""
const rows=(n,needs)=>Array.from({length:n},(_,i)=>({node_id:'n'+(i+1),title:'Task '+(i+1),depends_on:i&&needs?['n'+i]:[],writes:[],checks:[]}));
const labels=()=>all(card(),x=>x.className==='opt-label').map(x=>x.textContent);
const open=async(plan)=>{as('collaborator');seed(()=>{D.decisions=[dec(5)];});world.facts={state:'PENDING'};D.plan=plan||null;start(process.argv[1],'/work/__PROJECT__');await sleep(200);};
const refresh=async()=>{fire(ids.refresh,'click');await sleep(200);};
const items=()=>all(card(),x=>x.tag==='li');
"""


class PlanCardTests(unittest.TestCase):
    def test_a_ready_plan_shows_its_goal_tasks_and_what_confirming_does_with_confirm_offered(self) -> None:
        """The plan sits above the options, tasks name what they wait for by title, and Confirm is there."""
        seen = scenario(self, PLANS + r"""
(async()=>{
 const out={};await open();
 const c=card();out.text=c.textContent;out.tasks=all(c,x=>x.className==='plan-task').map(x=>x.textContent);
 out.lines=all(c,x=>x.className==='plan-line').map(x=>x.textContent);out.labels=labels();out.reads=D.planReads;
 out.order=[c.children.findIndex(x=>x.className==='plan-block'),c.children.findIndex(x=>x.tag==='fieldset')];
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["Write the page Can start right away. May change docs/page.md.", "Check the links Waits for Write the page. Changes no files."], seen["tasks"])
        self.assertIn("Goal: Tidy the guide", seen["lines"])
        self.assertIn("Risk: MEDIUM", seen["lines"])
        self.assertIn("Checks:", seen["text"])
        self.assertIn("What confirming does: Confirming records the plan; the controller starts its tasks when capacity allows.", seen["lines"])
        self.assertIn("Expires: 2999-01-01T00:00:00+00:00", seen["lines"])
        self.assertEqual(["Confirm the plan", "Discard the plan", "Other"], seen["labels"])
        self.assertEqual(["/api/v1/work-plans/wp-0123456789abcdef"], seen["reads"])
        self.assertTrue(0 <= seen["order"][0] < seen["order"][1], seen["order"])

    def test_an_expired_plan_says_so_and_offers_no_confirm_even_after_a_ready_one(self) -> None:
        """A plan marked EXPIRED, or one past its time, hides Confirm. The plan is read again with the decisions."""
        seen = scenario(self, PLANS + r"""
(async()=>{
 const out={};await open();out.first=labels();
 D.plan=[200,readyPlan('wp-0123456789abcdef',{status:'EXPIRED'})];await refresh();out.marked={labels:labels(),text:card().textContent};
 D.plan=[200,readyPlan('wp-0123456789abcdef',{expires_at:'2000-01-01T00:00:00+00:00'})];await refresh();out.late={labels:labels(),text:card().textContent};
 out.reads=D.planReads.length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["Confirm the plan", "Discard the plan", "Other"], seen["first"])
        for case in ("marked", "late"):
            self.assertEqual(["Discard the plan", "Other"], seen[case]["labels"], case)
        self.assertIn("This plan has expired, so it cannot be confirmed.", seen["marked"]["text"])
        self.assertIn("This plan expired at 2000-01-01T00:00:00+00:00, so it cannot be confirmed.", seen["late"]["text"])
        self.assertNotIn("Goal:", seen["late"]["text"])
        self.assertEqual(3, seen["reads"])

    def test_a_refused_or_unready_plan_read_shows_no_plan_and_no_confirm_but_discard_stays(self) -> None:
        """A 404, a failed read and a plan that is not READY all say the plan could not be read."""
        seen = scenario(self, PLANS + r"""
(async()=>{
 const out={};
 await open([404,{message:'That plan is not known.'}]);out.refused={labels:labels(),text:card().textContent,block:all(card(),x=>x.className==='plan-block').length};
 D.plan=[200,readyPlan('wp-0123456789abcdef',{status:'CONFIRMED'})];await refresh();out.unready=labels();
 D.plan=[200,{plan:{status:'READY',expires_at:'2999-01-01T00:00:00+00:00'}}];await refresh();out.noview=labels();
 D.plan=[500,{message:'no'}];await refresh();out.failed=labels();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["Discard the plan", "Other"], seen["refused"]["labels"])
        self.assertIn("The plan could not be read, so it cannot be confirmed here. You can still discard it.", seen["refused"]["text"])
        self.assertNotIn("Goal:", seen["refused"]["text"])
        for case in ("unready", "noview", "failed"):
            self.assertEqual(["Discard the plan", "Other"], seen[case], case)

    def test_a_long_task_list_shows_five_and_a_button_shows_the_rest_with_their_count(self) -> None:
        """Eight tasks give five rows and a button naming the other three. Five tasks need no button."""
        seen = scenario(self, PLANS + r"""
(async()=>{
 const out={};
 await open([200,readyPlan('wp-0123456789abcdef',{},{tasks:rows(8,true),task_count:8})]);
 const tasks=()=>all(card(),x=>x.className==='plan-task');const more=()=>all(card(),x=>x.className.includes('plan-more'));
 out.before={shown:tasks().filter(x=>!x.hidden).length,all:tasks().length,button:more().map(x=>x.textContent),aria:more().map(x=>x.getAttribute('aria-label')),
   third:tasks()[2].textContent,heading:all(card(),x=>x.className==='plan-label').map(x=>x.textContent)};
 fire(more()[0],'click');out.after={shown:tasks().filter(x=>!x.hidden).length,button:more().length,last:tasks()[7].textContent};
 D.plan=[200,readyPlan('wp-0123456789abcdef',{},{tasks:rows(5,false),task_count:5})];await refresh();out.five={shown:tasks().filter(x=>!x.hidden).length,button:more().length};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((5, 8, ["Show 3 more"], ["Show the other 3 tasks"]), (seen["before"]["shown"], seen["before"]["all"], seen["before"]["button"], seen["before"]["aria"]))
        self.assertEqual("Task 3 Waits for Task 2. Changes no files.", seen["before"]["third"])
        self.assertIn("Tasks (8):", seen["before"]["heading"])
        self.assertEqual((8, 0, "Task 8 Waits for Task 7. Changes no files."), (seen["after"]["shown"], seen["after"]["button"], seen["after"]["last"]))
        self.assertEqual((5, 0), (seen["five"]["shown"], seen["five"]["button"]))


if __name__ == "__main__":
    unittest.main()
