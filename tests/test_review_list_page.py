"""FC-31.8b: the Review list page (/review): the real ``review.js`` under node against the fake page, plus the markup it draws into.  Read only: no action buttons."""
from __future__ import annotations

import json
import unittest

from tests.test_admin_pages import run_node
from tests.test_request_pages import FAKE_DOM, TEMPLATES

SCENARIO = FAKE_DOM + r"""
const RID='rq-0123456789abcdef';
const view=over=>Object.assign({request_id:RID,text:'Fix the bug\nand the docs',state:'READY_FOR_REVIEW',risk:'MEDIUM',repository_id:'local/notes',new_project:null,
  tasks:[{task_id:'T-1'},{task_id:'T-2'}],review:{available:true,url:'/review/'+RID},
  result:{headline:'2 file(s) changed (+3 -1 lines); the controller\'s checks: 1 of 1 passed.',reviewer:['T-1: independent review passed']}},over||{});
async function load(answer,path){
  for(const key of Object.keys(ids))delete ids[key];posts.length=0;const gets=[];
  const w=win(path||'/review');let marked=null;w.ForgeShell={markFailed(){marked='failed';},markUpdated(){marked='updated';}};
  const fetchImpl=async(url,options)=>{gets.push(url);
    if(url.indexOf('/api/v1/session')===0)return response(200,{principal_id:'phone',scopes:['read'],actions:[]});
    if(url.indexOf('/api/v1/requests?waiting=review')===0)return typeof answer==='function'?answer():answer;
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(80);return {gets,marked};
}
const cards=()=>all(ids['review-cards'],n=>/(^| )review-card( |$)/.test(n.className)&&n.tag==='article');
const cls=(n,c)=>all(n,x=>(' '+x.className+' ').includes(' '+c+' '));
"""

HTML = (TEMPLATES / "review.html").read_text(encoding="utf-8")
JS = (TEMPLATES / "review.js").read_text(encoding="utf-8")


class ReviewDecisionPathSourceTests(unittest.TestCase):
    """RC-DECISION-PATH W4: the decision window, the four actions and the unknown review, as they are written in the page source."""

    def test_the_decision_window_is_a_three_row_grid_with_the_summary_scrolling_in_the_middle(self) -> None:      # UX-14
        sheet = HTML.split('<section id="action-sheet"')[1].split("</section>")[0]
        self.assertLess(sheet.index('class="sheet-head"'), sheet.index('id="sheet-body"'))
        self.assertLess(sheet.index('id="sheet-body"'), sheet.index('class="sheet-foot"'))
        foot = sheet.split('class="sheet-foot"')[1]
        for needed in ("sheet-directions", "sheet-reason", "sheet-error", "sheet-confirm", "sheet-cancel"):
            self.assertIn('id="%s"' % needed, foot)
        self.assertIn('aria-labelledby="sheet-title" aria-describedby="sheet-intro"', sheet)
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        window = [line for line in css.splitlines() if line.startswith('body #action-sheet[aria-modal="true"]:has(>.sheet-foot)')][0]
        self.assertIn("display:grid;grid-template-rows:auto minmax(0,1fr) auto", window)
        self.assertNotIn("overflow-y:auto", window)
        self.assertIn("overflow:visible", window)
        self.assertRegex(css, r"#action-sheet>#sheet-body\{[^}]*overflow-y:auto")

    def test_the_decision_window_folds_the_long_summary_and_moves_focus_to_the_field_or_to_confirm(self) -> None:      # UX-14
        self.assertIn("'What you are deciding on'", JS)
        self.assertIn("el('details','sheet-more')", JS)
        self.assertIn("label==='Task'||label==='Files changed'", JS)
        self.assertIn("function focusField(spec){const field=spec.needsDirections?$('sheet-directions'):spec.needsReason?$('sheet-reason'):null;", JS)
        self.assertIn("if(!focusField(spec))$('sheet-title').focus();", JS)
        self.assertIn("if(REVIEW.sheet&&!focusField(spec))$('sheet-confirm').focus();", JS)
        self.assertIn("const REJECT_INTRO='The step goes back for another attempt with your direction. Nothing is merged or canceled.';", JS)

    def test_the_four_actions_look_the_same_on_the_list_and_the_detail_page_and_the_back_link_is_a_text_link(self) -> None:      # DES-02
        self.assertIn("const lead=choice.intent==='task.approve'&&!choice.with_direction?'':'secondary';", JS)
        self.assertIn("box.append(button('Cancel the task','danger',", JS)
        self.assertNotIn("button('Cancel the task','secondary'", JS)
        self.assertIn('<a id="back-link" href="/work">Back to the Work page</a>', HTML)
        self.assertNotIn("button-link", HTML.split('id="back-link"')[1].split("</a>")[0])
        for use in ("orderedPills(drawPill('warn',READY_WORDS)", "orderedPills(requestPill(request),riskPill(request.effective_risk||request.risk))", "orderedPills(taskPill(task),"):
            self.assertIn(use, JS)
        self.assertNotIn("'Ready for review'", JS)

    def test_a_review_that_is_not_found_stops_the_page_reading_it_and_says_where_to_go(self) -> None:      # UX-09
        self.assertIn("if(response.status===404){return notFound();}", JS)
        self.assertIn("const NOT_FOUND_WORDS='This review was not found. It may already have been decided or removed, or it may belong to a project you are not a member of.';", JS)
        self.assertIn("'Review not found'", JS)
        self.assertIn("back.setAttribute('href','/review')", JS)
        self.assertIn("REVIEW.lastRead||REVIEW.reading||REVIEW.gone?true:read()", JS)
        self.assertIn("const NOT_SHOWN='Not shown: the review could not be read.';", JS)


class ReviewListMarkupTests(unittest.TestCase):
    def test_the_page_has_the_list_heading_the_quiet_line_and_the_refresh_button_and_no_action_button(self) -> None:
        self.assertIn('<h1 id="page-title">Review</h1>', HTML)
        self.assertIn('<p id="list-quiet" class="quiet" hidden>Finished work that is waiting for your decision.</p>', HTML)
        self.assertIn('<button id="refresh" type="button" class="secondary">Refresh</button>', HTML)
        self.assertIn('<section id="review-list"', HTML)
        for word in ("Approve", "Reject"):
            self.assertNotIn(word, HTML.split('<section id="review-list"')[1].split("</section>")[0])
        list_code = JS.split("FC-31.8b:")[1].split("/* ---- drawing the page ---- */")[0]
        self.assertNotIn("sendIntent", list_code)
        self.assertNotIn("innerHTML", list_code)

    def test_the_per_request_page_keeps_its_own_panels_and_the_script_reads_the_address_to_tell_the_two_apart(self) -> None:
        for marker in ('id="summary-panel"', 'id="steps-panel"', 'id="tasks"', 'id="action-sheet"', 'id="back-link"'):
            self.assertIn(marker, HTML)
        self.assertIn("window.location.pathname==='/review'", JS)


class ReviewListPageTests(unittest.TestCase):
    def run_page(self, body: str, path: str = "/review") -> dict:
        return run_node(self, SCENARIO + "\n(async()=>{const out={};\n" + body.replace("__PATH__", json.dumps(path)) + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});", "review.js")

    def test_one_card_per_request_with_title_project_pills_text_headline_and_closed_technical_details(self) -> None:
        out = self.run_page(r"""
          const r=await load(response(200,{requests:[view(),view({request_id:'rq-aaaaaaaaaaaaaaaa',risk:'LOW',text:'Tidy',repository_id:null,new_project:'notes',result:null,review:null,tasks:[]}),
            view({request_id:'rq-bbbbbbbbbbbbbbbb',risk:'HIGH'}),view({request_id:'rq-cccccccccccccccc',risk:'mystery'})],more:false}));
          const cs=cards();out.gets=r.gets.filter(u=>u.indexOf('waiting')>0);out.marked=r.marked;out.count=cs.length;
          out.titles=cs.map(c=>cls(c,'review-card-title')[0].textContent);
          out.titleAttr=cls(cs[0],'review-card-title')[0].title;
          out.projects=cs.map(c=>(cls(c,'review-card-project')[0]||{textContent:null}).textContent);
          out.pills=cs.map(c=>all(c,n=>/(^| )pill( |$)/.test(n.className)).map(n=>n.className+'|'+n.textContent));
          out.labels=cs.map(c=>all(c,n=>n.className==='review-label').map(n=>n.textContent));
          out.came=cs.map(c=>cls(c,'review-text')[1].textContent);
          out.asked=cls(cs[0],'review-text')[0].textContent;
          out.details=cs.map(c=>all(c,n=>n.tag==='details').map(n=>[n.kids[0].textContent,n.open===undefined||n.open===false,n.attrs.open===undefined]));
          out.links=cs.map(c=>all(c,n=>n.tag==='a').map(n=>[n.textContent,n.attrs.href]));
          out.tech=all(cs[0],n=>n.tag==='details')[0].textContent;
          out.buttons=cs.map(c=>all(c,n=>n.tag==='button').length);
          out.listShown=[ids['review-list'].hidden,ids['list-quiet'].hidden,ids['summary-panel'].hidden,ids['tasks'].hidden,ids['action-sheet'].hidden,ids['more']===undefined];
          out.more=ids['list-more'].hidden;""")
        self.assertEqual((["/api/v1/requests?waiting=review"], "failed", 4), (out["gets"], out["marked"], out["count"]))      # this fake controller cannot read the decisions, and a card whose read failed marks the page (UI-02), never "Updated" over it
        self.assertEqual(["Fix the bug", "Tidy", "Fix the bug", "Fix the bug"], out["titles"])
        self.assertEqual("Fix the bug", out["titleAttr"])
        self.assertEqual(["local/notes", "New project: notes", "local/notes", "local/notes"], out["projects"])
        # DES-02: the state first, then the risk, in the same words as the detail page (the helper is the page's own)
        self.assertEqual(["pill|Ready for your review", "pill|Medium risk"], out["pills"][0])
        self.assertEqual(["pill|Ready for your review", "pill|Low risk"], out["pills"][1])
        self.assertEqual(["pill|Ready for your review", "pill|High risk"], out["pills"][2])
        self.assertEqual(["pill|Ready for your review"], out["pills"][3])      # an unknown risk shows no risk pill
        self.assertEqual(["What was asked", "What came back"], out["labels"][0][:2])
        self.assertIn("2 file(s) changed", out["came"][0])
        self.assertEqual("No result summary was recorded.", out["came"][1])
        self.assertEqual("Fix the bug\nand the docs", out["asked"])
        self.assertEqual([["Technical details", True, True]], out["details"][0])      # closed
        self.assertEqual([["Open the review", "/review/rq-0123456789abcdef"], ["Open the full review", "/review/rq-0123456789abcdef"]], out["links"][0])      # (the decisions of this page's fake controller cannot be read, so the card also links to the review: UI-02)
        self.assertEqual(["Open the review"], [link[0] for link in out["links"][1]])      # no details link when the view offers none
        for fragment in ("rq-0123456789abcdef", "Step 1, Step 2", "T-1: independent review passed"):
            self.assertIn(fragment, out["tech"])
        self.assertEqual([1, 1, 1, 1], out["buttons"])      # no decision buttons: this page's fake controller cannot read the decisions, so each card has only its Retry (UI-02)
        self.assertEqual([False, False, True, True, True], out["listShown"][:5])
        self.assertTrue(out["more"])

    def test_a_review_link_that_is_not_a_review_path_is_not_drawn(self) -> None:
        out = self.run_page(r"""
          await load(response(200,{requests:[view({review:{available:true,url:'https://evil.example/review/rq-0123456789abcdef'}}),view({review:{available:true,url:'javascript:alert(1)'}})],more:false}));
          out.links=cards().map(c=>all(c,n=>n.tag==='a').length);""")
        self.assertEqual([1, 1], out["links"])      # only the card's own link, built from the request id (the decisions could not be read, UI-02); the view's url is never used

    def test_empty_more_and_failure_states(self) -> None:
        out = self.run_page(r"""
          await load(response(200,{requests:[],more:false}));
          out.empty=[ids['review-cards'].textContent,all(ids['review-cards'],n=>n.tag==='a').map(n=>[n.textContent,n.attrs.href])];
          const many=[];for(let i=0;i<30;i++)many.push(view({request_id:'rq-'+String(i).padStart(16,'0')}));
          await load(response(200,{requests:many,more:true}));out.moreShown=[cards().length,ids['list-more'].hidden,ids['list-more'].textContent];
          const r=await load(response(500,{message:'The controller could not list the requests.'}));
          out.fail=[ids['review-cards'].textContent,all(ids['review-cards'],n=>n.tag==='button').map(n=>n.textContent),r.marked,cls(ids['review-cards'],'error').length];
          const again=[];all(ids['review-cards'],n=>n.tag==='button')[0].click();await sleep(60);out.retried=true;
          const net=await load(()=>{throw new Error('down');});out.net=[ids['review-cards'].textContent,net.marked];
          const nobody=await load(response(401,{}));out.unauth=[ids['token-panel'].hidden,ids['review-cards'].textContent,nobody.marked];""")
        self.assertEqual("Nothing is waiting for your review.Go to Work", out["empty"][0])
        self.assertEqual([["Go to Work", "/work"]], out["empty"][1])
        self.assertEqual([30, False, "Showing the newest 30. Approve or reject some to see the rest."], out["moreShown"])
        self.assertIn("The controller could not list the requests.", out["fail"][0])
        self.assertEqual((["Retry"], "failed", 1), (out["fail"][1], out["fail"][2], out["fail"][3]))
        self.assertIn("did not answer", out["net"][0])
        self.assertEqual("failed", out["net"][1])
        self.assertEqual((False, "failed"), (out["unauth"][0], out["unauth"][2]))      # the token panel is shown (the page's sign-in)

    def test_a_request_text_over_2000_characters_renders_and_markup_in_text_stays_text(self) -> None:
        out = self.run_page(r"""
          const long='x'.repeat(2500);const evil='<img src=x onerror=alert(1)>'+'\n<b>second</b>';
          await load(response(200,{requests:[view({text:long}),view({text:evil,repository_id:'<i>repo</i>',result:{headline:'<script>1</script>',reviewer:['<u>v</u>']}})],more:false}));
          const cs=cards();out.n=cs.length;out.len=cls(cs[0],'review-text')[0].textContent.length;out.titleLen=cls(cs[0],'review-card-title')[0].textContent.length;
          out.tags=cs.map(c=>all(c,n=>['img','b','script','i','u'].includes(n.tag)).length);
          out.evilTitle=cls(cs[1],'review-card-title')[0].textContent;out.evilText=cls(cs[1],'review-text')[0].textContent;out.project=cls(cs[1],'review-card-project')[0].textContent;""")
        self.assertEqual((2, 2500, 90), (out["n"], out["len"], out["titleLen"]))
        self.assertEqual([0, 0], out["tags"])
        self.assertEqual("<img src=x onerror=alert(1)>", out["evilTitle"])
        self.assertIn("<b>second</b>", out["evilText"])
        self.assertEqual("<i>repo</i>", out["project"])

    def test_the_per_request_address_still_reads_the_review_data_and_never_the_list(self) -> None:
        out = self.run_page(r"""
          const r=await load(response(200,{request:{request_id:RID,text:'Fix',state:'READY_FOR_REVIEW',state_label:'Ready for your review',risk:'LOW',repository_id:'local/notes'},result:null,tasks:[],next_steps:[]}),'/review/'+RID);
          out.gets=r.gets;out.listHidden=ids['review-list']===undefined||ids['review-list'].hidden===false;""")
        self.assertNotIn("/api/v1/requests?waiting=review", out["gets"])
        self.assertIn("/api/v1/requests/rq-0123456789abcdef/review", out["gets"])
        self.assertTrue(out["listHidden"])


if __name__ == "__main__":
    unittest.main()
