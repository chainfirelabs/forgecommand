"""M3 (Work page and request flow): a pending choice is counted and reachable from the conversation, a request's cloud choice reaches sorting, an expired plan says so and can
be planned again, the thread gets the remaining height, an unknown address is a plain page, the update note is stamped only by a real read, and a Review card whose
decisions could not be read says so.  API and payload level; the page scripts and stylesheet are checked as text (no browser)."""
from __future__ import annotations

import http.client
import json
import unittest
from unittest.mock import patch

from forgecommand import attention
from forgecommand.cloud_access import CloudAccess
from forgecommand.request_flow import OTHER_PROJECT_WORDS
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.work_page_world import run_scenario
from tests.test_branding import TEMPLATES
from tests.test_cloud_requests import CloudRequestWorld
from tests.test_intent_transports import call
from tests.test_request_flow import sorted_as


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PendingChoiceTests(CloudRequestWorld):
    def undecided(self) -> dict:
        self.sort_content = "I think this is probably a question, hard to say"
        view = self.view(self.ask("Tidy the docs or why is the sky blue?", risk="LOW")["request_id"])
        self.assertEqual("NEEDS_CHOICE", view["state"], view)
        return view

    def test_a_pending_choice_is_counted_and_listed_for_attention(self) -> None:
        view = self.undecided()
        with self.db.transaction(immediate=False) as connection:
            count = attention.count_items(connection, self.controller.settings)
        self.assertEqual(1, count)
        items = attention.list_items(self.controller, service=self.service)
        kinds = [(item.kind, item.subject) for item in items]
        self.assertIn(("REQUEST_CHOICE", view["request_id"]), kinds)

    def test_the_attention_item_has_a_button_of_its_own_for_the_answer_as_a_question_choice(self) -> None:
        view = self.undecided()
        item = next(item for item in attention.list_items(self.controller, service=self.service) if item.kind == "REQUEST_CHOICE")
        button = [choice for choice in item.choices if choice.intent == "request.switch_kind"]
        self.assertEqual(1, len(button), item.choices)
        self.assertEqual(view["request_id"], button[0].target)
        self.assertEqual("QUESTION", button[0].params["kind"])

    def test_a_decided_request_is_no_longer_counted(self) -> None:
        view = self.undecided()
        status, body = self.intent("request.switch_kind", view["request_id"], {"kind": "QUESTION"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual(0, attention.count_items(connection, self.controller.settings))

    def test_the_view_names_the_project_the_request_belongs_to(self) -> None:
        view = self.undecided()
        self.assertRegex(str(view.get("work_project_id")), r"^pj-[0-9a-f]{16}$", view)

    def test_an_answer_from_another_projects_page_is_refused_and_changes_nothing(self) -> None:
        view = self.undecided()
        other = "pj-00000000000000aa" if view["work_project_id"] != "pj-00000000000000aa" else "pj-00000000000000bb"
        status, body = self.intent("request.switch_kind", view["request_id"], {"kind": "QUESTION", "work_project_id": other})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn(OTHER_PROJECT_WORDS, json.dumps(body), (status, body))
        after = self.view(view["request_id"])
        self.assertEqual(("NEEDS_CHOICE", view["kind"]), (after["state"], after["kind"]), after)
        self.assertEqual([], [row for row in self.db.query("SELECT 1 FROM audit_events WHERE event_type='REQUEST_SWITCHED'")])

    def test_an_answer_from_the_requests_own_project_page_is_done(self) -> None:
        view = self.undecided()
        status, body = self.intent("request.switch_kind", view["request_id"], {"kind": "QUESTION", "work_project_id": view["work_project_id"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertNotEqual("NEEDS_CHOICE", self.view(view["request_id"])["state"])

    def test_an_answer_with_no_project_works_as_before(self) -> None:
        view = self.undecided()
        status, body = self.intent("request.switch_kind", view["request_id"], {"kind": "QUESTION"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_a_malformed_project_id_is_refused_as_invalid(self) -> None:
        view = self.undecided()
        status, body = self.intent("request.switch_kind", view["request_id"], {"kind": "QUESTION", "work_project_id": "not-a-project"})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn("params.work_project_id", json.dumps(body), (status, body))
        self.assertEqual("NEEDS_CHOICE", self.view(view["request_id"])["state"])

    def test_the_conversation_offers_the_choice(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        html = (TEMPLATES / "dashboard.html").read_text(encoding="utf-8")
        self.assertIn('id="project-choices"', html)
        self.assertRegex(js, r"function drawProjectChoices\(")
        self.assertRegex(js, r"drawProjectChoices\(\)")
        self.assertIn("choiceBlock(", js[js.index("function drawProjectChoices("):])


CHOICE_SETUP = r"""
const OTHER='pj-00000000000000ff';
const waiting=(rid,project,extra)=>Object.assign({request_id:rid,state:'NEEDS_CHOICE',state_label:'Needs your choice',kind:'UNDECIDED',kind_label:'Not sorted yet',text:'Look at the sign-in page of '+rid,
  reason:'Say how this should be handled.',can_cancel:true,can_switch:true,needs_choice:{repositories:['example/repository']},repository_id:null,work_project_id:project,
  created_at:'2026-10-26T09:00:00+00:00',updated_at:'2026-10-26T09:00:00+00:00',tasks:[],access:{can:{edit:true}}},extra||{});
const box=()=>ids['project-choices'];
const openHere=async()=>{start(process.argv[1],'/work/__PROJECT__');await sleep(200);fire(ids.refresh,'click');await sleep(250);};      // (the cards are drawn when the requests list arrives with the project already read)
const shown=()=>({hidden:box().hidden,text:box().textContent});
"""


# A fake window with real numbers for the placement of the card: an 800 px window, a sticky message box 300 px tall, a page bar that leaves 112 px at the top.  The page records every scroll it is asked for.
GEOMETRY = r"""
const scrolls=[];const RECT={top:0,h:0};doc.documentElement=doc.documentElement||new Node_('html');
Node_.prototype.getBoundingClientRect=function(){
  if(this.className==='stack')return {top:RECT.top,bottom:RECT.top+RECT.h,height:RECT.h};
  const h=this.id==='compose-area'?300:10;return {top:500,bottom:500+h,height:h};
};
const openGeometry=async()=>{
  start(process.argv[1],'/work/__PROJECT__',{innerHeight:800,scrollBy:o=>{scrolls.push(o);},getComputedStyle:n=>({position:n&&n.id==='compose-area'?'sticky':'static',scrollPaddingBlockStart:'112px'})});
  await sleep(200);fire(ids.refresh,'click');await sleep(250);
};
"""


def choice_scenario(case: unittest.TestCase, body: str) -> dict:
    return run_scenario(case, CHOICE_SETUP + "(async()=>{const out={};" + body + "console.log(JSON.stringify(out));process.exit(0);})();")


class ProjectChoiceCardTests(unittest.TestCase):
    """UX-13: a "Waiting for your choice" card shows only on the page of the project its request belongs to, and an answer from it names that project."""

    def test_the_card_shows_on_its_own_projects_page(self) -> None:
        seen = choice_scenario(self, r"""
world.requests=[waiting('rq-1111111111111111',PROJECT)];await openHere();out.a=shown();
""")
        self.assertFalse(seen["a"]["hidden"], seen)
        self.assertIn("rq-1111111111111111", seen["a"]["text"])

    def test_another_projects_request_shows_no_card_here(self) -> None:
        seen = choice_scenario(self, r"""
world.requests=[waiting('rq-1111111111111111',OTHER)];await openHere();out.a=shown();
""")
        self.assertTrue(seen["a"]["hidden"], seen)
        self.assertNotIn("rq-1111111111111111", seen["a"]["text"])

    def test_with_two_projects_only_this_projects_card_is_shown(self) -> None:
        seen = choice_scenario(self, r"""
world.requests=[waiting('rq-1111111111111111',OTHER),waiting('rq-2222222222222222',PROJECT)];await openHere();out.a=shown();
""")
        self.assertFalse(seen["a"]["hidden"], seen)
        self.assertIn("rq-2222222222222222", seen["a"]["text"])
        self.assertNotIn("rq-1111111111111111", seen["a"]["text"])

    def test_a_request_that_names_no_project_falls_back_to_the_repository_rule(self) -> None:
        seen = choice_scenario(self, r"""
world.requests=[waiting('rq-1111111111111111',null),waiting('rq-2222222222222222',null,{repository_id:'example/elsewhere'})];
await openHere();out.a=shown();
""")
        self.assertFalse(seen["a"]["hidden"], seen)
        self.assertIn("rq-1111111111111111", seen["a"]["text"])
        self.assertNotIn("rq-2222222222222222", seen["a"]["text"])

    def test_an_answer_from_the_card_sends_this_projects_id(self) -> None:
        seen = choice_scenario(self, r"""
world.requests=[waiting('rq-1111111111111111',PROJECT)];await openHere();
const answer=all(box(),n=>n.tag==='button').find(n=>n.textContent==='Answer as a question');answer.click();await sleep(150);
ids['sheet-confirm'].click();await sleep(250);out.posts=posts().filter(p=>p.intent==='request.switch_kind');
""")
        self.assertEqual(1, len(seen["posts"]), seen)
        self.assertEqual({"kind": "QUESTION", "work_project_id": "pj-0123456789abcdef"}, {k: v for k, v in seen["posts"][0]["params"].items() if k != "actor"})


class ChoiceInThreadTests(unittest.TestCase):
    """The pending choice is the last item of the conversation, inside the one scrolling region, so the message box does not cover it."""

    def test_the_choice_sits_in_the_thread_after_the_messages(self) -> None:
        html = (TEMPLATES / "dashboard.html").read_text(encoding="utf-8")
        thread = html.index('id="thread"')
        end = html.index('id="new-messages"')
        region = html[thread:end]
        self.assertIn('id="project-choices"', region)
        self.assertGreater(region.index('id="project-choices"'), region.index('id="thread-items"'))
        self.assertEqual(1, html.count('id="project-choices"'))
        self.assertRegex(region[region.index('id="project-choices"') - 80:region.index('id="project-choices"') + 200], r'aria-live="off"')

    def test_a_thread_redraw_neither_removes_nor_repeats_the_choice(self) -> None:
        seen = choice_scenario(self, r"""
world.requests=[waiting('rq-1111111111111111',PROJECT)];await openHere();
const count=()=>all(box(),n=>n.tag==='button').filter(n=>n.textContent==='Answer as a question').length;
out.before=count();
fire(ids.refresh,'click');await sleep(250);fire(ids.refresh,'click');await sleep(250);
out.after=count();out.hidden=box().hidden;out.text=box().textContent;
""")
        self.assertEqual(1, seen["before"], seen)
        self.assertEqual(1, seen["after"], seen)
        self.assertFalse(seen["hidden"], seen)

    def test_the_answer_strip_still_answers_with_the_choice_in_the_thread(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        self.assertIn("function answerPlan(", js)
        self.assertIn("scrollToBottom()", js[js.index("function drawProjectChoices("):js.index("function drawEndedRequest(")])

    def test_a_choice_that_is_pending_on_load_is_brought_into_view_once(self) -> None:
        seen = choice_scenario(self, GEOMETRY + r"""
RECT.top=700;RECT.h=200;      // a card that fits above the box: 800 px window, a 300 px box, so its end goes just above the box
world.requests=[waiting('rq-1111111111111111',PROJECT)];await openGeometry();
out.onLoad=scrolls.slice();
fire(ids.refresh,'click');await sleep(250);fire(ids.refresh,'click');await sleep(250);
out.afterRefresh=scrolls.slice();out.count=box().kids.length;
""")
        self.assertEqual([{"top": 900 - (800 - 300 - 12), "left": 0, "behavior": "auto"}], seen["onLoad"], seen)
        self.assertEqual(seen["onLoad"], seen["afterRefresh"], seen)
        self.assertEqual(1, seen["count"], seen)

    def test_a_card_taller_than_the_room_above_the_box_shows_its_top_and_first_controls(self) -> None:
        seen = choice_scenario(self, GEOMETRY + r"""
RECT.top=700;RECT.h=569;      // taller than the 368 px of room: its top goes just under the page's sticky bar (112 px scroll padding and 8 px)
world.requests=[waiting('rq-1111111111111111',PROJECT)];await openGeometry();
out.scrolls=scrolls.slice();
""")
        self.assertEqual([{"top": 700 - 120, "left": 0, "behavior": "auto"}], seen["scrolls"], seen)

    def test_a_card_already_in_place_is_not_scrolled(self) -> None:
        seen = choice_scenario(self, GEOMETRY + r"""
RECT.top=200;RECT.h=200;
world.requests=[waiting('rq-1111111111111111',PROJECT)];await openGeometry();
out.scrolls=scrolls.slice();
""")
        self.assertEqual([], seen["scrolls"], seen)

    def test_typing_or_scrolling_stops_the_page_pulling_the_card_back_into_view(self) -> None:
        seen = choice_scenario(self, GEOMETRY + r"""
RECT.top=700;RECT.h=200;
world.requests=[waiting('rq-1111111111111111',PROJECT)];await openGeometry();
out.first=scrolls.length;
fire(ids['thread-latest'],'click');await sleep(250);      // the thread opens again at its newest message: while the card is the new one, it is put back above the box
out.afterJump=scrolls.length;
doc.defaultView.listeners.wheel.forEach(f=>f({}));
fire(ids['thread-latest'],'click');await sleep(250);
out.afterWheel=scrolls.length;out.focus=doc.activeElement===box().kids[0];
""")
        self.assertEqual(1, seen["first"], seen)
        self.assertEqual(2, seen["afterJump"], seen)
        self.assertEqual(2, seen["afterWheel"], seen)
        self.assertFalse(seen["focus"], seen)

    def test_a_new_choice_is_brought_into_view_and_an_unchanged_one_is_not(self) -> None:
        seen = choice_scenario(self, GEOMETRY + r"""
RECT.top=700;RECT.h=200;
world.requests=[];await openGeometry();out.none=box().hidden;out.before=scrolls.length;
world.requests=[waiting('rq-2222222222222222',PROJECT)];fire(ids.refresh,'click');await sleep(300);
out.shown=box().hidden;out.first=scrolls.length;
fire(ids.refresh,'click');await sleep(250);out.again=scrolls.length;
""")
        self.assertTrue(seen["none"], seen)
        self.assertEqual(0, seen["before"], seen)
        self.assertFalse(seen["shown"], seen)
        self.assertEqual(1, seen["first"], seen)
        self.assertEqual(1, seen["again"], seen)

    def test_the_card_is_not_scrolled_into_view_after_the_person_has_scrolled_or_typed(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        block = js[js.index("function wantChoice("):js.index("function drawEndedRequest(")]
        for name in ("wheel", "touchstart", "keydown", "pointerdown"):
            self.assertIn("'" + name + "'", block)
        self.assertIn("function dropChoice(", block)
        self.assertIn("behavior:'auto'", block)
        self.assertNotIn(".focus(", block)
        self.assertNotIn("smooth", block)

    def test_a_change_of_the_conversations_height_places_the_new_choice_again_once_and_the_first_input_stops_it(self) -> None:
        seen = choice_scenario(self, GEOMETRY + r"""
const watchers=[];const THREAD={h:265};
class FakeObserver{constructor(cb){this.cb=cb;this.target=null;this.off=false;watchers.push(this);}observe(n){this.target=n;}disconnect(){this.off=true;}}
const plain=Node_.prototype.getBoundingClientRect;
Node_.prototype.getBoundingClientRect=function(){return this.id==='thread'?{top:0,bottom:THREAD.h,height:THREAD.h}:plain.call(this);};
RECT.top=700;RECT.h=200;
world.requests=[waiting('rq-1111111111111111',PROJECT)];
start(process.argv[1],'/work/__PROJECT__',{innerHeight:800,ResizeObserver:FakeObserver,scrollBy:o=>{scrolls.push(o);},getComputedStyle:n=>({position:n&&n.id==='compose-area'?'sticky':'static',scrollPaddingBlockStart:'112px'})});
await sleep(200);fire(ids.refresh,'click');await sleep(250);
const mine=()=>watchers.filter(w=>w.target&&w.target.id==='thread'&&!w.off);
out.watching=mine().length;out.first=scrolls.length;
mine()[0].cb([]);out.sameHeight=scrolls.length;
THREAD.h=1004;mine()[0].cb([]);out.grew=scrolls.length;
mine()[0].cb([]);out.grewAgain=scrolls.length;
THREAD.h=2032;mine()[0].cb([]);out.grewMore=scrolls.length;
const live=mine()[0];
doc.defaultView.listeners.wheel.forEach(f=>f({}));
out.stopped=live.off;out.left=mine().length;
THREAD.h=3000;live.cb([]);out.afterInput=scrolls.length;
""")
        self.assertEqual(1, seen["watching"], seen)
        self.assertEqual(1, seen["first"], seen)
        self.assertEqual(1, seen["sameHeight"], seen)
        self.assertEqual(2, seen["grew"], seen)
        self.assertEqual(2, seen["grewAgain"], seen)
        self.assertEqual(3, seen["grewMore"], seen)
        self.assertTrue(seen["stopped"], seen)
        self.assertEqual(0, seen["left"], seen)
        self.assertEqual(3, seen["afterInput"], seen)

    def test_the_card_is_placed_by_the_height_of_the_sticky_message_box(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        block = js[js.index("function showChoice("):js.index("function drawEndedRequest(")]
        self.assertIn("'compose-area'", block)
        self.assertIn("'sticky'", block)
        self.assertIn("scrollPaddingBlockStart", block)

    def test_the_choice_never_widens_the_thread(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        rule = css[css.index(".thread .project-choices>.stack"):]
        rule = rule[:rule.index("}")]
        self.assertIn("min-inline-size:0", rule)
        self.assertIn("overflow-wrap:anywhere", rule)


class ChoiceCardWordsTests(unittest.TestCase):
    """UX-04: the card says what is asked in two plain sentences; the controller's reason is behind a closed Technical details."""

    REASON = "No answerer could answer this: it has no valid qualification for the 'answer' role. To add it, run `forgecommand setup endpoint roles one --role answer`."

    def test_the_card_asks_in_plain_words_and_keeps_the_reason_behind_technical_details(self) -> None:
        seen = choice_scenario(self, r"""
world.requests=[waiting('rq-1111111111111111',PROJECT,{reason:REASON_TEXT})];await openHere();
const visible=n=>n.tag==='details'?n.kids.filter(k=>k.tag==='summary').map(k=>k.textContent).join(' '):(n.kids.length?n.kids.map(visible).join(' '):n.textContent);
const tech=all(box(),n=>n.tag==='details'&&n.className==='tech');
out.tech=tech.map(n=>({open:n.open,summary:n.kids[0].tag+':'+n.kids[0].textContent,body:n.kids.slice(1).map(k=>k.textContent).join(' ')}));
out.seen=visible(box());out.all=box().textContent;
out.buttons=all(box(),n=>n.tag==='button').map(n=>n.textContent);
""".replace("REASON_TEXT", json.dumps(self.REASON)))
        self.assertIn("Is this a question or a piece of work? ForgeCommand could not decide by itself.", seen["seen"])
        self.assertNotIn("`", seen["seen"])
        self.assertNotIn("--role", seen["seen"])
        self.assertNotIn("No answerer could answer this", seen["seen"])
        self.assertEqual(1, len(seen["tech"]), seen)
        self.assertEqual("summary:Technical details", seen["tech"][0]["summary"])
        self.assertFalse(seen["tech"][0]["open"])
        self.assertEqual(self.REASON, seen["tech"][0]["body"])
        self.assertEqual(["Plan as work", "Answer as a question"], seen["buttons"])

    def test_the_card_never_sets_the_reason_with_innerhtml(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        block = js[js.index("function choiceBlock("):js.index("/* ---- stopped work")]
        self.assertNotIn("innerHTML", block)
        self.assertIn("'Technical details'", block)


class SortingCloudChoiceTests(CloudRequestWorld):
    def test_the_requests_cloud_choice_is_in_force_when_it_is_sorted(self) -> None:
        seen: list[str] = []
        original = self.model.sort

        def spy(text, repositories, **kwargs):
            seen.append(CloudAccess(self.db).decision(kwargs["repository_id"], request_id=kwargs["request_id"]).code)
            return original(text, repositories, **kwargs)

        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        with patch.object(self.model, "sort", spy):
            view = self.view(self.ask("Tidy the docs", risk="LOW", repository_id=REPOSITORY, allow_cloud=True)["request_id"])
        self.assertEqual(["REQUEST_ALLOWED"], seen, view)

    def test_a_request_without_a_cloud_choice_is_still_sorted_locally(self) -> None:
        seen: list[str] = []
        original = self.model.sort

        def spy(text, repositories, **kwargs):
            seen.append(CloudAccess(self.db).decision(kwargs["repository_id"], request_id=kwargs["request_id"]).code)
            return original(text, repositories, **kwargs)

        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        with patch.object(self.model, "sort", spy):
            self.ask("Tidy the docs", risk="LOW", repository_id=REPOSITORY)
        self.assertEqual(["REQUEST_NOT_CHOSEN"], seen)


class ExpiredPlanTests(CloudRequestWorld):
    def expired(self) -> dict:
        self.sort_content = sorted_as("WORK", repository=REPOSITORY)
        ready = self.view(self.ask("Tidy the docs", risk="LOW", repository_id=REPOSITORY, allow_cloud=True)["request_id"])
        self.assertEqual("PLAN_READY", ready["state"], ready)
        self.clock.advance(minutes=31)
        view = self.view(ready["request_id"])
        self.assertEqual("EXPIRED", view["state"], view)
        return view

    def test_the_card_says_expired_not_could_not_be_made(self) -> None:
        view = self.expired()
        self.assertIn("expired", view["reason"].lower())
        self.assertNotIn("could not be made", view["reason"])

    def test_an_expired_plan_can_be_planned_again(self) -> None:
        view = self.expired()
        self.assertTrue(view.get("can_plan_again"), view)
        status, body = self.intent("request.plan_again", view["request_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("PLAN_READY", self.view(view["request_id"])["state"])


class UnknownAddressTests(CloudRequestWorld):
    def fetch(self, path: str, accept: str | None = None) -> tuple[int, dict, object]:
        headers = {"Accept": accept} if accept else {}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path, headers=headers)

    def test_a_browser_gets_a_plain_page_with_a_way_back(self) -> None:
        status, headers, body = self.fetch("/nonexistent-page", "text/html,application/xhtml+xml")
        self.assertEqual(404, status)
        self.assertIn("text/html", headers["content-type"])
        text = body.decode() if isinstance(body, bytes) else str(body)
        self.assertIn("There is no page at this address", text)
        self.assertIn('href="/work"', text)
        self.assertNotIn("unauthenticated", text)

    def test_an_api_client_still_gets_the_refusal(self) -> None:
        status, _headers, body = self.fetch("/nonexistent-page")
        self.assertEqual(401, status)
        self.assertEqual("unauthenticated", body["error"])
        status, _headers, body = self.fetch("/api/v1/nonexistent", "text/html")
        self.assertEqual(401, status)


class PageTextTests(unittest.TestCase):
    css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
    shell = (TEMPLATES / "shell.js").read_text(encoding="utf-8")
    review = (TEMPLATES / "review.js").read_text(encoding="utf-8")

    def test_the_thread_takes_the_remaining_height_and_the_message_box_does_not_overlay_it(self) -> None:
        self.assertNotRegex(self.css, r"\.thread\{[^}]*block-size:clamp\(12rem")
        self.assertRegex(self.css, r"@media \(max-height:\d+(\.\d+)?rem\)\{\.compose-area\{position:static\}\}")      # a short window: the box covers nothing
        self.assertRegex(self.css, r"#project-view:not\(\[hidden\]\)\{[^}]*display:flex[^}]*flex-direction:column")

    def test_the_project_column_grows_with_its_content_so_a_choice_card_cannot_overlap_the_thread(self) -> None:
        """DES-05: min-block-size (not block-size), no dock padding under the in-flow message box, and the thread keeps 16rem."""
        self.assertIn("#project-view:not([hidden]){display:flex;flex-direction:column;min-block-size:max(calc(100vh - 7rem),38rem);padding-block-end:0}", self.css)
        self.assertNotRegex(self.css, r"#project-view:not\(\[hidden\]\)\{[^}]*(?<!min-)block-size:")
        self.assertIn(".thread-panel>.thread-wrap{flex:1 1 auto;display:flex;flex-direction:column;min-block-size:16rem}", self.css)

    def test_the_note_is_stamped_only_by_a_real_read(self) -> None:
        cycle = self.shell[self.shell.index("async function cycle()"):self.shell.index("function refreshNow")]
        self.assertIn("S.pageOwned", cycle)
        owned = self.shell[self.shell.index("function markUpdated"):self.shell.index("function renderNote")]
        self.assertIn("S.pageOwned=true", owned)

    def test_a_card_whose_decisions_could_not_be_read_says_so_and_offers_a_retry(self) -> None:
        self.assertIn("The decisions for this request could not be read", self.review)
        fill = self.review[self.review.index("function fillActions"):self.review.index("async function listActions")]
        self.assertIn("'Retry'", fill)
        self.assertIn("Reading the decisions", self.review)

    def test_a_card_whose_decisions_could_not_be_read_is_told_to_the_shell(self) -> None:
        read = self.review[self.review.index("async function readCard"):self.review.index("function retryOf")]
        self.assertIn("markFailed", read)
        self.assertIn("markUpdated", read)      # a retry that succeeds, with no other card failing, clears it


if __name__ == "__main__":
    unittest.main()
