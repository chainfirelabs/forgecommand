"""FC-31.1 (D-088): the Work page, project view: the route, the thread, the Queued box, the composer, the greeting and the Account preference.

The real ``dashboard.js`` and ``account.js`` run under node against a fake page with real scroll geometry and a fake controller (``tests/work_page_world.py``).  The served-route tests use a real
throwaway server, like the other page tests.
"""
from __future__ import annotations

import http.client
import re
import unittest

from forgecommand.proxy_conformance import fake_proxy_capture
from forgecommand.service import CONTENT_SECURITY_POLICY
from tests import fast_fixtures
from tests.script_rules import fetch_targets, page_script, post_destinations
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.test_request_pages import Collector, parse
from tests.test_sign_in_pages import ACCOUNT_VIEW, PAGE_NODE, node
from tests.test_work_projects import ProjectWorld
from tests.work_page_world import ACTIONS, PROJECT, TEMPLATES, run_scenario
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ---------------------------------------------------------------------------------------------------- R1: the route
class ProjectRouteTests(ActionWorld):
    def fetch(self, path: str, token: bool = False) -> tuple[int, dict, bytes]:
        headers = self.bearer(self.phone) if token else {}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path, headers=headers)

    def test_a_project_path_serves_the_same_page_bytes_and_headers_as_the_work_page(self) -> None:
        _status, work_headers, work_body = self.fetch("/work")
        for token in (False, True):
            status, headers, body = self.fetch(f"/work/{PROJECT}", token=token)
            self.assertEqual(200, status)
            self.assertEqual(work_body, body)                                                  # the very same bytes: the page reads its project id from its own address
            self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
            self.assertEqual("no-store", headers["cache-control"])
            self.assertEqual(work_headers["content-type"], headers["content-type"])
            self.assertEqual("DENY", headers["x-frame-options"])
            self.assertEqual("nosniff", headers["x-content-type-options"])
            self.assertNotIn("set-cookie", headers)
        self.assertNotIn(PROJECT.encode(), work_body)                                           # the shell holds no project data

    def test_a_single_segment_that_is_not_a_project_id_gets_the_same_page_and_the_script_says_not_found(self) -> None:
        _status, _headers, work_body = self.fetch("/work")
        for path in ("/work/pj-0123456789ABCDEF", "/work/PJ-0123456789abcdef", "/work/pj-0123456789abcde", "/work/pj-0123456789abcdef0", "/work/pj-0123456789abcdeg", "/work/x",
                     "/work/rq-0123456789abcdef", "/work/%70j-0123456789abcdef", "/work/..", "/work/" + "a" * 64):
            with self.subTest(path):
                for token in (False, True):
                    status, headers, body = self.fetch(path, token=token)
                    self.assertEqual((200, work_body), (status, body))                          # a static page grants nothing; the page itself shows "This project was not found"
                    self.assertEqual("no-store", headers["cache-control"])
                    self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])

    def test_a_deeper_path_or_a_segment_over_64_characters_keeps_the_json_not_found(self) -> None:
        for path in (f"/work/{PROJECT}/extra", f"/work/{PROJECT}/messages", "/work/a/b", "/work/" + "a" * 65, "/work/../status/x"):
            with self.subTest(path):
                status, headers, body = self.fetch(path, token=True)
                self.assertEqual(404, status)
                self.assertTrue(headers["content-type"].startswith("application/json"), headers["content-type"])
                self.assertEqual(401, self.fetch(path)[0])                                      # like every unknown path, it says nothing before a token


class ProxyRuleTests(unittest.TestCase):
    def test_the_documented_proxy_allows_one_segment_under_work_and_nothing_deeper(self) -> None:
        def status(path: str) -> int:
            return fake_proxy_capture(method="GET", path=path, headers={}, authenticated=True)["status"]
        self.assertEqual(200, status("/work"))
        for path in (f"/work/{PROJECT}", "/work/x", "/work/pj-0123456789ABCDEF", "/work/" + "a" * 64):
            self.assertEqual(200, status(path), path)
        for path in (f"/work/{PROJECT}/extra", "/work/a/b", "/work/", "/work/" + "a" * 65):
            self.assertEqual(404, status(path), path)


# ---------------------------------------------------------------------------------------------------- the markup and the script, structurally
class StructureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.html, self.collector = parse("dashboard.html")
        self.js = (TEMPLATES / "dashboard.js").read_text()
        self.css = (TEMPLATES / "dashboard.css").read_text()

    def ids(self) -> dict[str, dict]:
        return {attrs["id"]: attrs for _tag, attrs in self.collector.tags if attrs.get("id")}

    def test_the_project_view_has_its_regions_and_the_thread_is_a_polite_log(self) -> None:
        ids = self.ids()
        for needed in ("project-view", "project-missing", "start-view", "greeting", "project-state", "project-role", "project-decisions", "thread", "thread-items", "thread-earlier",
                       "thread-note", "new-messages", "new-messages-button", "thread-announce", "search-form", "search-text", "search-results", "queued-box", "queued-toggle", "queued-list",
                       "composer", "msg-text", "mode-queue", "mode-steer", "msg-send", "msg-count", "msg-hint", "msg-enter", "mode-wrap", "mode-info", "mode-help", "steer-note", "msg-error", "composer-note", "project-status"):
            self.assertIn(needed, ids)
        thread = ids["thread"]
        self.assertEqual(("log", "polite", "Project messages", "0"), (thread["role"], thread["aria-live"], thread["aria-label"], thread["tabindex"]))   # reachable by keyboard, announced politely
        self.assertEqual("20000", ids["msg-text"]["maxlength"])
        self.assertIn("hidden", ids["project-view"])                                            # the start view is what loads first; the script chooses
        self.assertNotIn("hidden", ids["start-view"])
        self.assertEqual("status", ids["project-status"]["role"])

    def test_the_generic_sections_sit_inside_the_start_view_and_are_hidden_not_removed_in_a_project(self) -> None:
        start = self.html[self.html.index('<div id="start-view">'):self.html.index('<section id="action-sheet"')]
        for inside in ('id="greeting"', 'id="start-dock"', 'id="start-options"', 'id="requests"', 'id="needs-you"', 'id="project-capabilities"', 'id="work-risk"'):      # FC-31.5: the old form's place is the dock and its Options line
            self.assertIn(inside, start, inside)
        for outside in ('id="composer"', 'id="thread"', 'id="queued-box"'):
            self.assertNotIn(outside, start, outside)
        self.assertIn("start.hidden=project||missing", self.js)

    def test_the_h1_stays_work_in_the_markup_and_the_headings_are_these(self) -> None:
        self.assertIn("<h1>Work</h1>", self.html)
        # FC-31.5 (D-108): "Ask or request" is gone (its form is the message box); the headline is the one new heading, and the two collapsed lines are headings whose button carries their count ("Loading…" until it is read)
        self.assertEqual(["Work", "Access token needed", "Work page unavailable", "Welcome", "Your requests", "Loading…", "User attention required", "Loading…", "Skills and Tools for your projects"],
                         self.collector.headings)

    def test_every_new_control_is_labelled_and_a_button_has_a_type(self) -> None:
        labels = {attrs.get("for") for tag, attrs in self.collector.tags if tag == "label"}
        for tag, attrs in self.collector.tags:
            if tag in {"input", "select", "textarea"} and attrs.get("id") in {"search-text", "msg-text"}:
                self.assertIn(attrs["id"], labels)
        for tag, attrs in self.collector.tags:
            if tag == "button":
                self.assertIn(attrs.get("type"), {"button", "submit"}, attrs)
        hint = self.html[self.html.index('id="msg-hint"'):]
        self.assertIn("Shift+Enter adds a line", hint[:400])
        self.assertIn('<a href="/account#prefs-heading">Change this in your Account preferences</a>', hint[:400])

    def test_the_script_keeps_its_safety_rules_and_adds_no_fetch_literal_or_storage(self) -> None:
        for forbidden in ("eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.cookie", "EventSource", "WebSocket", "XMLHttpRequest", "document.write"):
            self.assertNotIn(forbidden, page_script(self.js), forbidden)
        uses = [use for use in re.findall(r"localStorage\.\w+\(([^,)]*)", self.js) if use != "'forgecommand.token'"]      # the one thing kept in the browser besides the credential is the unsent request text (issue 195)
        self.assertEqual(["DRAFT_KEY"] * 4, uses)      # ECO-D-617: read, write, clear, and the clear when the session is refused
        self.assertEqual("", re.sub(r"\s", "", "".join(re.findall(r"localStorage", page_script(self.js)))))      # page_script leaves no other storage use
        self.assertNotIn("location.hash", self.js)
        self.assertNotIn("history.pushState", self.js)
        self.assertNotIn("history.replaceState", self.js)
        self.assertEqual(["/api/v1/documents", "/api/v1/intents", "/api/v1/step-up", "var:path"], fetch_targets(self.js))      # apiGet, the intent POST, the document upload and (PX-1i-2) the step-up POST: no read of the new section calls fetch itself
        self.assertEqual(["/api/v1/intents"], sorted(set(re.findall(r"fetch\('(/api/v1/intents)'", self.js))))
        self.assertEqual({"/api/v1/intents", "/api/v1/documents", "/api/v1/step-up"}, post_destinations(self.js))      # (intent door, documents upload, PX-1i-2 step-up)
        self.assertIn("Math.min(60000", self.js)
        self.assertIn("4000:15000", self.js)
        section = self.js[self.js.index("FC-31.1 (D-088): the Work page, two views"):]
        self.assertNotIn("setInterval", section)                                                # the page's own poll scheduler is the only timer that polls
        self.assertNotRegex(section, r"fetch\(")
        self.assertIn("textContent", section)

    def test_the_greeting_fades_in_only_when_motion_is_allowed(self) -> None:
        self.assertIn("@media (prefers-reduced-motion:no-preference){.greeting{animation:rise", self.css)
        outside = self.css.replace("@media (prefers-reduced-motion:no-preference){.greeting{animation:rise .8s ease-out both}@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}}", "")
        self.assertNotRegex(outside, r"\.greeting\{[^}]*animation")                             # no animation outside that media query
        self.assertIn("prefers-reduced-motion:reduce", self.css)                                # (the page-wide rule that switches every animation off)

    def test_the_state_pills_sit_on_the_name_row_of_the_masthead_and_the_quiet_line_stays_below(self) -> None:      # FC-31.9d (D9)
        masthead = self.html[self.html.index('<div class="masthead">'):self.html.index('<main')]
        row = re.search(r'<div class="title-row"><h1>Work</h1><div id="project-status-row" class="project-status-row" hidden>(.*?)</div></div>', masthead, re.S)
        self.assertIsNotNone(row)
        self.assertEqual(["project-state", "project-shared"], re.findall(r'<span id="([a-z-]+)" class="pill"', row.group(1)))
        head = self.html[self.html.index('<section class="panel project-head"'):self.html.index('id="project-controls"')]
        self.assertNotIn("project-state", head)                      # no longer a row of the project header
        self.assertNotIn("project-status-row", head)
        self.assertLess(head.index('class="project-quiet-line'), head.index('id="project-role"'))      # the quiet line (role, people, decisions) stays in the header
        self.assertIn(".title-row{display:flex;flex-wrap:wrap;", self.css)                                    # the pills wrap below the name on a narrow screen
        self.assertIn(".project-status-row[hidden]{display:none}", self.css)
        self.assertIn("const pills=$('project-status-row');if(pills)pills.hidden=!project;", self.js)      # shown in the project view only

    def test_targets_are_44_px_and_the_phone_layout_cannot_scroll_sideways(self) -> None:
        self.assertIn(".project-meta #project-decisions{display:inline-flex;align-items:center;min-block-size:44px;padding-block:.6rem}", self.css)      # the one standalone link in the header is a full-size target
        self.assertIn("min-block-size:44px", self.css)
        small = self.css[self.css.index("FC-31.1 (D-088)"):]
        self.assertIn("@media (max-width:39.99rem)", small)
        self.assertIn(".compose-area{position:sticky;inset-block-end:0", small)               # the composer stays visible
        self.assertNotRegex(small, r"min-inline-size:\s*[2-9]\d{2}px")
        self.assertNotRegex(small, r"(?<!-)\binline-size:\s*\d{3,}px")


# ---------------------------------------------------------------------------------------------------- the views and the header
class ViewTests(unittest.TestCase):
    def test_the_start_view_shows_the_headline_and_the_old_sections_and_reads_no_project(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setClock('2026-10-26T09:15:00');
 start(process.argv[1],'/work');await sleep(120);
 console.log(JSON.stringify({start:ids['start-view'].hidden,project:ids['project-view'].hidden,missing:ids['project-missing'].hidden,title:ids['page-title'].textContent,state:ids.state.textContent,
   greeting:ids.greeting.textContent,projectReads:world.reads.filter(u=>u.includes('/work-projects')),prefReads:world.reads.filter(u=>u.includes('preferences')),form:ids['start-dock'].hidden,sub:ids['page-sub'].textContent}));
 process.exit(0);})();
""")
        self.assertEqual((False, True, True, "Work page loaded."), (seen["start"], seen["project"], seen["missing"], seen["state"]))
        self.assertEqual("New project", seen["title"])                                          # FC-31.5: the start view is the "New project" screen (it was left as "Work")
        self.assertEqual("", seen["sub"])      # RC-START-WORDS: no permanent subtitle on the start screen
        self.assertEqual("Hello, Ada. What would you like to build?", seen["greeting"])
        self.assertEqual(([], 1), (seen["projectReads"], len(seen["prefReads"])))               # still no project read; the one preference read words the Enter hint, as in a project (it was none)
        self.assertFalse(seen["form"])

    def test_an_address_that_is_not_a_project_id_gets_a_plain_not_found_view_and_makes_no_read(self) -> None:
        for segment in ("pj-NOTHEX", "PJ-0123456789abcdef", "pj-0123456789ABCDEF", "pj-0123456789abcde", "pj-0123456789abcdef0", "x", "%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", "%70j-0123456789abcdef"):
            with self.subTest(segment):
                seen = run_scenario(self, r"""
(async()=>{
 start(process.argv[1],'/work/__SEGMENT__');await sleep(150);
 ids.refresh.click();await sleep(60);
 const shown=['page-title','state','project-missing','greeting','project-status','thread-note'].map(id=>ids[id].textContent).join('|');
 console.log(JSON.stringify({start:ids['start-view'].hidden,project:ids['project-view'].hidden,missing:ids['project-missing'].hidden,title:ids['page-title'].textContent,state:ids.state.textContent,
   reads:world.reads,posts:world.intents.length,shown}));
 process.exit(0);})();
""".replace("__SEGMENT__", segment))
                self.assertEqual((True, True, False, "Project not found", "This project was not found."), (seen["start"], seen["project"], seen["missing"], seen["title"], seen["state"]))
                self.assertEqual(([], 0), (seen["reads"], seen["posts"]))                       # not one apiGet, not even the refresh button
                self.assertNotIn("img", seen["shown"])                                          # no part of the address is shown
                self.assertNotIn("pj-", seen["shown"])

    def test_a_project_the_controller_does_not_know_gets_the_same_view(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 world.projectStatus=404;
 start(process.argv[1],'/work/__PROJECT__');await sleep(120);
 console.log(JSON.stringify({start:ids['start-view'].hidden,project:ids['project-view'].hidden,missing:ids['project-missing'].hidden,title:ids['page-title'].textContent,state:ids.state.textContent,
   reads:world.reads.filter(u=>u.includes('/messages'))}));
 process.exit(0);})();
""")
        self.assertEqual((True, True, False, "Project not found", "This project was not found."), (seen["start"], seen["project"], seen["missing"], seen["title"], seen["state"]))
        self.assertEqual([], seen["reads"])

    def test_the_header_names_the_project_its_state_the_role_and_the_decisions_waiting(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setMessages(3);world.project.pending_decisions=2;world.project.role='collaborator';
 start(process.argv[1],'/work/__PROJECT__');await sleep(120);
 const out={title:ids['page-title'].textContent,docTitle:doc.title,pill:ids['project-state'].textContent,pillClass:ids['project-state'].className,role:ids['project-role'].textContent,
   decisions:ids['project-decisions'].textContent,decisionsHref:ids['project-decisions'].getAttribute('href'),decisionsHidden:ids['project-decisions'].hidden,state:ids.state.textContent};
 world.project.pending_decisions=0;world.project.state='COMPLETED';world.project.role='viewer';ids.refresh.click();await sleep(120);
 out.after={pill:ids['project-state'].textContent,pillClass:ids['project-state'].className,role:ids['project-role'].textContent,decisionsHidden:ids['project-decisions'].hidden};
 world.project.pending_decisions=1;world.project.state='SOMETHING_NEW';world.project.role='owner';world.project.name='<i>Docs</i> & more';ids.refresh.click();await sleep(120);
 out.odd={pill:ids['project-state'].textContent,decisions:ids['project-decisions'].textContent,title:ids['page-title'].textContent};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Documentation cleanup", "ForgeCommand: Documentation cleanup", "Active", "pill ok", "Your role: Collaborator"),
                         (seen["title"], seen["docTitle"], seen["pill"], seen["pillClass"], seen["role"]))
        self.assertEqual(("2 decisions waiting. They are answered on their cards in this conversation", False), (seen["decisions"], seen["decisionsHidden"]))
        self.assertEqual("#thread", seen["decisionsHref"])      # the start page's list holds no project question, so the line stays in the project
        html = page_text("dashboard.html")
        self.assertIn('<a id="project-decisions" href="/work#needs-heading" hidden></a>', html)   # an ordinary link to the existing section of the start view
        self.assertEqual("Project loaded.", seen["state"])
        self.assertEqual(("Completed", "pill", "Your role: Viewer", True), (seen["after"]["pill"], seen["after"]["pillClass"], seen["after"]["role"], seen["after"]["decisionsHidden"]))
        self.assertEqual(("State not recognized", "1 decision waiting. It is answered on its card in this conversation", "<i>Docs</i> & more"), (seen["odd"]["pill"], seen["odd"]["decisions"], seen["odd"]["title"]))   # a name is text


# ---------------------------------------------------------------------------------------------------- R3: the thread
THREAD_BASE = r"""
const REVIEW='rq-eeeeeeeeeeeeeeee';
world.requests=[{request_id:REVIEW,created_at:'2026-10-08T10:00:00+00:00',age_seconds:5,server_time:'2026-10-08T10:00:05+00:00',risk:'MEDIUM',repository_id:null,new_project:null,reason:null,questions:null,
  answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'WORK',tasks:[],review:{available:true,url:'/review/'+REVIEW},result:null,next_steps:[],needs_choice:null,kind_source:'model',sort_reason:null,
  text:'Fix the bug',state:'READY_FOR_REVIEW',state_label:'Ready for your review',kind:'WORK',kind_label:'Planning as work'}];
"""


class ThreadTests(unittest.TestCase):
    def test_the_first_page_shows_authors_times_text_bodies_markers_and_links_and_scrolls_to_the_bottom(self) -> None:
        seen = run_scenario(self, THREAD_BASE + r"""
(async()=>{
 setMessages(12);
 world.messages[5]=mkMessage(6,{kind:'controller',author:'controller',body:'The plan was confirmed.'});
 world.messages[6]=mkMessage(7,{kind:'event',author:'agent:T-1',model_text:true,body:'<b>Which file?</b>\nsecond line',refs:{request:REVIEW}});
 world.messages[7]=mkMessage(8,{kind:'decision',author:'controller',body:'Confirm the plan?'});
 world.messages[8]=mkMessage(9,{kind:'operator',author:'person:p-alice',body:'Mine',refs:{request:'rq-aaaaaaaaaaaaaaaa'}});
 world.messages[9]=mkMessage(10,{kind:'decision_answer',author:'person:member-bob',body:'Answered: Confirm the plan'});
 world.messages[10]=mkMessage(11,{kind:'controller_explained',author:'controller',body:'x'.repeat(30000)});
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const t=ids.thread;const items=thread().children;
 const link=n=>all(n,x=>x.tag==='a').map(a=>[a.textContent,a.getAttribute('href')]);
 console.log(JSON.stringify({live:t.getAttribute('aria-live'),count:items.length,authors:authors(),bodies:bodies().slice(0,2),third:bodies()[5],agentBody:bodies()[6],longLen:bodies()[10].length,
   markers:items.map(n=>n.children[0].children.filter(c=>c.textContent==='Agent text').length),classes:items.map(n=>n.className),
   links:items.map(link),times:items.map(n=>[n.children[0].children.slice(-1)[0].tag,n.children[0].children.slice(-1)[0].getAttribute('datetime')===world.messages[Number(n.dataset.seq)-1].created_at,n.children[0].children.slice(-1)[0].textContent.length>0]),
   top:t.scrollTop,max:t.scrollHeight-400,earlier:ids['thread-earlier'].hidden,note:ids['thread-note'].textContent,newHidden:ids['new-messages'].hidden,
   markup:items.some(n=>all(n,x=>x.tag==='b').length>0)}));
 process.exit(0);})();
""")
        self.assertEqual(12, seen["count"])
        self.assertEqual(["A person", "A person", "A person", "A person", "A person", "The controller", "An agent", "The controller", "You", "A person", "The controller", "A person"], seen["authors"])
        self.assertEqual(["Message 1", "Message 2"], seen["bodies"])
        self.assertEqual("<b>Which file?</b>\nsecond line", seen["agentBody"])                 # text, with its line break; never markup
        self.assertFalse(seen["markup"])
        self.assertEqual(30000, seen["longLen"])                                                # a body is never cut
        self.assertEqual([0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0], seen["markers"])               # "Agent text" marks the agent's own words
        self.assertEqual(["msg msg-person"] * 5 + ["msg msg-controller", "msg msg-event", "msg msg-decision", "msg msg-person", "msg msg-decision", "msg msg-controller", "msg msg-person"], seen["classes"])
        self.assertEqual([["Open the review", "/review/rq-eeeeeeeeeeeeeeee"]], seen["links"][6])    # only a request that has a review page links to it
        self.assertEqual([], seen["links"][8])                                                  # (a request the reader has no review for gets no link)
        self.assertEqual([], seen["links"][7])      # (FC-31.2: a decision is answered in a card in the conversation, so the old link to the start page is gone)
        self.assertTrue(all(row == ["time", True, True] for row in seen["times"]))
        self.assertEqual(seen["max"], seen["top"])                                              # opens at the newest message
        self.assertEqual((True, False), (seen["earlier"], seen["newHidden"] is False))
        self.assertEqual("This is the start of the conversation.", seen["note"])
        self.assertEqual("polite", seen["live"])

    def test_scrolling_to_the_top_or_the_button_loads_the_earlier_page_and_the_view_stays_on_the_same_message(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setMessages(330,i=>i===1?{body:'First message '+'y'.repeat(5000)}:{});
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const t=ids.thread;const out={opened:thread().children.length,firstSeq:thread().children[0].dataset.seq,earlier:ids['thread-earlier'].hidden,note:ids['thread-note'].textContent};
 t.scrollTop=40;                                            // the person scrolls near the top
 const anchor=thread().children[0];const gapBefore=anchor.dataset.seq;
 fire(t,'scroll',{});await sleep(60);
 out.afterScroll={count:thread().children.length,firstSeq:thread().children[0].dataset.seq,top:t.scrollTop,expected:40+200*ROW,anchorSeq:thread().children[200].dataset.seq,gapBefore,earlier:ids['thread-earlier'].hidden,
   asked:budget.fetches.map(f=>f.url.replace('/api/v1/work-projects/__PROJECT__',''))};
 ids['thread-earlier'].click();await sleep(60);
 out.afterButton={count:thread().children.length,firstSeq:thread().children[0].dataset.seq,earlier:ids['thread-earlier'].hidden,note:ids['thread-note'].textContent,firstBody:bodies()[0].length,
   firstBodyEnds:bodies()[0].endsWith('y'.repeat(5000)),prepends:budget.prepends};
 t.scrollTop=0;fire(t,'scroll',{});await sleep(40);out.noMore=budget.fetches.length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((50, "281", False, ""), (seen["opened"], seen["firstSeq"], seen["earlier"], seen["note"]))
        after = seen["afterScroll"]
        self.assertEqual((250, "81"), (after["count"], after["firstSeq"]))
        self.assertEqual(after["expected"], after["top"])                                       # the same message stays where it was
        self.assertEqual("281", after["anchorSeq"])
        self.assertEqual(["/messages?limit=50", "/messages?before=281&limit=200"], after["asked"])
        self.assertFalse(after["earlier"])
        button = seen["afterButton"]
        self.assertEqual((330, "1", True, "This is the start of the conversation."), (button["count"], button["firstSeq"], button["earlier"], button["note"]))
        self.assertEqual((5014, True), (button["firstBody"], button["firstBodyEnds"]))        # the very first message, in full
        self.assertEqual([50, 200, 80], [50] + button["prepends"])
        self.assertEqual(3, seen["noMore"])                                                     # nothing more to load once the start is reached

    def test_ten_thousand_messages_page_back_in_steps_of_at_most_two_hundred_nodes(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setMessages(10000);
 start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 let clicks=0;
 while(!ids['thread-earlier'].hidden&&clicks<80){ids['thread-earlier'].click();await sleep(8);clicks+=1;}
 console.log(JSON.stringify({clicks,count:thread().children.length,first:thread().children[0].dataset.seq,last:thread().children[thread().children.length-1].dataset.seq,
   unique:new Set(thread().children.map(n=>n.dataset.seq)).size,ascending:thread().children.every((n,i,a)=>i===0||Number(a[i-1].dataset.seq)<Number(n.dataset.seq)),
   maxStep:Math.max(...budget.prepends,...budget.appends),steps:budget.prepends.length+budget.appends.length,maxLimit:Math.max(...budget.fetches.map(f=>f.limit)),note:ids['thread-note'].textContent}));
 process.exit(0);})();
""")
        self.assertEqual((10000, "1", "10000", 10000, True), (seen["count"], seen["first"], seen["last"], seen["unique"], seen["ascending"]))
        self.assertLessEqual(seen["maxStep"], 200)                                              # no render step adds more than 200 messages
        self.assertLessEqual(seen["maxLimit"], 200)
        self.assertEqual(50, seen["clicks"])                                                    # (9,950 earlier messages in pages of 200)
        self.assertGreaterEqual(seen["steps"], 51)
        self.assertEqual("This is the start of the conversation.", seen["note"])


class NewMessagesTests(unittest.TestCase):
    SCENARIO = r"""
(async()=>{
 const gap=__GAP__;
 setMessages(60);
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const t=ids.thread;
 t.scrollTop=t.scrollHeight-400-gap;                       // the person is `gap` px above the bottom
 fire(t,'scroll',{});
 const before=t.scrollTop;
 for(let i=61;i<=63;i++)world.messages.push(mkMessage(i,{body:'New '+i}));world.project.latest_seq=63;
 ids.refresh.click();await sleep(150);
 const out={gap,count:thread().children.length,hidden:ids['new-messages'].hidden,button:ids['new-messages-button'].textContent,top:t.scrollTop,bottom:t.scrollHeight-400,before,announce:ids['thread-announce'].textContent};
 if(!ids['new-messages'].hidden){
   const firstNew=thread().children.find(n=>n.dataset.seq==='61');
   ids['new-messages-button'].click();
   out.jump={hidden:ids['new-messages'].hidden,intoView:firstNew.scrolledIntoView,focused:firstNew.focused};
 }
 console.log(JSON.stringify(out));process.exit(0);})();
"""

    def run_gap(self, gap: int) -> dict:
        return run_scenario(self, self.SCENARIO.replace("__GAP__", str(gap)))

    def test_within_48_px_the_view_follows_and_the_button_stays_hidden(self) -> None:
        for gap in (0, 47, 48):
            with self.subTest(gap=gap):
                seen = self.run_gap(gap)
                self.assertEqual(53, seen["count"])
                self.assertTrue(seen["hidden"])
                self.assertEqual(seen["bottom"], seen["top"])

    def test_more_than_48_px_up_shows_new_messages_and_the_button_jumps_to_the_first_new_one(self) -> None:
        for gap in (49, 400):
            with self.subTest(gap=gap):
                seen = self.run_gap(gap)
                self.assertEqual(53, seen["count"])
                self.assertFalse(seen["hidden"])
                self.assertNotEqual(seen["bottom"], seen["top"])                                # the view did not move under the person's eyes
                self.assertEqual("3 new messages in this project.", seen["announce"])
                self.assertEqual({"hidden": True, "intoView": 1, "focused": 1}, seen["jump"])

    def test_one_announcement_per_poll_whether_the_person_is_scrolled_up_or_at_the_bottom(self) -> None:
        scenario = r"""
(async()=>{
 setMessages(60);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const t=ids.thread;t.scrollTop=t.scrollHeight-400-__GAP__;fire(t,'scroll',{});
 const before=budget.live.length;
 for(let i=61;i<=63;i++)world.messages.push(mkMessage(i));world.project.latest_seq=63;
 ids.refresh.click();await sleep(150);
 console.log(JSON.stringify({live:budget.live.slice(before),announce:ids['thread-announce'].textContent,after:t.getAttribute('aria-live')}));process.exit(0);})();
"""
        up = run_scenario(self, scenario.replace("__GAP__", "400"))
        self.assertEqual((["off"], "3 new messages in this project.", "polite"), (up["live"], up["announce"], up["after"]))      # the nodes are added quietly; the count is said once
        bottom = run_scenario(self, scenario.replace("__GAP__", "0"))
        self.assertEqual((["polite"], ""), (bottom["live"], bottom["announce"]))                                                  # the log reads them out; no second announcement

    def test_scrolling_back_to_the_bottom_hides_the_button(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setMessages(60);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const t=ids.thread;t.scrollTop=100;fire(t,'scroll',{});
 world.messages.push(mkMessage(61));world.project.latest_seq=61;ids.refresh.click();await sleep(120);
 const shown=!ids['new-messages'].hidden;
 t.scrollTop=t.scrollHeight;fire(t,'scroll',{});
 console.log(JSON.stringify({shown,hiddenAfter:ids['new-messages'].hidden}));process.exit(0);})();
""")
        self.assertEqual((True, True), (seen["shown"], seen["hiddenAfter"]))

    def test_a_burst_of_new_messages_is_announced_once_as_a_count(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setMessages(60);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const t=ids.thread;t.scrollTop=t.scrollHeight;fire(t,'scroll',{});
 for(let i=61;i<=70;i++)world.messages.push(mkMessage(i));world.project.latest_seq=70;
 ids.refresh.click();await sleep(30);
 const during=t.getAttribute('aria-live');await sleep(150);
 console.log(JSON.stringify({count:thread().children.length,announce:ids['thread-announce'].textContent,during,after:t.getAttribute('aria-live'),hidden:ids['new-messages'].hidden}));process.exit(0);})();
""")
        self.assertEqual(60, seen["count"])
        self.assertEqual("10 new messages in this project.", seen["announce"])
        self.assertEqual("polite", seen["after"])
        self.assertTrue(seen["hidden"])

    def test_the_thread_is_read_again_only_when_the_project_says_there_is_more(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setMessages(5);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const before=world.reads.filter(u=>u.includes('/messages')).length;
 ids.refresh.click();await sleep(120);
 console.log(JSON.stringify({before,after:world.reads.filter(u=>u.includes('/messages')).length}));process.exit(0);})();
""")
        self.assertEqual(seen["before"], seen["after"])


class SearchTests(unittest.TestCase):
    def test_search_lists_matches_newest_first_and_a_choice_loads_the_page_around_it(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setMessages(300,i=>(i===10||i===250)?{body:'the NEEDLE is here '+i}:{});
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 ids['search-text'].value='needle';fire(ids['search-form'],'submit',{});await sleep(80);
 const results=all(ids['search-results'],x=>x.tag==='button');
 const out={n:results.length,texts:results.map(b=>b.children[2].textContent),summary:ids['search-results'].children[0].textContent,warn:all(ids['search-results'],x=>x.className==='warning').length,
   asked:world.reads.filter(u=>u.includes('/messages/search'))};
 results[1].click();await sleep(100);
 const items=thread().children;
 const target=items.find(n=>n.dataset.seq==='10');
 out.jump={first:items[0].dataset.seq,last:items[items.length-1].dataset.seq,count:items.length,intoView:target.scrolledIntoView,focused:target.focused,bar:ids['thread-jump'].hidden,newHidden:ids['new-messages'].hidden,
   asked:budget.fetches.slice(-1)[0].url.replace('/api/v1/work-projects/__PROJECT__','')};
 const sizeBefore=items.length;world.messages.push(mkMessage(301));world.project.latest_seq=301;ids.refresh.click();await sleep(120);
 out.pausedAt=thread().children.length-sizeBefore;                       // a window of older messages is not extended by polling
 ids['thread-latest'].click();await sleep(100);
 out.back={last:thread().children[thread().children.length-1].dataset.seq,bar:ids['thread-jump'].hidden,count:thread().children.length};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(2, seen["n"])
        self.assertEqual(["the NEEDLE is here 250", "the NEEDLE is here 10"], seen["texts"])
        self.assertIn("2 messages contain", seen["summary"])
        self.assertEqual(0, seen["warn"])
        self.assertEqual(["/api/v1/work-projects/__PROJECT__/messages/search?q=needle&limit=50".replace("__PROJECT__", PROJECT)], seen["asked"])
        jump = seen["jump"]
        self.assertEqual(("1", "35", 35, 1, 1, False, True), (jump["first"], jump["last"], jump["count"], jump["intoView"], jump["focused"], jump["bar"], jump["newHidden"]))
        self.assertEqual("/messages?before=36&limit=50", jump["asked"])
        self.assertEqual(0, seen["pausedAt"])
        self.assertEqual(("301", True), (seen["back"]["last"], seen["back"]["bar"]))

    def test_an_incomplete_search_says_older_messages_were_not_searched_and_empty_and_failed_searches_say_so(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setMessages(20);world.searchComplete=false;
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const out={};
 ids['search-text'].value='message 1';fire(ids['search-form'],'submit',{});await sleep(80);
 out.warn=all(ids['search-results'],x=>x.className==='warning').map(n=>n.textContent);
 ids['search-text'].value='no such words';fire(ids['search-form'],'submit',{});await sleep(80);out.none=ids['search-results'].textContent;
 ids['search-text'].value='   ';fire(ids['search-form'],'submit',{});await sleep(40);out.blank=ids['search-results'].textContent;
 world.projectStatus=500;ids['search-text'].value='x';fire(ids['search-form'],'submit',{});await sleep(80);out.failed=ids['search-results'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["Older messages were not searched. Only the newest 20,000 messages are looked at."], seen["warn"])
        self.assertIn("No message contains", seen["none"])
        self.assertIn("Type some words", seen["blank"])
        self.assertIn("did not work", seen["failed"])
        self.assertIn("Try again", seen["failed"])


# ---------------------------------------------------------------------------------------------------- R4: the Queued box
QUEUE_SETUP = r"""
const long='A long instruction. '.repeat(30);
world.instructions=[
 {instruction_id:'in-0000000000000001',position:1,text:'Then update the changelog.',author_id:'p-alice',state:'QUEUED',reason_code:null,request_id:null,created_at:'t',state_at:'t'},
 {instruction_id:'in-0000000000000002',position:2,text:long,author_id:'member-bob',state:'QUEUED',reason_code:null,request_id:null,created_at:'t',state_at:'t'},
 {instruction_id:'in-0000000000000003',position:3,text:'Running now',author_id:'member-bob',state:'STARTED',reason_code:null,request_id:'rq-aaaaaaaaaaaaaaaa',created_at:'t',state_at:'t'},
 {instruction_id:'in-0000000000000004',position:4,text:'Already done',author_id:'member-bob',state:'APPLIED',reason_code:null,request_id:null,created_at:'t',state_at:'t'},
 {instruction_id:'in-0000000000000005',position:5,text:'Taken back',author_id:'p-alice',state:'WITHDRAWN',reason_code:'withdrawn',request_id:null,created_at:'t',state_at:'t'}];
world.project.queued_instructions=2;
const rows=()=>ids['queued-list'].children;
const withdraws=()=>rows().map(r=>all(r,x=>x.tag==='button'&&x.textContent==='Withdraw').length);
"""


class QueuedBoxTests(unittest.TestCase):
    def test_the_box_lists_queued_and_started_messages_with_position_state_and_author(self) -> None:
        seen = run_scenario(self, QUEUE_SETUP + r"""
(async()=>{
 setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const closed={title:ids['queued-title'].textContent,sub:ids['queued-sub'].textContent,open:ids['queued-toggle'].getAttribute('aria-expanded'),listHidden:ids['queued-list'].hidden,rows:rows().length,disabled:ids['queued-toggle'].disabled};
 ids['queued-toggle'].click();
 const out={closed,title:ids['queued-title'].textContent,sub:ids['queued-sub'].textContent,open:ids['queued-toggle'].getAttribute('aria-expanded'),listHidden:ids['queued-list'].hidden,n:rows().length,
   pos:rows().map(r=>r.children[0].textContent),texts:rows().map(r=>r.children[1].children[0].textContent.slice(0,24)),meta:rows().map(r=>all(r,x=>x.className==='queued-meta quiet')[0].textContent),
   clamp:rows().map(r=>r.children[1].children[0].className),showAll:rows().map(r=>all(r,x=>x.tag==='button'&&(x.textContent==='Show all'||x.textContent==='Show less')).map(b=>b.textContent)),withdraws:withdraws()};
 all(rows()[1],x=>x.tag==='button'&&x.textContent==='Show all')[0].click();
 out.expanded={clamp:rows()[1].children[1].children[0].className,label:all(rows()[1],x=>x.tag==='button'&&x.textContent==='Show less').length,full:rows()[1].children[1].children[0].textContent.length===long.length};
 ids['queued-toggle'].click();out.collapsed={open:ids['queued-toggle'].getAttribute('aria-expanded'),hidden:ids['queued-list'].hidden,title:ids['queued-title'].textContent};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Queued (3)", "They run after the current step.", "false", True, 0, False), (seen["closed"]["title"], seen["closed"]["sub"], seen["closed"]["open"], seen["closed"]["listHidden"], seen["closed"]["rows"], seen["closed"]["disabled"]))   # a header until opened
        self.assertEqual(("Queued (3)", "They run after the current step.", "true", False, 3), (seen["title"], seen["sub"], seen["open"], seen["listHidden"], seen["n"]))
        self.assertEqual(["1", "2", "3"], seen["pos"])
        self.assertEqual(["Then update the changelo", "A long instruction. A lo", "Running now"], seen["texts"])
        self.assertEqual(["Waiting in line · Added by you", "Waiting in line · Added by a person", "Started · Added by a person · a request is working on it"], seen["meta"])
        self.assertEqual(["queued-text", "queued-text clamped", "queued-text"], seen["clamp"])    # three lines at most until "Show all"
        self.assertEqual([[], ["Show all"], []], seen["showAll"])
        self.assertEqual({"clamp": "queued-text", "label": 1, "full": True}, seen["expanded"])
        self.assertEqual(("false", True, "Queued (3)"), (seen["collapsed"]["open"], seen["collapsed"]["hidden"], seen["collapsed"]["title"]))

    def test_withdraw_is_offered_to_the_author_or_an_owner_while_the_message_is_still_waiting(self) -> None:
        owner = run_scenario(self, QUEUE_SETUP + r"""
(async()=>{setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);ids['queued-toggle'].click();console.log(JSON.stringify({w:withdraws()}));process.exit(0);})();
""")
        self.assertEqual([1, 1, 0], owner["w"])                                                 # an owner: every waiting message; never one that already started
        collaborator = run_scenario(self, QUEUE_SETUP + r"""
(async()=>{world.project.role='collaborator';setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);ids['queued-toggle'].click();console.log(JSON.stringify({w:withdraws()}));process.exit(0);})();
""")
        self.assertEqual([1, 0, 0], collaborator["w"])                                          # a collaborator: only their own
        viewer = run_scenario(self, QUEUE_SETUP + r"""
(async()=>{world.project.role='viewer';setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);ids['queued-toggle'].click();console.log(JSON.stringify({w:withdraws()}));process.exit(0);})();
""")
        self.assertEqual([0, 0, 0], viewer["w"])
        token_only = run_scenario(self, QUEUE_SETUP + r"""
(async()=>{setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);ids['queued-toggle'].click();console.log(JSON.stringify({w:withdraws()}));process.exit(0);})();
""", actions=["task.cancel"])
        self.assertEqual([0, 0, 0], token_only["w"])                                            # a sign-in that cannot send work cannot withdraw

    def test_withdraw_asks_first_states_what_happens_and_sends_the_intent_with_the_digest(self) -> None:
        seen = run_scenario(self, QUEUE_SETUP + r"""
(async()=>{
 setMessages(3);world.facts={instruction_id:'in-0000000000000001',exists:true,state:'QUEUED'};
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);ids['queued-toggle'].click();
 all(rows()[0],x=>x.tag==='button'&&x.textContent==='Withdraw')[0].click();await sleep(80);
 const out={title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,body:ids['sheet-body'].textContent,confirm:ids['sheet-confirm'].textContent,disabled:ids['sheet-confirm'].disabled,hidden:ids['action-sheet'].hidden,posted:world.intents.length};
 ids['sheet-confirm'].click();await sleep(150);
 out.posts=posts();out.status=ids['project-status'].textContent;out.sheetHidden=ids['action-sheet'].hidden;
 out.after={title:ids['queued-title'].textContent,n:rows().length};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Withdraw this queued message", "Withdraw it", False, False, 0), (seen["title"], seen["confirm"], seen["disabled"], seen["hidden"], seen["posted"]))   # nothing is sent until the person confirms
        self.assertIn("will not run", seen["intro"])
        self.assertIn("Then update the changelog.", seen["body"])
        post = seen["posts"][0]
        self.assertEqual(("project.instruction.withdraw", "in-0000000000000001", {}, "d" * 64), (post["intent"], post["target"], post["params"], post["digest"]))
        self.assertRegex(post["key"], r"^ui-[0-9a-f]{32}$")
        self.assertIn("Withdrawn.", seen["status"])
        self.assertTrue(seen["sheetHidden"])
        self.assertEqual(("Queued (2)", 2), (seen["after"]["title"], seen["after"]["n"]))      # read again: the withdrawn message is gone from the box

    def test_a_message_that_already_started_cannot_be_withdrawn_and_the_sheet_says_so(self) -> None:
        seen = run_scenario(self, QUEUE_SETUP + r"""
(async()=>{
 setMessages(3);world.facts={instruction_id:'in-0000000000000001',exists:true,state:'STARTED'};
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);ids['queued-toggle'].click();
 all(rows()[0],x=>x.tag==='button'&&x.textContent==='Withdraw')[0].click();await sleep(80);
 console.log(JSON.stringify({error:ids['sheet-error'].textContent,hidden:ids['sheet-error'].hidden,disabled:ids['sheet-confirm'].disabled,posted:world.intents.length}));process.exit(0);})();
""")
        self.assertFalse(seen["hidden"])
        self.assertIn("already started or ended", seen["error"])
        self.assertIn("use Steer", seen["error"])
        self.assertEqual((True, 0), (seen["disabled"], seen["posted"]))

    def test_an_empty_box_collapses_to_its_header(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 console.log(JSON.stringify({title:ids['queued-title'].textContent,sub:ids['queued-sub'].textContent,open:ids['queued-toggle'].getAttribute('aria-expanded'),hidden:ids['queued-list'].hidden,disabled:ids['queued-toggle'].disabled,rows:ids['queued-list'].children.length}));process.exit(0);})();
""")
        self.assertEqual(("Nothing queued", "", "false", True, True, 0), (seen["title"], seen["sub"], seen["open"], seen["hidden"], seen["disabled"], seen["rows"]))


# ---------------------------------------------------------------------------------------------------- R5: the composer
COMPOSER = r"""
const send=async(value,extra)=>{type(value);const e=key(ids['msg-text'],'Enter',extra);await sleep(150);return e;};
const view=()=>({send:ids['msg-send'].textContent,sendDisabled:ids['msg-send'].disabled,steerDisabled:ids['mode-steer'].disabled,queuePressed:ids['mode-queue'].getAttribute('aria-pressed'),steerPressed:ids['mode-steer'].getAttribute('aria-pressed'),
  hint:ids['msg-enter'].textContent,groupHidden:ids['mode-wrap'].hidden,note:ids['composer-note'].textContent,noteHidden:ids['composer-note'].hidden,boxDisabled:ids['msg-text'].disabled,
  error:ids['msg-error'].textContent,errorHidden:ids['msg-error'].hidden,text:ids['msg-text'].value,count:ids['msg-count'].textContent,steerNote:ids['steer-note'].textContent,steerNoteHidden:ids['steer-note'].hidden,status:ids['project-status'].textContent});
const open=async()=>{setMessages(5);start(process.argv[1],'/work/__PROJECT__');await sleep(150);};
const RQ='rq-aaaaaaaaaaaaaaaa';
"""


class ComposerTests(unittest.TestCase):
    def test_enter_queues_under_the_default_preference_and_the_message_shows_at_once_in_the_box(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{
 await open();const out={start:view()};
 type('Then update the changelog.');out.typed=view().count;
 const e=await send('Then update the changelog.');
 out.prevented=e.prevented===true;out.posts=posts();out.reads=world.reads.filter(u=>u.includes('/precondition'));
 out.after=view();out.box={title:ids['queued-title'].textContent,rows:ids['queued-list'].children.length,text:ids['queued-list'].children[0]&&ids['queued-list'].children[0].children[1].children[0].textContent,
   meta:ids['queued-list'].children[0]&&all(ids['queued-list'].children[0],x=>x.className==='queued-meta quiet')[0].textContent};
 out.focus=doc.activeElement===ids['msg-text'];
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Send", "Enter sends your message", "true", "false", True), (seen["start"]["send"], seen["start"]["hint"], seen["start"]["queuePressed"], seen["start"]["steerPressed"], seen["start"]["groupHidden"]))      # nothing is running: the Queue and Steer group is hidden and the hint names no choice
        self.assertEqual("26 of 20,000 characters", seen["typed"])
        self.assertTrue(seen["prevented"])
        self.assertEqual(1, len(seen["posts"]))
        post = seen["posts"][0]
        self.assertEqual(("project.instruction.queue", PROJECT, {"text": "Then update the changelog."}, "d" * 64), (post["intent"], post["target"], post["params"], post["digest"]))
        self.assertRegex(post["key"], r"^ui-[0-9a-f]{32}$")
        self.assertEqual([f"/api/v1/intents/precondition?type=project.instruction.queue&target={PROJECT}"], seen["reads"])
        self.assertEqual(("", "0 of 20,000 characters", "Queued. It runs after the current step."), (seen["after"]["text"], seen["after"]["count"], seen["after"]["status"]))   # the box is cleared at once
        self.assertEqual(("Queued (1)", 1, "Then update the changelog.", "Waiting in line · Added by you"), (seen["box"]["title"], seen["box"]["rows"], seen["box"]["text"], seen["box"]["meta"]))
        self.assertTrue(seen["focus"])
        self.assertEqual("", seen["after"]["steerNote"])                                          # a plain queue leaves the steer note empty

    def test_shift_enter_adds_a_line_and_sends_nothing(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{await open();type('a');const e=key(ids['msg-text'],'Enter',{shiftKey:true});await sleep(100);
 const composing=key(ids['msg-text'],'Enter',{isComposing:true});await sleep(100);const other=key(ids['msg-text'],'a');await sleep(50);
 console.log(JSON.stringify({prevented:e.prevented===true,composing:composing.prevented===true,other:other.prevented===true,posts:posts().length}));process.exit(0);})();
""")
        self.assertEqual((False, False, False, 0), (seen["prevented"], seen["composing"], seen["other"], seen["posts"]))

    def test_the_send_button_and_a_form_submit_send_the_same_message(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{await open();type('From the button');fire(ids.composer,'submit',{});await sleep(150);console.log(JSON.stringify({posts:posts().map(p=>p.params)}));process.exit(0);})();
""")
        self.assertEqual([{"text": "From the button"}], seen["posts"])

    def test_with_the_steer_preference_and_running_work_enter_steers_without_interrupting_and_a_note_waits_for_the_thread_row(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{
 world.prefs['work.submit_default']='steer';world.project.active_request_id=RQ;
 await open();const out={start:view()};
 await send('Use the new heading style.');
 out.posts=posts();out.reads=world.reads.filter(u=>u.includes('/precondition'));out.after=view();
 world.messages.push(mkMessage(6,{body:'Use the new heading style.',refs:{request:RQ,direction:'dir-0000000000000001'}}));world.project.latest_seq=6;
 ids.refresh.click();await sleep(150);out.settled=view();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Send", "Enter steers your message", "false", "true", False, False), (seen["start"]["send"], seen["start"]["hint"], seen["start"]["queuePressed"], seen["start"]["steerPressed"], seen["start"]["steerDisabled"], seen["start"]["groupHidden"]))
        self.assertEqual(1, len(seen["posts"]))
        post = seen["posts"][0]
        self.assertEqual(("request.direction", "rq-aaaaaaaaaaaaaaaa", {"direction": "Use the new heading style.", "interrupt": False}, "d" * 64), (post["intent"], post["target"], post["params"], post["digest"]))
        self.assertEqual(["/api/v1/intents/precondition?type=request.direction&target=rq-aaaaaaaaaaaaaaaa"], seen["reads"])
        self.assertFalse(seen["after"]["steerNoteHidden"])
        self.assertIn("Direction sent; it reaches the agent at its next checkpoint.", seen["after"]["steerNote"])
        self.assertEqual("", seen["after"]["text"])
        self.assertTrue(seen["settled"]["steerNoteHidden"])                                     # gone once the controller has recorded it in the thread

    def test_the_group_is_hidden_when_nothing_is_running_and_enter_then_queues(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{
 world.prefs['work.submit_default']='steer';
 await open();const out={start:view()};
 ids['mode-steer'].click();out.afterClick=view().steerPressed;
 await send('Plan the next part.');out.posts=posts();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        start = seen["start"]
        self.assertEqual((True, True, "true", "false", "Send"), (start["steerDisabled"], start["groupHidden"], start["queuePressed"], start["steerPressed"], start["send"]))
        self.assertEqual("Enter sends your message", start["hint"])      # even with the Steer preference, the hidden group means no choice is named
        self.assertEqual("false", seen["afterClick"])
        self.assertEqual(["project.instruction.queue"], [post["intent"] for post in seen["posts"]])

    def test_the_person_can_pick_steer_for_one_message_and_the_hint_follows(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{
 world.project.active_request_id=RQ;await open();const out={before:view()};
 ids['mode-steer'].click();out.picked=view();
 await send('Stop and check the tests first.');out.posts=posts();
 ids['mode-queue'].click();out.back=view();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Send", "Enter queues your message", False, False), (seen["before"]["send"], seen["before"]["hint"], seen["before"]["steerDisabled"], seen["before"]["groupHidden"]))
        self.assertEqual(("Send", "Enter steers your message"), (seen["picked"]["send"], seen["picked"]["hint"]))
        self.assertEqual(["request.direction"], [post["intent"] for post in seen["posts"]])
        self.assertEqual(("Send", "Enter queues your message"), (seen["back"]["send"], seen["back"]["hint"]))

    def test_when_the_preference_cannot_be_read_enter_queues_and_the_hint_says_so(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{
 world.prefsStatus=500;world.project.active_request_id=RQ;
 await open();const out={start:view()};
 await send('Hello');out.posts=posts();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("Send", seen["start"]["send"])
        self.assertIn("could not be read", seen["start"]["hint"])
        self.assertIn("Enter queues", seen["start"]["hint"])
        self.assertEqual(["project.instruction.queue"], [post["intent"] for post in seen["posts"]])

    def test_the_hint_names_the_account_page_for_changing_the_choice(self) -> None:
        html = page_text("dashboard.html")
        self.assertIn("· Shift+Enter adds a line · <a href=\"/account#prefs-heading\">Change this in your Account preferences</a>", html)

    def test_a_viewer_cannot_send_and_the_page_says_why(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{
 world.project.role='viewer';world.project.active_request_id=RQ;
 await open();const out={start:view()};
 await send('I would like to add something.');out.posts=posts();out.after=view();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        start = seen["start"]
        self.assertEqual((True, True, True, False, "Viewers can read this project but not send to it."), (start["boxDisabled"], start["sendDisabled"], start["steerDisabled"], start["noteHidden"], start["note"]))
        self.assertEqual([], seen["posts"])
        self.assertIn("Viewers can read this project", seen["after"]["error"])                 # even a key press that reaches the handler is refused in words

    def test_a_project_that_is_not_active_takes_no_messages_and_says_why(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{
 world.project.state='COMPLETED';
 await open();const out={start:view()};
 await send('More please.');out.posts=posts();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((True, True, False), (seen["start"]["boxDisabled"], seen["start"]["sendDisabled"], seen["start"]["noteHidden"]))
        self.assertIn("This project is completed, so it takes no new messages.", seen["start"]["note"])
        self.assertIn("Start a new project from the Work page.", seen["start"]["note"])
        self.assertEqual([], seen["posts"])

    def test_a_sign_in_that_cannot_send_work_cannot_use_the_composer(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{await open();console.log(JSON.stringify({start:view()}));process.exit(0);})();
""", actions=["task.cancel"])
        self.assertTrue(seen["start"]["boxDisabled"])
        self.assertIn("can read this project but not send to it", seen["start"]["note"])

    def test_an_empty_message_is_not_sent(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{await open();await send('   \n ');console.log(JSON.stringify({posts:posts().length,error:view().error,reads:world.reads.filter(u=>u.includes('/precondition')).length}));process.exit(0);})();
""")
        self.assertEqual((0, 0), (seen["posts"], seen["reads"]))
        self.assertIn("Write a message first", seen["error"])

    def test_a_message_of_twenty_thousand_characters_is_sent_whole(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{await open();await send('é'.repeat(20000));const v=view();console.log(JSON.stringify({posts:posts().map(p=>p.params.text.length),error:v.errorHidden}));process.exit(0);})();
""")
        self.assertEqual(([20000], True), (seen["posts"], seen["error"]))                       # (the controller accepts the large body for a queued message too)


class ComposerErrorTests(unittest.TestCase):
    def failed(self, status: int, body: str, *, setup: str = "") -> dict:
        return run_scenario(self, COMPOSER + r"""
(async()=>{
 __SETUP__
 await open();
 world.intentStatus=__STATUS__;world.intentBody=__BODY__;
 await send('Please keep this text.');
 const out={v:view(),posts:posts(),projectReads:world.reads.filter(u=>u.endsWith('/work-projects/__PROJECT__')).length};
 world.intentStatus=200;world.intentBody=null;
 console.log(JSON.stringify(out));process.exit(0);})();
""".replace("__SETUP__", setup).replace("__STATUS__", str(status)).replace("__BODY__", body))

    def test_a_stale_precondition_reads_the_project_again_keeps_the_text_and_never_resends(self) -> None:
        seen = self.failed(412, "{message:'This changed since you looked.'}")
        self.assertEqual(1, len(seen["posts"]))                                                 # one attempt; nothing is sent again behind the person's back
        self.assertIn("changed while you were writing", seen["v"]["error"])
        self.assertIn("nothing was sent", seen["v"]["error"])
        self.assertIn("select Send once more", seen["v"]["error"])
        self.assertEqual("Please keep this text.", seen["v"]["text"])
        self.assertGreaterEqual(seen["projectReads"], 2)                                        # the project was read again to show what changed

    def test_a_full_queue_and_a_refusal_are_said_in_the_controllers_plain_words_with_the_next_step(self) -> None:
        full = self.failed(422, "{error:{message:'This project already has 50 instructions waiting. Wait for some to start, or withdraw one. Nothing was queued.'}}")
        self.assertIn("This project already has 50 instructions waiting.", full["v"]["error"])
        self.assertIn("still in the box", full["v"]["error"])
        self.assertEqual("Please keep this text.", full["v"]["text"])
        conflict = self.failed(409, "{message:'The project already has 50 messages waiting.'}")
        self.assertIn("already has 50 messages waiting", conflict["v"]["error"])
        self.assertIn("Nothing was sent", conflict["v"]["error"])
        self.assertIn("Withdraw a waiting message in the Queued box", conflict["v"]["error"])
        self.assertEqual(1, len(conflict["posts"]))

    def test_a_refused_permission_says_what_failed_why_and_what_to_do(self) -> None:
        seen = self.failed(403, "{}")
        self.assertIn("not allowed to send to this project", seen["v"]["error"])
        self.assertIn("nothing was sent", seen["v"]["error"])
        self.assertIn("Ask a project owner for the collaborator role", seen["v"]["error"])
        self.assertEqual("Please keep this text.", seen["v"]["text"])

    def test_an_answer_the_page_has_no_special_words_for_still_says_nothing_was_sent(self) -> None:
        seen = self.failed(500, "{}")
        self.assertIn("status 500", seen["v"]["error"])
        self.assertIn("nothing was sent", seen["v"]["error"])
        rate = self.failed(429, "{}")
        self.assertIn("too quickly", rate["v"]["error"])

    def test_no_answer_keeps_the_message_and_a_second_try_sends_the_same_key_and_digest_once_more_safely(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{
 await open();
 world.intentThrow=true;
 await send('Do not lose this.');
 const first=view();
 await send('Do not lose this.');
 const second=view();
 console.log(JSON.stringify({first:first.error,firstText:first.text,posts:posts(),reads:world.reads.filter(u=>u.includes('/precondition')).length,secondText:second.text,secondError:second.errorHidden,box:ids['queued-title'].textContent}));process.exit(0);})();
""")
        self.assertIn("not known whether your message was sent", seen["first"])
        self.assertIn("send it as the same message", seen["first"])      # FC-37.1 (R2): no longer promises it "cannot be sent twice"; it says what holds from this page and that a reload may send it again
        self.assertIn("after a reload", seen["first"])
        self.assertNotIn("cannot be sent twice", seen["first"])
        self.assertEqual("Do not lose this.", seen["firstText"])
        self.assertEqual(2, len(seen["posts"]))
        self.assertEqual((seen["posts"][0]["key"], seen["posts"][0]["digest"]), (seen["posts"][1]["key"], seen["posts"][1]["digest"]))      # the same request, so the controller can recognize it
        self.assertEqual(1, seen["reads"])                                                      # the state was read once for both
        self.assertEqual(("", True, "Queued (1)"), (seen["secondText"], seen["secondError"], seen["box"]))

    def test_changed_words_after_no_answer_are_a_new_message_with_a_new_key(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{await open();world.intentThrow=true;await send('First words.');await send('Other words.');console.log(JSON.stringify({keys:posts().map(p=>p.key)}));process.exit(0);})();
""")
        self.assertEqual(2, len(set(seen["keys"])))

    def test_the_state_cannot_be_read_so_nothing_is_sent(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{await open();world.preconditionStatus=500;await send('Words.');const v=view();console.log(JSON.stringify({posts:posts().length,error:v.error,text:v.text}));process.exit(0);})();
""")
        self.assertEqual(0, seen["posts"])
        self.assertIn("could not read the project's current state, so nothing was sent", seen["error"])
        self.assertIn("still in the box", seen["error"])
        self.assertEqual("Words.", seen["text"])

    def test_the_error_goes_away_when_the_person_edits_the_message(self) -> None:
        seen = run_scenario(self, COMPOSER + r"""
(async()=>{await open();world.intentStatus=403;await send('x');const shown=view().errorHidden;type('xy');console.log(JSON.stringify({shown,after:view().errorHidden}));process.exit(0);})();
""")
        self.assertEqual((False, True), (seen["shown"], seen["after"]))


# ---------------------------------------------------------------------------------------------------- R6: the greeting
class GreetingTests(unittest.TestCase):
    def greeting(self, clock: str, *, account: str = "{name:'Ada',role:'operator',state:'active'}") -> str:
        return run_scenario(self, r"""
(async()=>{
 setClock('__CLOCK__');world.session.account=__ACCOUNT__;
 start(process.argv[1],'/work');await sleep(120);
 console.log(JSON.stringify({text:ids.greeting.textContent,reads:world.reads.filter(u=>!u.startsWith('/api/v1/session')&&!u.startsWith('/api/v1/requests')&&!u.startsWith('/api/v1/attention')&&!u.startsWith('/api/v1/repositories')&&!u.startsWith('/api/v1/capabilities')),
   model:world.intents.length}));process.exit(0);})();
""".replace("__CLOCK__", clock).replace("__ACCOUNT__", account))["text"]

    def test_the_headline_names_the_signed_in_person_and_no_longer_follows_the_browser_clock(self) -> None:
        # FC-31.5 (D-108): the time-of-day greeting is replaced by the "New project" headline; the same clocks as before now all give the same words
        for clock in ("2026-10-26T05:00:00", "2026-10-26T11:59:00", "2026-10-26T12:00:00", "2026-10-26T17:59:00", "2026-10-26T18:00:00", "2026-10-26T23:30:00", "2026-10-26T02:00:00"):
            with self.subTest(clock=clock):
                self.assertEqual("Hello, Ada. What would you like to build?", self.greeting(clock))

    def test_without_a_name_the_headline_has_no_name_and_a_name_is_text(self) -> None:
        self.assertEqual("Hello. What would you like to build?", self.greeting("2026-10-26T09:00:00", account="null"))
        self.assertEqual("Hello, <b>Ada</b>. What would you like to build?", self.greeting("2026-10-26T09:00:00", account="{name:'<b>Ada</b>',role:'operator',state:'active'}"))

    def test_the_greeting_makes_no_request_of_its_own(self) -> None:
        seen = run_scenario(self, r"""
(async()=>{
 setClock('2026-10-26T09:00:00');start(process.argv[1],'/work');await sleep(120);
 console.log(JSON.stringify({reads:world.reads.filter(u=>/greet|model|hello|welcome/i.test(u)),intents:world.intents.length}));process.exit(0);})();
""")
        self.assertEqual(([], 0), (seen["reads"], seen["intents"]))
        js = (TEMPLATES / "dashboard.js").read_text()
        body = js[js.index("function greetingText()"):js.index("/* ---- the project: header, reads ---- */")]
        self.assertNotIn("fetch", body)
        self.assertNotIn("apiGet", body)


# ---------------------------------------------------------------------------------------------------- R7: the Account preference
PREFS = PAGE_NODE + ACCOUNT_VIEW + r"""
const prefs={value:'queue',status:200};
const R=()=>routes(null);
function routes2(){
  return Object.assign(routes(),{'/api/v1/preferences':()=>prefs.status===200?response(200,{schema_version:'1.0',preferences:{'work.submit_default':prefs.value},versions:{'work.submit_default':0},defaults:{'work.submit_default':'queue'}}):response(prefs.status,{message:'no'})});
}
"""


class AccountPreferenceTests(unittest.TestCase):
    def test_the_account_page_reads_the_choice_and_saves_it_through_the_intent(self) -> None:
        seen = node(self, PREFS + r"""
(async()=>{
 const out={};session['forgecommand.token']=SESSION_CRED;
 prefs.value='steer';
 boot(process.argv[1],makeWindow({pathname:'/account'}),routes2(),SHELL);E('prefs-queue').value='queue';E('prefs-steer').value='steer';await sleep(80);
 out.read={queue:E('prefs-queue').checked,steer:E('prefs-steer').checked,status:E('prefs-status').textContent,asked:calls.filter(c=>c.url==='/api/v1/preferences').length};
 answers['preference.set']=env=>({status:200,body:{outcome:'SUCCEEDED',result:{key:'work.submit_default',value:env.params.value,version:1,changed:true}}});
 E('prefs-queue').checked=true;(E('prefs-queue').listeners.change||[]).forEach(f=>f({}));await sleep(80);
 out.saved={intents:intents.filter(i=>i.intent_type==='preference.set'),status:E('prefs-status').textContent,error:E('prefs-error').hidden,queue:E('prefs-queue').checked,
   precondition:calls.filter(c=>c.url.startsWith('/api/v1/intents/precondition?type=preference.set')).map(c=>c.url)};
 console.log(JSON.stringify(out));process.exit(0);})();
""", "account.js")
        self.assertEqual((False, True, 1), (seen["read"]["queue"], seen["read"]["steer"], seen["read"]["asked"]))
        self.assertIn("steer the running work", seen["read"]["status"])
        intents = seen["saved"]["intents"]
        self.assertEqual(1, len(intents))
        self.assertEqual(("preference.set", "work.submit_default", {"value": "queue"}, "f" * 64), (intents[0]["intent_type"], intents[0]["target"], intents[0]["params"], intents[0]["precondition_digest"]))
        self.assertEqual("Saved. Pressing Enter in Work will queue your message. A project already open in Work uses this after you select Refresh there.", seen["saved"]["status"])
        self.assertTrue(seen["saved"]["error"])
        self.assertEqual(["/api/v1/intents/precondition?type=preference.set&target=work.submit_default"], seen["saved"]["precondition"])

    def test_a_refused_or_unreachable_save_and_an_unreadable_choice_say_so_in_plain_words(self) -> None:
        seen = node(self, PREFS + r"""
(async()=>{
 const out={};session['forgecommand.token']=SESSION_CRED;
 boot(process.argv[1],makeWindow({pathname:'/account'}),routes2(),SHELL);E('prefs-queue').value='queue';E('prefs-steer').value='steer';await sleep(80);
 answers['preference.set']=()=>({status:422,body:{outcome:'FAILED',error:{message:'That choice is not one of the allowed values.'}}});
 E('prefs-steer').checked=true;E('prefs-steer').listeners.change.forEach(f=>f({}));await sleep(80);
 out.refused={error:E('prefs-error').textContent,hidden:E('prefs-error').hidden,steer:E('prefs-steer').checked,queue:E('prefs-queue').checked};
 SHELL.act.sendIntent=async()=>{throw new TypeError('down');};
 E('prefs-steer').checked=true;E('prefs-steer').listeners.change.forEach(f=>f({}));await sleep(80);
 out.down=E('prefs-error').textContent;
 prefs.status=500;
 boot(process.argv[1],makeWindow({pathname:'/account'}),routes2(),SHELL);E('prefs-queue').value='queue';E('prefs-steer').value='steer';await sleep(80);
 out.unreadable={status:E('prefs-status').textContent,queue:E('prefs-queue').checked,steer:E('prefs-steer').checked};
 console.log(JSON.stringify(out));process.exit(0);})();
""", "account.js")
        self.assertIn("That choice is not one of the allowed values.", seen["refused"]["error"])
        self.assertIn("Your Enter choice was not changed.", seen["refused"]["error"])
        self.assertEqual((False, True, False), (seen["refused"]["hidden"], seen["refused"]["queue"], seen["refused"]["steer"]))      # the page shows the choice the controller keeps
        self.assertIn("not known whether your choice was saved", seen["down"])
        self.assertIn("could not be read", seen["unreadable"]["status"])
        self.assertIn("Work reads your choice itself.", seen["unreadable"]["status"])
        self.assertEqual((False, False), (seen["unreadable"]["queue"], seen["unreadable"]["steer"]))

    def test_the_account_page_keeps_nothing_in_the_browser_for_it(self) -> None:
        html, collector = parse("account.html")
        js = (TEMPLATES / "account.js").read_text()
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("prefs-section", "prefs-form", "prefs-queue", "prefs-steer", "prefs-status", "prefs-error", "prefs-heading"):
            self.assertIn(needed, ids)
        self.assertIn("When you press Enter in Work", html)
        labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
        self.assertTrue({"prefs-queue", "prefs-steer"} <= labels)
        section = js[js.index("FC-31.1: \"When you press Enter in Work\""):js.index("/* ---- actions ---- */")]
        self.assertNotIn("Storage", section)
        self.assertNotIn("localStorage", page_script(js))
        self.assertNotIn("method:'POST'", section)

    def test_the_account_sentence_for_each_state_matches_what_work_does(self) -> None:
        # row 126: Work reads the choice itself, so a failed read on the Account page says nothing about what Enter does in Work
        seen = node(self, PREFS + r"""
(async()=>{
 const out={};session['forgecommand.token']=SESSION_CRED;
 const go=async table=>{boot(process.argv[1],makeWindow({pathname:'/account'}),table,SHELL);E('prefs-queue').value='queue';E('prefs-steer').value='steer';await sleep(80);return E('prefs-status').textContent;};
 const waiting=routes2();waiting['/api/v1/preferences']=()=>new Promise(()=>{});
 out.pending={status:await go(waiting),queue:!!E('prefs-queue').checked,steer:!!E('prefs-steer').checked};
 prefs.status=500;out.unreadable=await go(routes2());
 const down=routes2();down['/api/v1/preferences']=()=>{throw new TypeError('down');};
 out.down=await go(down);
 prefs.status=200;prefs.value='steer';out.steer=await go(routes2());
 answers['preference.set']=env=>({status:200,body:{outcome:'SUCCEEDED',result:{key:'work.submit_default',value:env.params.value,version:1,changed:true}}});
 E('prefs-steer').checked=true;E('prefs-steer').listeners.change.forEach(f=>f({}));await sleep(80);
 out.saved=E('prefs-status').textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""", "account.js")
        work = run_scenario(self, THREAD_BASE + r"""
(async()=>{
 const out={};setMessages(2);world.project.active_request_id='rq-aaaaaaaaaaaaaaaa';world.prefs={'work.submit_default':'steer'};
 start(process.argv[1],'/work/'+PROJECT);await sleep(120);
 out.readable=doc.getElementById('msg-enter').textContent;
 world.prefs={'work.submit_default':'queue'};
 doc.listeners.visibilitychange.forEach(f=>f({}));await sleep(120);
 out.openPage=doc.getElementById('msg-enter').textContent;
 fire(doc.getElementById('refresh'),'click',{});await sleep(150);
 out.refreshed=doc.getElementById('msg-enter').textContent;
 world.prefsStatus=500;
 fire(doc.getElementById('refresh'),'click',{});await sleep(150);
 out.unreadable=doc.getElementById('msg-enter').textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        # what Work does
        self.assertEqual("Enter steers your message", work["readable"])
        self.assertEqual("Enter steers your message", work["openPage"])      # a choice saved elsewhere is not read again by a poll
        self.assertEqual("Enter queues your message", work["refreshed"])
        self.assertEqual("Enter queues your message (your Enter choice could not be read, so Enter queues)", work["unreadable"])
        # what the Account page says
        self.assertEqual(("", False, False), (seen["pending"]["status"], seen["pending"]["queue"], seen["pending"]["steer"]))
        tail = "Select Refresh to try again. Work reads your choice itself. If it cannot read it either, Enter there queues your message unless you pick Steer."
        self.assertEqual("Your Enter choice could not be read just now, so the choice above is not shown. " + tail, seen["unreadable"])
        self.assertEqual("The controller did not answer, so your Enter choice could not be read. " + tail, seen["down"])
        steer = "Pressing Enter in Work will steer the running work. When there is nothing you can steer, as on a new project, it queues your message."
        self.assertEqual(steer, seen["steer"])
        self.assertEqual("Saved. " + steer + " A project already open in Work uses this after you select Refresh there.", seen["saved"])


# ---------------------------------------------------------------------------------------------------- "Work page unavailable" (row 126)
PANEL = THREAD_BASE + r"""
const words=new Node_('p');const title=new Node_('h2');title.textContent='Work page unavailable';ids['unavailable'].querySelector=sel=>sel==='h2'?title:words;ids['unavailable'].hidden=true;
const E=id=>doc.getElementById(id);
const panel=()=>({shown:!E('unavailable').hidden,title:title.textContent,words:words.textContent,state:E('state').textContent});
const poll=async()=>{doc.listeners.visibilitychange.forEach(f=>f({}));await sleep(120);};
"""


class UnavailablePanelTests(unittest.TestCase):
    def test_the_panel_goes_when_a_poll_loads_the_requests_that_raised_it(self) -> None:
        seen = run_scenario(self, PANEL + r"""
(async()=>{
 const out={};world.requestsStatus=500;
 start(process.argv[1],'/work');await sleep(150);
 out.raised=panel();
 await poll();out.stillFailing=panel();
 world.requestsStatus=200;await poll();out.loaded=panel();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((True, True), (seen["raised"]["shown"], seen["stillFailing"]["shown"]))
        self.assertEqual("Work page unavailable", seen["raised"]["title"])      # R25: a failed read keeps the general title
        self.assertEqual({"shown": False, "state": "Work page loaded."}, {key: seen["loaded"][key] for key in ("shown", "state")})

    def test_in_a_project_the_panel_goes_the_same_way(self) -> None:
        seen = run_scenario(self, PANEL + r"""
(async()=>{
 const out={};setMessages(2);world.requestsStatus=500;
 start(process.argv[1],'/work/'+PROJECT);await sleep(150);
 out.raised=panel();
 world.requestsStatus=200;await poll();out.loaded=panel();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertTrue(seen["raised"]["shown"])
        self.assertEqual({"shown": False, "state": "Project loaded."}, {key: seen["loaded"][key] for key in ("shown", "state")})

    def test_a_panel_raised_by_a_different_failure_is_not_cleared_by_a_poll(self) -> None:
        seen = run_scenario(self, PANEL + r"""
(async()=>{
 const out={};
 start(process.argv[1],'/work');await sleep(150);
 let broken=true;let value='';Object.defineProperty(E('state'),'textContent',{get:()=>value,set:v=>{if(broken&&v==='Loading your work…'){broken=false;throw new Error('the load itself failed');}value=String(v);}});
 fire(E('refresh'),'click',{});await sleep(150);
 out.raised=panel();
 await poll();out.polled=panel();
 fire(E('refresh'),'click',{});await sleep(150);out.refreshed=panel();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((True, True, False), (seen["raised"]["shown"], seen["polled"]["shown"], seen["refreshed"]["shown"]))

    def test_a_404_for_the_requests_says_that_this_address_does_not_serve_them(self) -> None:
        seen = run_scenario(self, PANEL + r"""
(async()=>{
 const out={};world.requestsStatus=404;
 start(process.argv[1],'/work');await sleep(150);
 out.raised=panel();out.summary=E('card-requests-summary').textContent;out.card=E('requests').textContent;
 await poll();out.polled=panel();
 world.requestsStatus=200;await poll();out.loaded=panel();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        absent = "Requests are not available on this connection. Use the signed-in address of the pages to ask or follow requests."
        self.assertEqual({"shown": True, "title": "Open the signed-in address of the pages", "words": "Selecting Refresh here will not bring the requests back.", "state": absent}, seen["raised"])      # R25: its own title, and the body does not repeat the sentence the card shows
        self.assertNotEqual(absent, seen["raised"]["words"])
        self.assertEqual(("Not available on this connection", absent), (seen["summary"], seen["card"]))
        self.assertEqual(seen["raised"], seen["polled"])
        self.assertFalse(seen["loaded"]["shown"])


# ---------------------------------------------------------------------------------------------------- a queued message may be 20,000 characters, whatever they weigh in bytes
class QueuedMessageSizeTests(ProjectWorld):
    def queue(self, device: str, project: str, text: str) -> tuple[int, dict]:
        return self.intent(device, "project.instruction.queue", project, text=text)

    def test_twenty_thousand_characters_are_accepted_through_the_real_service_path_even_when_each_weighs_two_bytes(self) -> None:
        from forgecommand.intents import LARGE_BODY_INTENTS, MAX_NETWORK_BODY_BYTES
        self.assertIn("project.instruction.queue", LARGE_BODY_INTENTS)
        project = self.begin()["work_project_id"]
        for text in ("é" * 20000, "a" * 20000):
            with self.subTest(text[:1]):
                self.assertGreater(len(__import__("json").dumps({"text": text}).encode()), MAX_NETWORK_BODY_BYTES)      # (more than the ordinary body)
                status, body = self.queue("alice-phone", project, text)
                self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        status, _headers, listed = self.get(f"/api/v1/work-projects/{project}/instructions", self.people["alice-phone"])
        self.assertEqual([20000, 20000], [len(item["text"]) for item in listed["instructions"]])

    def test_twenty_thousand_and_one_is_refused_in_the_existing_plain_words(self) -> None:
        project = self.begin()["work_project_id"]
        status, body = self.queue("alice-phone", project, "é" * 20001)
        self.assertEqual(400, status)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        self.assertIn("at most 20000 characters", body["message"])
        self.assertEqual([], self.sql("SELECT 1 FROM project_instructions"))

    def test_the_larger_body_grants_nothing_else(self) -> None:
        project = self.begin()["work_project_id"]
        # another intent of the ordinary class still has the small limit, and a person who may not submit work cannot send the large body at all
        big = self.service.new_envelope("work_project.rename", project, {"name": "x" * 20000})
        status, _headers, body = self.post(big, self.people["alice-phone"])
        self.assertIn(status, (400, 413))
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        status, body = self.try_intent("bob-phone", "project.instruction.queue", project, {"text": "é" * 20000})      # a non-member is still refused like a missing project
        self.assertEqual(404, status)


if __name__ == "__main__":
    unittest.main()
