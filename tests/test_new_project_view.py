"""FC-31.5 (D-108): the Work start view is the approved "New project" chat screen.

The real ``dashboard.js`` runs under node against the fake page and fake controller of ``tests/work_page_world.py`` (and, for the held-key checks, together with the real ``shell.js``).  What is
checked, by acceptance criterion:

* **1, 9** the markup (headline, explanation, ideas, the collapsed lines, the docked box, the closed Options line) and the phone rules.
* **2** an idea fills the box and sends nothing.
* **3** every parameter the old Ask or request form could send is still sent identically (a table: the old form's own lines against the new page).
* **4** Steer is shown, disabled, with its reason, and sends nothing.
* **5** an answer that names the new project opens it; one that does not, or a page that cannot move, stays and says what it said before; the page never sends by itself a second time.
* **6** a refused send, a stale digest, an unknown outcome, a failed upload and a replay each keep the words in the box and are never sent again by the page by itself.
* **7** both collapsed lines show their counts, and the one that needs a person says so while closed.
* **8** a sign-in that may not send work sees the plain statement and no message box, and the lines still read.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.script_rules import page_script
from tests.test_request_pages import parse
from tests.test_review_fixes import page_ids, run_node as run_shell_node
from tests.work_page_world import PROJECT, TEMPLATES, run_scenario
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# the words of names that must never reach the product text, built from parts so this file carries none of them whole
DENIED = ["".join(parts) for parts in (("cla", "ude"), ("anth", "ropic"), ("op", "us"), ("son", "net"), ("hai", "ku"), ("co", "dex"), ("open", "ai"), ("gpt",), ("gem", "ini"), ("lla", "ma"),
                                      ("mis", "tral"), ("ter", "ra"), ("lu", "na"), ("her", "dr"), ("condu", "ctor"))]

OPEN = r"""
const open=async(extra)=>{start(process.argv[1],'/work',extra);await sleep(150);};
const reset=()=>{Object.keys(made).forEach(k=>delete made[k]);doc.listeners={};doc.activeElement=null;world.intents.length=0;world.reads.length=0;budget.assigned.length=0;budget.uploads.length=0;};
const send=async()=>{fire(ids.composer,'submit',{});await sleep(150);};
const enter=async()=>{key(ids['msg-text'],'Enter');await sleep(150);};
const files=async(list)=>{ids['msg-file-input'].files=list;fire(ids['msg-file-input'],'change',{});await sleep(120);};
const submits=()=>world.intents.filter(e=>e.intent_type==='work.submit');
const canon=v=>v===null||typeof v!=='object'?JSON.stringify(v):Array.isArray(v)?'['+v.map(canon).join(',')+']':'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}';
"""


# ---------------------------------------------------------------------------------------------------- 1, 9: the markup, the script's rules and the phone rules
class MarkupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.html, self.collector = parse("dashboard.html")
        self.js = (TEMPLATES / "dashboard.js").read_text()
        self.css = (TEMPLATES / "dashboard.css").read_text()
        self.tags = {attrs["id"]: (tag, attrs) for tag, attrs in self.collector.tags if attrs.get("id")}

    def test_the_start_view_has_the_headline_the_explanation_the_ideas_the_two_lines_and_the_dock_in_that_order(self) -> None:
        order = ['id="greeting"', 'id="work-lead"', 'id="start-chips"', 'id="card-requests"', 'id="card-needs"', 'id="project-capabilities"', 'id="action-status"', 'id="start-dock"']
        positions = [self.html.index(item) for item in order]
        self.assertEqual(sorted(positions), positions)
        start = self.html[self.html.index('<div id="start-view">'):self.html.index('<section id="action-sheet"')]
        for inside in order + ['id="start-composer-slot"', 'id="start-options"', 'id="cloud-choice-local-note"', 'id="work-repository"', 'id="work-group"', 'id="work-risk"', 'id="cloud-choice"', 'id="cloud-projects"']:
            self.assertIn(inside, start, inside)
        self.assertIn('<h2 id="greeting" class="greeting">', self.html)
        self.assertIn("Ask a question or describe the work</p>", self.html)
        self.assertIn("Work is planned first and nothing starts until you confirm the plan.", self.html)      # RC-START-WORDS: in the information text

    def test_everything_that_is_for_a_person_who_can_send_starts_hidden_and_the_options_start_closed(self) -> None:
        for hidden in ("start-dock", "start-lead-line", "start-chips", "page-sub", "start-cannot", "cloud-choice", "cloud-choice-local-note", "cloud-projects", "work-help", "work-files-help"):
            self.assertIn("hidden", self.tags[hidden][1], hidden)
        options = self.tags["start-options"]
        self.assertEqual("details", options[0])
        self.assertNotIn("open", options[1])                                                    # closed until the person opens it
        self.assertIn("Options for this request", self.html)
        self.assertIn("cloud-choice-local-note", self.html[self.html.index('id="start-dock"'):self.html.index('id="start-options"')])      # the warning is outside the closed line, so it is read without opening anything

    def test_the_two_lines_are_collapsed_buttons_with_their_count_and_their_content_is_hidden(self) -> None:
        for key, title in (("requests", "Your requests"), ("needs", "User attention required")):
            toggle = self.tags[f"card-{key}-toggle"][1]
            self.assertEqual(("button", "false", f"card-{key}-body"), (self.tags[f"card-{key}-toggle"][0], toggle["aria-expanded"], toggle["aria-controls"]))
            self.assertIn("hidden", self.tags[f"card-{key}-body"][1])
            self.assertIn(f"card-{key}-summary", toggle["aria-describedby"])                       # a screen reader hears the count after the title
            self.assertIn(f'class="card-title">{title}</span>', self.html)
            self.assertIn("card", self.tags[f"card-{key}"][1]["class"].split())
            self.assertIn(f'data-card="{key}"', self.html)
        self.assertIn("requests-meta", self.html[self.html.index('id="card-requests-body"'):])      # what was in the old panel is in the body

    def test_steer_has_no_reason_line_because_the_group_is_hidden_when_it_cannot_be_used(self) -> None:
        self.assertNotIn("aria-describedby", self.tags["mode-steer"][1])
        self.assertNotIn("steer-reason", self.html)
        self.assertIn("hidden", self.tags["mode-wrap"][1])      # the markup starts with the group hidden; the script shows it only for running work

    def test_the_composer_is_the_projects_own_and_is_moved_into_the_dock_by_the_script(self) -> None:
        project = self.html[self.html.index('<div id="project-view"'):self.html.index('<div id="start-view">')]
        self.assertIn('id="composer"', project)                                                 # in the markup it belongs to a project ...
        self.assertIn("slot.append(form)", self.js)                                             # ... and the start view takes that one form (so its keyboard and + menu rules are the same)
        self.assertEqual(1, self.html.count('id="msg-text"'))
        self.assertEqual(1, self.html.count('id="plus-button"'))

    def test_the_headline_has_no_clock_and_no_request(self) -> None:
        body = self.js[self.js.index("function greetingText()"):self.js.index("function drawGreeting")]
        for absent in ("getHours", "Date", "Good morning", "fetch", "apiGet"):
            self.assertNotIn(absent, body)
        self.assertIn("What would you like to build?", body)

    def test_the_ideas_are_three_neutral_sentences_and_the_new_text_names_no_product_vendor_or_workstation(self) -> None:
        ideas = re.search(r"const IDEAS=\[(.*?)\];", self.js, re.S).group(1)
        self.assertEqual(3, len(re.findall(r"'[^']+'", ideas)))
        block = self.js[self.js.index("FC-31.5 (D-108): the start view is the"):self.js.index("function submitComposer")]
        start = self.html[self.html.index('<div id="start-view">'):self.html.index('<section id="action-sheet"')]
        text = (block + start + self.css[self.css.index("FC-31.5 (D-108)"):]).lower()
        for word in DENIED:
            self.assertNotRegex(text, rf"\b{word}\b", word)
        self.assertNotRegex(text, r"\b\d{1,3}(?:\.\d{1,3}){3}\b|:\d{4,5}\b")                        # no address or port of any machine

    def test_the_script_adds_no_sink_no_route_no_intent_and_no_fetch(self) -> None:
        block = self.js[self.js.index("FC-31.5 (D-108): the start view is the"):self.js.index("function submitComposer")]
        for forbidden in ("eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.cookie", "style=", ".style.", "setAttribute('style'", "onclick"):
            self.assertNotIn(forbidden, block, forbidden)
        self.assertNotIn("fetch(", block)
        self.assertEqual({"work.submit"}, set(re.findall(r"'([a-z_]+\.[a-z_.]+)'", block)) & {"work.submit", "work.confirm", "request.direction", "project.instruction.queue", "work_project.create"})
        self.assertEqual(["localStorage"], sorted(set(re.findall(r"\b(localStorage|sessionStorage|indexedDB|caches)\b", block))))      # the draft is the one thing kept, in this browser and never on the server
        self.assertEqual([], sorted(set(re.findall(r"\b(localStorage|sessionStorage|indexedDB|caches)\b", page_script(block)))))     # ECO-D-617: page_script allows only the DRAFT_KEY lookups; any other storage use would remain here
        self.assertEqual(4, len(re.findall(r"\bfetch\(", self.js)))                              # apiGet, the intent POST, the document upload, and the PX-1i finalize step-up POST (the review.js pattern)
        found = len(re.findall(r"(?<![\w.])(?:door\.act\.|act\.)?sendIntent\(", self.js)) - len(re.findall(r"function sendIntent\(", self.js)) - len(re.findall(r"return door\.act\.sendIntent\(", self.js))
        self.assertEqual(7, found)                                                              # RC-ADD-PROJECT-ONE-STEP-2: the cloud grant sent right after an add is the seventh send site; the old form's send site is the new one; FC-31.7b added the decision card's direct Send answer, with its replay branch
        self.assertGreaterEqual(len(re.findall(r"idempotent_replay===true", self.js)), 6)

    def test_the_cloud_project_select_ellipsises_a_long_closed_label_instead_of_clipping_it(self) -> None:
        """FC-37.6c9: in the options panel a long project name was clipped at the select's arrow (the panel's scrollbar narrows the box on a narrow desktop window); the closed text now ends in an ellipsis inside its box."""
        self.assertIn(".start-options-body select{max-inline-size:min(100%,26rem);min-inline-size:0;text-overflow:ellipsis}", self.css)

    def test_the_phone_rules_leave_the_box_one_column_wide_and_keep_a_short_screen_unobstructed(self) -> None:
        css = self.css[self.css.index("FC-31.5 (D-108)"):]
        self.assertIn(".start-dock .composer{border:0;background:transparent;padding:0;grid-template-columns:minmax(0,1fr);min-inline-size:0}", css)
        self.assertIn(".start-dock .composer textarea{inline-size:100%;min-inline-size:0;", css)
        self.assertIn("@media (max-width:39.99rem){", css)
        self.assertIn(".start-dock #msg-count{position:absolute;", css)
        self.assertIn("@media (max-height:34rem){.start-dock{position:static}}", css)
        self.assertNotRegex(css, r"(?<!-)\binline-size:\s*\d{3,}px")
        self.assertNotRegex(css, r"min-inline-size:\s*[2-9]\d{2}px")
        phone = css[css.index("@media (max-width:39.99rem){"):]
        self.assertIn(".start-dock{position:static}", phone[:phone.index("\n}\n")])                 # R1: on a phone the box is not docked over the headline (a project's dock is untouched: this rule names .start-dock only)
        self.assertIn(".composer-box{display:contents}", css)                                   # in a project the wrapper adds nothing


# ---------------------------------------------------------------------------------------------------- R2: an explicit sign-out clears the draft, nothing else does
class SignOutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sidebar = (TEMPLATES / "sidebar.js").read_text()
        self.js = (TEMPLATES / "dashboard.js").read_text()

    def test_the_sidebar_and_the_page_name_the_same_draft_key(self) -> None:
        page = re.search(r"const DRAFT_KEY='([^']+)';", self.js).group(1)
        self.assertEqual(1, self.sidebar.count(f"removeItem('{page}')"))                         # the one spelling in the sidebar is the page's key
        self.assertEqual({page}, set(re.findall(r"'(forgecommand\.new-[a-z-]+)'", self.sidebar + self.js)))

    def test_a_refused_or_ended_session_clears_the_draft_too(self) -> None:
        # ECO-D-617: the unsent request is kept in this browser by design (issue 195), and it goes when the session ends or the controller refuses the credential.
        ask = self.js[self.js.index("function askForToken"):].split("\n", 1)[0]
        self.assertIn("window.localStorage.removeItem(DRAFT_KEY)", ask)
        self.assertIn("if(response.status===401)forgetDraft();", self.sidebar)

    def test_only_the_explicit_sign_out_reaches_the_forgetting_function(self) -> None:
        calls = [m.start() for m in re.finditer(r"(?<![\w.])forget\(\)", self.sidebar)]
        self.assertEqual(2, len(calls))                                                          # its definition and one call
        sign_out = self.sidebar[self.sidebar.index("async function signOut"):]
        self.assertIn("forget();", sign_out[:sign_out.index("\nasync function ") if "\nasync function " in sign_out else 2000])
        self.assertNotIn("new-project-draft", self.js[self.js.index("function askForToken"):self.js.index("function setUnavailable")])      # an expired or refused credential asks for a new one and touches no draft

    def test_forgetting_removes_the_token_and_the_draft_each_in_its_own_guard(self) -> None:
        start = self.sidebar.index("function forget()")
        body = self.sidebar[start:self.sidebar.index("async function signOut")]
        seen = run_scenario(self, r"""
const gone=[];
const mk=(blocked)=>({removeItem:k=>{if(blocked===k)throw new Error('blocked');gone.push(k);}});
let window={sessionStorage:mk(),localStorage:mk()};
__BODY__
forget();const first=gone.slice();gone.length=0;
window={sessionStorage:mk('forgecommand.token'),localStorage:mk()};forget();      // one blocked removal does not stop the others
console.log(JSON.stringify({first,second:gone}));process.exit(0);
""".replace("__BODY__", body))
        self.assertEqual({"forgecommand.token", "forgecommand.new-project-draft"}, set(seen["first"]))
        self.assertIn("forgecommand.new-project-draft", seen["second"])


# ---------------------------------------------------------------------------------------------------- 2: an idea fills the box and sends nothing
class IdeaTests(unittest.TestCase):
    def test_the_menu_marks_new_project_as_the_page_you_are_on_only_where_the_box_is_offered(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();const offered={here:ids['nav-new-project'].attrs['aria-current']||null,work:ids['tab-work'].attrs['aria-current']||null};
 reset();world.session.actions=ACTIONS.filter(a=>a!=='work.submit');await open();
 console.log(JSON.stringify({offered,read:{here:ids['nav-new-project'].attrs['aria-current']||null}}));process.exit(0);})();
""")
        self.assertEqual({"here": "page", "work": None}, seen["offered"])
        self.assertIsNone(seen["read"]["here"])

    def test_an_idea_fills_the_box_focuses_it_and_sends_nothing_and_the_ideas_hide_while_there_is_a_draft(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();
 const chips=ids['start-chips'];const names=chips.children.map(c=>c.textContent);
 const out={names,shownAtFirst:!chips.hidden};
 world.reads.length=0;
 chips.children[1].click();await sleep(40);
 out.value=ids['msg-text'].value;out.focus=doc.activeElement&&doc.activeElement.id;out.intents=world.intents.length;out.preconditions=world.reads.filter(u=>u.includes('precondition')).length;
 out.hiddenWithDraft=chips.hidden;out.count=ids['msg-count'].textContent;
 type('');await sleep(10);out.shownAgain=!chips.hidden;
 type('   ');await sleep(10);out.shownForBlank=!chips.hidden;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["Add a search box to the help page", "Why is the nightly export slow?", "Tidy up the settings page"], seen["names"])
        self.assertTrue(seen["shownAtFirst"])
        self.assertEqual(("Why is the nightly export slow?", "msg-text", 0, 0), (seen["value"], seen["focus"], seen["intents"], seen["preconditions"]))      # filled, focused, nothing sent, nothing read for it
        self.assertTrue(seen["hiddenWithDraft"])
        self.assertEqual("31 of 100,000 characters", seen["count"])
        self.assertTrue(seen["shownAgain"])
        self.assertTrue(seen["shownForBlank"])


# ---------------------------------------------------------------------------------------------------- 3: every parameter the old form could send, sent identically
class ParameterTableTests(unittest.TestCase):
    def test_every_case_the_old_form_could_send_is_sent_by_the_new_page_with_the_same_parameters(self) -> None:
        seen = run_scenario(self, OPEN + r"""
function oldParams(f){      // the old Ask or request form's own lines (FC-31.5 replaced the form), kept here as the specification
  const params={request:f.text.trim(),risk:f.risk||'MEDIUM',kind:'AUTO'};
  const ready=(f.docs||[]).filter(d=>d.ready);
  if(ready.length){params.document_ids=ready.map(d=>d.id);const anyway=ready.filter(d=>d.findings&&d.tick).map(d=>d.id);if(anyway.length)params.send_anyway=anyway;}
  if(f.repository)params.repository_id=f.repository;
  if(f.group){params.group_id=f.group;params.kind='WORK';delete params.repository_id;const g=GROUPS.find(x=>String(x.group_id)===f.group);if(g)params.group_snapshot={group_id:g.group_id,created_event:g.created_event,members:g.members.slice().sort()};}
  if(f.cloud)params.allow_cloud=true;
  return params;
}
const GROUPS=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/third','acme/second']}];
const CLOUD={state:'on',route:true,local_planner:true,new_projects_default:'local',can_new:true,grantable:['acme/second'],requestable:['acme/second']};
const FOUND={status:'findings',summary:'1 possible secret found (line 2): token.',findings:[{line:2,rule:'token'}]};
const CASES=[
 {name:'plain',text:'Add a field'},
 {name:'padded text',text:'   Add a field  \n'},
 {name:'high risk',text:'Rename it',risk:'HIGH'},
 {name:'critical risk',text:'Rename it',risk:'CRITICAL'},
 {name:'low risk',text:'Rename it',risk:'LOW'},
 {name:'repository',text:'Fix the docs',repository:'acme/second'},
 {name:'group',text:'Change both',group:'example-group'},
 {name:'group and a stale repository choice',text:'Change both',repository:'acme/second',group:'example-group'},
 {name:'cloud for a new project',text:'Plan it in the cloud',cloud:true,cloudNew:true,cloudLost:true},      /* issue 203: with no project named the page offers no cloud choice, so nothing is sent */
 {name:'cloud for a repository',text:'Plan it in the cloud',cloud:true,repository:'acme/second'},
 {name:'cloud chosen, then the repository is not one cloud can take',text:'Local then',cloud:true,repository:'acme/other',cloudLost:true},
 {name:'two clean files',text:'Use these',docs:[{name:'a.md',ready:true,id:'doc-0000000000000001'},{name:'b.txt',ready:true,id:'doc-0000000000000002'}]},
 {name:'a file with a finding that is ticked',text:'Use it',docs:[{name:'env.txt',ready:true,id:'doc-00000000000000e1',findings:true,tick:true}]},
 {name:'two files, one ticked',text:'Use both',docs:[{name:'env.txt',ready:true,id:'doc-00000000000000e1',findings:true,tick:true},{name:'ok.md',ready:true,id:'doc-0000000000000002'}]},
 {name:'everything at once',text:'All of it',risk:'HIGH',group:'example-group',cloud:false,docs:[{name:'ok.md',ready:true,id:'doc-0000000000000001'}]},
];
(async()=>{
 const out=[];
 for(const c of CASES){
  reset();
  world.session.groups=GROUPS;world.session.cloud=CLOUD;
  world.uploadAnswers={'env.txt':[200,{document_id:'doc-00000000000000e1',name:'env.txt',media_type:'text/plain',size:40,scan:FOUND}]};
  await open();
  type(c.text);
  ids['work-risk'].value=c.risk||'MEDIUM';fire(ids['work-risk'],'change',{});
  if(c.repository){ids['work-repository'].value=c.repository;fire(ids['work-repository'],'change',{});}
  if(c.group){ids['work-group'].value=c.group;fire(ids['work-group'],'change',{});}
  if(c.cloud){ids['cloud-choice-cloud'].checked=true;ids['cloud-choice-local'].checked=false;fire(ids['cloud-choice-cloud'],'change',{});}
  if(c.docs&&c.docs.length){await files(c.docs.map(d=>({name:d.name,size:40,type:'text/plain'})));
    for(const d of c.docs.filter(x=>x.tick)){const box=all(ids['msg-files'],n=>n.tag==='input')[0];box.checked=true;fire(box,'change',{});}}
  // what the old form would have sent: it also sent allow_cloud only when its cloud choice applied (a repository cloud could not take hid it)
  const applies=c.cloud&&!c.cloudLost;
  const expected=oldParams(Object.assign({},c,{cloud:applies}));
  await enter();
  const sent=submits();
  out.push({name:c.name,count:sent.length,same:sent.length===1&&canon(sent[0].params)===canon(expected),got:sent[0]&&sent[0].params,expected:expected,target:sent[0]&&sent[0].target,intent:sent[0]&&sent[0].intent_type,digest:sent[0]&&sent[0].precondition_digest});
 }
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(15, len(seen))
        for row in seen:
            with self.subTest(row["name"]):
                self.assertEqual(1, row["count"])
                self.assertTrue(row["same"], f'{row["got"]} != {row["expected"]}')
                self.assertEqual(("work.submit", "work"), (row["intent"], row["target"]))
                self.assertEqual("d" * 64, row["digest"])                                       # the digest the controller gave for work.submit, as the old form read it

    def test_a_group_choice_does_not_send_a_repository_and_a_blank_request_sends_nothing(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];
 await open();
 type('   ');await enter();
 const blank={sent:submits().length,error:ids['msg-error'].textContent,focus:doc.activeElement&&doc.activeElement.id};
 console.log(JSON.stringify({blank}));process.exit(0);})();
""")
        self.assertEqual(0, seen["blank"]["sent"])
        self.assertIn("Type a question or describe the work first", seen["blank"]["error"])
        self.assertEqual("msg-text", seen["blank"]["focus"])


# ---------------------------------------------------------------------------------------------------- 4: Steer is shown, disabled, with its reason, and sends nothing
class SteerTests(unittest.TestCase):
    def test_the_group_is_hidden_and_sends_nothing_as_a_direction_even_when_the_account_choice_is_steer(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.prefs['work.submit_default']='steer';
 await open();
 const out={steerDisabled:ids['mode-steer'].disabled,queueDisabled:ids['mode-queue'].disabled,queuePressed:ids['mode-queue'].attrs['aria-pressed'],steerPressed:ids['mode-steer'].attrs['aria-pressed'],
   send:ids['msg-send'].textContent,groupHidden:ids['mode-wrap'].hidden,hint:ids['msg-enter'].textContent};
 ids['mode-steer'].click();await sleep(30);
 out.afterClick={steerPressed:ids['mode-steer'].attrs['aria-pressed'],queuePressed:ids['mode-queue'].attrs['aria-pressed']};
 fire(ids['mode-steer'],'click',{});await sleep(30);      // even a click that gets through (a script, a test) changes nothing
 out.afterForced={steerPressed:ids['mode-steer'].attrs['aria-pressed'],send:ids['msg-send'].textContent};
 type('Start it');await enter();
 out.intents=world.intents.map(e=>e.intent_type);out.targets=world.intents.map(e=>e.target);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((True, False, "true", "false", "Send"), (seen["steerDisabled"], seen["queueDisabled"], seen["queuePressed"], seen["steerPressed"], seen["send"]))
        self.assertTrue(seen["groupHidden"])      # the start page never shows the Queue and Steer group
        self.assertEqual("Enter sends your message", seen["hint"])             # the account choice is read; with the group hidden no choice is named
        self.assertEqual({"steerPressed": "false", "queuePressed": "true"}, seen["afterClick"])
        self.assertEqual({"steerPressed": "false", "send": "Send"}, seen["afterForced"])
        self.assertEqual((["work.submit"], ["work"]), (seen["intents"], seen["targets"]))   # Enter sent the request, never a direction

    def test_when_the_enter_choice_cannot_be_read_the_start_page_still_says_enter_sends_and_enter_sends(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.prefsStatus=500;await open();
 const hint=ids['msg-enter'].textContent;type('Go');await enter();
 console.log(JSON.stringify({hint,intents:world.intents.map(e=>e.intent_type)}));process.exit(0);})();
""")
        self.assertEqual("Enter sends your message", seen["hint"])      # the group is hidden here, so the unreadable-choice suffix is not shown
        self.assertEqual(["work.submit"], seen["intents"])

    def test_the_hint_and_the_shift_enter_rule_are_the_projects_own(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();type('One line');
 const shift=key(ids['msg-text'],'Enter',{shiftKey:true});await sleep(60);
 const afterShift={prevented:!!shift.prevented,intents:world.intents.length};
 const composing=key(ids['msg-text'],'Enter',{isComposing:true});await sleep(60);
 const afterIme={prevented:!!composing.prevented,intents:world.intents.length};
 const plain=key(ids['msg-text'],'a');
 console.log(JSON.stringify({afterShift,afterIme,plain:!!plain.prevented,hint:ids['msg-enter'].textContent}));process.exit(0);})();
""")
        self.assertEqual({"prevented": False, "intents": 0}, seen["afterShift"])
        self.assertEqual({"prevented": False, "intents": 0}, seen["afterIme"])
        self.assertFalse(seen["plain"])
        self.assertEqual("Enter sends your message", seen["hint"])


# ---------------------------------------------------------------------------------------------------- 5: after a send
class AfterSendTests(unittest.TestCase):
    def test_the_answer_that_names_the_project_opens_it_and_the_text_is_gone_from_the_box_and_the_tab(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();type('Add a field to checkout');
 const stored=store['forgecommand.new-project-draft'];
 await send();
 console.log(JSON.stringify({assigned:budget.assigned,sent:submits().length,box:ids['msg-text'].value,stored,after:store['forgecommand.new-project-draft'],said:ids['action-status'].textContent,
   sendDisabled:ids['msg-send'].disabled,error:ids['msg-error'].hidden}));process.exit(0);})();
""")
        self.assertEqual([f"/work/{PROJECT}"], seen["assigned"])
        self.assertEqual(1, seen["sent"])
        self.assertEqual("", seen["box"])
        self.assertIn("Add a field to checkout", seen["stored"])                                # it was kept while it was only a draft ...
        self.assertEqual("", seen["after"])                                                     # ... and is gone once it was answered
        self.assertIn("Nothing starts until you confirm the plan", seen["said"])
        self.assertTrue(seen["sendDisabled"])                                                   # the page is leaving: a second press does nothing

    def test_a_second_press_while_the_page_is_leaving_or_while_one_is_in_flight_sends_nothing_more(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();type('Once');
 let release;world.hold=new Promise(r=>{release=r;});
 fire(ids.composer,'submit',{});await sleep(40);
 fire(ids.composer,'submit',{});key(ids['msg-text'],'Enter');await sleep(40);
 const whileHeld={sent:submits().length,disabled:ids['msg-send'].disabled};
 release();await sleep(150);
 fire(ids.composer,'submit',{});key(ids['msg-text'],'Enter');await sleep(80);
 console.log(JSON.stringify({whileHeld,sent:submits().length,assigned:budget.assigned.length}));process.exit(0);})();
""")
        self.assertEqual({"sent": 1, "disabled": True}, seen["whileHeld"])
        self.assertEqual((1, 1), (seen["sent"], seen["assigned"]))

    def test_an_answer_with_no_project_id_stays_says_what_it_said_before_and_opens_the_requests(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.submitProject=null;
 await open();type('Ask something');await send();
 console.log(JSON.stringify({assigned:budget.assigned.length,said:ids['action-status'].textContent,box:ids['msg-text'].value,sent:submits().length,stored:store['forgecommand.new-project-draft'],
   asked:world.reads.filter(u=>u.startsWith('/api/v1/requests')).length}));process.exit(0);})();
""")
        self.assertEqual(0, seen["assigned"])
        self.assertEqual("Sent. The controller is deciding whether this is a question or work. Nothing starts until you confirm a plan.", seen["said"])
        self.assertEqual(("", 1, ""), (seen["box"], seen["sent"], seen["stored"]))               # sent once; the box is empty because it was sent, and it is in Your requests
        self.assertGreaterEqual(seen["asked"], 2)                                               # Your requests was read again, so the request is listed

    def test_a_malformed_project_id_is_not_followed(self) -> None:
        for bad in ("pj-NOTHEX", "/work/../status", "pj-0123456789abcde", "x" * 5):
            with self.subTest(bad):
                seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.submitProject='__BAD__';
 await open();type('Ask');await send();
 console.log(JSON.stringify({assigned:budget.assigned.length,said:ids['action-status'].textContent.slice(0,5)}));process.exit(0);})();
""".replace("__BAD__", bad))
                self.assertEqual((0, "Sent."), (seen["assigned"], seen["said"]))

    def test_a_page_that_cannot_move_stays_with_the_same_words_and_the_group_words_for_a_group(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.navigationFails=true;world.session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];
 await open();type('Move on');await send();
 const plain={assigned:budget.assigned.length,said:ids['action-status'].textContent,sent:submits().length,sendDisabled:ids['msg-send'].disabled};
 reset();world.navigationFails=true;world.session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];
 await open();type('Move both');ids['work-group'].value='example-group';fire(ids['work-group'],'change',{});await send();
 console.log(JSON.stringify({plain,group:ids['action-status'].textContent,sent:submits().length}));process.exit(0);})();
""")
        self.assertEqual((0, 1, False), (seen["plain"]["assigned"], seen["plain"]["sent"], seen["plain"]["sendDisabled"]))
        self.assertEqual("Sent. The controller is deciding whether this is a question or work. Nothing starts until you confirm a plan.", seen["plain"]["said"])
        self.assertEqual("Sent. The controller is planning the steps for each repository in the group. Nothing starts until you confirm the plan.", seen["group"])
        self.assertEqual(1, seen["sent"])


# ---------------------------------------------------------------------------------------------------- 6: nothing is lost and the page never sends again by itself
class DraftTests(unittest.TestCase):
    def test_each_refusal_keeps_the_words_in_the_box_and_in_the_tab_and_names_what_happened(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 const out={};
 for(const [name,setup] of [
   ['refused',()=>{world.intentStatus=422;world.intentBody={error:{message:'The request is too vague.'}};}],
   ['stale digest',()=>{world.intentStatus=412;world.intentBody={message:'stale'};}],
   ['unreadable state',()=>{world.preconditionStatus=500;}],
   ['no access',()=>{world.preconditionStatus=403;}],
   ['too fast',()=>{world.intentStatus=429;world.intentBody={message:'You are sending too quickly.'};}],
   ['other',()=>{world.intentStatus=500;world.intentBody={message:'Broken.'};}],
   ['network drop',()=>{world.intentThrow=true;}],
   ['signed out',()=>{world.intentStatus=401;world.intentBody={message:'no'};}],
 ]){
  reset();world.intentStatus=200;world.intentBody=null;world.preconditionStatus=200;world.intentThrow=false;
  await open();type('My careful words');setup();
  await send();
  out[name]={box:ids['msg-text'].value,stored:store['forgecommand.new-project-draft'],error:ids['msg-error'].textContent,errorShown:!ids['msg-error'].hidden,assigned:budget.assigned.length,
    intents:submits().length,sendEnabled:!ids['msg-send'].disabled,token:ids['token-panel']&&ids['token-panel'].hidden===false};
 }
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        expected_sent = {"refused": 1, "stale digest": 1, "unreadable state": 0, "no access": 0, "too fast": 1, "other": 1, "network drop": 1, "signed out": 1}      # (a dropped connection did leave the page; it is the controller that never answered)
        for name, row in seen.items():
            with self.subTest(name):
                self.assertEqual("My careful words", row["box"])
                self.assertIn("My careful words", row["stored"])
                self.assertTrue(row["errorShown"])
                self.assertIn("still in the box", row["error"])
                self.assertEqual(0, row["assigned"])                                            # it did not move to a project that does not exist
                self.assertTrue(row["sendEnabled"])                                             # and the person can try again
                self.assertEqual(expected_sent[name], row["intents"])                           # one send at most, and none when the state could not even be read
        self.assertIn("too vague", seen["refused"]["error"])
        self.assertIn("refused", seen["refused"]["error"])
        self.assertIn("changed while you were writing", seen["stale digest"]["error"])
        self.assertIn("nothing was sent", seen["stale digest"]["error"])
        self.assertIn("could not read the current state", seen["unreadable state"]["error"])
        self.assertIn("not allowed to do that", seen["no access"]["error"])
        self.assertIn("too quickly", seen["too fast"]["error"])
        self.assertIn("not known whether your request was sent", seen["network drop"]["error"])
        self.assertIn("no longer accepts the saved access token", seen["signed out"]["error"])
        self.assertTrue(seen["signed out"]["token"])

    def test_a_stale_digest_is_read_afresh_on_the_next_try_and_the_same_words_then_go_through(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();type('Try twice');
 world.digest='a'.repeat(64);world.intentStatus=412;world.intentBody={message:'stale'};
 await send();const first=submits().map(e=>e.precondition_digest);
 world.digest='b'.repeat(64);world.intentStatus=200;world.intentBody=null;
 await send();
 console.log(JSON.stringify({first,all:submits().map(e=>e.precondition_digest),keys:submits().map(e=>e.idempotency_key),box:ids['msg-text'].value,assigned:budget.assigned}));process.exit(0);})();
""")
        self.assertEqual(["a" * 64], seen["first"])
        self.assertEqual(["a" * 64, "b" * 64], seen["all"])                                     # the second try bound itself to the state it read then
        self.assertEqual(2, len(set(seen["keys"])))                                             # a definite refusal ends that attempt: the next one is its own request
        self.assertEqual("", seen["box"])
        self.assertEqual([f"/work/{PROJECT}"], seen["assigned"])

    def test_a_replay_is_said_as_done_earlier_keeps_the_words_and_does_not_move_or_send_again(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();type('Already there');world.intentExtra={idempotent_replay:true};
 await send();
 console.log(JSON.stringify({error:ids['msg-error'].textContent,box:ids['msg-text'].value,sent:submits().length,assigned:budget.assigned.length,stored:store['forgecommand.new-project-draft'],
   requested:world.reads.filter(u=>u.startsWith('/api/v1/requests')).length}));process.exit(0);})();
""")
        self.assertIn("already had this exact request on record", seen["error"])
        self.assertIn("It was done earlier", seen["error"])
        self.assertIn("nothing new was sent", seen["error"])
        self.assertEqual(("Already there", 1, 0), (seen["box"], seen["sent"], seen["assigned"]))
        self.assertIn("Already there", seen["stored"])
        self.assertGreaterEqual(seen["requested"], 2)                                           # the page read again, so Your requests shows what was done

    def test_a_failed_upload_keeps_the_words_and_the_send_asks_before_going_without_the_refused_file(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.uploadAnswers={'run.exe':[400,{message:'This file looks like a program, so it was not accepted.'}],'down.txt':[500,{}]};
 await open();type('With files');
 await files([{name:'run.exe',size:100,type:'application/octet-stream'},{name:'down.txt',size:10,type:'text/plain'}]);
 const rows=all(ids['msg-files'],n=>n.tag==='li').map(n=>n.textContent);
 const afterFailure={box:ids['msg-text'].value,stored:store['forgecommand.new-project-draft'],sent:submits().length,assigned:budget.assigned.length};
 const readsBefore=world.reads.length;
 await send();
 const asked={hidden:ids['action-sheet'].hidden,title:ids['sheet-title'].textContent,intro:ids['sheet-intro'].textContent,body:ids['sheet-body'].textContent,confirm:ids['sheet-confirm'].textContent,
   disabled:ids['sheet-confirm'].disabled,sent:submits().length,intents:world.intents.length,reads:world.reads.length-readsBefore,box:ids['msg-text'].value,rows:all(ids['msg-files'],n=>n.tag==='li').length};
 ids['sheet-confirm'].click();await sleep(250);
 console.log(JSON.stringify({rows,afterFailure,asked,params:submits()[0]&&submits()[0].params,sent:submits().length,after:{hidden:ids['action-sheet'].hidden,files:all(ids['msg-files'],n=>n.tag==='li').length}}));process.exit(0);})();
""")
        self.assertIn("Not attached: This file looks like a program", " | ".join(seen["rows"]))
        self.assertIn("Not attached: The controller did not accept this file (status 500)", " | ".join(seen["rows"]))
        self.assertEqual("With files", seen["afterFailure"]["box"])                             # the failure did not touch the words
        self.assertIn("With files", seen["afterFailure"]["stored"])
        self.assertEqual((0, 0), (seen["afterFailure"]["sent"], seen["afterFailure"]["assigned"]))
        asked = seen["asked"]                                                                   # FC-37.10 A1: the send asks, and nothing is read or sent
        self.assertFalse(asked["hidden"])
        self.assertEqual(("Send without these files?", "Send without them"), (asked["title"], asked["confirm"]))
        self.assertIn("could not be attached", asked["intro"])
        self.assertIn("Nothing has been sent yet", asked["intro"])
        self.assertIn("run.exe: This file looks like a program, so it was not accepted.", asked["body"])
        self.assertIn("down.txt: The controller did not accept this file (status 500)", asked["body"])
        self.assertEqual((False, 0, 0, 0, "With files", 2), (asked["disabled"], asked["sent"], asked["intents"], asked["reads"], asked["box"], asked["rows"]))
        self.assertEqual(1, seen["sent"])                                                       # confirmed: sent once, without the refused files
        self.assertNotIn("document_ids", seen["params"])
        self.assertEqual((True, 0), (seen["after"]["hidden"], seen["after"]["files"]))

    def test_cancel_and_escape_change_nothing_and_sending_again_asks_again_and_removing_the_file_first_means_no_question(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.uploadAnswers={'run.exe':[400,{message:'No programs.'}]};
 await open();type('Words');
 await files([{name:'run.exe',size:100,type:'application/octet-stream'}]);
 ids['msg-text'].parent=doc.body;      // (the fake page does not seat the box; focus returns only to a box that is in the page)
 const out={};const state=()=>({hidden:ids['action-sheet'].hidden,title:ids['sheet-title'].textContent,sent:submits().length,intents:world.intents.length,box:ids['msg-text'].value,rows:all(ids['msg-files'],n=>n.tag==='li').length,focus:doc.activeElement===ids['msg-text']});
 await send();out.first=state();
 ids['sheet-cancel'].click();await sleep(30);out.cancel=state();
 await send();out.second=state();
 key(ids['action-sheet'],'Escape');await sleep(30);out.escape=state();
 await send();out.third=state();
 ids['sheet-cancel'].click();await sleep(30);
 const remove=all(ids['msg-files'],n=>n.tag==='button')[0];remove.click();await sleep(30);
 await send();out.removed=state();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((False, "Send without this file?"), (seen["first"]["hidden"], seen["first"]["title"]))
        for step in ("cancel", "escape"):
            self.assertEqual((True, 0, 0, "Words", 1, True), (seen[step]["hidden"], seen[step]["sent"], seen[step]["intents"], seen[step]["box"], seen[step]["rows"], seen[step]["focus"]), step)
        self.assertEqual(False, seen["second"]["hidden"])
        self.assertEqual(False, seen["third"]["hidden"])
        self.assertEqual((True, 1, 0), (seen["removed"]["hidden"], seen["removed"]["sent"], seen["removed"]["rows"]))      # A5: removed first, so no question

    def test_the_question_names_only_the_files_it_asked_about_a_file_failing_meanwhile_asks_again_and_a_name_with_markup_is_text(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.uploadAnswers={'<b>x</b>.exe':[400,{message:'No <i>programs</i>.'}],'late.exe':[400,{message:'Late failure.'}]};
 await open();type('Words');
 await files([{name:'<b>x</b>.exe',size:100,type:'application/octet-stream'}]);
 await send();
 const body=ids['sheet-body'];const markup=all(body,n=>n.tag==='b'||n.tag==='i').length;const text=body.textContent;
 await files([{name:'late.exe',size:100,type:'application/octet-stream'}]);      // another file fails while the question is open
 ids['sheet-confirm'].click();await sleep(250);
 const again={hidden:ids['action-sheet'].hidden,body:ids['sheet-body'].textContent,sent:submits().length,rows:all(ids['msg-files'],n=>n.tag==='li').map(n=>n.textContent)};
 ids['sheet-confirm'].click();await sleep(250);
 console.log(JSON.stringify({markup,text,again,sent:submits().length}));process.exit(0);})();
""")
        self.assertEqual(0, seen["markup"])
        self.assertIn("<b>x</b>.exe: No <i>programs</i>.", seen["text"])
        self.assertFalse(seen["again"]["hidden"])                                               # A8: the new failure asks again, nothing went
        self.assertEqual(0, seen["again"]["sent"])
        self.assertIn("late.exe: Late failure.", seen["again"]["body"])
        self.assertNotIn("<b>x</b>", seen["again"]["body"])
        self.assertEqual(1, len(seen["again"]["rows"]))
        self.assertEqual(1, seen["sent"])

    def test_a_refused_file_with_an_unticked_finding_or_a_running_upload_keeps_the_old_words_and_opens_no_sheet(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.uploadAnswers={'run.exe':[400,{message:'No programs.'}],'env.txt':[200,{document_id:'doc-00000000000000e1',name:'env.txt',media_type:'text/plain',size:40,scan:{status:'findings',summary:'1 possible secret found.',findings:[{line:2}]}}]};
 await open();type('Words');
 await files([{name:'run.exe',size:100,type:'application/octet-stream'},{name:'env.txt',size:40,type:'text/plain'}]);
 await send();
 console.log(JSON.stringify({opened:ids['sheet-title'].textContent!=='',error:ids['msg-error'].textContent,sent:submits().length}));process.exit(0);})();
""")
        self.assertFalse(seen["opened"])                                                        # (the fake sheet starts shown; it has a title only once opened)
        self.assertIn("The file env.txt may contain secrets", seen["error"])
        self.assertEqual(0, seen["sent"])

    def test_the_words_wait_for_an_upload_that_is_still_running_and_for_a_finding_nobody_ticked(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.uploadDelay=300;
 world.uploadAnswers={'env.txt':[200,{document_id:'doc-00000000000000e1',name:'env.txt',media_type:'text/plain',size:40,scan:{status:'findings',summary:'1 possible secret found.',findings:[{line:2}]}}]};
 await open();type('Wait for it');
 ids['msg-file-input'].files=[{name:'env.txt',size:40,type:'text/plain'}];fire(ids['msg-file-input'],'change',{});await sleep(40);
 await send();const running={error:ids['msg-error'].textContent,sent:submits().length,box:ids['msg-text'].value};
 await sleep(400);
 await send();const found={error:ids['msg-error'].textContent,sent:submits().length,box:ids['msg-text'].value};
 console.log(JSON.stringify({running,found}));process.exit(0);})();
""")
        self.assertIn("Wait for the files to finish uploading first", seen["running"]["error"])
        self.assertEqual((0, "Wait for it"), (seen["running"]["sent"], seen["running"]["box"]))
        self.assertIn("The file env.txt may contain secrets", seen["found"]["error"])
        self.assertEqual((0, "Wait for it"), (seen["found"]["sent"], seen["found"]["box"]))

    def test_the_draft_survives_a_refresh_for_the_same_sign_in_only_and_a_blocked_store_changes_nothing(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();type('Half written thought');
 const stored=store['forgecommand.new-project-draft'];
 reset();await open();                                   // a refresh: the page starts again; the tab's store is still there
 const again=ids['msg-text'].value;const chipsHidden=ids['start-chips'].hidden;const count=ids['msg-count'].textContent;
 reset();world.session.principal_id='someone-else';await open();      // another sign-in in the same tab
 const other=ids['msg-text'].value;
 reset();world.session.principal_id='p-alice';store['forgecommand.new-project-draft']='{not json';await open();      // damaged
 const damaged=ids['msg-text'].value;
 reset();store['forgecommand.new-project-draft']='';await open();type('x');
 console.log(JSON.stringify({stored,again,chipsHidden,count,other,damaged,works:!ids['msg-send'].disabled}));process.exit(0);})();
""")
        self.assertEqual({"who": "p-alice", "text": "Half written thought"}, __import__("json").loads(seen["stored"]))
        self.assertEqual("Half written thought", seen["again"])
        self.assertTrue(seen["chipsHidden"])
        self.assertEqual("20 of 100,000 characters", seen["count"])
        self.assertEqual("", seen["other"])                                                    # never shown to another sign-in
        self.assertEqual("", seen["damaged"])
        self.assertTrue(seen["works"])

    def test_a_tab_that_refuses_storage_still_sends_and_loses_only_the_refresh_safety_net(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open({sessionStorage:{getItem:k=>{if(k==='forgecommand.token')return 'tok';throw new Error('blocked');},setItem:()=>{throw new Error('blocked');}},localStorage:{getItem:()=>{throw new Error('blocked');},setItem:()=>{throw new Error('blocked');}}});
 type('No storage here');await send();
 console.log(JSON.stringify({sent:submits().length,assigned:budget.assigned}));process.exit(0);})();
""")
        self.assertEqual((1, [f"/work/{PROJECT}"]), (seen["sent"], seen["assigned"]))


# ---------------------------------------------------------------------------------------------------- 6 (held keys): the real shell and the real page together
HELD = r"""
(async()=>{
  const out={};
  const rows=new Map();let dropFirst=process.env.DROP==='arrives'||process.env.DROP==='lost';const assigned=[];
  const dropped=[];
  launch([F.shell,F.dashboard],'/work',(e,o)=>{
    if(e.url==='/api/v1/session')return reply(200,{principal_id:'p-alice',scopes:['read','work:submit'],actions:['work.submit'],account:{name:'Ada',role:'operator',state:'active'}});
    if(e.url==='/api/v1/health-summary')return reply(200,health('SHADOW'));
    if(e.url.startsWith('/api/v1/requests'))return reply(200,{requests:[]});
    if(e.url.startsWith('/api/v1/attention'))return reply(200,{items:[]});
    if(e.url.startsWith('/api/v1/preferences'))return reply(200,{preferences:{'work.submit_default':'queue'}});
    if(e.url.startsWith('/api/v1/capabilities/deployment'))return reply(200,{attachments:{available:true,work_messages:{available:true},start_view:{available:true}}});
    if(e.url.startsWith('/api/v1/intents/precondition'))return reply(200,{precondition_digest:'c'.repeat(64),facts:{}});
    if(e.url==='/api/v1/intents'&&e.method==='POST'){
      const b=e.body,request=b.intent_type+'|'+b.target+'|'+JSON.stringify(b.params)+'|'+b.precondition_digest,prior=rows.get(b.idempotency_key);
      if(prior)return prior===request?reply(200,{outcome:'SUCCEEDED',idempotent_replay:true,result:{work_project_id:'pj-0123456789abcdef'}}):reply(409,{message:'This idempotency key was already used by a different request.'});
      if(dropFirst){dropFirst=false;if(process.env.DROP==='arrives')rows.set(b.idempotency_key,request);dropped.push(b.idempotency_key);return wait(o.signal);}      // the answer never comes
      rows.set(b.idempotency_key,request);
      return reply(200,{outcome:'SUCCEEDED',idempotent_replay:false,result:{work_project_id:'pj-0123456789abcdef'}});
    }
    return reply(404,{});
  },{location:{pathname:'/work',search:'',hash:'',assign:u=>assigned.push(u),replace(){}}});
  await sleep(80);
  const posts=()=>log.filter(e=>e.method==='POST'&&e.url==='/api/v1/intents');
  const emit=(node,type)=>(node.listeners[type]||[]).forEach(f=>f({preventDefault(){},target:node,key:''}));
  const box=ids['msg-text'];box.value='Add a field to checkout';emit(box,'input');
  emit(ids.composer,'submit');await sleep(40);
  await fire(60000);await sleep(40);                                                  // no answer: the deadline ends the wait
  out.unknown=ids['msg-error'].textContent;out.boxAfterUnknown=box.value;out.assignedAfterUnknown=assigned.length;out.stillEnabled=!ids['msg-send'].disabled;
  emit(ids.composer,'submit');await sleep(60);                                       // the person selects Send again
  const sent=posts();
  out.keys=sent.map(e=>e.body.idempotency_key);out.digests=sent.map(e=>e.body.precondition_digest);out.params=sent.map(e=>JSON.stringify(e.body.params));
  out.error=ids['msg-error'].textContent;out.boxAfter=box.value;out.assigned=assigned;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class HeldKeyTests(unittest.TestCase):
    def run_held(self, drop: str) -> dict:
        return run_shell_node(self, HELD, {"shell": "shell.js", "dashboard": "dashboard.js"}, page_ids("dashboard.html"), {"DROP": drop})

    def test_an_unanswered_send_goes_out_again_as_the_same_request_and_the_one_that_never_arrived_opens_the_project(self) -> None:
        seen = self.run_held("lost")
        self.assertIn("It is not known whether your request was sent", seen["unknown"])
        self.assertIn("Your text is still in the box", seen["unknown"])
        self.assertEqual(("Add a field to checkout", 0, True), (seen["boxAfterUnknown"], seen["assignedAfterUnknown"], seen["stillEnabled"]))
        self.assertEqual(2, len(seen["keys"]))
        self.assertEqual(seen["keys"][0], seen["keys"][1])                                      # the same request: the same key ...
        self.assertEqual(seen["digests"][0], seen["digests"][1])                                # ... the same state it was bound to ...
        self.assertEqual(seen["params"][0], seen["params"][1])                                  # ... and the same words
        self.assertEqual([f"/work/{PROJECT}"], seen["assigned"])                                # it did run once, now: the project opens

    def test_an_unanswered_send_that_did_arrive_is_a_replay_the_controller_answers_from_its_record_and_the_words_stay(self) -> None:
        seen = self.run_held("arrives")
        self.assertEqual(seen["keys"][0], seen["keys"][1])
        self.assertEqual([], seen["assigned"])                                                  # the controller answered from its record: nothing new, nowhere to go from a replay
        self.assertIn("already had this exact request on record", seen["error"])
        self.assertIn("It was done earlier", seen["error"])
        self.assertEqual("Add a field to checkout", seen["boxAfter"])                           # the words are still there; Your requests shows what was done


# ---------------------------------------------------------------------------------------------------- 7: the two collapsed lines and their counts
VIEW = r"""
const view=(id,state,over)=>Object.assign({request_id:'rq-'+id.repeat(16),text:'Request '+id,state:state,state_label:state,kind:'WORK',kind_label:'Planning as work',created_at:'2026-10-26T09:00:00+00:00',age_seconds:5,server_time:'2026-10-26T09:00:05+00:00',
  risk:'MEDIUM',repository_id:null,new_project:null,reason:null,questions:null,answer:null,plan_id:null,plan:null,can_cancel:false,can_switch:false,switch_to:'QUESTION',tasks:[],review:null,result:null,next_steps:[],needs_choice:null,
  kind_source:'model',sort_reason:null,finished:false,can_clear:false,cleared:false,cloud_fix:null,access:{level:'approve',mine:true,shared:false,can:{read:true,edit:true,review:true,approve:true}}},over||{});
const summary=key=>({words:ids['card-'+key+'-summary'].textContent,level:ids['card-'+key+'-summary'].attrs['data-level']||null});
"""


class CollapsedLinesTests(unittest.TestCase):
    def test_both_lines_say_how_many_and_the_one_that_needs_a_person_says_so_while_closed(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 const out={};
 await open();out.empty={requests:summary('requests'),needs:summary('needs')};
 reset();world.requests=[view('a','ANSWERED',{finished:true}),view('b','PLAN_READY'),view('c','NEEDS_CHOICE'),view('d','WORKING')];
 world.attention=[{kind:'APPROVAL',title:'Task T-2 waits',subject:'T-2',needs:{who:'operator'},facts:[],evidence:[],choices:[]},{kind:'WORK_PLAN',title:'Plan',subject:'p',needs:{who:'operator'},facts:[],evidence:[],choices:[]}];
 await open();out.busy={requests:summary('requests'),needs:summary('needs'),body:ids['card-requests-body'].hidden,cards:all(ids.requests,n=>n.className.includes('request-card')).length,list:ids['needs-you'].textContent.includes('Task T-2')};
 reset();world.requests=[view('a','ANSWERED',{finished:true})];world.attention=[];
 await open();out.quiet={requests:summary('requests'),needs:summary('needs')};
 reset();world.attention=[{kind:'APPROVAL',title:'One',subject:'T-1',needs:{who:'operator'},facts:[],evidence:[],choices:[]},{kind:'APPROVAL',title:'Two',subject:'T-2',needs:{who:'operator'},facts:[],evidence:[],choices:[]}];
 await open();out.two=summary('needs');
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"requests": {"words": "None yet", "level": "none"}, "needs": {"words": "Nothing needs you right now", "level": "ok"}}, seen["empty"])
        self.assertEqual({"words": "4 requests · 2 waiting for you", "level": "amber"}, seen["busy"]["requests"])      # a plan to confirm and a choice to make
        self.assertEqual({"words": "1 item needs you", "level": "amber"}, seen["busy"]["needs"])                             # (a plan to confirm is counted on the requests line, not twice)
        self.assertEqual((4, True), (seen["busy"]["cards"], seen["busy"]["list"]))                                           # the lists are drawn, in the closed bodies
        self.assertEqual({"words": "1 request", "level": "none"}, seen["quiet"]["requests"])
        self.assertEqual({"words": "2 items need you", "level": "amber"}, seen["two"])

    def test_a_failed_read_says_so_in_the_line_and_a_connection_without_the_list_says_that(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 const out={};
 world.attentionStatus=404;await open();out.missing=summary('needs');
 reset();world.attentionStatus=500;await open();out.failed=summary('needs');
 reset();world.attentionStatus=200;world.requestsStatus=500;await open();out.requests=summary('requests');
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"words": "Not available on this connection", "level": "none"}, seen["missing"])
        self.assertEqual({"words": "Could not be loaded", "level": "amber"}, seen["failed"])
        self.assertEqual({"words": "Could not be loaded", "level": "amber"}, seen["requests"])

    def test_the_line_for_what_needs_you_is_opened_by_a_link_to_it(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 const opened=[];
 const cards={get:key=>({isOpen:()=>opened.some(o=>o[0]===key&&o[1]),set:open=>opened.push([key,open])})};
 const heading={id:'needs-heading',attrs:{},setAttribute(k,v){this.attrs[k]=v;},scrollIntoView(){this.scrolled=(this.scrolled||0)+1;},focus(){this.focused=(this.focused||0)+1;},
   closest:sel=>sel==='button'?toggle:null};
 const toggle={focused:0,focus(){this.focused+=1;}};
 doc.querySelector=sel=>sel===':target'?heading:new Node_('p');
 await open({ForgeCards:cards});
 console.log(JSON.stringify({opened,scrolled:heading.scrolled||0,toggleFocused:toggle.focused,headingFocused:heading.focused||0,tabindex:heading.attrs.tabindex||null}));process.exit(0);})();
""")
        self.assertEqual([["needs", True]], seen["opened"])                                    # arriving from a link (the Status page, a project's decisions) opens it
        self.assertEqual((1, 1, 0, "-1"), (seen["scrolled"], seen["toggleFocused"], seen["headingFocused"], seen["tabindex"]))

    def test_arriving_by_the_link_opens_the_line_whatever_the_read_said_and_a_later_count_changes_only_its_words(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 const opened=[];
 const cards={get:key=>({isOpen:()=>opened.some(o=>o[0]===key&&o[1]),set:open=>opened.push([key,open])})};
 const toggle={focused:0,focus(){this.focused+=1;}};
 const heading={id:'needs-heading',attrs:{},setAttribute(k,v){this.attrs[k]=v;},scrollIntoView(){},focus(){},closest:sel=>sel==='button'?toggle:null};
 doc.querySelector=sel=>sel===':target'?heading:new Node_('p');
 world.attentionStatus=500;
 await open({ForgeCards:cards});
 const failed={opened:opened.length,words:summary('needs'),focused:toggle.focused};
 world.attentionStatus=200;world.attention=[{kind:'APPROVAL',title:'One',subject:'T-1',needs:{who:'operator'},facts:[],evidence:[],choices:[]}];
 ids.refresh.click();await sleep(200);
 console.log(JSON.stringify({failed,later:summary('needs'),opened:opened.length}));process.exit(0);})();
""")
        self.assertEqual({"opened": 1, "words": {"words": "Could not be loaded", "level": "amber"}, "focused": 1}, seen["failed"])      # open and focused even though the read failed
        self.assertEqual({"words": "1 item needs you", "level": "amber"}, seen["later"])                                        # the count arrives later and changes only its words
        self.assertEqual(1, seen["opened"])                                                                                     # (nothing closed or reopened it)

    def test_the_two_lines_keep_what_the_old_panels_held(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 world.requests=[view('a','ANSWERED',{finished:true,can_clear:true})];
 await open();
 console.log(JSON.stringify({tools:ids['request-tools'].hidden,clearAll:ids['clear-finished'].hidden,meta:ids['requests-meta'].textContent,labels:buttons(ids.requests).map(b=>b.textContent)}));process.exit(0);})();
""")
        self.assertFalse(seen["clearAll"])
        self.assertEqual("1 shown, newest first", seen["meta"])
        self.assertIn("Clear", seen["labels"])


# ---------------------------------------------------------------------------------------------------- 8: a sign-in that may not send work
class NoSubmitTests(unittest.TestCase):
    def test_the_statement_replaces_the_box_the_lines_still_read_and_nothing_is_wired_or_read_for_the_box(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 world.session.actions=ACTIONS.filter(a=>a!=='work.submit'&&a!=='request.clear');
 world.requests=[view('a','PLAN_READY')];
 await open();
 console.log(JSON.stringify({dock:ids['start-dock'].hidden,statement:ids['start-cannot'].hidden,words:ids['start-cannot'].textContent,lead:ids['start-lead-line'].hidden,sub:ids['page-sub'].hidden,title:ids['page-title'].textContent,
   headline:ids.greeting.textContent,slot:ids['start-composer-slot'].kids.length,wired:!!(ids.composer.listeners.submit||[]).length,send:ids['msg-send'].disabled,
   requests:summary('requests'),needs:summary('needs'),cards:all(ids.requests,n=>n.className.includes('request-card')).length,
   reads:world.reads.filter(u=>u.includes('preferences')||u.includes('capabilities/deployment')).length,chips:ids['start-chips'].children.length,note:ids.state.textContent}));process.exit(0);})();
""")
        self.assertFalse(seen["statement"])
        self.assertTrue(seen["dock"])
        html = page_text("dashboard.html")                                       # (the statement is in the markup; the script only shows it)
        self.assertIn('<p id="start-cannot" class="notice" role="status" hidden>This sign-in can read the Work page but cannot start work, so there is no message box here. To send work, ask an administrator for that permission, or sign in with an account that has it.</p>', html)
        self.assertEqual((True, True, "Work", "Hello, Ada."), (seen["lead"], seen["sub"], seen["title"], seen["headline"]))     # nothing is promised that cannot be done
        self.assertEqual((0, False, 0, 0), (seen["slot"], seen["wired"], seen["reads"], seen["chips"]))
        self.assertEqual({"words": "1 request · 1 waiting for you", "level": "amber"}, seen["requests"])
        self.assertEqual("Nothing needs you right now", seen["needs"]["words"])
        self.assertEqual(1, seen["cards"])
        self.assertEqual("Work page loaded.", seen["note"])

    def test_a_sign_in_that_loses_the_right_while_the_page_is_open_cannot_send(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 await open();type('Words');
 world.session.actions=ACTIONS.filter(a=>a!=='work.submit');ids.refresh.click();await sleep(150);
 await send();
 console.log(JSON.stringify({sent:submits().length,box:ids['msg-text'].value,dock:ids['start-dock'].hidden,words:ids['start-cannot'].hidden}));process.exit(0);})();
""")
        self.assertEqual((0, "Words", True, False), (seen["sent"], seen["box"], seen["dock"], seen["words"]))


# ---------------------------------------------------------------------------------------------------- the + menu, the Options line and the cloud warning
class MenuAndOptionsTests(unittest.TestCase):
    def test_the_plus_menu_is_the_projects_own_with_the_start_views_limits(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.caps=defaultCaps();world.caps.attachments.start_view={available:true,image_types:['image/png'],document_types:['text/plain'],max_file_bytes:100,max_total_bytes:150,max_files:2};
 world.caps.attachments.work_messages={available:false,reason:'A project message cannot take files here.'};      // proves the start view reads its own section
 await open();
 fire(ids['plus-button'],'click',{});await sleep(20);
 const menu=all(ids['plus-menu'],n=>n.tag==='button').map(b=>[b.textContent,b.attrs['aria-disabled']||null]);
 const reasons=all(ids['plus-menu'],n=>n.tag==='p').map(n=>n.textContent);
 await files([{name:'big.txt',size:101,type:'text/plain'},{name:'a.txt',size:90,type:'text/plain'},{name:'b.txt',size:90,type:'text/plain'},{name:'c.txt',size:10,type:'text/plain'}]);
 console.log(JSON.stringify({menu,reasons,uploads:budget.uploads.map(u=>u.name),rows:all(ids['msg-files'],n=>n.tag==='li').map(n=>n.textContent)}));process.exit(0);})();
""")
        self.assertEqual([["Files", None], ["Images", None], ["Skills", None]], seen["menu"])      # enabled: the start view's own section says it can
        self.assertTrue(any("up to 100 bytes each" in text for text in seen["reasons"]), seen["reasons"])
        self.assertEqual(["a.txt", "c.txt"], seen["uploads"])                                  # the two that fit, in order; the others are refused before anything is uploaded
        joined = " | ".join(seen["rows"])
        self.assertIn("larger than 100 bytes", joined)
        self.assertIn("at most 150 bytes in total", joined)

    def test_the_options_line_names_every_choice_that_is_not_the_default_and_nothing_authority_bearing_is_preset(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];
 world.session.cloud={state:'on',route:true,local_planner:true,new_projects_default:'local',can_new:true,grantable:['acme/second'],requestable:['acme/second']};
 ids['cloud-choice'].hidden=true;      /* as in the markup: the fake page does not carry it */
 await open();
 const out={start:{line:ids['start-options-now'].textContent,cloud:ids['cloud-choice-cloud'].checked,local:ids['cloud-choice-local'].checked,risk:ids['work-risk'].value||'MEDIUM',repository:ids['work-repository'].value,group:ids['work-group'].value}};
 ids['work-risk'].value='HIGH';fire(ids['work-risk'],'change',{});out.risk=ids['start-options-now'].textContent;
 ids['cloud-choice-cloud'].checked=true;fire(ids['cloud-choice-cloud'],'change',{});out.cloud=ids['start-options-now'].textContent;
 ids['work-group'].value='example-group';fire(ids['work-group'],'change',{});out.group=ids['start-options-now'].textContent;
 ids['work-group'].value='';ids['work-repository'].value='acme/second';fire(ids['work-repository'],'change',{});out.repository=ids['start-options-now'].textContent;out.cloudAfterTarget=ids['cloud-choice-cloud'].checked;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("· Local: the controller picks the project", seen["start"]["line"])      # nothing picked: no cloud choice, and the line says what will happen
        self.assertEqual({"cloud": False, "risk": "MEDIUM", "repository": "", "group": ""}, {k: seen["start"][k] for k in ("cloud", "risk", "repository", "group")})      # cloud is not chosen for the person
        self.assertEqual("· high risk, Local: the controller picks the project", seen["risk"])
        self.assertEqual("· high risk, Local: the controller picks the project", seen["cloud"])      # nothing picked: no cloud choice, the controller picks the project and the work stays local
        self.assertEqual("· group Example group, high risk, Local only (not chosen)", seen["group"])   # cloud is offered for it and not granted: the line says it plans locally
        self.assertEqual("· repository acme/second, high risk, Local only (not chosen)", seen["repository"])
        self.assertFalse(seen["cloudAfterTarget"])                                                 # the target changed: the cloud choice went back to off

    def test_the_cloud_warning_sits_outside_the_closed_line_and_follows_the_old_rule(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.session.cloud={state:'on',route:true,local_planner:false,new_projects_default:'local',can_new:true,grantable:[]};
 await open();const warned=!ids['cloud-choice-local-note'].hidden;const shown=!ids['cloud-choice'].hidden;
 reset();world.session.cloud={state:'on',route:true,local_planner:true,new_projects_default:'local',can_new:true,grantable:[]};
 await open();const withPlanner=!ids['cloud-choice-local-note'].hidden;
 reset();world.session.cloud={state:'off',route:false,local_planner:false};
 await open();const off=!ids['cloud-choice-local-note'].hidden;
 console.log(JSON.stringify({warned,shown,withPlanner,off}));process.exit(0);})();
""")
        self.assertEqual((False, False, False, False), (seen["warned"], seen["shown"], seen["withPlanner"], seen["off"]))      # nothing picked: no cloud choice, so no warning either

    def test_the_cannot_be_planned_line_shows_with_nothing_picked_even_though_cloud_is_selected(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.session.cloud={state:'on',route:true,local_planner:false,new_projects_default:'cloud',can_new:true,grantable:['acme/second'],requestable:['acme/second']};
 await open();ids['cloud-choice-cloud'].checked=true;ids['cloud-choice-local'].checked=false;(ids['cloud-choice-cloud'].listeners.change||[]).forEach(f=>f());const nothing={cloud:ids['cloud-choice-cloud'].checked,note:!ids['cloud-choice-local-note'].hidden};
 ids['work-repository'].value='acme/second';(ids['work-repository'].listeners.change||[]).forEach(f=>f());ids['cloud-choice-cloud'].checked=true;ids['cloud-choice-local'].checked=false;(ids['cloud-choice-cloud'].listeners.change||[]).forEach(f=>f());const picked={cloud:ids['cloud-choice-cloud'].checked,note:!ids['cloud-choice-local-note'].hidden};
 reset();world.session.cloud={state:'on',route:true,local_planner:true,new_projects_default:'cloud',can_new:true,grantable:[]};
 await open();ids['cloud-choice-cloud'].checked=true;ids['cloud-choice-local'].checked=false;(ids['cloud-choice-cloud'].listeners.change||[]).forEach(f=>f());const planner={cloud:ids['cloud-choice-cloud'].checked,note:!ids['cloud-choice-local-note'].hidden};
 console.log(JSON.stringify({nothing,picked,planner}));process.exit(0);})();
""")
        self.assertEqual(False, seen["nothing"]["note"])      # nothing picked: no cloud choice, so no local-planning warning either (the unnamed note speaks instead)
        self.assertEqual({"cloud": True, "note": False}, {key: seen["picked"][key] for key in ("cloud", "note")})
        self.assertEqual({"cloud": True, "note": False}, seen["planner"])      # a local planner is on the list: nothing to warn about


# ---------------------------------------------------------------------------------------------------- FC-31.5a: the review's fixes
CLOUD_ON = r"""world.session.cloud={state:'on',route:true,local_planner:true,new_projects_default:'local',can_new:true,grantable:['acme/second'],requestable:['acme/second'],projects:[{repository_id:'acme/second',granted:false}]};
world.session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];"""
LOCKED = ["work-repository", "work-group", "work-risk", "cloud-choice-cloud", "cloud-choice-local", "plus-button", "msg-file-input", "msg-image-input"]


class LockWhileSendingTests(unittest.TestCase):
    """Scope 1: what is on the screen is what goes; the controls come back on every path."""

    def test_every_option_the_plus_menu_and_the_files_are_locked_during_the_read_and_the_envelope_is_what_was_shown(self) -> None:
        seen = run_scenario(self, OPEN + CLOUD_ON + r"""
const state=()=>Object.fromEntries(__IDS__.map(id=>[id,!!ids[id].disabled]));
(async()=>{
 await open();type('Hold on');
 await files([{name:'a.md',size:40,type:'text/markdown'}]);
 ids['work-risk'].value='HIGH';fire(ids['work-risk'],'change',{});ids['work-repository'].value='acme/second';fire(ids['work-repository'],'change',{});
 const before=state();
 let release;world.preHold=new Promise(r=>{release=r;});
 fire(ids.composer,'submit',{});await sleep(60);
 const during=state();
 const inside={cloud:all(ids['cloud-project-list'],n=>['select','button'].includes(n.tag)).map(n=>!!n.disabled),removeButtons:all(ids['msg-files'],n=>n.tag==='button').map(n=>!!n.disabled),readOnly:!!ids['msg-text'].readOnly};
 // the person tries anyway: the page ignores it
 ids['work-risk'].value='LOW';fire(ids['work-risk'],'change',{});
 await files([{name:'b.md',size:40,type:'text/markdown'}]);
 const rows=all(ids['msg-files'],n=>n.tag==='li').length;
 fire(ids['plus-button'],'click',{});const menuHidden=ids['plus-menu'].hidden!==false;
 release();await sleep(150);
 const p=submits()[0]&&submits()[0].params;
 console.log(JSON.stringify({before,during,inside,rows,menuHidden,risk:p&&p.risk,docs:p&&p.document_ids,repo:p&&p.repository_id,uploads:budget.uploads.map(u=>u.name)}));process.exit(0);})();
""".replace("__IDS__", repr(LOCKED)))
        self.assertTrue(all(not value for value in seen["before"].values()))
        self.assertTrue(all(seen["during"].values()), seen["during"])
        self.assertEqual(([True], [True], True), (seen["inside"]["cloud"][:1], seen["inside"]["removeButtons"], seen["inside"]["readOnly"]))
        self.assertEqual((1, True), (seen["rows"], seen["menuHidden"]))                          # the second file was not added and the menu did not open
        self.assertEqual(("HIGH", "acme/second", ["doc-0000000000000001"], ["a.md"]), (seen["risk"], seen["repo"], seen["docs"], seen["uploads"]))

    def test_the_controls_come_back_on_every_path_that_ends_the_send_and_stay_locked_while_the_page_is_leaving(self) -> None:
        seen = run_scenario(self, OPEN + CLOUD_ON + r"""
const free=()=>__IDS__.every(id=>!ids[id].disabled)&&!ids['msg-text'].readOnly;
(async()=>{
 const out={};
 for(const [name,setup] of [['refused state',()=>{world.preconditionStatus=500;}],['refused send',()=>{world.intentStatus=422;world.intentBody={error:{message:'No.'}};}],['unknown outcome',()=>{world.intentThrow=true;}],['stale',()=>{world.intentStatus=412;}],
   ['no project id',()=>{world.submitProject=null;}],['cannot move',()=>{world.navigationFails=true;}],['replay',()=>{world.intentExtra={idempotent_replay:true};}]]){
  reset();world.preconditionStatus=200;world.intentStatus=200;world.intentBody=null;world.intentThrow=false;world.submitProject=undefined;world.navigationFails=false;world.intentExtra=null;
  setup();await open();type('Words');await send();
  out[name]={free:free(),repoFollowsGroup:true};
 }
 reset();world.intentExtra=null;world.navigationFails=false;await open();type('Going');await send();
 out.leaving={free:free(),assigned:budget.assigned.length};
 console.log(JSON.stringify(out));process.exit(0);})();
""".replace("__IDS__", repr(LOCKED)))
        for name, row in seen.items():
            if name != "leaving":
                with self.subTest(name):
                    self.assertTrue(row["free"])
        self.assertEqual((False, 1), (seen["leaving"]["free"], seen["leaving"]["assigned"]))

    def test_a_group_choice_still_replaces_the_repository_choice_after_the_lock_ends(self) -> None:
        seen = run_scenario(self, OPEN + CLOUD_ON + r"""
(async()=>{
 await open();type('Words');ids['work-group'].value='example-group';fire(ids['work-group'],'change',{});
 world.intentStatus=422;world.intentBody={error:{message:'No.'}};await send();
 console.log(JSON.stringify({repository:ids['work-repository'].disabled,group:ids['work-group'].disabled}));process.exit(0);})();
""")
        self.assertEqual((True, False), (seen["repository"], seen["group"]))

    def test_the_project_pages_composer_has_no_lock(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        body = js[js.index("async function sendMessage()"):js.index("async function sentOk")]
        self.assertNotIn("setLocked", body)
        self.assertIn("button.disabled=PV.mode==='start'&&NEW.locked;", js)                      # in a project the + button is as it was


class ChangeOfPersonTests(unittest.TestCase):
    """Scope 2: words, files and options belong to the person they were drawn for."""

    SCENE = OPEN + CLOUD_ON + r"""
const draft=who=>JSON.stringify({who:who,text:'Draft of '+who});
const look=()=>({box:ids['msg-text'].value,rows:all(ids['msg-files'],n=>n.tag==='li').length,risk:ids['work-risk'].value,repository:ids['work-repository'].value,group:ids['work-group'].value,line:ids['start-options-now'].textContent,
  repositoryOptions:ids['work-repository'].children.map(n=>n.value),count:ids['msg-count'].textContent});
async function alice(){world.repositories=['acme/second'];const holder=new Node_('option');holder.value='';ids['work-repository'].append(holder);await open();type('Alice words');await files([{name:'a.md',size:40,type:'text/markdown'}]);ids['work-risk'].value='HIGH';fire(ids['work-risk'],'change',{});ids['work-repository'].value='acme/second';fire(ids['work-repository'],'change',{});}
"""

    def test_another_person_signing_in_without_a_reload_gets_a_clean_box_and_only_their_own_draft(self) -> None:
        seen = run_scenario(self, self.SCENE + r"""
(async()=>{
 await alice();const first=look();const aliceStored=store['forgecommand.new-project-draft'];
 world.sessionStatus=401;ids.refresh.click();await sleep(150);const refused=look();      // the credential was refused
 world.sessionStatus=200;world.session.principal_id='p-bob';world.repositories=['bob/only'];store['forgecommand.new-project-draft']=draft('p-bob');ids.refresh.click();await sleep(200);
 const bob=look();
 world.session.principal_id='p-carol';ids.refresh.click();await sleep(200);const carol=look();
 console.log(JSON.stringify({first,aliceStored,refused,bob,carol,stored:store['forgecommand.new-project-draft']}));process.exit(0);})();
""")
        self.assertEqual(("Alice words", 1, "HIGH", "acme/second"), (seen["first"]["box"], seen["first"]["rows"], seen["first"]["risk"], seen["first"]["repository"]))
        self.assertEqual("Alice words", seen["refused"]["box"])                                  # a refused credential alone clears nothing
        self.assertEqual(("Draft of p-bob", 0, "LOW", "", "· Local: the controller picks the project"), (seen["bob"]["box"], seen["bob"]["rows"], seen["bob"]["risk"], seen["bob"]["repository"], seen["bob"]["line"]))      # HO-RUN-12: a new person starts at the default risk (Low when the models on offer are not known)
        self.assertEqual(["", "bob/only"], seen["bob"]["repositoryOptions"])                     # the first person's repository list is not shown to the second: it is read again for them
        self.assertEqual(("", 0, "LOW", "· Local: the controller picks the project"), (seen["carol"]["box"], seen["carol"]["rows"], seen["carol"]["risk"], seen["carol"]["line"]))      # no draft of her own: an empty box, and Bob's is not hers
        self.assertEqual("0 of 100,000 characters", seen["carol"]["count"])
        self.assertIn("Draft of p-bob", seen["stored"])

    def test_another_person_makes_the_page_load_again_once_and_the_same_person_does_not(self) -> None:
        seen = run_scenario(self, self.SCENE + r"""
(async()=>{
 let reloads=0;const here={pathname:'/work',reload:()=>{reloads+=1;}};
 world.repositories=['acme/second'];await open({location:here});type('Alice words');
 const first=reloads;
 world.sessionStatus=401;ids.refresh.click();await sleep(150);world.sessionStatus=200;ids.refresh.click();await sleep(200);const same=reloads;      // refused, then Alice again
 world.session.principal_id='p-bob';ids.refresh.click();await sleep(200);const bob=reloads;
 ids.refresh.click();await sleep(200);const stays=reloads;      // Bob refreshing is not a change
 console.log(JSON.stringify({first,same,bob,stays,box:ids['msg-text'].value}));process.exit(0);})();
""")
        self.assertEqual((0, 0, 1, 1), (seen["first"], seen["same"], seen["bob"], seen["stays"]))      # none on a first load, none for the same person, one for another, and no loop
        self.assertEqual("", seen["box"])                                                        # and the words are gone from the page meanwhile

    def test_a_page_that_cannot_reload_or_whose_reload_fails_still_clears_everything(self) -> None:
        seen = run_scenario(self, self.SCENE + r"""
(async()=>{
 await alice();world.session.principal_id='p-bob';ids.refresh.click();await sleep(200);const fake=look();      // the fake location has no reload at all
 console.log(JSON.stringify({fake}));process.exit(0);})();
""")
        self.assertEqual(("", 0, "LOW", "· Local: the controller picks the project"), (seen["fake"]["box"], seen["fake"]["rows"], seen["fake"]["risk"], seen["fake"]["line"]))
        throwing = run_scenario(self, self.SCENE + r"""
(async()=>{
 await open({location:{pathname:'/work',reload:()=>{throw new Error('no');}}});type('Alice words');
 world.session.principal_id='p-bob';ids.refresh.click();await sleep(200);
 console.log(JSON.stringify(look()));process.exit(0);})();
""")
        self.assertEqual("", throwing["box"])

    def test_the_same_person_signing_in_again_keeps_the_words_the_files_and_the_options(self) -> None:
        seen = run_scenario(self, self.SCENE + r"""
(async()=>{
 await alice();
 world.sessionStatus=401;ids.refresh.click();await sleep(150);
 world.sessionStatus=200;ids.refresh.click();await sleep(200);
 console.log(JSON.stringify(look()));process.exit(0);})();
""")
        self.assertEqual(("Alice words", 1, "HIGH", "acme/second"), (seen["box"], seen["rows"], seen["risk"], seen["repository"]))

    def test_the_first_persons_stored_draft_is_not_given_to_the_second(self) -> None:
        seen = run_scenario(self, self.SCENE + r"""
(async()=>{
 await alice();world.session.principal_id='p-bob';ids.refresh.click();await sleep(200);
 console.log(JSON.stringify({box:ids['msg-text'].value,stored:store['forgecommand.new-project-draft']}));process.exit(0);})();
""")
        self.assertEqual("", seen["box"])
        self.assertIn("Alice words", seen["stored"])                                             # it stays for Alice


class StalledOpeningTests(unittest.TestCase):
    """Scope 3: a page that is still here after the project should have opened gives the box back and says so."""

    def test_a_navigation_that_never_happens_releases_the_box_after_the_wait_with_the_exact_words(self) -> None:
        seen = run_scenario(self, OPEN + CLOUD_ON + r"""
(async()=>{
 world.timers=[];const opened=[];
 const cards={get:key=>({isOpen:()=>false,set:o=>opened.push([key,o])})};
 await open({ForgeCards:cards});type('Going nowhere');await send();
 const waiting=world.timers.filter(t=>t.ms===10000&&!t.cleared);
 const during={locked:!!ids['work-risk'].disabled,sendDisabled:ids['msg-send'].disabled,assigned:budget.assigned.length,said:ids['action-status'].textContent,timers:waiting.length};
 const reads=world.reads.length;
 await waiting[0].cb();await sleep(100);
 console.log(JSON.stringify({during,said:ids['action-status'].textContent,box:ids['msg-text'].value,locked:!!ids['work-risk'].disabled,sendDisabled:ids['msg-send'].disabled,opened,reread:world.reads.length>reads,sent:submits().length,stored:store['forgecommand.new-project-draft']}));process.exit(0);})();
""")
        self.assertEqual((1, True, True, 1), (seen["during"]["timers"], seen["during"]["locked"], seen["during"]["sendDisabled"], seen["during"]["assigned"]))
        self.assertEqual("Sent. The project did not open. It is in Your requests.", seen["said"])
        self.assertEqual(("", False, False, 1, ""), (seen["box"], seen["locked"], seen["sendDisabled"], seen["sent"], seen["stored"]))      # empty: the controller has the words
        self.assertIn(["requests", True], seen["opened"])
        self.assertTrue(seen["reread"])

    def test_a_page_that_has_gone_does_not_release_and_a_page_that_cannot_move_sets_no_wait(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{
 world.timers=[];const handlers=[];
 await open({addEventListener:(t,f)=>{handlers.push([t,f]);}});type('Away');await send();
 const timer=world.timers.find(t=>t.ms===10000);
 handlers.filter(h=>h[0]==='pagehide').forEach(h=>h[1]());
 const cleared=timer.cleared;
 reset();world.timers=[];world.navigationFails=true;await open();type('Stay');await send();
 console.log(JSON.stringify({cleared,withoutAssign:world.timers.filter(t=>t.ms===10000).length,said:ids['action-status'].textContent.slice(0,5)}));process.exit(0);})();
""")
        self.assertTrue(seen["cleared"])
        self.assertEqual((0, "Sent."), (seen["withoutAssign"], seen["said"]))

    def test_the_wait_is_ten_seconds_and_the_words_are_the_plan(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertIn("const OPEN_WAIT_MS=10000;", js)
        self.assertIn("const NOT_OPENED_WORDS='Sent. The project did not open. It is in Your requests.';", js)


class EmptyLinesTests(unittest.TestCase):
    """Scope 4: with nothing in them the screen looks like the approved one."""

    def test_the_attention_line_is_not_drawn_when_its_read_found_nothing_and_everything_else_keeps_it(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
const item=n=>({kind:'APPROVAL',title:'Item '+n,subject:'T-'+n,needs:{who:'operator'},facts:[],evidence:[],choices:[]});
(async()=>{
 const out={};
 await open();out.empty={hidden:ids['card-needs'].hidden,requests:ids['card-requests'].hidden,words:summary('needs').words};
 reset();world.attention=[{kind:'WORK_PLAN',title:'Plan',subject:'p',needs:{who:'operator'},facts:[],evidence:[],choices:[]}];await open();out.planOnly=ids['card-needs'].hidden;
 reset();world.attention=[item(1)];await open();out.item=ids['card-needs'].hidden;
 reset();world.attention=[];world.attentionStatus=500;await open();out.failed=ids['card-needs'].hidden;
 reset();world.attentionStatus=404;await open();out.missing=ids['card-needs'].hidden;
 reset();world.attentionStatus=200;
 // a line appears when its first item arrives, in place, and nobody's focus moves
 await open();const before={hidden:ids['card-needs'].hidden};const focusTarget=doc.activeElement;
 world.attention=[item(2)];ids.refresh.click();await sleep(200);
 out.arrival={before,after:ids['card-needs'].hidden,words:summary('needs'),focusKept:doc.activeElement===focusTarget};
 // ... and leaves again only when nobody is in it
 world.attention=[];doc.activeElement=ids['card-needs-toggle'];ids['card-needs'].append(ids['card-needs-toggle']);ids.refresh.click();await sleep(200);out.focusHeld=ids['card-needs'].hidden;
 doc.activeElement=null;ids.refresh.click();await sleep(200);out.focusGone=ids['card-needs'].hidden;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"hidden": True, "requests": True, "words": "Nothing needs you right now"}, seen["empty"])      # (FC-31.5a cycle 2: an empty account with nothing cleared draws neither line)
        self.assertTrue(seen["planOnly"])                                                        # a plan to confirm is counted on the requests line, as before
        self.assertEqual((False, False, False), (seen["item"], seen["failed"], seen["missing"]))
        self.assertEqual({"before": {"hidden": True}, "after": False, "words": {"words": "1 item needs you", "level": "amber"}, "focusKept": True}, seen["arrival"])
        self.assertFalse(seen["focusHeld"])                                                      # not taken away from someone who is in it
        self.assertTrue(seen["focusGone"])

    def test_drawing_the_counts_can_never_end_a_refresh(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 Object.defineProperty(made,'card-needs',{get(){throw new Error('boom')},configurable:true});
 world.requests=[view('a','WORKING')];
 await open();
 console.log(JSON.stringify({state:ids.state.textContent,cards:all(ids.requests,n=>n.className.includes('request-card')).length}));process.exit(0);})();
""")
        self.assertEqual(("Work page loaded.", 1), (seen["state"], seen["cards"]))             # the lines' own drawing failed; the page did not say the controller did not answer

    def test_the_address_that_names_the_line_shows_it_even_when_nothing_needs_you(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 const heading={id:'needs-heading',attrs:{},setAttribute(k,v){this.attrs[k]=v;},scrollIntoView(){},focus(){}};
 doc.querySelector=sel=>sel===':target'?heading:new Node_('p');
 await open();
 console.log(JSON.stringify({hidden:ids['card-needs'].hidden,words:summary('needs'),requests:ids['card-requests'].hidden,requestsWords:summary('requests').words}));process.exit(0);})();
""")
        self.assertEqual((False, "Nothing needs you right now", True, "None yet"), (seen["hidden"], seen["words"]["words"], seen["requests"], seen["requestsWords"]))

    def test_the_requests_line_asks_once_whether_anything_is_cleared_and_says_when_it_asks_again(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
const reads=()=>world.clearedReads.length;
(async()=>{
 const out={};
 world.clearedReads=[];await open();
 out.load={hidden:ids['card-requests'].hidden,reads:reads(),url:world.clearedReads[0]};
 ids.refresh.click();await sleep(150);ids.refresh.click();await sleep(150);out.refreshes={hidden:ids['card-requests'].hidden,reads:reads()};      // the empty state holds: no more reads
 const focus=doc.activeElement;
 world.requests=[view('a','WORKING')];ids.refresh.click();await sleep(200);
 out.arrived={hidden:ids['card-requests'].hidden,words:summary('requests').words,reads:reads(),focusKept:doc.activeElement===focus,cards:all(ids.requests,n=>n.className.includes('request-card')).length,tools:!!ids['request-tools']};
 world.requests=[];world.clearedRequests=[view('a','ANSWERED',{finished:true,cleared:true})];ids.refresh.click();await sleep(200);
 out.cleared={hidden:ids['card-requests'].hidden,words:summary('requests').words,reads:reads()};      // it was cleared: the list is empty again, so one more read, and it finds one
 ids.refresh.click();await sleep(150);out.clearedAgain=reads();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"hidden": True, "reads": 1, "url": "/api/v1/requests?cleared=1"}, seen["load"])
        self.assertEqual({"hidden": True, "reads": 1}, seen["refreshes"])
        self.assertEqual((False, "1 request", 1, True, 1, True), (seen["arrived"]["hidden"], seen["arrived"]["words"], seen["arrived"]["reads"], seen["arrived"]["focusKept"], seen["arrived"]["cards"], seen["arrived"]["tools"]))
        self.assertEqual({"hidden": False, "words": "None open", "reads": 2}, seen["cleared"])      # something is cleared, nothing is open
        self.assertEqual(2, seen["clearedAgain"])

    def test_the_requests_line_stays_when_something_is_cleared_when_the_read_fails_when_open_or_in_use_and_when_show_cleared_is_on(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 const out={};
 world.clearedReads=[];world.clearedRequests=[view('c','ANSWERED',{finished:true,cleared:true})];await open();out.some={hidden:ids['card-requests'].hidden,words:summary('requests').words,reads:world.clearedReads.length};
 reset();world.clearedRequests=[];world.clearedReads=[];world.clearedStatus=500;await open();ids.refresh.click();await sleep(150);out.failed={hidden:ids['card-requests'].hidden,reads:world.clearedReads.length,words:summary('requests').words};
 reset();world.clearedStatus=200;world.clearedReads=[];world.clearedThrow=true;await open();ids.refresh.click();await sleep(150);ids.refresh.click();await sleep(150);out.thrown={hidden:ids['card-requests'].hidden,reads:world.clearedReads.length,words:summary('requests').words};world.clearedThrow=false;
 reset();world.clearedStatus=200;world.clearedReads=[];await open();
 ids['show-cleared'].click();await sleep(200);out.shown={hidden:ids['card-requests'].hidden,reads:world.clearedReads.length};
 ids['show-cleared'].click();await sleep(200);out.back={hidden:ids['card-requests'].hidden,reads:world.clearedReads.length};      // switching Show cleared may change the answer: one more read
 ids['card-requests'].append(ids['card-requests-toggle']);doc.activeElement=ids['card-requests-toggle'];world.requests=[view('a','WORKING')];ids.refresh.click();await sleep(200);
 world.requests=[];ids.refresh.click();await sleep(200);out.focused={hidden:ids['card-requests'].hidden};
 reset();world.clearedReads=[];world.requestsStatus=500;await open();out.listFailed={hidden:ids['card-requests'].hidden,reads:world.clearedReads.length};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"hidden": False, "words": "None open", "reads": 1}, seen["some"])
        self.assertEqual({"hidden": False, "reads": 1, "words": "None yet"}, seen["failed"])      # a failed read is not retried until something changes
        self.assertEqual({"hidden": False, "reads": 1, "words": "None yet"}, seen["thrown"])      # a read that throws is a failed read: the line stays and nothing is retried
        self.assertEqual({"hidden": False, "reads": 2}, seen["shown"])                           # the first ask, then the cleared list itself (Show cleared's own read); no ask while it is on
        self.assertEqual({"hidden": True, "reads": 3}, seen["back"])
        self.assertFalse(seen["focused"]["hidden"])                                              # not taken from someone who is in it
        self.assertEqual({"hidden": False, "reads": 0}, seen["listFailed"])                      # no read when the ordinary list itself did not load

    def test_a_person_who_cannot_use_the_box_and_a_change_of_person_follow_the_same_rule(self) -> None:
        seen = run_scenario(self, OPEN + VIEW + r"""
(async()=>{
 const out={};
 world.clearedReads=[];world.session.actions=ACTIONS.filter(a=>a!=='work.submit');await open();out.reader={hidden:ids['card-requests'].hidden,reads:world.clearedReads.length};
 reset();world.session.actions=ACTIONS;world.clearedReads=[];await open();out.first=world.clearedReads.length;
 world.session.principal_id='p-bob';ids.refresh.click();await sleep(250);out.second={reads:world.clearedReads.length,hidden:ids['card-requests'].hidden};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"hidden": True, "reads": 1}, seen["reader"])
        self.assertEqual(1, seen["first"])
        self.assertEqual({"reads": 2, "hidden": True}, seen["second"])                           # the answer was for the first person

    def test_the_cleared_read_is_the_existing_route_asked_on_the_start_view_only(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        self.assertEqual(1, js.count("apiGet('/api/v1/requests?cleared=1')"))                           # (the old Show cleared adds the same query by its own line)
        self.assertEqual(4, len(re.findall(r"\bfetch\(", js)))                                  # no new fetch site (the fourth is the PX-1i finalize step-up POST)
        self.assertIn("if(PV.mode==='start'&&!ACT.showCleared)", js)

    def test_a_hidden_line_leaves_no_border_or_gap(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn("[hidden]{display:none!important}", css)                                   # display:none: no margin, no border, no height


class HonestWordsTests(unittest.TestCase):
    """Scopes 5 and 6: the held-request promise has its condition, and a refresh keeps the words only."""

    def test_an_unanswered_send_says_it_once_in_one_message_on_both_paths(self) -> None:
        seen = run_scenario(self, OPEN + r"""
(async()=>{ await open();type('Words');world.intentThrow=true;await send();console.log(JSON.stringify({error:ids['msg-error'].textContent}));process.exit(0);})();
""")
        shell = run_shell_node(self, HELD, {"shell": "shell.js", "dashboard": "dashboard.js"}, page_ids("dashboard.html"), {"DROP": "lost"})
        words = ("It is not known whether your request was sent, because no answer came. Look at Your requests first. If you select Send again, it goes as the same request only within 15 minutes, "
                 "with no reload of this page, and only if nothing else on this page has been answered in the meantime; otherwise it may be sent again. Your text is still in the box.")
        self.assertEqual(words, seen["error"])                                                   # a dropped connection
        self.assertEqual(words, shell["unknown"])                                                # a timeout, through the real shell: its own words are not added to
        for text in (seen["error"], shell["unknown"]):
            self.assertEqual(1, text.lower().count("look"))                                      # said once
            self.assertNotIn("cannot", text.lower())                                             # no promise that it cannot run twice
            self.assertNotIn("never", text.lower())

    def test_the_guides_say_the_same_and_say_a_refresh_keeps_the_words_only(self) -> None:
        docs = (TEMPLATES.parents[2] / "docs")
        sources = {"guide": "\n".join(path.read_text() for path in sorted((TEMPLATES.parent / "docs_shipped" / "docs" / "guides").glob("*.md"))), "ux": (docs / "ux-contract-v1.0.md").read_text()}
        keeps = {
            "guide": "your words are kept in this browser for your account, so a refresh, a new tab or a trip to another page does not lose them",
            "ux": "a refresh keeps your words",
        }
        for name, text in sources.items():
            with self.subTest(name):
                flat = " ".join(text.split()).lower()
                self.assertIn(keeps[name], flat)
                self.assertIn("options and attachments go back to their defaults", flat)
        self.assertIn("signing out clears them", " ".join(sources["guide"].split()))
        self.assertIn("nothing else on this page first", " ".join(sources["guide"].split()))
        self.assertIn("if nothing else was done on the page first", " ".join(sources["ux"].split()))


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------------------------------- FC-37.13c3: the person's own folder
FOLDER_ON = r"""world.caps=Object.assign(defaultCaps(),{writable_folders:{available:true,folders:[{path:'/home/ana/work'},{path:'/home/ana/notes'}]}});
world.session.groups=[{group_id:'example-group',label:'Example group',created_event:12,members:['acme/second']}];
const CLOUD_FOLDER=()=>{world.session.cloud={state:'on',route:true,local_planner:true,new_projects_default:'cloud',can_new:true,grantable:[],requestable:[]};};
const folder=(value)=>{ids['work-folder'].value=value;fire(ids['work-folder'],'input',{});};
const checkIt=async()=>{ids['work-folder-check'].click();await sleep(150);};
"""


class OwnFolderFormTests(unittest.TestCase):
    def test_the_field_is_hidden_without_entries_and_offers_the_persons_own_paths_when_there_are_some(self) -> None:
        seen = run_scenario(self, OPEN + FOLDER_ON + r"""
(async()=>{
 const out={};
 world.caps=defaultCaps();await open();out.none=ids['work-folder-wrap'].hidden;
 reset();world.caps=Object.assign(defaultCaps(),{writable_folders:{available:false,reason:'No folder is set aside.'}});await open();out.off=ids['work-folder-wrap'].hidden;
 reset();world.caps=Object.assign(defaultCaps(),{writable_folders:{available:true,folders:[{path:'/home/ana/work'},{path:'/home/ana/notes'}]}});await open();
 out.on=ids['work-folder-wrap'].hidden;out.options=ids['work-folder-list'].children.map(n=>n.value);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((True, True, False), (seen["none"], seen["off"], seen["on"]))
        self.assertEqual(["/home/ana/work", "/home/ana/notes"], seen["options"])

    def test_an_administrators_list_offers_only_the_entries_marked_mine_and_hides_the_field_when_none_are(self) -> None:
        seen = run_scenario(self, OPEN + FOLDER_ON + r"""
(async()=>{
 const out={};
 world.caps=Object.assign(defaultCaps(),{writable_folders:{available:true,folders:[{path:'/srv/a',account:'x',mine:false},{path:'/srv/b',account:'me',mine:true},{path:'/srv/c',account:null,mine:false}]}});await open();
 out.hidden=ids['work-folder-wrap'].hidden;out.options=ids['work-folder-list'].children.map(n=>n.value);
 reset();world.caps=Object.assign(defaultCaps(),{writable_folders:{available:true,folders:[{path:'/srv/a',account:'x',mine:false}]}});await open();out.noneHidden=ids['work-folder-wrap'].hidden;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((False, ["/srv/b"], True), (seen["hidden"], seen["options"], seen["noneHidden"]))

    def test_a_typed_folder_is_sent_as_work_without_repository_or_group_and_the_form_is_cleared_after_the_send(self) -> None:
        seen = run_scenario(self, OPEN + FOLDER_ON + r"""
(async()=>{
 const out={};world.submitProject=null;CLOUD_FOLDER();await open();      // (an answer without a project id leaves the page where it is)
 type('Tidy the notes');ids['work-repository'].value='acme/second';fire(ids['work-repository'],'change',{});
 ids['work-group'].value='example-group';fire(ids['work-group'],'change',{});
 folder('/home/ana/work');
 out.disabled=[ids['work-repository'].disabled,ids['work-group'].disabled];out.note=ids['work-folder-note'].textContent;out.line=ids['start-options-now'].textContent;
 await enter();out.sent=submits().map(e=>{const p=Object.assign({},e.params);delete p.risk;return p;});
 out.after={value:ids['work-folder'].value,result:ids['work-folder-result'].hidden,disabled:[ids['work-repository'].disabled,ids['work-group'].disabled]};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([True, True], seen["disabled"])
        self.assertNotIn("not used", seen["note"])      # RC-START-WORDS: that sentence is in the folder info text, not on the page
        self.assertIn("does not use the repository and group choices, and nothing of theirs is sent", page_text("dashboard.html"))
        self.assertIn("folder /home/ana/work", seen["line"])
        self.assertEqual([{"request": "Tidy the notes", "kind": "WORK", "folder": "/home/ana/work"}], seen["sent"])
        self.assertEqual(("", True), (seen["after"]["value"], seen["after"]["result"]))
        self.assertEqual([True, False], seen["after"]["disabled"])      # the group choice is theirs again, and a chosen group still replaces the repository choice

    def test_the_check_is_drawn_as_text_with_every_part_of_it_and_the_servers_words_are_shown_when_it_fails(self) -> None:
        seen = run_scenario(self, OPEN + FOLDER_ON + r"""
(async()=>{
 const out={};await open();folder('/home/ana/work');
 world.folderCheck=async()=>[200,{check:{path:'/home/ana/work',git:true,first:false,count:3,bytes:2048,digest:'a'.repeat(64),largest:[{name:'<b>big</b>.txt',size:1500}],left_out:[{name:'.env',reason:'its name often holds a secret'}],left_out_more:2,
   secret_named:[{name:'keys/id',reason:'a key; it is imported as committed'}],secret_named_more:1,links_named:[{name:'ln',reason:'a link'}],links_named_more:3,head:'h',words:'Three files would be copied.'}}];
 await checkIt();out.drawn=ids['work-folder-result'].textContent;out.shown=!ids['work-folder-result'].hidden;
 world.folderCheck=async()=>[422,{error:{message:'That folder is not one of yours. Nothing was read.'}}];await checkIt();out.refused=ids['work-folder-result'].textContent;
 world.folderCheck=async()=>[503,{error:{message:'Another folder check is running.'}}];await checkIt();out.busy=ids['work-folder-result'].textContent;
 world.folderCheck=async()=>[503,{}];await checkIt();out.busyFallback=ids['work-folder-result'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        for part in ("3", "2.0 KB", "Yes", "<b>big</b>.txt (1.5 KB)", ".env: its name often holds a secret", "and 2 more files not shown", "a help, not a proof", "keys/id: a key; it is imported as committed", "and 1 more names not shown", "ln: a link", "and 3 more links not shown", "Three files would be copied."):
            self.assertIn(part, seen["drawn"])
        self.assertTrue(seen["shown"])
        self.assertEqual("That folder is not one of yours. Nothing was read.", seen["refused"])
        self.assertEqual("Another folder check is running.", seen["busy"])
        self.assertIn("Another folder check is running", seen["busyFallback"])

    def test_cloud_is_offered_only_after_a_check_of_this_path_with_cloud_on_and_a_route_and_never_without_the_digest(self) -> None:
        seen = run_scenario(self, OPEN + FOLDER_ON + r"""
(async()=>{
 const out={};CLOUD_FOLDER();await open();type('Plan it');folder('/home/ana/work');
 out.before={shown:!ids['cloud-choice'].hidden,note:ids['work-folder-note'].textContent};
 await checkIt();
 out.after={shown:!ids['cloud-choice'].hidden,cloud:ids['cloud-choice-cloud'].checked,local:ids['cloud-choice-local'].checked,note:ids['work-folder-note'].textContent};
 ids['cloud-choice-cloud'].checked=true;ids['cloud-choice-local'].checked=false;fire(ids['cloud-choice-cloud'],'change',{});out.line=ids['start-options-now'].textContent;
 await enter();out.cloudSent=submits().map(e=>{const p=Object.assign({},e.params);delete p.risk;return p;});
 reset();CLOUD_FOLDER();await open();type('Plan it');folder('/home/ana/work');await checkIt();
 ids['cloud-choice-cloud'].checked=true;fire(ids['cloud-choice-cloud'],'change',{});
 folder('/home/ana/work2');out.edited={shown:!ids['cloud-choice'].hidden,cloud:ids['cloud-choice-cloud'].checked,result:ids['work-folder-result'].hidden};
 await enter();out.editedSent=submits().map(e=>{const p=Object.assign({},e.params);delete p.risk;return p;});
 folder('/home/ana/work');out.retyped=!ids['cloud-choice'].hidden;      // the old check is gone, even for the same words again
 reset();world.session.cloud={state:'off',route:false};await open();type('Plan it');folder('/home/ana/work');await checkIt();out.off={shown:!ids['cloud-choice'].hidden,note:ids['work-folder-note'].textContent};
 reset();world.session.cloud={state:'on',route:false};await open();folder('/home/ana/work');await checkIt();out.noRoute=!ids['cloud-choice'].hidden;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(False, seen["before"]["shown"])
        self.assertIn("Cloud can be chosen after you check this folder.", seen["before"]["note"])
        self.assertEqual((True, False, True), (seen["after"]["shown"], seen["after"]["cloud"], seen["after"]["local"]))      # cloud is never pre-ticked for a folder
        self.assertNotIn("Cloud can be chosen after", seen["after"]["note"])
        self.assertIn("Cloud planning: on", seen["line"])
        self.assertEqual([{"request": "Plan it", "kind": "WORK", "folder": "/home/ana/work", "allow_cloud": True, "folder_digest": "a" * 64}], seen["cloudSent"])
        self.assertEqual({"shown": False, "cloud": False, "result": True}, seen["edited"])
        self.assertEqual([{"request": "Plan it", "kind": "WORK", "folder": "/home/ana/work2"}], seen["editedSent"])      # the digest and the choice went with the edit
        self.assertFalse(seen["retyped"])
        self.assertEqual(False, seen["off"]["shown"])
        self.assertNotIn("Cloud can be chosen", seen["off"]["note"])      # cloud is off: nothing promises it
        self.assertFalse(seen["noRoute"])

    def test_nothing_is_sent_with_allow_cloud_unless_the_digest_goes_with_it(self) -> None:
        seen = run_scenario(self, OPEN + FOLDER_ON + r"""
(async()=>{
 CLOUD_FOLDER();await open();const bad=[];
 for(const steps of ['plain','checked','checked-cloud','edited']){
  reset();CLOUD_FOLDER();await open();type('Plan it');folder('/home/ana/work');
  if(steps!=='plain')await checkIt();
  if(steps==='checked-cloud'||steps==='edited'){ids['cloud-choice-cloud'].checked=true;fire(ids['cloud-choice-cloud'],'change',{});}
  if(steps==='edited')folder('/home/ana/work/');
  await enter();for(const e of submits())if(e.params.allow_cloud&&!e.params.folder_digest)bad.push(steps);
 }
 console.log(JSON.stringify({bad}));process.exit(0);})();
""")
        self.assertEqual([], seen["bad"])

    def test_the_help_says_what_the_folder_is_and_is_not_and_no_product_name_is_in_the_markup(self) -> None:
        html = page_text("dashboard.html")
        block = html[html.index('id="work-folder-wrap"'):html.index('<label for="work-risk">')]
        for words in ("private copy and never touch your folder", "writes nothing to it", "writing the result back is a separate, later step that you choose", "cannot write to your folder", "Cloud stays off for a folder until you run the check", "Check this folder"):
            self.assertIn(words, block)
        self.assertIn('class="info-toggle"', block)
        for denied in DENIED:
            self.assertNotIn(denied, block.lower())
