"""FC-31.3 (D-091), slice B: the Work page's activity pill and its + menu, run under node against the fake page and fake controller of ``tests/work_page_world.py``.

* The pill: its summary words and counts, the hidden-task sentence, open and close, the detail read only while it is open, the rows, the agent filter (it survives a refresh), plain text only, and no new timer.
* The + menu: keyboard operable, Files and Images disabled with their reasons as visible text, a skill's sentence inserted at the cursor, the failure message, the five-minute refresh of the registry.
* The markup and the style: the pill between the thread and the Queued box, the + button in the composer bar with a name, no motion added, a phone-width rule.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.work_page_world import PROJECT, TEMPLATES, run_scenario
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


BOOT = r"""
const open_=async(extra)=>{start(process.argv[1],'/work/__PROJECT__');await sleep(150);};
const activityReads=()=>world.reads.filter(u=>u.includes('/activity'));
const capsReads=()=>world.reads.filter(u=>u.includes('/capabilities/deployment'));
const title=()=>ids['activity-title'].textContent;
const rows=()=>ids['activity-list'].children;
const entry=name=>all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem'&&n.textContent===name)[0];
"""


class PillSummaryTests(unittest.TestCase):
    def test_with_nobody_working_the_pill_says_so_and_stays_closed(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 await open_();
 console.log(JSON.stringify({title:title(),sub:ids['activity-sub'].textContent,expanded:ids['activity-toggle'].getAttribute('aria-expanded'),hidden:ids['activity-detail'].hidden,reads:activityReads()}));
 process.exit(0);})();
""")
        self.assertEqual(("No agents working", "", "false", True), (seen["title"], seen["sub"], seen["expanded"], seen["hidden"]))
        self.assertEqual([f"/api/v1/work-projects/{PROJECT}/activity"], seen["reads"], "one read on the page's own schedule, without the detail while the pill is closed")

    def test_the_summary_counts_match_the_read_and_blocked_uses_the_warning_mark(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 setActivity([agentView('a','working'),agentView('b','working'),agentView('c','waiting'),agentView('d','blocked')],2);
 await open_();
 const blocked=all(ids['activity-title'],n=>n.className==='activity-blocked').map(n=>n.textContent);
 const out={title:title(),sub:ids['activity-sub'].textContent,blocked:blocked};
 setActivity([agentView('a','working')],1);ids.refresh.click();await sleep(150);
 out.one={title:title(),sub:ids['activity-sub'].textContent,blocked:all(ids['activity-title'],n=>n.className==='activity-blocked').length};
 setActivity([agentView('c','waiting')],0);ids.refresh.click();await sleep(150);
 out.waitingOnly={title:title(),sub:ids['activity-sub'].textContent};
 setActivity([],3);ids.refresh.click();await sleep(150);
 out.none={title:title(),sub:ids['activity-sub'].textContent};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("2 agents working · Doing a · 1 blocked", "and 2 tasks not shared with you", ["1 blocked"]), (seen["title"], seen["sub"], seen["blocked"]))
        self.assertEqual(("1 agent working · Doing a · 0 blocked", "and 1 task not shared with you", 0), (seen["one"]["title"], seen["one"]["sub"], seen["one"]["blocked"]))
        self.assertEqual(("0 agents working · Doing c · 0 blocked", ""), (seen["waitingOnly"]["title"], seen["waitingOnly"]["sub"]))
        self.assertEqual(("No agents working", "and 3 tasks not shared with you"), (seen["none"]["title"], seen["none"]["sub"]))

    def test_a_list_cut_at_its_bound_says_it_is_not_complete(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 setActivity([agentView('a','working')],0,{truncated:true});
 await open_();
 console.log(JSON.stringify({sub:ids['activity-sub'].textContent}));process.exit(0);})();
""")
        self.assertEqual("the list is not complete", seen["sub"])

    def test_when_the_controller_does_not_answer_the_pill_says_so_and_recovers(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 world.activityStatus=500;
 await open_();
 const out={failed:title(),sub:ids['activity-sub'].textContent};
 world.activityStatus=200;setActivity([agentView('a','working')],0);ids.refresh.click();await sleep(150);
 out.after=title();
 world.activityThrow=true;ids.refresh.click();await sleep(150);
 out.thrown=title();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Agent activity could not be read just now", "It is tried again automatically."), (seen["failed"], seen["sub"]))
        self.assertEqual(("1 agent working · Doing a · 0 blocked", "Agent activity could not be read just now"), (seen["after"], seen["thrown"]))


class ActivityLineTests(unittest.TestCase):
    """FC-31.7d (C4.1): the icon, the newest line, the waiting pill and the blocked count."""

    def test_title_with_and_without_a_newest_line_and_the_waiting_pill(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 const pills=()=>all(ids['activity-waiting'],n=>n.className==='pill warn').map(n=>n.textContent);
 const icons=()=>all(ids['activity-title'],n=>n.className==='activity-icon').map(n=>n.getAttribute('aria-hidden'));
 setActivity([agentView('a','working',{tasks:[{task_id:'T1',title:'Old step',state:'working',attempt_id:'x',started_at:'2026-10-27T09:00:00+00:00',latest:{type:'message',at:'2026-10-27T09:00:05+00:00',summary:'Older line'}}]}),agentView('b','working'),agentView('c','waiting')],0);
 await open_();
 const out={withLine:title(),pills:pills(),icons:icons(),newest:all(ids['activity-title'],n=>n.className==='activity-newest quiet').length};
 setActivity([agentView('a','working',{tasks:[]})],0);ids.refresh.click();await sleep(150);
 out.noLine={title:title(),pills:pills(),icons:icons()};
 setActivity([],0);ids.refresh.click();await sleep(150);
 out.none={title:title(),pills:pills(),icons:icons()};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("2 agents working · Doing b · 0 blocked", seen["withLine"])
        self.assertEqual((["1 waiting"], ["true"], 1), (seen["pills"], seen["icons"], seen["newest"]))
        self.assertEqual(("1 agent working · 0 blocked", [], ["true"]), (seen["noLine"]["title"], seen["noLine"]["pills"], seen["noLine"]["icons"]))
        self.assertEqual(("No agents working", [], []), (seen["none"]["title"], seen["none"]["pills"], seen["none"]["icons"]))

    def test_blocked_stays_visible_and_hostile_text_in_the_newest_line_stays_text(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 const hostile='<img src=x onerror=alert(1)>';
 setActivity([agentView('a','working',{tasks:[{task_id:'T',title:'t',state:'working',attempt_id:'x',latest:{type:'message',at:'2026-10-27T10:00:05+00:00',summary:hostile}}]}),agentView('d','blocked')],0);
 await open_();
 const tags=[];walk(ids['activity-toggle'],n=>tags.push(n.tag));
 console.log(JSON.stringify({title:title(),tags:tags,blocked:all(ids['activity-title'],n=>n.className==='activity-blocked').map(n=>n.textContent)}));process.exit(0);})();
""")
        self.assertEqual("1 agent working · <img src=x onerror=alert(1)> · 1 blocked", seen["title"])
        self.assertEqual(["1 blocked"], seen["blocked"])
        self.assertEqual([], [tag for tag in seen["tags"] if tag in {"img", "script"}])


class PillOpenTests(unittest.TestCase):
    def test_a_click_opens_the_detail_and_asks_for_it_and_a_second_click_closes_it(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 setActivity([agentView('a','working'),agentView('b','waiting')],0);world.activity.detail={'att-a':[{seq:2,type:'file_changed',at:'2026-10-27T10:00:09+00:00',summary:'Changed a file: docs/guide.md'},{seq:1,type:'message',at:'2026-10-27T10:00:05+00:00',summary:'Doing a'}]};
 await open_();
 const toggle=ids['activity-toggle'];const out={before:{expanded:toggle.getAttribute('aria-expanded'),hidden:ids['activity-detail'].hidden,reads:activityReads().length}};
 toggle.click();await sleep(100);
 out.opened={expanded:toggle.getAttribute('aria-expanded'),hidden:ids['activity-detail'].hidden,reads:activityReads(),rows:rows().length};
 out.text=ids['activity-list'].textContent;
 out.events=all(ids['activity-list'],n=>n.tag==='li'&&n.parent&&n.parent.className==='activity-events').map(n=>n.textContent.replace(/^.*?: /,''));
 ids.refresh.click();await sleep(150);
 out.stillOpen=activityReads().slice(-1)[0];
 toggle.click();await sleep(100);
 out.closed={expanded:toggle.getAttribute('aria-expanded'),hidden:ids['activity-detail'].hidden};
 const before=activityReads().length;ids.refresh.click();await sleep(150);
 out.afterClose=activityReads().slice(before);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("false", True, 1), (seen["before"]["expanded"], seen["before"]["hidden"], seen["before"]["reads"]))
        self.assertEqual(("true", False, 2), (seen["opened"]["expanded"], seen["opened"]["hidden"], seen["opened"]["rows"]))
        self.assertEqual(f"/api/v1/work-projects/{PROJECT}/activity?detail=1", seen["opened"]["reads"][-1])
        for word in ("a", "Working", "Step of a", "Latest: Doing a", "b", "Waiting", "Step of b"):
            self.assertIn(word, seen["text"])
        self.assertEqual(["Changed a file: docs/guide.md", "Doing a"], seen["events"])
        self.assertTrue(seen["stillOpen"].endswith("?detail=1"), "while it is open the detail is asked for on every refresh")
        self.assertEqual(("false", True), (seen["closed"]["expanded"], seen["closed"]["hidden"]))
        self.assertEqual([f"/api/v1/work-projects/{PROJECT}/activity"], seen["afterClose"], "closed again, the detail is no longer asked for")

    def test_the_agent_filter_narrows_the_rows_and_survives_a_refresh(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 setActivity([agentView('a','working'),agentView('b','waiting'),agentView('c','blocked')],0);
 await open_();ids['activity-toggle'].click();await sleep(100);
 const select=ids['activity-filter'];const out={options:select.children.map(o=>[o.value,o.textContent]),all:rows().length};
 select.value='b';fire(select,'change',{});
 out.narrowed=rows().map(r=>r.textContent);
 setActivity([agentView('a','blocked'),agentView('b','working')],1);ids.refresh.click();await sleep(150);
 out.afterRefresh={value:select.value,rows:rows().map(r=>r.textContent),options:select.children.map(o=>o.value)};
 setActivity([agentView('a','blocked')],0);ids.refresh.click();await sleep(150);
 out.gone={value:select.value,text:ids['activity-list'].textContent,options:select.children.map(o=>o.value)};
 select.value='';fire(select,'change',{});
 out.cleared=rows().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([["", "All agents"], ["a", "a"], ["b", "b"], ["c", "c"]], seen["options"])
        self.assertEqual(3, seen["all"])
        self.assertEqual(1, len(seen["narrowed"]))
        self.assertIn("Step of b", seen["narrowed"][0])
        self.assertEqual("b", seen["afterRefresh"]["value"])
        self.assertEqual(1, len(seen["afterRefresh"]["rows"]))
        self.assertIn("Working", seen["afterRefresh"]["rows"][0])
        self.assertEqual(["", "a", "b"], seen["afterRefresh"]["options"])
        self.assertEqual("b", seen["gone"]["value"], "the choice is kept even when that agent is not working just now")
        self.assertIn("This agent is not working on this project right now.", seen["gone"]["text"])
        self.assertEqual(1, seen["cleared"])

    def test_nothing_from_an_agent_is_ever_set_as_markup(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 const evil='<img src=x onerror=alert(1)><b>bold</b>';
 setActivity([agentView(evil,'working',{label:evil})],0);
 world.activity.agents[0].tasks[0].title=evil;world.activity.agents[0].tasks[0].latest.summary=evil;
 await open_();ids['activity-toggle'].click();await sleep(100);
 const tags=[];walk(ids['activity-list'],n=>tags.push(n.tag));
 console.log(JSON.stringify({text:ids['activity-list'].textContent,tags:tags}));process.exit(0);})();
""")
        self.assertIn("<img src=x onerror=alert(1)><b>bold</b>", seen["text"])
        self.assertEqual([], [tag for tag in seen["tags"] if tag in {"img", "b", "script", "iframe"}])

    def test_the_composer_stays_in_the_page_whatever_the_pill_shows(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 setActivity([agentView('a','working')],0);
 await open_();ids['activity-toggle'].click();await sleep(100);
 console.log(JSON.stringify({composerHidden:ids['composer'].hidden,send:ids['msg-send'].disabled,text:ids['msg-text'].disabled}));process.exit(0);})();
""")
        self.assertEqual((False, False, False), (seen["composerHidden"], seen["send"], seen["text"]))


class PlusMenuTests(unittest.TestCase):
    def test_the_button_has_a_name_and_opens_a_menu_with_three_entries_and_visible_reasons(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 await open_();
 const button=ids['plus-button'];const out={};
 button.click();
 const items=all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem');
 out.opened={expanded:button.getAttribute('aria-expanded'),hidden:ids['plus-menu'].hidden,items:items.map(n=>[n.textContent,n.getAttribute('aria-disabled')])};
 out.text=ids['plus-menu'].textContent;
 out.reasonLinked=items.slice(0,2).every(n=>!!n.getAttribute('aria-describedby'));
 ids['msg-text'].value='keep';items[0].click();items[1].click();
 out.after={value:ids['msg-text'].value,hidden:ids['plus-menu'].hidden};
 button.click();key(ids['plus-menu'],'Escape');out.closed=[button.getAttribute('aria-expanded'),ids['plus-menu'].hidden];
 out.capsReads=capsReads().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("true", False), (seen["opened"]["expanded"], seen["opened"]["hidden"]))
        self.assertEqual([["Files", None], ["Images", None], ["Skills", None]], seen["opened"]["items"], "FC-32.3: Files and Images are enabled when the registry says attachments are possible")
        self.assertIn("Text, Markdown, CSV, JSON, PDF and Word (.docx) files, up to 10.0 MB each, 20 files and 25.0 MB in all.", seen["text"])
        self.assertIn("No local model here can read images, and cloud connections are off.", seen["text"], "the Images entry also carries the image-analysis reason")
        self.assertIn("you will be asked before anything is read in the cloud", seen["text"])
        self.assertTrue(seen["reasonLinked"])
        self.assertEqual("keep", seen["after"]["value"], "choosing Files or Images opens the picker and changes nothing in the message box")
        self.assertEqual(True, seen["after"]["hidden"], "the menu closes when the picker opens")
        self.assertEqual(["false", True], seen["closed"])
        self.assertEqual(1, seen["capsReads"], "the registry is read once when the project opens")

    def test_choosing_a_skill_inserts_the_exact_sentence_at_the_cursor_and_grants_nothing(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 await open_();
 const box=ids['msg-text'];box.setSelectionRange=(a,b)=>{box.selectionStart=a;box.selectionEnd=b;};box.value='Please  now';box.selectionStart=7;box.selectionEnd=7;
 ids['plus-button'].click();
 let items=all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem');
 const skills=items.find(n=>n.textContent==='Skills');skills.click();
 items=all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem');
 const out={expanded:items.find(n=>n.textContent==='Skills').getAttribute('aria-expanded'),listed:items.filter(n=>n.getAttribute('data-skill')==='1').map(n=>n.textContent)};
 out.listText=ids['plus-menu'].textContent;
 items.find(n=>n.textContent==='Example skill').click();
 out.value=box.value;out.cursor=[box.selectionStart,box.selectionEnd];out.menuHidden=ids['plus-menu'].hidden;out.focus=doc.activeElement===box;out.count=ids['msg-count'].textContent;out.posts=posts().length;
 // a selection is replaced; with no selection data the sentence goes to the end
 box.value='abcdef';box.selectionStart=1;box.selectionEnd=3;ids['plus-button'].click();
 entry('Skills').click();entry('Other skill').click();
 out.replaced=box.value;
 box.value='tail';box.selectionStart=undefined;box.selectionEnd=undefined;ids['plus-button'].click();
 entry('Skills').click();entry('Example skill').click();
 out.end=box.value;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("true", ["Example skill", "Other skill"]), (seen["expanded"], seen["listed"]))
        self.assertIn("Limited to the project example/repository", seen["listText"])
        self.assertEqual('Please Use the skill "Example skill". now', seen["value"])
        self.assertEqual([7 + len('Use the skill "Example skill".')] * 2, seen["cursor"])
        self.assertEqual((True, True, 0), (seen["menuHidden"], seen["focus"], seen["posts"]), "the sentence is only text in the box: nothing is sent or granted")
        self.assertEqual(f"{len(seen['value'])} of 20,000 characters", seen["count"])
        self.assertEqual('aUse the skill "Other skill".def', seen["replaced"])
        self.assertEqual('tailUse the skill "Example skill".', seen["end"])

    def test_the_menu_is_keyboard_operable_and_escape_returns_focus_to_the_button(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 await open_();
 const button=ids['plus-button'];const menu=ids['plus-menu'];
 const names=()=>all(menu,n=>n.getAttribute('role')==='menuitem').map(n=>n.textContent);
 const at=()=>names().indexOf(doc.activeElement&&doc.activeElement.textContent);
 const out={};
 key(button,'ArrowDown');out.opened=[button.getAttribute('aria-expanded'),menu.hidden,at()];
 key(menu,'ArrowDown');out.down=at();key(menu,'ArrowDown');out.down2=at();key(menu,'ArrowDown');out.wrapped=at();
 key(menu,'ArrowUp');out.up=at();key(menu,'Home');out.home=at();key(menu,'End');out.end=at();
 key(menu,'Escape');out.escaped=[button.getAttribute('aria-expanded'),menu.hidden,doc.activeElement===button];
 key(button,'ArrowUp');out.upOpens=[button.getAttribute('aria-expanded'),at()];
 key(menu,'Tab');out.tab=[button.getAttribute('aria-expanded'),menu.hidden];
 button.click();fire(doc,'click',{target:ids.thread});out.outside=[button.getAttribute('aria-expanded'),menu.hidden];
 button.click();button.click();out.toggled=[button.getAttribute('aria-expanded'),menu.hidden];
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((["true", False, 0], 1, 2, 0, 2), (seen["opened"], seen["down"], seen["down2"], seen["wrapped"], seen["up"]))
        self.assertEqual((0, 2), (seen["home"], seen["end"]))
        self.assertEqual((["false", True, True], ["true", 0], ["false", True]), (seen["escaped"], seen["upOpens"], seen["tab"]))
        self.assertEqual((["false", True], ["false", True]), (seen["outside"], seen["toggled"]))

    def test_with_no_skills_the_entry_is_disabled_and_says_why(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 world.caps=defaultCaps();world.caps.skills={available:true,truncated:false,items:[]};
 await open_();ids['plus-button'].click();
 const items=all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem');const skills=items.find(n=>n.textContent==='Skills');
 skills.click();
 console.log(JSON.stringify({disabled:skills.getAttribute('aria-disabled'),text:ids['plus-menu'].textContent,listed:items.filter(n=>n.getAttribute('data-skill')==='1').length}));process.exit(0);})();
""")
        self.assertEqual("true", seen["disabled"])
        self.assertIn("No skills are available to you", seen["text"])
        self.assertEqual(0, seen["listed"])

    def test_when_the_registry_cannot_be_read_every_entry_is_disabled_with_the_message_and_it_is_tried_again(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 world.capsStatus=500;setClock('2026-10-27T12:00:00+00:00');
 await open_();ids['plus-button'].click();
 const items=()=>all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem');
 const out={disabled:items().map(n=>n.getAttribute('aria-disabled')),text:ids['plus-menu'].textContent,reads:capsReads().length};
 items()[2].click();out.skillsOpened=all(ids['plus-menu'],n=>n.getAttribute('data-skill')==='1').length;
 ids['plus-button'].click();
 ids.refresh.click();await sleep(150);out.readsSoon=capsReads().length;
 setClock('2026-10-27T12:00:31+00:00');world.capsStatus=200;
 ids.refresh.click();await sleep(150);ids['plus-button'].click();
 out.recovered={reads:capsReads().length,disabled:items().map(n=>n.getAttribute('aria-disabled'))};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["true", "true", "true"], seen["disabled"])
        self.assertEqual(3, seen["text"].count("Capabilities could not be read; try again shortly"))
        self.assertEqual((1, 0), (seen["reads"], seen["skillsOpened"]))
        self.assertEqual(1, seen["readsSoon"], "a failed read is tried again shortly, not on every refresh")
        self.assertEqual((2, [None, None, None]), (seen["recovered"]["reads"], seen["recovered"]["disabled"]), "once the registry is read, Files and Images are enabled (FC-32.3)")

    def test_the_registry_is_read_again_after_five_minutes_and_not_before(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 setClock('2026-10-27T12:00:00+00:00');
 await open_();
 const out={first:capsReads().length};
 ids.refresh.click();await sleep(120);ids.refresh.click();await sleep(120);out.sameMinute=capsReads().length;
 setClock('2026-10-27T12:04:59+00:00');ids.refresh.click();await sleep(120);out.justBefore=capsReads().length;
 setClock('2026-10-27T12:05:01+00:00');ids.refresh.click();await sleep(120);out.after=capsReads().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((1, 1, 1, 2), (seen["first"], seen["sameMinute"], seen["justBefore"], seen["after"]))

    def test_a_reader_who_cannot_send_still_reads_the_reasons_and_skills_says_why_it_is_off(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 world.project.role='viewer';
 await open_();
 const button=ids['plus-button'];button.click();
 const skills=entry('Skills');
 const out={disabled:button.disabled,expanded:button.getAttribute('aria-expanded'),aria:skills.getAttribute('aria-disabled'),text:ids['plus-menu'].textContent,files:entry('Files').getAttribute('aria-disabled'),
   composerDisabled:ids['msg-text'].disabled};
 ids['msg-text'].value='keep';skills.click();out.value=ids['msg-text'].value;out.listed=all(ids['plus-menu'],n=>n.getAttribute('data-skill')==='1').length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((False, "true", "true", "true", True), (seen["disabled"], seen["expanded"], seen["aria"], seen["files"], seen["composerDisabled"]))
        self.assertIn("You cannot send messages in this project.", seen["text"], "a reader who cannot send cannot add files to a message either")
        self.assertEqual(("keep", 0), (seen["value"], seen["listed"]))

    def test_the_skills_entry_follows_the_composer_while_the_menu_is_open(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 await open_();ids['plus-button'].click();
 const out={before:entry('Skills').getAttribute('aria-disabled')};
 world.project.role='viewer';(doc.listeners['forgecommand:projects-changed']||[]).forEach(f=>f({}));await sleep(150);      // a change made elsewhere on the page: a click on Refresh would close the menu, as any click outside it does
 out.after=entry('Skills').getAttribute('aria-disabled');out.text=ids['plus-menu'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((None, "true"), (seen["before"], seen["after"]))
        self.assertIn("You cannot send messages in this project.", seen["text"])


class MarkupTests(unittest.TestCase):
    HTML = page_text("dashboard.html")
    CSS = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
    JS = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")

    def test_the_pill_sits_between_the_feed_and_the_queued_box_and_is_a_real_button(self) -> None:
        order = [self.HTML.index(marker) for marker in ('id="thread-announce"', 'id="activity-box"', 'id="queued-box"', 'id="composer"')]
        self.assertEqual(sorted(order), order)
        self.assertRegex(self.HTML, r'<button id="activity-toggle" type="button"[^>]*aria-expanded="false" aria-controls="activity-detail">')
        self.assertRegex(self.HTML, r'<select id="activity-filter"[^>]*aria-label="[^"]+"><option value="">All agents</option></select>')

    def test_the_plus_button_is_in_the_composer_bar_with_an_accessible_name_and_a_menu(self) -> None:
        bar = self.HTML[self.HTML.index('<div class="composer-bar">'):self.HTML.index('id="mode-help"')]
        self.assertRegex(bar, r'<button id="plus-button" type="button"[^>]*aria-label="Add to your message"[^>]*aria-haspopup="menu"[^>]*aria-expanded="false" aria-controls="plus-menu">\+</button>')
        self.assertRegex(bar, r'<div id="plus-menu" class="plus-menu" role="menu" aria-label="Add to your message" hidden></div>')
        self.assertLess(bar.index('plus-button'), bar.index('id="msg-send"'))
        self.assertLess(self.HTML.index('<textarea id="msg-text"'), self.HTML.index('<div class="composer-bar">'), "the message box is above the bar, so the bar's extra button cannot push it out of view")

    def test_the_new_code_starts_no_timer_and_reads_only_inside_the_project_sync(self) -> None:
        block = self.JS[self.JS.index("/* ---- FC-31.3 (D-091): the activity pill and the + menu"):self.JS.index("/* ---- the whole project view, on the page's own schedule ---- */")]
        for forbidden in ("setTimeout", "setInterval", "later(", "EventSource", "WebSocket", "innerHTML", "insertAdjacentHTML", "outerHTML"):
            self.assertNotIn(forbidden, block, forbidden)
        sync = self.JS[self.JS.index("async function projectSync"):self.JS.index("function trackDock")]
        self.assertIn("await readActivity();", sync)
        self.assertIn("if(capsDue())await readCapabilities();", sync)
        self.assertEqual(1, self.JS.count("readActivity()") - self.JS.count("function readActivity()") - 1, "read inside the sync and when the pill is opened, nowhere else")

    def test_the_style_adds_no_motion_keeps_tokens_and_has_a_phone_rule(self) -> None:
        css = self.CSS[self.CSS.index("/* FC-31.3 (D-091)"):self.CSS.index(".composer{display:grid")]
        for forbidden in ("transition", "animation", "@keyframes", "scroll-behavior"):
            self.assertNotIn(forbidden, css)
        self.assertNotRegex(css, r"#[0-9a-fA-F]{3,8}(?![\w-])", "tokens only: no loose color")
        self.assertIn("inline-size:min(22rem,calc(100vw - 2rem))", css, "the menu never wider than the screen minus its margins")
        self.assertIn("var(--state-blocked)", css, "P2-10: Blocked has its own token")
        self.assertRegex(self.CSS, r"@media \(max-width:39\.99rem\)\{[^@]*\.thread\{min-block-size:14rem")      # HO-WEB-10/UI-15: no fixed thread height on a phone either
        self.assertIn(".activity-box,.plus-menu", self.CSS, "the forced-colors rule covers the new boxes")
        self.assertIn("@media (prefers-reduced-motion:reduce)", self.CSS)


class ActivityMotionStyleTests(unittest.TestCase):
    def test_the_icon_animation_sits_only_under_no_preference_and_the_icon_is_hidden_from_readers(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        match = re.search(r"@media \(prefers-reduced-motion:no-preference\)\{(.*?)\}@keyframes|@media \(prefers-reduced-motion:no-preference\)\{(.*?activity-spin.*?)\}\}", css)
        self.assertIsNotNone(match)
        self.assertEqual(1, css.count("animation:activity-spin"), "the animation is declared once")
        self.assertEqual(1, css.count("@keyframes activity-spin"))
        guard = css.index("@media (prefers-reduced-motion:no-preference){.activity-toggle .activity-icon{animation:activity-spin")
        self.assertLess(guard, css.index("animation:activity-spin"))
        self.assertLess(css.index("@keyframes activity-spin"), css.index("}}", guard) + 2, "the keyframes sit inside the same guard")
        self.assertIn("aria-hidden", (TEMPLATES / "dashboard.js").read_text(encoding="utf-8"))


class VerifierProbeTests(unittest.TestCase):
    """Extra checks added by the FC-31.3 tester: a skill name is text in the menu and in the inserted sentence, and a refreshed registry with a failed read disables the skills."""

    def test_a_skill_name_with_markup_is_text_in_the_menu_and_in_the_inserted_sentence(self) -> None:
        seen = run_scenario(self, BOOT + r"""
(async()=>{
 const name='<img src=x onerror=alert(1)>';
 const caps=defaultCaps();caps.skills.items=[{id:'x',name:name,scope:'deployment',description:'Available to the whole deployment'}];
 world.caps=caps;
 await open_();
 ids['plus-button'].click();await sleep(20);
 entry('Skills').click();await sleep(20);
 const item=all(ids['plus-menu'],n=>n.getAttribute('data-skill')==='1')[0];
 const tags=[];walk(ids['plus-menu'],n=>tags.push(n.tag));
 const out={itemText:item?item.textContent:null,tags:tags};
 item.click();await sleep(20);
 out.value=ids['msg-text'].value;out.menuHidden=ids['plus-menu'].hidden;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("<img src=x onerror=alert(1)>", seen["itemText"])
        self.assertEqual([], [tag for tag in seen["tags"] if tag in {"img", "script"}])
        self.assertEqual('Use the skill "<img src=x onerror=alert(1)>".', seen["value"])
        self.assertTrue(seen["menuHidden"])


if __name__ == "__main__":
    unittest.main()
