"""RC-COMPOSER: the send button always says Send, and the Queue and Steer group shows only while work is running.

Structure is read from the real template. Behaviour runs in node with the fake page the other Work page tests use; the shared information toggle (theme.js) is loaded
into the same fake page, so the icon is the real one.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.test_request_pages import parse
from tests.work_page_world import TEMPLATES, run_scenario

HELP = "Queue puts your message in line to run after the current step. Steer sends it to the work running now, and the agent reads it at its next checkpoint."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SETUP = r"""
const RQ='rq-aaaaaaaaaaaaaaaa';
Node_.prototype.closest=function(sel){const want=sel.replace('.','');for(let at=this;at;at=at.parent){if(String(at.className).split(' ').includes(want))return at;}return null;};
const loadToggle=()=>{global.document=doc;new Function('document','window',fs.readFileSync(process.argv[1].replace('dashboard.js','theme.js'),'utf8'))(doc,doc.defaultView);};
const open=async(path)=>{setMessages(3);start(process.argv[1],path||'/work/__PROJECT__');await sleep(150);ids['mode-help'].hidden=true;ids['mode-info'].setAttribute('aria-expanded','false');ids['mode-info'].setAttribute('aria-controls','mode-help');ids['mode-info'].className='info-toggle';loadToggle();};   /* the fake page does not read the markup's starting state, so it is set as the markup has it */
const press=node=>{const event={target:node,preventDefault(){}};(doc.listeners.click||[]).forEach(f=>f(event));};
const view=()=>({send:ids['msg-send'].textContent,groupHidden:ids['mode-wrap'].hidden,hint:ids['msg-enter'].textContent,pressed:ids['mode-steer'].getAttribute('aria-pressed'),
  helpHidden:ids['mode-help'].hidden,expanded:ids['mode-info'].getAttribute('aria-expanded')});
"""


class MarkupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.html, collector = parse("dashboard.html")
        self.js = (TEMPLATES / "dashboard.js").read_text()
        self.tags = {attrs["id"]: (tag, attrs) for tag, attrs in collector.tags if attrs.get("id")}

    def test_the_send_button_says_send_and_the_old_steer_line_is_gone(self) -> None:
        self.assertRegex(self.html, r'<button id="msg-send" type="submit">Send</button>')
        self.assertNotIn("steer-reason", self.html)
        self.assertNotIn("steer-reason", self.js)
        self.assertNotIn("NOTHING_TO_STEER", self.js)
        self.assertNotIn("aria-describedby", self.tags["mode-steer"][1])

    def test_the_switch_has_buttons_and_one_native_select_for_phones(self) -> None:
        wrap = self.html[self.html.index('id="mode-wrap"'):self.html.index('class="count-group"')]
        self.assertIn('id="mode-queue"', wrap)
        self.assertIn('id="mode-steer"', wrap)
        self.assertLess(wrap.index('class="seg"'), wrap.index('id="mode-select"'))
        self.assertNotIn('id="mode-info"', wrap)
        tag, select = self.tags["mode-select"]
        self.assertEqual(("select", "How to send"), (tag, select["aria-label"]))
        self.assertIn('<option value="queue" selected>Queue</option><option value="steer">Steer</option></select>', wrap)

    def test_the_information_button_sits_directly_above_the_count_and_the_help_is_a_row_of_the_bar(self) -> None:
        group = self.html[self.html.index('class="count-group"'):self.html.index('id="msg-send"')]
        self.assertLess(group.index('id="mode-info"'), group.index('id="msg-count"'))
        info = self.tags["mode-info"][1]
        self.assertEqual(("info-toggle", "mode-help", "About Queue and Steer", "false"), (info["class"], info["aria-controls"], info["aria-label"], info["aria-expanded"]))
        self.assertIn("hidden", info)
        self.assertIn('<svg class="info-icon"', group)
        help_tag = self.tags["mode-help"]
        self.assertEqual("p", help_tag[0])
        self.assertEqual("info-text", help_tag[1]["class"])
        self.assertIn("hidden", help_tag[1])
        self.assertIn(f'<p id="mode-help" class="info-text" hidden>{HELP}</p>', self.html)
        self.assertGreater(self.html.index('id="mode-help"'), self.html.index('id="msg-send"'))
        self.assertLess(self.html.index('id="mode-help"'), self.html.index('class="composer-notes"'))

    def test_the_failure_words_say_select_send_in_both_modes(self) -> None:
        self.assertIn("select Send once more", self.js)
        self.assertNotIn("'Steer':'Queue')+' once more", self.js)


class PhoneLayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.css = (TEMPLATES / "dashboard.css").read_text()
        start = self.css.index("@media (max-width:39.99rem){\n  .thread{")
        self.phone = self.css[start:self.css.index("\n}\n", start)]
        dock = self.css.index("@media (max-width:39.99rem){\n  .start-dock{position:static}")
        self.dock = self.css[dock:self.css.index("\n}\n", dock)]

    def test_the_phone_bar_wraps_whole_controls_and_the_count_and_send_share_a_row(self) -> None:
        self.assertIn(".composer-bar{flex-wrap:wrap;", self.phone)
        self.assertNotIn("flex-wrap:nowrap", self.phone)
        self.assertNotIn("flex-wrap:nowrap", self.dock)
        self.assertRegex(self.phone, r"\.composer-bar \.quiet\{flex:1 1 auto;order:3;[^}]*white-space:nowrap\}")
        self.assertNotIn("flex:1 1 100%", self.phone)
        self.assertRegex(self.phone, r"\.composer-bar #msg-send\{flex:none;order:4\}")

    def test_send_and_the_switch_buttons_never_wrap_their_label(self) -> None:
        self.assertRegex(self.phone, r"\.composer-bar #msg-send\{min-inline-size:5\.5rem;white-space:nowrap\}")
        self.assertRegex(self.phone, r"\.seg button\{flex:none;white-space:nowrap\}")
        self.assertRegex(self.dock, r"#msg-send\{flex:none;min-inline-size:5\.5rem;white-space:nowrap")

    def test_below_40rem_one_select_replaces_the_two_buttons_and_above_it_the_buttons_show(self) -> None:
        self.assertIn("#mode-select{display:none;", self.css)
        self.assertIn(".mode-wrap .seg,.mode-wrap .seg button{display:none}", self.phone)
        self.assertIn(".mode-wrap #mode-select{display:block}", self.phone)
        self.assertIn(".composer-bar .mode-wrap{flex:none}", self.phone)

    def test_the_icon_fills_the_space_above_the_count_which_sits_on_the_bottom_of_the_switch(self) -> None:
        # ECO-D-560 item 4: one rule at every width. The group is as tall as the switch row, the count is on its bottom edge,
        # the icon box grows to fill the space above the count (no gap, top on the switch's top) and its glyph sits on the bottom of that box.
        self.assertRegex(self.css, r"\.composer-bar \.count-group:has\(>\.info-toggle:not\(\[hidden\]\)\)\{align-self:stretch;justify-content:flex-end\}")
        self.assertRegex(self.css, r"\.composer-bar \.count-group:has\(>\.info-toggle:not\(\[hidden\]\)\)>\.quiet\{flex:none\}")
        rule = re.search(r"\.composer-bar \.count-group \.info-toggle\{[^}]*\}", self.css)
        self.assertIsNotNone(rule)
        for part in ("position:relative", "flex:1 1 auto", "align-items:flex-end", "margin-block:0", "margin-inline-start:-1px", "inline-size:20px", "block-size:auto", "min-block-size:20px", "padding:1px"):
            self.assertIn(part, rule.group(0))
        self.assertNotIn("margin-block:auto", rule.group(0))
        self.assertNotIn("position:absolute", rule.group(0))
        self.assertIn("button.info-toggle[hidden]{display:none}", self.css)
        self.assertIn(".start-dock .composer-bar .count-group{display:contents}", self.css)

    def test_on_a_touch_screen_the_target_is_44_px_without_making_the_box_taller(self) -> None:
        # The box is only as tall as the space above the count, so on a touch screen at any width the 44 px target is its ::before, hanging from the box's top.
        block = re.search(r"@media \(pointer:coarse\)\{(\s*\.composer-bar \.count-group \.info-toggle::before\{[^}]*\})(?:\s*/\*.*?\*/)?\s*\}", self.css)
        self.assertIsNotNone(block)
        for part in ("inline-size:44px", "block-size:44px", "inset-block-start:0"):
            self.assertIn(part, block.group(1))
        self.assertNotIn("min-block-size:44px", re.search(r"\.composer-bar \.count-group \.info-toggle\{[^}]*\}", self.css).group(0))
        self.assertLess(self.css.index("::before{content:\"\";position:absolute;inset:-2px}"), self.css.index(block.group(0)))

    def test_on_a_phone_the_icon_and_count_are_a_column_beside_the_select_and_the_icon_has_no_row_of_its_own(self) -> None:
        # ECO-D-560 item 4 at 360: with the icon the group is a real column in row one beside the select; without it (idle project) the group still dissolves into the bar.
        self.assertIn(".composer-bar .count-group{display:contents}", self.phone)
        self.assertIn(".composer-bar .count-group:has(>.info-toggle:not([hidden])){display:flex}", self.phone)
        self.assertIsNone(re.search(r"\.composer-bar \.count-group \.info-toggle\{", self.phone))
        self.assertNotIn("margin-inline:-7px 100%", self.phone)
        self.assertIn(".composer-bar #mode-select{min-inline-size:0}", self.phone)
        self.assertIn(".composer-bar #mode-help{order:2}", self.phone)
        self.assertRegex(self.phone, r"\.composer-bar \.quiet\{flex:1 1 auto;order:3;")
        self.assertRegex(self.phone, r"\.composer-bar #msg-send\{flex:none;order:4\}")

    def test_the_two_halves_of_the_switch_share_one_border_and_a_divider(self) -> None:
        # ECO-D-560 item 5: one outer border and radius on .seg, a one-pixel divider between the halves, so the unpressed half is part of the same control.
        self.assertIn(".seg{display:inline-flex;border:1px solid var(--line);border-radius:var(--radius-sm);overflow:hidden}", self.css)
        self.assertIn(".mode-wrap .seg button:first-child{border-inline-end:1px solid var(--line)}", self.css)
        self.assertNotIn("border-inline-start", self.css[self.css.index(".mode-wrap .seg button:first-child"):][:200])

    def test_the_icon_keeps_its_markup_order_and_links(self) -> None:
        html = (TEMPLATES / "dashboard.html").read_text()
        group = html[html.index('class="count-group"'):html.index('id="msg-send"')]
        self.assertLess(group.index('id="mode-info"'), group.index('id="msg-count"'))
        self.assertLess(html.index('id="mode-info"'), html.index('id="mode-help"'))
        self.assertIn('aria-controls="mode-help"', group)
        self.assertIn('aria-expanded="false"', group)

    def test_the_help_is_a_plain_row_the_full_width_of_the_bar_from_plus_to_send(self) -> None:
        # ECO-D-560 item 6: no inset on either side at any width, and no side stripe.
        rule = re.search(r"\.composer-bar #mode-help\{[^}]*\}", self.css)
        self.assertIsNotNone(rule)
        self.assertIn("flex:1 1 100%", rule.group(0))
        self.assertIn("margin-inline:0", rule.group(0))
        self.assertNotIn("calc(", rule.group(0))
        self.assertNotIn("border", rule.group(0))
        self.assertIn("order:5", rule.group(0))
        self.assertNotIn("margin-inline:calc(", self.phone)
        self.assertNotIn("data-send", self.css)

    def test_the_old_r8_rule_that_let_the_send_label_break_is_gone(self) -> None:
        self.assertNotIn("FC-33.4 R8: \"Answer\"", self.css)
        for block in (self.phone, self.dock):
            send = re.findall(r"#msg-send\{[^}]*\}", block)
            self.assertTrue(send)
            for rule in send:
                self.assertNotIn("overflow-wrap:anywhere", rule)

    def test_the_start_dock_count_stays_read_aloud_only(self) -> None:
        self.assertIn(".start-dock #msg-count{position:absolute;inline-size:1px;block-size:1px", self.dock)


class BehaviourTests(unittest.TestCase):
    def test_a_project_with_nothing_running_says_send_hides_the_group_and_words_the_hint_plainly(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{await open();console.log(JSON.stringify(view()));process.exit(0);})();
""")
        self.assertEqual(("Send", True, "Enter sends your message", "false"), (seen["send"], seen["groupHidden"], seen["hint"], seen["pressed"]))

    def test_the_start_page_always_hides_the_group(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{await open('/work');console.log(JSON.stringify(view()));process.exit(0);})();
""")
        self.assertEqual(("Send", True, "Enter sends your message"), (seen["send"], seen["groupHidden"], seen["hint"]))

    def test_with_running_work_the_group_shows_and_the_hint_follows_the_chosen_mode(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{
 world.project.active_request_id=RQ;await open();const out={queue:view()};
 ids['mode-steer'].click();out.steer=view();
 ids['mode-queue'].click();out.back=view();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("Send", False, "Enter queues your message"), (seen["queue"]["send"], seen["queue"]["groupHidden"], seen["queue"]["hint"]))
        self.assertEqual(("Send", False, "Enter steers your message", "true"), (seen["steer"]["send"], seen["steer"]["groupHidden"], seen["steer"]["hint"], seen["steer"]["pressed"]))
        self.assertEqual(("Send", "Enter queues your message"), (seen["back"]["send"], seen["back"]["hint"]))

    def test_the_select_and_the_buttons_set_the_same_mode(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{
 world.project.active_request_id=RQ;await open();const out={start:{...view(),value:ids['mode-select'].value}};
 ids['mode-select'].value='steer';fire(ids['mode-select'],'change',{});out.byselect={...view(),value:ids['mode-select'].value,queue:ids['mode-queue'].getAttribute('aria-pressed')};
 ids['mode-queue'].click();out.bybutton={...view(),value:ids['mode-select'].value};
 ids['mode-steer'].click();out.again={value:ids['mode-select'].value,hint:view().hint};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("queue", "false"), (seen["start"]["value"], seen["start"]["pressed"]))
        self.assertEqual(("steer", "true", "false", "Enter steers your message"), (seen["byselect"]["value"], seen["byselect"]["pressed"], seen["byselect"]["queue"], seen["byselect"]["hint"]))
        self.assertEqual(("queue", "false", "Enter queues your message"), (seen["bybutton"]["value"], seen["bybutton"]["pressed"], seen["bybutton"]["hint"]))
        self.assertEqual(("steer", "Enter steers your message"), (seen["again"]["value"], seen["again"]["hint"]))

    def test_the_icon_shows_and_hides_with_the_group(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{
 await open();const idle=ids['mode-info'].hidden;
 world.project.active_request_id=RQ;ids.refresh.click();await sleep(150);const running=ids['mode-info'].hidden;
 console.log(JSON.stringify({idle,running}));process.exit(0);})();
""")
        self.assertEqual((True, False), (seen["idle"], seen["running"]))

    def test_an_unreadable_enter_choice_keeps_its_suffix_only_while_the_group_is_shown(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{
 world.prefsStatus=500;world.project.active_request_id=RQ;await open();const shown=view().hint;
 world.project.active_request_id=null;ids.refresh.click();await sleep(150);const hidden=view().hint;
 console.log(JSON.stringify({shown,hidden}));process.exit(0);})();
""")
        self.assertEqual("Enter queues your message (your Enter choice could not be read, so Enter queues)", seen["shown"])
        self.assertEqual("Enter sends your message", seen["hidden"])

    def test_the_icon_opens_and_closes_the_help(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{
 world.project.active_request_id=RQ;await open();const out={start:view()};
 press(ids['mode-info']);out.opened=view();
 press(ids['mode-info']);out.closed=view();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((True, "false"), (seen["start"]["helpHidden"], seen["start"]["expanded"]))
        self.assertEqual((False, "true"), (seen["opened"]["helpHidden"], seen["opened"]["expanded"]))
        self.assertEqual((True, "false"), (seen["closed"]["helpHidden"], seen["closed"]["expanded"]))

    def test_the_help_closes_when_the_group_hides_and_steer_falls_back_to_queue(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{
 world.project.active_request_id=RQ;await open();
 ids['mode-steer'].click();press(ids['mode-info']);const before=view();
 world.project.active_request_id=null;ids.refresh.click();await sleep(150);
 console.log(JSON.stringify({before,after:view()}));process.exit(0);})();
""")
        self.assertEqual((False, "true", "true"), (seen["before"]["helpHidden"], seen["before"]["expanded"], seen["before"]["pressed"]))
        self.assertEqual((True, True, "false", "false", "Send", "Enter sends your message"),
                         (seen["after"]["groupHidden"], seen["after"]["helpHidden"], seen["after"]["expanded"], seen["after"]["pressed"], seen["after"]["send"], seen["after"]["hint"]))


if __name__ == "__main__":
    unittest.main()
