"""PX-8a2: the Admin card's "Mark read-only tools" sheet works for any connection with accepted tools (up to 500), built from the controller's own full-list read (PX-8a1)."""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_admin_pages import run_node
from tests.test_capability_pages import CAPS_NODE


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# a connection whose card holds only the first 20 of 25 accepted tools (the overview row is capped), with 3 marks
BIG = r"""
const NAMES=Array.from({length:25},(_,i)=>'tool_'+String(i).padStart(2,'0'));
const BIGCAPS=Object.assign({},CAPS,{connections:[{id:'big-tools',name:'Big tools',status:'enabled',scope:'deployment',scope_words:'the whole deployment',kind:'external-http',kind_words:'reached at a web address',host:'tools.example.test',has_key:false,
  declared_count:25,marked_count:3,declared_tools:NAMES.slice(0,20),read_only_tools:['tool_01'],
  health:{state:'ok',words:'reachable',checked_at:'2026-10-19T10:00:00+00:00',tool_count:25,declared_count:25,changed_since_declared:false},assignments:[]}]});
const TOOLS=(extra)=>Object.assign({'/api/v1/admin/connections/big-tools/tools':{id:'big-tools',version:12,declared:NAMES,read_only:['tool_01','tool_22','tool_24'],probe_state:'ok'}},extra||{});
const OPEN=async(extra)=>{boot(CAPROUTES(WITHCAPS(BIGCAPS),TOOLS(extra)));await sleep(150);labelled(cardOf('Big tools'),'Mark read-only tools').click();await sleep(80);};
const boxes=()=>field('admin-field-tools').boxes;const rows=()=>field('admin-field-tools').lines;
"""


class MarkSheetTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, CAPS_NODE + BIG + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_button_is_offered_with_more_than_twenty_accepted_tools_and_the_card_gives_a_count_line(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(BIGCAPS),TOOLS()));await sleep(150);
          out.labels=labelsOf('Big tools');out.text=cardOf('Big tools').textContent;
        """)
        self.assertIn("Mark read-only tools", seen["labels"])
        self.assertIn("25 accepted tools, 3 marked.", seen["text"])
        self.assertNotIn("mark-read-only", seen["text"])                                                  # no workstation command any more
        self.assertNotIn("at the workstation", seen["text"])

    def test_the_sheet_is_built_from_the_read_with_the_marks_ticked_and_none_filtered(self) -> None:
        seen = self.scenario("""
          await OPEN();
          out.asked=log.filter(c=>c.url.indexOf('/connections/')!==-1).map(c=>c.url);
          out.names=boxes().map(b=>b.value);out.ticked=boxes().filter(b=>b.checked).map(b=>b.value);
          out.title=said_('admin-sheet-title');
        """)
        self.assertEqual(["/api/v1/admin/connections/big-tools/tools"], seen["asked"])
        self.assertEqual(25, len(seen["names"]))
        self.assertEqual(["tool_01", "tool_22", "tool_24"], seen["ticked"])                               # the marks come from the read, not from the card's 20
        self.assertIn("Big tools", seen["title"])

    def test_the_filter_hides_rows_without_unticking_and_mark_none_unticks_all(self) -> None:
        seen = self.scenario("""
          await OPEN();
          const input=field('admin-field-tools-filter');
          input.value='tool_2';trigger(input,'input');
          out.shown=boxes().filter(b=>!rows()[boxes().indexOf(b)].hidden).map(b=>b.value);out.ticksKept=boxes().filter(b=>b.checked).map(b=>b.value);
          boxes().find(b=>b.value==='tool_20').checked=true;
          input.value='';trigger(input,'input');
          out.allShown=rows().every(l=>!l.hidden);
          E('admin-review').click();await sleep(80);E('admin-confirm').click();await sleep(130);
          out.posted=POSTED.map(p=>({intent:p.intent_type,target:p.target,params:p.params}));
        """)
        self.assertEqual(["tool_20", "tool_21", "tool_22", "tool_23", "tool_24"], seen["shown"])
        self.assertEqual(["tool_01", "tool_22", "tool_24"], seen["ticksKept"])                            # hidden rows keep their ticks
        self.assertTrue(seen["allShown"])
        self.assertEqual([{"intent": "mcp.change", "target": "big-tools", "params": {"based_on": 12, "read_only_tools": ["tool_01", "tool_20", "tool_22", "tool_24"]}}], seen["posted"])

    def test_mark_none_unticks_every_row_including_hidden_ones_and_one_request_is_sent(self) -> None:
        seen = self.scenario("""
          await OPEN();
          const input=field('admin-field-tools-filter');input.value='tool_0';trigger(input,'input');
          const none=all(E('admin-fields'),n=>n.tag==='button'&&n.textContent==='Mark none')[0];
          out.hasNone=!!none;none.click();
          out.ticked=boxes().filter(b=>b.checked).length;
          E('admin-review').click();await sleep(80);E('admin-confirm').click();await sleep(130);
          out.posted=POSTED.map(p=>p.params);out.message=E('admin-message').textContent;
        """)
        self.assertTrue(seen["hasNone"])
        self.assertEqual(0, seen["ticked"])
        self.assertEqual([{"based_on": 12, "read_only_tools": []}], seen["posted"])
        self.assertEqual("The marks are saved. Nothing was started or called.", seen["message"])

    def test_a_failed_read_says_what_failed_and_what_to_do_and_opens_no_sheet(self) -> None:
        seen = self.scenario("""
          boot(CAPROUTES(WITHCAPS(BIGCAPS),TOOLS({'/api/v1/admin/connections/big-tools/tools':response(500,{})})));await sleep(150);
          labelled(cardOf('Big tools'),'Mark read-only tools').click();await sleep(80);
          out.message=E('admin-message').textContent;out.sheetHidden=E('admin-sheet-title').textContent==='';out.posted=POSTED.length;
        """)
        self.assertIn("could not be read", seen["message"])
        self.assertIn("Nothing was changed", seen["message"])
        self.assertIn("try again", seen["message"])
        self.assertTrue(seen["sheetHidden"])
        self.assertEqual(0, seen["posted"])


if __name__ == "__main__":
    unittest.main()
