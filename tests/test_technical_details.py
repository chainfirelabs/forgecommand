"""FC-31.6f1 (D-126): the one Technical details disclosure, on the Status Controller card and on Review, run under node against the tiny fake DOM."""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.test_docs_eye_status_views import HEALTH_CARDS, run_node as run_status_node
from tests.test_group_pages import REVIEW, choices_for, run_node as run_review_node
from tests.test_request_pages import FAKE_DOM, TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# The real helper is cut out of shell.js, so a stand-in cannot drift from it.
REAL_TECH = r"""
const realTech=(()=>{const src=fs.readFileSync(__SHELL__,'utf8');const found=/const TECH_NODES[\s\S]*?\n  return node;\n}/.exec(src);if(!found)throw new Error('the helper was not found in shell.js');return new Function('document',found[0]+';return techDetails;')(doc);})();
const lines=d=>d.children.slice(1).map(c=>[c.children[0].textContent,c.children[1].textContent]);
"""

HELPER = FAKE_DOM + REAL_TECH.replace("__SHELL__", json.dumps(str(TEMPLATES / "shell.js"))) + r"""
const out={};
const first=realTech('k',[['A',null],['B',undefined],['C',''],['D','   '],['E','x'],['F',0],['G',false]]);
out.summary=first.children[0].textContent;out.cls=first.className;out.tag=first.tag;out.first=lines(first);
first.open=true;
const writes=[];const desc=Object.getOwnPropertyDescriptor(Node_.prototype,'textContent');
Object.defineProperty(Node_.prototype,'textContent',{get:desc.get,set(v){writes.push(String(v));desc.set.call(this,v);}});
const same=realTech('k',[['A',null],['B',undefined],['C',''],['D','   '],['E','x'],['F',0],['G',false]]);
out.sameWrites=writes.length;
const again=realTech('k',[['A','now here'],['E','<img src=x onerror=alert(1)>']]);
out.same=again===first;out.open=again.open;out.again=lines(again);out.kidsOfValue=again.children[2].children[1].kids.length;out.valueChildren=again.children[2].children[1].children.length;
const other=realTech('other',[['A','1']]);out.other=other!==first;out.otherOpen=!!other.open;out.markup=again.children[2].children[1].textContent;
const grown=realTech('k',[['A','1'],['B','2'],['C','3']]);out.grown=lines(grown);
console.log(JSON.stringify(out));process.exit(0);
"""

STATUS_HEAD = HEALTH_CARDS.split("(async()=>{")[0] + r"""
const FACTS={version:'0.1.0',schema:43,integrity:'ok',rollout_mode:'SHADOW',paused:false,workers_drain:true,emergency_stop:false};
const tech=()=>{const slot=E('hc-controller-tech');const d=slot.children[0];return {hidden:slot.hidden,node:d,tag:d&&d.tag,cls:d&&d.className,summary:d&&d.children[0].textContent,
  lines:d?d.children.slice(1).map(c=>[c.children[0].textContent,c.children[1].textContent]):null};};
"""

STATUS_REAL = STATUS_HEAD + r"""
(async()=>{
  const out={};
  rows=ALLOK();rows[0]=R('controller','ok',{facts:FACTS});let w=await start([]);const good=tech();out.good={hidden:good.hidden,tag:good.tag,cls:good.cls,summary:good.summary,lines:good.lines};
  out.workers=E('hc-workers').children.length;out.cardsWithTech=['hc-workers','hc-models'].map(id=>E(id+'-tech')===undefined?0:E(id+'-tech').kids.length);
  rows=ALLOK();rows[0]=R('controller','ok',{facts:{paused:'no',workers_drain:null,emergency_stop:0}});w=await start([]);out.notBoolean=tech().lines;
  rows=ALLOK();rows[0]=R('controller','red',{facts:Object.assign({},FACTS,{integrity:'failed',emergency_stop:true})});w=await start([]);out.red=tech().lines;
  rows=ALLOK();rows[0]=R('controller','ok',{facts:FACTS});w=await start([]);const kept=tech().node;kept.open=true;
  rows=[];await w.ForgeShell.refreshNow();await sleep(150);out.hiddenWhenMissing=E('hc-controller-tech').hidden;
  rows=ALLOK();rows[0]=R('controller','weird',{facts:FACTS});await w.ForgeShell.refreshNow();await sleep(150);out.hiddenWhenUnknown=E('hc-controller-tech').hidden;
  rows=ALLOK();rows[0]=R('controller','ok',{facts:Object.assign({},FACTS,{version:'0.2.0'})});await w.ForgeShell.refreshNow();await sleep(150);const back=tech();
  out.back={hidden:back.hidden,sameNode:back.node===kept,open:back.node.open,version:back.lines[0],count:back.lines.length};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

STATUS_PARTS = STATUS_HEAD + r"""
(async()=>{
  const out={};
  const f=Object.assign({},FACTS);delete f.version;delete f.schema;
  rows=ALLOK();rows[0]=R('controller','ok',{facts:f});await start([]);out.missing=tech().lines;
  rows=ALLOK();const bare=R('controller','ok');delete bare.facts;rows[0]=bare;await start([]);out.noFacts=tech().lines;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

# PX-11 X2 (D-126): the reader-ceiling fact is sent to a signed-in reader only; the card shows its line only when the fact was sent
STATUS_SIGNED_IN = STATUS_HEAD + r"""
(async()=>{
  const out={};
  rows=ALLOK();rows[0]=R('controller','ok',{facts:Object.assign({},FACTS,{input_reader_ceiling_reached_at:'2026-11-24T10:00:00+00:00'})});let w=await start([]);out.reached=tech().lines;
  rows=ALLOK();rows[0]=R('controller','ok',{facts:Object.assign({},FACTS,{input_reader_ceiling_reached_at:null})});w=await start([]);out.never=tech().lines;
  rows=ALLOK();rows[0]=R('controller','ok',{facts:FACTS});w=await start([]);out.anonymous=tech().lines;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

def review_scenario(case: str = "plain", shell: bool = True) -> str:
    scenario = REVIEW.replace("__CHOICES__", json.dumps(choices_for(["approve", "reject"]))).replace("__ACTIONS__", json.dumps(["changeset.approve", "changeset.reject"]))
    if case == "no-summary":
        scenario = scenario.replace("{built_on_words:", "{summary:null,built_on_words:", 1)
    elif case == "waiting":
        scenario = scenario.replace("task('T-A','acme/second','Update the second service')", "task('T-A','acme/second','Update the second service',{waiting:{words:'Waiting for a free worker.',forever:false,evidence:null}})", 1)
    elif case == "stopped":
        scenario = scenario.replace("task('T-A','acme/second','Update the second service')", "task('T-A','acme/second','Update the second service',{summary:null,stopped:{cause_label:'Stopped',what:'It stopped.',why:'A check failed.',tried:[],help:[],retry:null,details:[],actions:[]}})", 1)
    elif case == "empty-title":
        scenario = scenario.replace("task('T-A','acme/second','Update the second service')", "task('T-A','acme/second','')", 1)
    scenario = scenario.replace("const routes={", "const REALTECH_ON=%s;\nconst routes={" % ("true" if shell else "false"), 1)
    scenario = scenario.replace("(async()=>{\n  run(", REAL_TECH.replace("__SHELL__", json.dumps(str(TEMPLATES / "shell.js"))) + "\nconst plainWin=win;win=function(p){const w=plainWin(p);if(REALTECH_ON)w.ForgeShell={techDetails:realTech};return w;};\n(async()=>{\n  run(", 1)
    return scenario.replace("  const column=repo=>", """  const sections=all(ids.tasks,n=>n.className==='panel review-task');
  const rules=s=>all(s,n=>n.className==='tech-rule');
  out.taskInfo=sections.map(s=>({heading:all(s,n=>n.tag==='h2'||n.tag==='h3').map(h=>h.textContent)[0],rules:rules(s).length,lastIsRule:s.children[s.children.length-1].className==='tech-rule',
    details:rules(s).map(r=>{const d=r.children[0];if(!d)return null;return {tag:d.tag,cls:d.className,summary:d.children[0].textContent,lines:d.children.slice(1).map(c=>[c.children[0].textContent,c.children[1].textContent])};}),
    visible:s.children.filter(c=>c.className!=='tech-rule').map(c=>c.textContent).join('|')}));
  const setSection=all(ids.tasks,n=>n.className==='panel set-decision')[0];
  out.setInfo={lastIsRule:setSection.children[setSection.children.length-1].className==='tech-rule',facts:setSection.children[1].textContent,
    lines:all(setSection,n=>n.className==='tech-rule').map(r=>!r.children[0]?null:r.children[0].children.slice(1).map(c=>[c.children[0].textContent,c.children[1].textContent]))[0],
    visible:setSection.children.filter(c=>c.className!=='tech-rule').map(c=>c.textContent).join('|'),sheetFact:null};
  const column=repo=>""", 1)


class HelperTests(unittest.TestCase):
    def test_missing_and_empty_values_read_not_recorded_and_the_line_stays(self) -> None:
        seen = run_review_node(self, HELPER, "review.js")
        self.assertEqual(("details", "tech", "Technical details"), (seen["tag"], seen["cls"], seen["summary"]))
        self.assertEqual([["A", "Not recorded"], ["B", "Not recorded"], ["C", "Not recorded"], ["D", "Not recorded"], ["E", "x"], ["F", "0"], ["G", "false"]], seen["first"])

    def test_a_second_call_with_the_same_key_updates_the_same_node_which_stays_open(self) -> None:
        seen = run_review_node(self, HELPER, "review.js")
        self.assertTrue(seen["same"])
        self.assertTrue(seen["open"])
        self.assertEqual([["A", "now here"], ["E", "<img src=x onerror=alert(1)>"]], seen["again"])
        self.assertTrue(seen["other"])
        self.assertFalse(seen["otherOpen"])
        self.assertEqual([["A", "1"], ["B", "2"], ["C", "3"]], seen["grown"])      # (the same node grows again)

    def test_markup_in_a_value_stays_text_and_unchanged_text_is_not_rewritten(self) -> None:
        seen = run_review_node(self, HELPER, "review.js")
        self.assertEqual("<img src=x onerror=alert(1)>", seen["markup"])
        self.assertEqual(0, seen["valueChildren"])
        self.assertEqual(0, seen["kidsOfValue"])
        self.assertEqual(0, seen["sameWrites"])


class StatusControllerTests(unittest.TestCase):
    def test_the_controller_card_lists_the_real_facts_and_only_that_card_has_them(self) -> None:
        seen = run_status_node(self, STATUS_REAL)
        self.assertEqual({"hidden": False, "tag": "details", "cls": "tech", "summary": "Technical details",
                          "lines": [["Version", "0.1.0"], ["Database schema", "43"], ["Integrity check", "ok"], ["Rollout mode", "SHADOW"], ["Paused", "No"], ["Workers paused", "Yes"], ["Emergency stop", "No"]]}, seen["good"])
        self.assertEqual([0, 0], seen["cardsWithTech"])
        self.assertEqual("failed", seen["red"][2][1])
        self.assertEqual("Yes", seen["red"][6][1])

    def test_a_switch_that_is_not_a_boolean_is_not_recorded_never_no(self) -> None:
        seen = run_status_node(self, STATUS_REAL)
        self.assertEqual([["Paused", "Not recorded"], ["Workers paused", "Not recorded"], ["Emergency stop", "Not recorded"]], [line for line in seen["notBoolean"] if line[0] in ("Paused", "Workers paused", "Emergency stop")])

    def test_an_absent_version_schema_or_facts_object_reads_not_recorded(self) -> None:
        seen = run_status_node(self, STATUS_PARTS)
        self.assertEqual([["Version", "Not recorded"], ["Database schema", "Not recorded"]], seen["missing"][:2])
        self.assertEqual(7, len(seen["noFacts"]))
        self.assertEqual({"Not recorded"}, {line[1] for line in seen["noFacts"]})

    def test_an_unknown_controller_hides_the_details_and_a_later_good_read_shows_the_same_open_node(self) -> None:
        seen = run_status_node(self, STATUS_REAL)
        self.assertTrue(seen["hiddenWhenMissing"])
        self.assertTrue(seen["hiddenWhenUnknown"])
        self.assertEqual({"hidden": False, "sameNode": True, "open": True, "version": ["Version", "0.2.0"], "count": 7}, seen["back"])

    def test_a_signed_in_card_names_when_the_input_reader_ceiling_was_last_reached(self) -> None:      # PX-11 X2
        seen = run_status_node(self, STATUS_SIGNED_IN, raw=True)
        facts = [["Version", "0.1.0"], ["Database schema", "43"], ["Integrity check", "ok"], ["Rollout mode", "SHADOW"], ["Paused", "No"], ["Workers paused", "Yes"], ["Emergency stop", "No"]]
        self.assertEqual(facts + [["Input reader ceiling last reached", "2026-11-24 10:00 AM UTC"]], seen["reached"])
        self.assertEqual(facts + [["Input reader ceiling last reached", "Not recorded"]], seen["never"])      # sent as null: never reached, or the record is unreadable
        self.assertEqual(facts, seen["anonymous"])      # not sent (a caller without sign-in): no line at all


class ReviewTests(unittest.TestCase):
    def check_task_details(self) -> None:
        seen = run_review_node(self, review_scenario(shell=True), "review.js")
        first, second = seen["taskInfo"]
        self.assertEqual("Update the second service", first["heading"])      # (FC-31.6f1: the id leaves the heading)
        self.assertEqual("Update the first service", second["heading"])
        self.assertEqual(1, first["rules"])
        self.assertTrue(first["lastIsRule"])
        self.assertEqual({"tag": "details", "cls": "tech", "summary": "Technical details", "lines": [["Task", "T-A"], ["Branch", "agent/x/attempt-1"]]}, first["details"][0])
        self.assertNotIn("agent/x/attempt-1", first["visible"])      # (the branch is no longer a visible fact)
        self.assertNotIn("T-A", first["visible"])
        self.assertIn("Attempt1 of 3", first["visible"])
        self.assertIn("Repositoryacme/second", first["visible"])

    def test_each_task_ends_with_the_details_holding_its_id_and_branch(self) -> None:
        self.check_task_details()

    def test_without_the_shell_the_item_ends_with_the_empty_rule_and_no_details(self) -> None:      # (FC-31.6f4: no plain fallback, as on Admin)
        seen = run_review_node(self, review_scenario(shell=False), "review.js")
        for info in seen["taskInfo"]:
            self.assertEqual(1, info["rules"])
            self.assertTrue(info["lastIsRule"])
            self.assertEqual([None], info["details"])
            self.assertNotIn("Technical details", info["visible"])
        self.assertTrue(seen["setInfo"]["lastIsRule"])
        self.assertEqual(None, seen["setInfo"]["lines"])

    def test_the_set_ends_with_its_three_facts_and_group_stays_visible(self) -> None:
        for shell in (True,):
            seen = run_review_node(self, review_scenario(shell=shell), "review.js")["setInfo"]
            self.assertTrue(seen["lastIsRule"])
            self.assertEqual([["Set", "set-0123456789abcdef"], ["Round", "2"], ["Set digest", "e" * 64]], seen["lines"])
            self.assertEqual("Groupexample-group", seen["facts"])
            self.assertNotIn("e" * 64, seen["visible"])
            self.assertNotIn("set-0123456789abcdef", seen["visible"])

    def test_a_task_without_a_summary_a_waiting_one_and_a_stopped_one_still_have_the_details(self) -> None:
        none = run_review_node(self, review_scenario("no-summary"), "review.js")["taskInfo"][1]
        self.assertEqual([["Task", "T-B"]], none["details"][0]["lines"])
        self.assertTrue(none["lastIsRule"])
        waiting = run_review_node(self, review_scenario("waiting"), "review.js")["taskInfo"][0]
        self.assertTrue(waiting["lastIsRule"])
        self.assertIn("Waiting for a free worker.", waiting["visible"])      # (a waiting sentence stays inline)
        stopped = run_review_node(self, review_scenario("stopped"), "review.js")["taskInfo"][0]
        self.assertTrue(stopped["lastIsRule"])
        self.assertEqual([["Task", "T-A"]], stopped["details"][0]["lines"])
        self.assertIn("A check failed.", stopped["visible"])

    def test_a_task_with_no_title_gets_a_plain_heading_without_its_id(self) -> None:
        seen = run_review_node(self, review_scenario("empty-title"), "review.js")["taskInfo"][0]
        self.assertEqual("This step", seen["heading"])      # (the id is under Technical details only)

    def test_the_sheets_keep_the_set_facts_they_are_bound_to(self) -> None:
        scenario = review_scenario()
        seen = run_review_node(self, scenario, "review.js")
        self.assertEqual("Approve the whole set", seen["sheetTitle"])
        self.assertIn("Setset-0123456789abcdef", seen["sheetBody"])
        self.assertIn("Groupexample-group", seen["sheetBody"])
        self.assertEqual("e" * 64, seen["approve"]["params"]["set_digest"])      # (the digest the sheet sends is the one it was shown)


if __name__ == "__main__":
    unittest.main()
