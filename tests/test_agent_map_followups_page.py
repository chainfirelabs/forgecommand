"""FC-22.6 (D-069): the three follow-ups of the Agent Map page, run under node against a fake page.

* F1: a task stopped because "an assigned capability is unavailable" names the skill or connection in the panel, the hover summary and the Respond dialog, in words (never by colour alone); a task
  with no subject, a hidden task and a cause that is not that one say nothing more.
* F2: the project picker lists the projects the answer says the reader may read, with the projects of the nodes in view, once each and sorted.
* F3: a node is moved with the keyboard: "Move with the keyboard" in its menu, arrows by 16 and Shift+arrow by 64, Enter keeps the position and saves it as a drag does, Escape puts it back and sends
  nothing, the live region says what happens, arrows outside move mode still move focus, and a hidden shape is never offered it.

Without node the scenarios skip.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.test_agent_map_actions_page import PRELUDE as ACTION_PRELUDE
from tests.test_agent_map_page import ANON, FIXTURE, MAP_NODE, bundle_fixture, page_elements, run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def scenario(case: unittest.TestCase, body: str) -> dict:
    script = MAP_NODE.replace("%PAGE%", json.dumps(page_elements())).replace("%FIXTURE%", json.dumps(FIXTURE))
    return run_node(case, script + ACTION_PRELUDE + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});", "agent-map.js")


SKILL_STOP = """
  const stopped=(subject)=>{const answer=clone(FIX);const c=nodeOf(answer,'task:T-c');
    c.cause='CAPABILITY_UNAVAILABLE';c.cause_label='An assigned capability is unavailable';if(subject)c.cause_subject=subject;return answer;};
"""


class F1TheUnavailableSkillIsNamed(unittest.TestCase):
    def test_the_panel_the_hover_summary_and_the_respond_dialog_name_the_skill_in_words(self) -> None:
        seen = scenario(self, SKILL_STOP + """
          facts={task_id:'T-c',state:'BLOCKED',cause:'CAPABILITY_UNAVAILABLE',current_attempt:1,current_attempt_id:null};
          boot(ROUTES({'/api/v1/agent-map':stopped({kind:'skill',id:'release-notes',name:'Release notes'})}));await sleep(60);
          const c=nodeWith('Task: Objective of T-c');
          dispatch(c,'pointerenter');out.tip=ids['map-tip'].textContent;dispatch(c,'pointerleave');
          out.label=c.attrs['aria-label'];
          down(c,10,10);up(10,10);out.flags=ids['map-panel-flags'].textContent;
          docKey('Escape');
          pick('Respond\\u2026','Objective of T-c');await sleep(20);out.facts=ids['map-sheet-facts'].textContent;
        """)
        words = "Skill Release notes (release-notes) is unavailable"
        self.assertIn("An assigned capability is unavailable. " + words, seen["tip"])
        self.assertIn(words, seen["label"])                                                  # (a screen reader says it too)
        self.assertIn("Blocked or stoppedYes: An assigned capability is unavailable. " + words, seen["flags"])
        self.assertIn("Why it stoppedAn assigned capability is unavailable. " + words, seen["facts"])

    def test_a_connection_and_a_subject_that_the_registry_no_longer_has_are_named_as_they_are(self) -> None:
        seen = scenario(self, SKILL_STOP + """
          boot(ROUTES({'/api/v1/agent-map':stopped({kind:'connection',id:'tools-one',name:'Tools one'})}));await sleep(60);
          out.connection=nodeWith('Task: Objective of T-c').attrs['aria-label'];
          boot(ROUTES({'/api/v1/agent-map':stopped({kind:'skill',id:'release-notes',name:null})}));await sleep(60);
          out.gone=nodeWith('Task: Objective of T-c').attrs['aria-label'];
          boot(ROUTES({'/api/v1/agent-map':stopped({kind:'folder',id:'grant-one',name:null})}));await sleep(60);
          out.folder=nodeWith('Task: Objective of T-c').attrs['aria-label'];
          boot(ROUTES({'/api/v1/agent-map':stopped({kind:'folder',id:'grant-one',name:'Project notes'})}));await sleep(60);
          out.named=nodeWith('Task: Objective of T-c').attrs['aria-label'];
        """)
        self.assertIn("Shared folder ID grant-one is unavailable", seen["folder"])
        self.assertIn("Shared folder Project notes is unavailable", seen["named"])
        self.assertNotIn("grant-one", seen["named"])
        self.assertNotIn("registry", seen["folder"])                                          # (a folder is not a registry entry)
        self.assertIn("Connection Tools one (tools-one) is unavailable", seen["connection"])
        self.assertIn("Skill release-notes (no longer in the registry) is unavailable", seen["gone"])

    def test_without_a_subject_or_for_another_cause_nothing_more_is_said_and_a_subject_is_read_as_text(self) -> None:
        seen = scenario(self, SKILL_STOP + """
          boot(ROUTES({'/api/v1/agent-map':stopped(null)}));await sleep(60);
          out.none=nodeWith('Task: Objective of T-c').attrs['aria-label'];
          const other=clone(FIX);const c=nodeOf(other,'task:T-c');c.cause_subject={kind:'skill',id:'release-notes',name:'Release notes'};      /* (a cause that is not "capability unavailable") */
          boot(ROUTES({'/api/v1/agent-map':other}));await sleep(60);
          out.other=nodeWith('Task: Objective of T-c').attrs['aria-label'];
          boot(ROUTES({'/api/v1/agent-map':stopped({kind:'database',id:'x',name:'y'})}));await sleep(60);
          out.badKind=nodeWith('Task: Objective of T-c').attrs['aria-label'];
        """)
        for key in ("none", "other", "badKind"):
            with self.subTest(key):
                self.assertNotRegex(seen[key], r"(Skill|Connection) .* is unavailable")      # (the cause's own label is still said)
                self.assertNotIn("release-notes", seen[key])


class F2TheProjectPicker(unittest.TestCase):
    def test_the_picker_lists_the_readable_projects_with_those_of_the_nodes_once_each_and_sorted(self) -> None:
        seen = scenario(self, """
          const answer=clone(FIX);answer.projects=['zeta/last','alpha/first','example/example-project',7,''];answer.projects_truncated=false;
          boot(ROUTES({'/api/v1/agent-map':answer}));await sleep(60);
          const options=()=>all(ids['map-project'],n=>n.tag==='option').map(n=>n.textContent);
          out.options=options();
          const noList=clone(FIX);delete noList.projects;
          boot(ROUTES({'/api/v1/agent-map':noList}));await sleep(60);out.without=options();
        """)
        self.assertEqual(["All projects", "alpha/first", "example/example-project", "zeta/last"], seen["options"])      # (nodes' project and the list: once, sorted; a bad entry is ignored)
        self.assertEqual(["All projects", "example/example-project"], seen["without"])                                      # (an answer without the list works as before)

    def test_a_project_the_reader_may_no_longer_read_is_dropped_and_the_chosen_one_is_kept(self) -> None:
        seen = scenario(self, """
          const options=()=>all(ids['map-project'],n=>n.tag==='option').map(n=>n.textContent);
          const first=clone(FIX);first.projects=['alpha/first','example/example-project'];
          let current=first;
          boot(ROUTES({'/api/v1/agent-map':()=>current}));await sleep(60);out.before=options();
          const second=clone(FIX);second.projects=['example/example-project'];current=second;
          await fire(10000);await sleep(60);out.after=options();
          current=first;ids['map-project'].value='alpha/first';dispatch(ids['map-project'],'change');await sleep(60);
          current=second;await fire(10000);await sleep(60);out.kept=options();
        """)
        self.assertEqual(["All projects", "alpha/first", "example/example-project"], seen["before"])
        self.assertEqual(["All projects", "example/example-project"], seen["after"])
        self.assertEqual(["All projects", "alpha/first", "example/example-project"], seen["kept"])      # (the project being looked at stays in the list)


class F3MovingANode(unittest.TestCase):
    SELECT = """
      const a=()=>nodeWith('Task: Objective of T-a.');
      const key=(k,props)=>dispatch(a(),'keydown',Object.assign({key:k},props||{}));
      const select=()=>{down(a(),0,0);up(0,0);};
    """

    def test_the_lines_of_a_node_follow_it_on_every_pointer_move_and_so_does_a_bundle(self) -> None:
        script = MAP_NODE.replace("%PAGE%", json.dumps(page_elements())).replace("%FIXTURE%", json.dumps(bundle_fixture()))
        seen = run_node(self, script + ACTION_PRELUDE + """
          (async()=>{const out={};
            boot(ROUTES());await sleep(60);
            const b=nodeWith('Task: Objective of T-b.');
            const geometry=()=>edgePaths().map(p=>p.attrs.d).join('|')+'#'+badges().map(x=>x.attrs.transform).join('|');
            out.start=geometry();down(b,100,100);
            const steps=[];
            [[110,100],[130,120],[150,160],[200,190]].forEach(([x,y])=>{move(x,y);steps.push(geometry());});
            up(200,190);out.steps=steps;out.badges=badges().length;
            console.log(JSON.stringify(out));process.exit(0);})();
        """, "agent-map.js")
        self.assertEqual(1, seen["badges"])                                                    # (the bundle is drawn: five lines as one badge)
        chain = [seen["start"], *seen["steps"]]
        self.assertTrue(all(chain[n] != chain[n + 1] for n in range(len(chain) - 1)), chain)      # (the geometry changes on EVERY pointer move, not only at the end)

    def test_a_click_selects_without_taking_the_focus_from_the_node_and_enter_does_too(self) -> None:
        seen = scenario(self, self.SELECT + """
          boot(ROUTES());await sleep(60);
          select();out.panel=ids['map-panel'].hidden;out.focus=doc.activeElement===a();out.selected=a().attrs['aria-label'].includes('details open');
          docKey('Escape');out.closed=ids['map-panel'].hidden;
          a().focus();key('Enter');out.enterPanel=ids['map-panel'].hidden;out.enterFocus=doc.activeElement===a();
        """)
        self.assertEqual((False, True, True, True), (seen["panel"], seen["focus"], seen["selected"], seen["closed"]))
        self.assertEqual((False, True), (seen["enterPanel"], seen["enterFocus"]))              # (the keyboard path keeps the focus on the node too, so the arrows work at once)

    def test_arrows_on_the_selected_node_move_it_16_and_64_and_save_the_envelope_a_drag_saves(self) -> None:
        seen = scenario(self, self.SELECT + """
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({},3)}));await sleep(60);
          const first=at(a());select();
          key('ArrowRight');key('ArrowRight');key('ArrowDown');key('ArrowLeft',{shiftKey:true});key('ArrowUp',{shiftKey:true});
          out.moved=at(a());out.start=first;out.before=intents.length;out.note=ids['map-note'].textContent;out.focus=doc.activeElement===a();
          await fire(2000);await sleep(30);out.keyboard=intents.slice();out.final=ids['map-note'].textContent;
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({},3)}));await sleep(60);
          const b=nodeWith('Task: Objective of T-a.');const k=view().k;
          const dx=(out.moved.x-first.x)*k,dy=(out.moved.y-first.y)*k;
          down(b,0,0);move(dx,dy);up(dx,dy);await fire(2000);await sleep(30);out.drag=intents.slice(out.keyboard.length);
        """)
        start = seen["start"]
        self.assertEqual({"x": start["x"] + 16 + 16 - 64, "y": start["y"] + 16 - 64}, seen["moved"])
        self.assertEqual(0, seen["before"])                                                    # (nothing is sent before the wait, as for a drag)
        self.assertTrue(seen["focus"])
        self.assertIn("moved to", seen["note"])
        (sent,) = seen["keyboard"]                                                             # (five moves, one save: the debounce of a drag)
        self.assertEqual(("ui.layout.save", "agent-map", 3, {"task:T-a": seen["moved"]}), (sent["intent_type"], sent["target"], sent["params"]["expected_version"], sent["params"]["positions"]))
        self.assertEqual("Layout saved.", seen["final"])
        (dragged,) = seen["drag"]
        self.assertEqual((sent["intent_type"], sent["target"], sent["params"]), (dragged["intent_type"], dragged["target"], dragged["params"]))

    def test_arrows_on_a_focused_node_that_is_not_selected_move_the_focus_and_escape_deselects(self) -> None:
        seen = scenario(self, self.SELECT + """
          boot(ROUTES());await sleep(60);
          const first=at(a());a().focus();
          key('ArrowRight');key('ArrowDown');key('ArrowLeft');key('ArrowUp');
          out.same=JSON.stringify(first)===JSON.stringify(at(a()));out.sent=pending().filter(t=>t.ms===2000).length;
          select();docKey('Escape');out.closed=ids['map-panel'].hidden;
          key('ArrowRight');out.afterEscape=JSON.stringify(first)===JSON.stringify(at(a()));
        """)
        self.assertTrue(seen["same"] and seen["afterEscape"])
        self.assertEqual(0, seen["sent"])
        self.assertTrue(seen["closed"])

    def test_the_first_move_is_announced_then_every_five_steps(self) -> None:
        seen = scenario(self, self.SELECT + """
          boot(ROUTES());await sleep(60);
          select();ids['map-note'].textContent='';
          key('ArrowRight');out.first=ids['map-note'].textContent;
          ids['map-note'].textContent='quiet';
          for(let i=0;i<3;i++)key('ArrowRight');out.middle=ids['map-note'].textContent;
          key('ArrowRight');key('ArrowRight');out.sixth=ids['map-note'].textContent;
        """)
        self.assertIn("moved to", seen["first"])
        self.assertEqual("quiet", seen["middle"])                                              # (steps 2 to 4: not announced)
        self.assertIn("moved to", seen["sixth"])                                               # (step 6 is five steps after the first announcement)

    def test_a_hidden_shape_is_never_moved_and_a_layout_that_cannot_be_saved_says_why(self) -> None:
        seen = scenario(self, self.SELECT + """
          boot(ROUTES());await sleep(60);
          const h=nodeWith('Task: '+%s);const first=at(h);
          down(h,0,0);up(0,0);dispatch(h,'keydown',{key:'ArrowRight'});out.hiddenSame=JSON.stringify(first)===JSON.stringify(at(h));
          docKey('Escape');
          ALLOW=[];                                                         /* this sign-in cannot save a layout */
          select();const start=at(a());key('ArrowRight');
          out.onScreen=at(a()).x===start.x+16;out.note=ids['map-note'].textContent;out.sent=intents.length;
        """ % json.dumps(ANON))
        self.assertTrue(seen["hiddenSame"])
        self.assertTrue(seen["onScreen"])                                                      # (the node moves on screen)
        self.assertIn("cannot be saved", seen["note"])
        self.assertEqual(0, seen["sent"])

    def test_the_menu_has_no_move_item(self) -> None:
        seen = scenario(self, "boot(ROUTES());await sleep(60);out.menu=menuLabels('Task: Objective of T-a.');")
        self.assertNotIn("Move with the keyboard", seen["menu"])


if __name__ == "__main__":
    unittest.main()
