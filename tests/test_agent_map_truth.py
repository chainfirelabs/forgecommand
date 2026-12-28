"""Row 122: what the Agent Map says about its actions, keys, lines, attempts and the Fleet is true.

The served page and its real script run on the small DOM of ``tests/test_agent_map_page.py``; the capability answer is also checked on the controller side.
"""
from __future__ import annotations

import copy
import json
import re
import unittest

from tests import fast_fixtures, test_capability_views
from tests.test_agent_map_page import FIXTURE, MAP_NODE, bundle_fixture, page_elements, run_node
from tests.test_request_pages import TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def page(case: unittest.TestCase, body: str, fixture: dict | None = None) -> dict:
    script = MAP_NODE.replace("%PAGE%", json.dumps(page_elements())).replace("%FIXTURE%", json.dumps(fixture or FIXTURE))
    return run_node(case, script + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});", "agent-map.js")


def words_of(element_id: str) -> str:
    """The text of one element of agent-map.html, without its tags."""
    html = (TEMPLATES / "agent-map.html").read_text(encoding="utf-8")
    found = re.search(r'<(\w+) id="' + element_id + r'"[^>]*>(.*?)</\1>', html, re.S)
    assert found, element_id
    return re.sub(r"<[^>]+>", " ", found.group(2))


class HelpText(unittest.TestCase):
    def test_the_help_names_every_action_by_the_name_on_its_button(self) -> None:
        answer = copy.deepcopy(FIXTURE)
        for node in answer["nodes"]:
            if node["id"] == "task:T-a":
                node["declare_ended_runner"] = "runner-example"
                node["cause"] = "WORKER_RESULT_REJECTED"
                node["state"] = "RUNNING"
                node["held"] = False
            if node["kind"] == "work_set":
                node["set_state"] = "RUNNING"
        seen = page(self, """
          boot(ROUTES());await sleep(60);
          dispatch(nodeWith('Task: Objective of T-a.'),'keydown',{key:'Enter'});await sleep(30);
          out.buttons=all(ids['map-panel-actions-list'],n=>n.tag==='button').map(b=>b.textContent);
        """, answer)
        labels = [label.rstrip("…") for label in seen["buttons"]]
        self.assertIn("Declare the run ended", labels)
        self.assertIn("Stop the whole set", labels)
        help_text = words_of("map-help")
        listed = re.search(r"in its panel \((.*?)\) act on the work itself", help_text, re.S)
        self.assertIsNotNone(listed, help_text)
        names = [name.strip() for name in re.split(r",| and ", listed.group(1))]
        for label in labels + ["Release hold"]:
            self.assertIn(label, names)
        self.assertNotIn("Stop", names)
        self.assertNotIn("Stop the set", names)

    def test_the_help_says_the_arrow_keys_move_the_card_whose_details_are_open(self) -> None:
        seen = page(self, """
          boot(ROUTES());await sleep(60);
          const t=()=>nodeWith('Task: Objective of T-a.');
          t().focus();const before=at(t());dispatch(t(),'keydown',{key:'ArrowRight'});out.unselected=at(t()).x-before.x;out.focusMoved=doc.activeElement!==t();
          t().focus();dispatch(t(),'keydown',{key:'Enter'});await sleep(30);const open=at(t());dispatch(t(),'keydown',{key:'ArrowRight'});out.selected=at(t()).x-open.x;
        """)
        self.assertEqual((0, True), (seen["unselected"], seen["focusMoved"]))
        self.assertGreater(seen["selected"], 0)
        help_text = words_of("map-help")
        self.assertIn("On the card whose details are open, the arrow keys move that card instead", help_text)


class Lines(unittest.TestCase):
    def test_a_count_badge_says_it_counts_reviews_of_one_task(self) -> None:
        seen = page(self, """
          boot(ROUTES());await sleep(60);
          out.badge=badges().map(b=>b.attrs['aria-label']);dispatch(badges()[0],'click');
          out.items=all(ids['map-bundle-list'],n=>n.tag==='li').map(li=>li.textContent);
        """, bundle_fixture())
        self.assertEqual(["This line stands for 5 recorded reviews of one task. Show them."], seen["badge"])
        self.assertEqual(1, len(set(seen["items"])), seen["items"])          # (one task, five times: the number never counted tasks)
        self.assertNotIn("Tasks on this line", words_of("map-bundle"))
        self.assertIn("What this line stands for", words_of("map-bundle"))

    def test_the_reviewer_and_the_planner_lines_read_from_start_to_end(self) -> None:
        self.assertEqual({"connection:reviewer"}, {edge["from"] for edge in FIXTURE["edges"] if edge["kind"] == "reviewed_by"})
        self.assertEqual({"connection:planner"}, {edge["from"] for edge in FIXTURE["edges"] if edge["kind"] == "planned_by"})
        seen = page(self, """
          boot(ROUTES());await sleep(60);
          dispatch(ids['map-list-toggle'],'click');await sleep(30);
          out.rows=all(ids['map-list-edges'],n=>n.tag==='tr').map(tr=>all(tr,n=>n.tag==='td').map(td=>td.textContent));
        """)
        kinds = {row[1] for row in seen["rows"]}
        for backwards in ("was reviewed by", "was planned by"):
            self.assertNotIn(backwards, kinds)
        reviewer = next(node["label"] for node in FIXTURE["nodes"] if node["id"] == "connection:reviewer")
        planner = next(node["label"] for node in FIXTURE["nodes"] if node["id"] == "connection:planner")
        self.assertIn((reviewer, "reviewed"), {(row[0], row[1]) for row in seen["rows"]})
        self.assertIn((planner, "wrote"), {(row[0], row[1]) for row in seen["rows"]})


class AttemptCapabilities(unittest.TestCase):
    def panel(self, answer: dict) -> str:
        base = {"schema_version": "1.0", "task_id": "T-a", "attempt_number": 2, "skills": [], "connections": [], "unresolved": None, "directory_grants": []}
        routes = json.dumps({"/api/v1/tasks/T-a/capabilities": {**base, **answer}})
        return page(self, """
          boot(ROUTES(""" + routes + """));await sleep(60);
          dispatch(nodeWith('Task: Objective of T-a.'),'keydown',{key:'Enter'});await sleep(60);
          out.text=ids['map-panel-capabilities-body'].textContent;
        """)["text"]

    def test_an_attempt_that_cannot_be_read_is_not_called_empty(self) -> None:
        text = self.panel({"status": "unreadable"})
        self.assertNotIn("given no skills", text)
        self.assertIn("What the latest attempt of this task was given could not be read", text)

    def test_a_list_draws_the_folders_the_step_was_given_as_read_only(self) -> None:
        # ECO-D-309 E: this test used to assert that the panel says its list "covers skills and tool connections only, not access to folders" and hides every grant.
        # The panel now draws folder grants as the Work page step disclosure does, so the old sentence is gone and the path is drawn, read-only.
        grants = [{"grant_id": "grant-example", "path": "/srv/example-folder", "mount": "/grants/1"}]
        skill = {"id": "example-skill", "name": "Example skill", "reason": "assigned to the project"}
        for answer in ({"status": "given", "directory_grants": grants}, {"status": "given", "skills": [skill], "directory_grants": grants}):
            with self.subTest(status=answer["status"], skills=len(answer.get("skills", []))):
                text = self.panel(answer)
                self.assertIn("Directories (read-only, with everything under them)", text)
                self.assertIn("/srv/example-folder: read-only", text)
                self.assertNotIn("This list covers skills and tool connections only, not access to folders.", text)
                self.assertNotIn("given no skills", text)
                for hidden in ("grant-example", "/grants/1"):
                    self.assertNotIn(hidden, text)
        for answer in ({"status": "nothing"}, {"status": "unresolved", "unresolved": "skills not resolved: example"}):
            with self.subTest(status=answer["status"]):
                self.assertNotIn("This list covers skills and tool connections only, not access to folders.", self.panel(answer))

    def test_a_step_given_nothing_says_so_for_skills_connections_and_directories(self) -> None:
        self.assertIn("This task was given no skills, tool connections or directories.", self.panel({"status": "nothing"}))



class AttemptRecords(test_capability_views.ViewWorld):
    def test_a_packet_that_is_not_an_object_is_unreadable(self) -> None:
        for number, packet in enumerate(("[]", "null", '"PACKET-TEXT"', "7"), start=1):
            with self.subTest(packet=packet):
                self.attempt("T1", number, packet)
                status, body = self.step("alex-phone", "T1")
                self.assertEqual(200, status, body)
                self.assertEqual(("unreadable", number), (body["status"], body["attempt_number"]))
                self.assertNotIn("PACKET-", json.dumps(body))
        self.attempt("T1", 5, "{}")
        body = self.step("alex-phone", "T1")[1]
        self.assertEqual(("nothing", 5), (body["status"], body["attempt_number"]))


class Fleet(unittest.TestCase):
    def test_a_configured_agent_names_the_page_its_links_open(self) -> None:
        seen = page(self, """
          boot(ROUTES());await sleep(60);
          dispatch(nodes().find(n=>classes(n).includes('kind-connection')),'keydown',{key:'Enter'});await sleep(30);
          out.note=ids['map-panel-actions-note'].textContent;out.links=all(ids['map-panel-agents'],n=>n.tag==='a').map(a=>a.attrs.href);
        """)
        self.assertEqual(["/status#jobs-panel", "/status#card-fleet"], seen["links"])
        self.assertIn('set on the Status page, on the cards "Jobs and their model lists" and "Fleet and qualification".', seen["note"])
        self.assertIn(">Jobs and their model lists<", (TEMPLATES / "status.html").read_text(encoding="utf-8"))
        for name in ("status.html", "admin.html"):          # (the card really is on both pages, so the note may name the Admin page only as a second place)
            self.assertIn('id="card-fleet"', (TEMPLATES / name).read_text(encoding="utf-8"), name)
        self.assertIn("Administrators also find the Fleet card on the Admin page.", seen["note"])


class AskedTask(unittest.TestCase):
    """A link may ask the map for one task (``#task=``): the map opens that task's details, or says that it could not."""

    SEEN = """
      await sleep(80);
      out.hidden=ids['map-panel'].hidden;out.title=ids['map-panel-title'].textContent;out.show=ids['map-filter'].value;out.note=ids['map-note'].textContent;
      out.reads=fetches.map(f=>f.url).filter(url=>url.startsWith('/api/v1/agent-map')).map(url=>/filter=(\\w+)/.exec(url)[1]);
    """

    def test_a_current_task_that_is_asked_for_is_opened(self) -> None:
        seen = page(self, "boot(ROUTES(),{hash:'#task=T%2Da'});" + self.SEEN)      # (the id is percent-encoded in the link)
        self.assertEqual((False, "current", ["current"]), (seen["hidden"], seen["show"], seen["reads"]), seen)
        self.assertIn("Objective of T-a", seen["title"])
        self.assertEqual("", seen["note"])

    def test_a_task_that_current_work_leaves_out_is_looked_for_in_history(self) -> None:
        seen = page(self, """
          const without=Object.assign({},FIX,{nodes:FIX.nodes.filter(n=>n.id!=='task:T-a'),edges:[]});
          boot(ROUTES({'/api/v1/agent-map':url=>url.includes('filter=history')?FIX:without}),{hash:'#task=T-a'});""" + self.SEEN)
        self.assertEqual((False, "history", ["current", "history"]), (seen["hidden"], seen["show"], seen["reads"]), seen)
        self.assertIn("Objective of T-a", seen["title"])

    def test_a_task_that_is_not_on_the_map_is_said_to_be_missing(self) -> None:
        seen = page(self, "boot(ROUTES(),{hash:'#task=T-none'});" + self.SEEN)
        self.assertEqual((True, "history", ["current", "history"]), (seen["hidden"], seen["show"], seen["reads"]), seen)
        self.assertIn("The task this link asked for is not on the map.", seen["note"])

    def test_a_badly_encoded_task_still_draws_the_map_and_is_said_to_be_missing(self) -> None:
        seen = page(self, "boot(ROUTES(),{hash:'#task=%E0%A4%A'});" + self.SEEN)
        self.assertEqual((True, "history", ["current", "history"]), (seen["hidden"], seen["show"], seen["reads"]), seen)
        self.assertIn("The task this link asked for is not on the map.", seen["note"])

    def test_changing_only_the_task_in_the_address_selects_that_task_on_an_open_map(self) -> None:
        seen = page(self, """
          const two=Object.assign({},FIX,{nodes:FIX.nodes.concat([Object.assign({},FIX.nodes.find(n=>n.id==='task:T-a'),{id:'task:T-b',task_id:'T-b',label:'Objective of T-b'})])});
          boot(ROUTES({'/api/v1/agent-map':two}),{hash:'#task=T-a'});await sleep(80);
          out.first=ids['map-panel-title'].textContent;
          W.location.hash='#task=T-b';W.fire('hashchange');await sleep(40);
          out.second=ids['map-panel-title'].textContent;
          const reads=fetches.length;
          W.location.hash='#task=not%20a%20task%20id%20%2F%2F';W.fire('hashchange');await sleep(40);
          W.location.hash='#task=%E0%A4%A';W.fire('hashchange');await sleep(40);
          W.location.hash='#map-note';W.fire('hashchange');await sleep(40);
          out.after=ids['map-panel-title'].textContent;out.note=ids['map-note'].textContent;out.extraReads=fetches.length-reads;
          W.location.hash='#task=T-none';W.fire('hashchange');await sleep(80);
          out.missing=ids['map-note'].textContent;
        """)
        self.assertIn("Objective of T-a", seen["first"])
        self.assertIn("Objective of T-b", seen["second"])                                     # (the second id is chosen after the map was open: no reload)
        self.assertEqual(seen["second"], seen["after"])                                       # (an invalid id, a badly encoded one and another fragment leave the open task alone)
        self.assertEqual(("", 0), (seen["note"], seen["extraReads"]))
        self.assertIn("The task this link asked for is not on the map.", seen["missing"])      # (an unknown but well-formed id is said to be missing, as at the first read)

    def test_opening_the_panel_brings_the_selected_card_fully_into_the_map_and_into_view(self) -> None:
        seen = page(self, """
          boot(ROUTES());await sleep(80);
          ids['map-canvas'].getBoundingClientRect=()=>({width:260,height:600,left:0,top:0});
          W.matchMedia=query=>({matches:query==='(prefers-reduced-motion: reduce)'});
          const card=nodes().filter(n=>nodeWith&&(n.attrs['aria-label']||'').startsWith('Task:')).sort((p,q)=>at(q).x-at(p).x)[0];
          const calls=[];card.scrollIntoView=o=>calls.push(o);
          const screen=()=>{const v=view(),p=at(card);return {x:v.x+p.x*v.k,y:v.y+p.y*v.k};};
          out.before=screen();
          down(card,10,10);up(10,10);await sleep(30);
          out.after=screen();out.calls=calls;
        """)
        self.assertGreater(seen["before"]["x"], 260, seen)                                    # (the card started beyond the right edge of the narrowed map)
        self.assertTrue(0 <= seen["after"]["x"] <= 260 and 0 <= seen["after"]["y"] <= 600, seen)
        self.assertEqual([{"block": "nearest", "inline": "nearest", "behavior": "auto"}], seen["calls"])      # (reduced motion: no smooth scroll)

    def test_a_task_asked_for_in_the_address_is_brought_fully_inside_a_narrow_map(self) -> None:
        seen = page(self, """
          ids['map-canvas'].getBoundingClientRect=()=>({width:200,height:600,left:0,top:0});
          boot(ROUTES(),{hash:'#task=T-none'});await sleep(120);
          const task=nodes().filter(n=>(n.attrs['aria-label']||'').startsWith('Task:')).sort((p,q)=>at(q).x-at(p).x)[0];
          const label=FIX.nodes.find(n=>(task.attrs['aria-label']||'').includes(n.label));
          const v0=view();out.before=v0.x+at(task).x*v0.k;
          W.location.hash='#task='+label.task_id;W.fire('hashchange');await sleep(120);
          const v=view();out.card={x:v.x+at(task).x*v.k,y:v.y+at(task).y*v.k};out.title=ids['map-panel-title'].textContent;out.wanted=label.label;
        """)
        self.assertIn(seen["wanted"], seen["title"])
        self.assertGreater(seen["before"], 200, seen)                                          # (the link's card started beyond the right edge of a 200 px map)
        self.assertTrue(seen["card"] and 0 <= seen["card"]["x"] <= 200 and 0 <= seen["card"]["y"] <= 600, seen)      # (the linked card sits inside a 200 px map, not off its right edge)

    RESIZED = """
          boot(ROUTES());await sleep(80);
          let width=260;ids['map-canvas'].getBoundingClientRect=()=>({width:width,height:600,left:0,top:0});
          W.matchMedia=query=>({matches:RAISED&&query==='(prefers-reduced-motion: reduce)'});
          const card=nodes().filter(n=>(n.attrs['aria-label']||'').startsWith('Task:')).sort((p,q)=>at(q).x-at(p).x)[0];
          const calls=[];card.scrollIntoView=o=>calls.push(o);
          const screen=()=>{const v=view(),p=at(card);return {x:v.x+p.x*v.k,y:v.y+p.y*v.k};};
          if(OPEN){down(card,10,10);up(10,10);await sleep(30);}
          out.open=screen();calls.length=0;
          width=120;
          const waiting=()=>pending().filter(t=>t.ms>=150&&t.ms<=250);const before=waiting().length;
          for(let i=0;i<5;i++){W.fire('resize');await sleep(5);}
          out.during=calls.length;out.waiting=waiting().length-before;
          await fire(waiting().map(t=>t.ms)[waiting().length-1]||0);await sleep(30);
          out.after=screen();out.calls=calls;
    """

    def resized(self, *, open_: bool, calm: bool = False) -> dict:
        return page(self, self.RESIZED.replace("OPEN", "true" if open_ else "false").replace("RAISED", "true" if calm else "false"))

    def test_a_resize_with_a_task_open_brings_the_card_back_inside_the_map(self) -> None:
        seen = self.resized(open_=True)
        self.assertGreater(seen["open"]["x"] + 1, 0, seen)
        self.assertTrue(0 <= seen["after"]["x"] <= 120, seen)                                 # (the 120 px map after the resize shows the card, not cut off)

    def test_a_burst_of_resize_events_brings_the_card_into_view_once(self) -> None:
        seen = self.resized(open_=True)
        self.assertEqual(0, seen["during"], seen)                                             # (nothing runs while the events keep coming)
        self.assertEqual(1, seen["waiting"], seen)                                            # (five events leave one waiting timer, not five)
        self.assertEqual(1, len(seen["calls"]), seen)                                         # (one reveal after the burst)

    def test_a_resize_with_no_task_selected_does_nothing(self) -> None:
        seen = self.resized(open_=False)
        self.assertEqual([], seen["calls"], seen)
        self.assertEqual(seen["open"], seen["after"], seen)

    def test_a_resize_under_reduced_motion_scrolls_without_smooth_behavior(self) -> None:
        seen = self.resized(open_=True, calm=True)
        self.assertEqual([{"block": "nearest", "inline": "nearest", "behavior": "auto"}], seen["calls"], seen)

    def test_another_fragment_asks_for_no_task(self) -> None:
        seen = page(self, "boot(ROUTES(),{hash:'#map-note'});" + self.SEEN)
        self.assertEqual((True, "current", ["current"], ""), (seen["hidden"], seen["show"], seen["reads"], seen["note"]), seen)


if __name__ == "__main__":
    unittest.main()
