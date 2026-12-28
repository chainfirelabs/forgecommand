"""Issue 207 (RC-PROJECT-CLOUD-CONTROL): a project's cloud access is shown where the person works on that project.

The project view header and the start screen (next to the project choice) read one served entry, ``session.cloud.states``, and use the same preview and intent as the list in
Options.  Here the real dashboard.js runs on the fake pages: an owner sees the button, a person without approve access reads one sentence, and the button opens the preview.
The served JSON is checked against the controller's own rule in the last class.
"""
from __future__ import annotations

import json
import unittest

from unittest.mock import patch

from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_cloud_request_pages import run_node
from tests.test_cloud_requests import SECOND, CloudRequestWorld
from tests.work_page_world import run_scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ProjectViewTests(unittest.TestCase):
    def read(self, states: dict, state: str = "on") -> dict:
        return run_scenario(self, r"""
(async()=>{
 world.session.actions=ACTIONS.concat(['cloud.grant','cloud.revoke']);
 world.session.cloud={state:%s,route:true,projects:[],states:%s};
 start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const box=ids['project-cloud'];
 const out={hidden:box.hidden,text:box.textContent,buttons:buttons(box).map(b=>b.textContent)};
 const grant=labelled(box,'Turn cloud access on');
 if(grant){grant.click();await sleep(80);out.previews=world.previews||[];out.title=ids['sheet-title'].textContent;ids['sheet-confirm'].click();await sleep(80);
   out.post=world.intents.filter(e=>e.intent_type==='cloud.grant').map(e=>({target:e.target,params:e.params,digest:e.precondition_digest}));}
 console.log(JSON.stringify(out));process.exit(0);})();
""" % (repr(state), repr(states).replace("True", "true").replace("False", "false")))

    def test_an_owner_sees_state_and_one_button_that_opens_the_preview(self) -> None:
        seen = self.read({"example/repository": {"granted": False, "can_grant": True, "can_stop": False}})
        self.assertFalse(seen["hidden"])
        self.assertIn("Cloud access: off", seen["text"])
        self.assertEqual(["Turn cloud access on"], seen["buttons"])
        self.assertIn("cloud.grant", seen["previews"][0])
        self.assertEqual("Let this project use cloud connections", seen["title"])
        self.assertEqual([{"target": "cloud", "params": {"repositories": ["example/repository"]}, "digest": "d" * 64}], seen["post"])

    def test_a_person_who_may_turn_it_off_sees_that_button(self) -> None:
        seen = self.read({"example/repository": {"granted": True, "can_grant": False, "can_stop": True}})
        self.assertIn("Cloud access: on", seen["text"])
        self.assertEqual(["Turn cloud access off"], seen["buttons"])

    def test_access_that_is_on_but_not_stoppable_shows_no_button_and_says_who_can_turn_it_off(self) -> None:
        # Issue 210: the server refuses the off intent when can_stop is false, so the page must not offer the button.
        for can_grant in (False, True):
            with self.subTest(can_grant=can_grant):
                seen = self.read({"example/repository": {"granted": True, "can_grant": can_grant, "can_stop": False}})
                self.assertIn("Cloud access: on", seen["text"])
                self.assertEqual([], seen["buttons"])
                self.assertIn("A person who can ask for work in this project, or an administrator, can turn cloud access off.", seen["text"])

    def test_a_person_without_approve_access_reads_who_can_turn_it_on(self) -> None:
        seen = self.read({"example/repository": {"granted": False, "can_grant": False, "can_stop": False}})
        self.assertIn("Cloud access: off", seen["text"])
        self.assertEqual([], seen["buttons"])
        self.assertIn("An administrator, or a person with approve access to this project, can turn cloud access on.", seen["text"])

    def test_with_connections_off_the_sentence_says_so_and_no_button_is_offered(self) -> None:
        seen = self.read({"example/repository": {"granted": False, "can_grant": False, "can_stop": False}}, state="off")
        self.assertEqual([], seen["buttons"])
        self.assertIn("Cloud connections are not on", seen["text"])

    def test_nothing_is_drawn_when_the_page_has_no_state_for_the_project(self) -> None:
        seen = self.read({})
        self.assertTrue(seen["hidden"])
        self.assertEqual("", seen["text"])


class StartScreenTests(unittest.TestCase):
    def test_the_chosen_project_shows_its_state_and_the_button_calls_the_preview(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const previews=[];
  const cloud=CLOUD({states:{'acme/second':{granted:false,can_grant:true,can_stop:false},'local/notes':{granted:true,can_grant:true,can_stop:true}}});
  start(route(SESSION(cloud),[],{'/api/v1/admin/preview':u=>{previews.push(decodeURIComponent(u));return {preview:{title:'Let repositories use cloud connections',changes:['x'],blocked:null,confirm_label:'Grant cloud access'},precondition_digest:'c'.repeat(64)};}}));
  await sleep(150);
  const box=ids['start-cloud'];const out={before:box.hidden};
  await changeRepository('acme/second');
  out.text=box.textContent;out.buttons=all(box,n=>n.tag==='button').map(b=>b.textContent);
  labelled(box,'Turn cloud access on').click();await sleep(80);
  out.previews=previews;
  ids['sheet-confirm'].click();await sleep(80);
  out.post=posts.find(p=>p.intent_type==='cloud.grant')||null;
  await changeRepository('local/notes');
  out.notes=box.textContent;out.notesButtons=all(box,n=>n.tag==='button').map(b=>b.textContent);
  await changeRepository('');
  out.none=box.hidden;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertTrue(seen["before"], "nothing is chosen, so nothing is drawn")
        self.assertIn("Cloud access for acme/second: off", seen["text"])
        self.assertEqual(["Turn cloud access on"], seen["buttons"])
        self.assertIn("cloud.grant", seen["previews"][0])
        self.assertEqual(("cloud", {"repositories": ["acme/second"]}, "c" * 64), (seen["post"]["target"], seen["post"]["params"], seen["post"]["precondition_digest"]))
        self.assertIn("Cloud access for local/notes: on", seen["notes"])
        self.assertEqual(["Turn cloud access off"], seen["notesButtons"])
        self.assertTrue(seen["none"])

    def test_a_person_without_approve_reads_the_sentence_instead_of_a_button(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  const cloud=CLOUD({states:{'acme/second':{granted:false,can_grant:false,can_stop:false}}});
  start(route(SESSION(cloud)));await sleep(150);
  await changeRepository('acme/second');
  const box=ids['start-cloud'];
  console.log(JSON.stringify({text:box.textContent,buttons:all(box,n=>n.tag==='button').map(b=>b.textContent)}));process.exit(0);
})();""")
        self.assertEqual([], seen["buttons"])
        self.assertIn("Cloud access for acme/second: off", seen["text"])
        self.assertIn("An administrator, or a person with approve access to this project, can turn cloud access on.", seen["text"])


class ServedStatesTests(CloudRequestWorld):
    """The JSON the page reads: /api/v1/session cloud.states names every project's state for each person, with what that person may do about it."""

    def states(self, token: str | None = None) -> dict:
        with patch("forgecommand.intents.cloud_route_configured", return_value=True), patch("forgecommand.intents.local_planner_configured", return_value=False), \
                patch("forgecommand.intents.IntentService._active_projects", return_value={REPOSITORY, SECOND}):
            return self.get("/api/v1/session", token)[2]["cloud"]["states"]

    def test_the_session_serves_each_projects_state_and_what_this_person_may_do(self) -> None:
        admin = self.states()
        self.assertEqual({"granted": True, "can_grant": True, "can_stop": True}, admin[REPOSITORY])
        self.assertEqual({"granted": False, "can_grant": True, "can_stop": False}, admin[SECOND])
        tokens = self.make_people()
        pat = self.states(tokens["pat-phone"])
        self.assertEqual({"granted": False, "can_grant": True, "can_stop": False}, pat[SECOND])

    def test_a_person_with_no_access_gets_no_entry_and_no_hint_of_a_project_name(self) -> None:
        tokens = self.make_people()
        sam = self.states(tokens["sam-phone"])
        self.assertEqual({}, sam)
        with patch("forgecommand.intents.cloud_route_configured", return_value=True), patch("forgecommand.intents.local_planner_configured", return_value=False), \
                patch("forgecommand.intents.IntentService._active_projects", return_value={REPOSITORY, SECOND}):
            raw = json.dumps(self.get("/api/v1/session", tokens["sam-phone"])[2]["cloud"])
        self.assertNotIn(REPOSITORY, raw)
        self.assertNotIn(SECOND, raw)

    def test_a_person_sees_only_the_projects_they_may_read(self) -> None:
        tokens = self.make_people()
        pat = self.states(tokens["pat-phone"])
        self.assertEqual([SECOND], sorted(pat), pat)          # Pat holds approve on the second project only; the first one stays hidden
        self.service.accounts.grant(REPOSITORY, "Sam", "read", actor="test")
        sam = self.states(tokens["sam-phone"])
        self.assertEqual({REPOSITORY: {"granted": True, "can_grant": False, "can_stop": False}}, sam)   # read access shows the state and offers neither button
        alex = self.states(tokens["alex-phone"])
        self.assertEqual(sorted([REPOSITORY, SECOND]), sorted(alex))

    def test_with_connections_off_nobody_may_turn_it_on_and_the_state_is_still_served(self) -> None:
        self.set_connections("off")
        with patch("forgecommand.intents.cloud_route_configured", return_value=True):
            states = self.get("/api/v1/session")[2]["cloud"]["states"]
        self.assertTrue(states[REPOSITORY]["granted"])
        self.assertTrue(all(entry["can_grant"] is False for entry in states.values()), states)


if __name__ == "__main__":
    unittest.main()
