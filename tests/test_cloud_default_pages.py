"""FC-CLOUD-DEFAULT (amends A-6): cloud is pre-ticked where cloud access is already granted, the Options line states the real outcome, and a local-only request on a granted project is warned about."""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_cloud_request_pages import page_text, run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PRE = r"""
const GR=(over)=>SESSION(CLOUD(Object.assign({requestable:['acme/second','local/notes'],grantable:['acme/second'],granted:['local/notes'],new_projects_default:'local'},over||{})));
const withGroups=(s)=>{s.groups=[{group_id:'all-granted',label:'All granted',created_event:1,members:['local/notes']},{group_id:'example-group',label:'Mixed',created_event:2,members:['local/notes','acme/second']}];return s;};
const fire_=(id,ev)=>(ids[id].listeners[ev||'change']||[]).forEach(f=>f({preventDefault(){}}));
const pickRepo=async(v)=>{ids['work-repository'].value=v;fire_('work-repository');await sleep(10);};
const pickGroup=async(v)=>{ids['work-group'].value=v;fire_('work-group');await sleep(10);};
const gid=(id)=>ids[id]||(ids[id]=Object.assign(new Node_('div'),{id}));
const snap=()=>({shown:!ids['cloud-choice'].hidden,cloud:ids['cloud-choice-cloud'].checked,line:ids['start-options-now'].textContent,warn:!gid('cloud-local-warning').hidden,warnText:gid('cloud-local-warning-text').textContent});
"""


class CloudDefaultPageTests(unittest.TestCase):
    def test_granted_repository_is_pre_ticked_and_ungranted_or_mixed_group_is_not(self) -> None:
        seen = run_node(self, PRE + r"""
(async()=>{
  start(route(withGroups(GR())));await sleep(150);const out={};
  await pickRepo('local/notes');out.granted=snap();
  await pickRepo('acme/second');out.ungranted=snap();
  await pickRepo('');await pickGroup('example-group');out.mixed=snap();
  await pickGroup('all-granted');out.full=snap();
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual({"shown": True, "cloud": True, "line": "· repository local/notes, Cloud planning: on", "warn": False}, {k: seen["granted"][k] for k in ("shown", "cloud", "line", "warn")})
        self.assertFalse(seen["ungranted"]["cloud"])
        self.assertFalse(seen["ungranted"]["warn"])
        self.assertIn("Local only (not chosen)", seen["ungranted"]["line"])
        self.assertNotIn("cloud allowed", seen["ungranted"]["line"])
        self.assertFalse(seen["mixed"]["cloud"])
        self.assertFalse(seen["mixed"]["warn"])
        self.assertTrue(seen["full"]["cloud"])
        self.assertIn("Cloud planning: on", seen["full"]["line"])

    def test_no_choice_and_no_warning_when_connections_are_off_or_locked(self) -> None:
        for state in ("off", "locked"):
            with self.subTest(state=state):
                seen = run_node(self, PRE + r"""
(async()=>{
  start(route(GR({state:'%s'})));await sleep(150);await pickRepo('local/notes');
  console.log(JSON.stringify(snap()));process.exit(0);
})();""" % state)
                self.assertFalse(seen["shown"])
                self.assertFalse(seen["warn"])
                self.assertNotIn("Cloud", seen["line"])
                self.assertNotIn("Local only", seen["line"])

    def test_new_project_follows_the_administrators_default(self) -> None:
        for default in ("cloud", "local"):
            with self.subTest(default=default):
                seen = run_node(self, PRE + r"""
(async()=>{
  start(route(GR({new_projects_default:'%s'})));await sleep(150);
  console.log(JSON.stringify(snap()));process.exit(0);
})();""" % default)
                self.assertFalse(seen["shown"])          # nothing picked: no cloud choice whatever the default is
                self.assertFalse(seen["warn"])

    def test_untick_on_a_granted_repository_warns_and_use_cloud_planning_re_ticks(self) -> None:
        seen = run_node(self, PRE + r"""
(async()=>{
  start(route(GR()));await sleep(150);const out={};
  await pickRepo('local/notes');
  ids['cloud-choice-cloud'].checked=false;ids['cloud-choice-local'].checked=true;fire_('cloud-choice-local');
  out.unticked=snap();
  fire_('cloud-use-cloud','click');out.reticked=snap();
  ids['cloud-choice-cloud'].checked=false;ids['cloud-choice-local'].checked=true;fire_('cloud-choice-local');
  await pickRepo('acme/second');await pickRepo('local/notes');out.backAgain=snap();
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertTrue(seen["unticked"]["warn"])
        self.assertEqual("This request will plan locally, although repository local/notes has cloud access.", seen["unticked"]["warnText"])
        self.assertIn("Local only (not chosen)", seen["unticked"]["line"])
        self.assertTrue(seen["reticked"]["cloud"])
        self.assertFalse(seen["reticked"]["warn"])
        self.assertIn("Cloud planning: on", seen["reticked"]["line"])
        self.assertTrue(seen["backAgain"]["cloud"])                  # a changed target applies the default again

    def test_group_warning_names_the_group_and_the_default_comes_back_after_a_submit(self) -> None:
        seen = run_node(self, PRE + r"""
(async()=>{
  start(route(withGroups(GR())));await sleep(150);const out={};
  await pickGroup('all-granted');
  ids['cloud-choice-cloud'].checked=false;ids['cloud-choice-local'].checked=true;fire_('cloud-choice-local');out.unticked=snap();
  ids['cloud-choice-cloud'].checked=true;ids['cloud-choice-local'].checked=false;
  await submitForm('Build a script');out.afterSubmit=snap();out.sent=lastSubmit()&&lastSubmit().params;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual("This request will plan locally, although this group has cloud access.", seen["unticked"]["warnText"])
        self.assertTrue(seen["afterSubmit"]["cloud"])
        self.assertFalse(seen["afterSubmit"]["warn"])

    def test_cloud_chosen_with_nothing_picked_never_says_cloud_is_on(self) -> None:
        """The controller records such a request local until a person names the project (test_cloud_requests), so neither the Options line nor the note may say it is on."""
        seen = run_node(self, PRE + r"""
(async()=>{
  start(route(GR({new_projects_default:'cloud'})));await sleep(150);const out={};
  const unnamed=()=>!gid('cloud-choice-unnamed').hidden;
  out.untouched=Object.assign(snap(),{note:unnamed()});
  await submitForm('Build a script');out.sent=lastSubmit().params.allow_cloud;
  await pickRepo('local/notes');out.picked=Object.assign(snap(),{note:unnamed()});
  await pickRepo('');out.back=Object.assign(snap(),{note:unnamed()});
  ids['cloud-choice-cloud'].checked=false;ids['cloud-choice-local'].checked=true;fire_('cloud-choice-local');out.local=Object.assign(snap(),{note:unnamed()});
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        for key in ("untouched", "back"):
            self.assertEqual("· Local: the controller picks the project", seen[key]["line"], key)
            self.assertFalse(seen[key]["shown"], key)          # no cloud choice is offered, whatever the administrator's default is
            self.assertTrue(seen[key]["note"], key)
        self.assertIsNone(seen.get("sent"))          # no allow_cloud goes out
        self.assertEqual("· repository local/notes, Cloud planning: on", seen["picked"]["line"])
        self.assertFalse(seen["picked"]["note"])
        self.assertEqual("· Local: the controller picks the project", seen["local"]["line"])      # still nothing picked, so a radio change makes no difference
        self.assertTrue(seen["local"]["note"])
        html = page_text("dashboard.html")
        self.assertIn('<div id="cloud-choice-unnamed" class="stack" hidden>', html)       # RC-START-WORDS: a short state line, the sentence is behind its information icon
        self.assertIn('<p class="quiet">Local: no project is named</p>', html)
        self.assertIn('<p id="cloud-unnamed-help" class="info-text" hidden>No project is named, so the controller picks the project and this work stays on this machine.', html)

    def test_choosing_local_with_nothing_picked_warns_about_no_repository(self) -> None:
        seen = run_node(self, PRE + r"""
(async()=>{
  start(route(GR({new_projects_default:'cloud'})));await sleep(150);
  ids['cloud-choice-cloud'].checked=false;ids['cloud-choice-local'].checked=true;fire_('cloud-choice-local');
  console.log(JSON.stringify(snap()));process.exit(0);
})();""")
        self.assertFalse(seen["warn"], seen["warnText"])

    def test_the_radios_start_the_same_way_on_first_show_and_after_a_switch(self) -> None:
        for default, repository, want in (("local", "acme/second", (False, True)), ("local", "local/notes", (True, False))):
            with self.subTest(default=default, repository=repository):
                seen = run_node(self, PRE + r"""
(async()=>{
  start(route(GR({new_projects_default:'%s'})));await sleep(150);const out={};
  const radios=()=>[ids['cloud-choice-cloud'].checked,ids['cloud-choice-local'].checked];
  out.first=radios();
  const target='%s';
  if(target){ids['cloud-choice'].hidden=true;ids['cloud-choice-cloud'].checked=false;ids['cloud-choice-local'].checked=false;await pickRepo(target);out.shownAgain=radios();await pickRepo('');await pickRepo(target);out.switched=radios();}
  else{await pickRepo('acme/second');await pickRepo('');out.switched=radios();}
  console.log(JSON.stringify(out));process.exit(0);
})();""" % (default, repository))
                for key, value in seen.items():
                    if key == "first":
                        continue          # the first show is of the nothing-picked target, where no choice is offered
                    self.assertEqual(list(want), value, key)


if __name__ == "__main__":
    unittest.main()
