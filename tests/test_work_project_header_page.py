"""FC-31.7c (contract C3): the Work project header, as the real ``dashboard.js`` draws it under node against the fake page and controller.

Pause, Resume (shown but disabled, with its own reason, while the project is not paused) and End (styled danger); the Shared pill and the "Shared with N people" line.  No intent, route or permission changes.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests import fast_fixtures
from tests.test_work_project_controls_page import scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


ROOT = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


class HeaderTests(unittest.TestCase):
    def test_resume_is_shown_disabled_with_its_reason_when_not_paused_and_enabled_when_paused(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};const look=()=>({pause:ids['ctl-pause'].disabled,resume:ids['ctl-resume'].disabled,resumeShown:visible('ctl-resume'),reason:ids['ctl-resume-reason'].textContent,note:ids['project-controls-note'].textContent});
 as('owner');start(process.argv[1],'/work/__PROJECT__');await sleep(150);out.active=look();
 as('owner','ACTIVE',{paused:true,pause:{reason:'',since:'2026-10-27T09:00:00+00:00'}});fire(ids.refresh,'click');await sleep(150);out.paused=look();
 as('viewer');fire(ids.refresh,'click');await sleep(150);out.viewer=look();
 as('viewer','ACTIVE',{paused:true});fire(ids.refresh,'click');await sleep(150);out.viewerPaused=look();
 as('owner','ENDED');fire(ids.refresh,'click');await sleep(150);out.ended=look();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        a = seen["active"]
        self.assertEqual((False, True, True, "The project is not paused."), (a["pause"], a["resume"], a["resumeShown"], a["reason"]))
        self.assertNotIn("not paused", a["note"])      # the reason is Resume's own description, not the shared note
        self.assertEqual((False, ""), (seen["paused"]["resume"], seen["paused"]["reason"]))
        self.assertEqual((True, True, "The project is not paused."), (seen["viewer"]["pause"], seen["viewer"]["resume"], seen["viewer"]["reason"]))
        self.assertIn("Viewers can read this project but not change it.", seen["viewer"]["note"])
        self.assertEqual((True, ""), (seen["viewerPaused"]["resume"], seen["viewerPaused"]["reason"]))      # paused, but a viewer may not resume
        self.assertFalse(seen["ended"]["resumeShown"])

    def test_the_shared_pill_and_the_people_count_line_follow_the_member_list(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 const out={};const look=()=>({pill:visible('project-shared'),line:visible('project-shared-count')?ids['project-shared-count'].textContent:null});
 const m=n=>Array.from({length:n},(_,i)=>({member_id:'u'+i,name:'Person '+i,role:i?'collaborator':'owner'}));
 as('owner',null,{members:m(1)});start(process.argv[1],'/work/__PROJECT__');await sleep(150);out.one=look();
 as('owner',null,{members:m(3)});fire(ids.refresh,'click');await sleep(150);out.three=look();
 as('owner',null,{members:undefined,member_count:4});fire(ids.refresh,'click');await sleep(150);out.counted=look();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"pill": False, "line": None}, seen["one"])
        self.assertEqual({"pill": True, "line": "Shared with 3 people"}, seen["three"])
        self.assertEqual({"pill": True, "line": "Shared with 4 people"}, seen["counted"])

    def test_end_is_a_danger_button_and_resume_describes_itself_by_its_reason(self) -> None:
        html = (ROOT / "dashboard.html").read_text(encoding="utf-8")
        self.assertRegex(html, r'<button id="ctl-end" type="button" class="[^"]*\bdanger\b')
        self.assertIn('id="ctl-resume" type="button" class="secondary" aria-describedby="ctl-resume-reason"', html)
        self.assertNotRegex(html, r'id="ctl-pause"[^>]*danger')


if __name__ == "__main__":
    unittest.main()
