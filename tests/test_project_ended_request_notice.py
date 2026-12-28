"""FC-37.13c5: a project whose newest request ended says why on its own page.

The real ``dashboard.js`` runs under node against the fake page and controller of ``tests/work_page_world.py``.  (a) a failed newest request with a reason shows it; (b) an active request shows no
notice; (c) a missing reason shows the pointer words; (d) a failure that arrives on a later poll shows without a reload.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.work_page_world import run_scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SETUP = r"""
const RID='rq-0123456789abcdef';
const put=(state,reason,active)=>{world.project.requests=[{request_id:RID,state}];world.project.active_request_id=active?RID:null;
  world.requests=[{request_id:RID,state,state_label:state,reason:reason||null,kind:'WORK',text:'Tidy the docs',can_cancel:false,can_switch:false,created_at:'2026-10-26T09:00:00+00:00',updated_at:'2026-10-26T09:00:00+00:00',tasks:[],access:{can:{edit:true}}}];};
const look=()=>({status:ids['project-status'].textContent,state:ids.state.textContent});
"""


def scenario(case: unittest.TestCase, body: str) -> dict:
    return run_scenario(case, SETUP + "(async()=>{const out={};" + body + "console.log(JSON.stringify(out));process.exit(0);})();")


class EndedRequestNoticeTests(unittest.TestCase):
    def test_a_failed_newest_request_shows_the_controllers_reason(self) -> None:
        seen = scenario(self, r"""
put('FAILED','The files changed after the check.',false);start(process.argv[1],'/work/__PROJECT__');await sleep(200);out.a=look();
""")
        self.assertEqual("This project's request failed: The files changed after the check.", seen["a"]["status"])
        self.assertNotEqual("Project loaded.", seen["a"]["state"])

    def test_an_active_request_shows_no_notice(self) -> None:
        seen = scenario(self, r"""
put('PLANNING','',true);start(process.argv[1],'/work/__PROJECT__');await sleep(200);out.a=look();
""")
        self.assertEqual("", seen["a"]["status"])
        self.assertEqual("Project loaded.", seen["a"]["state"])

    def test_a_missing_reason_points_to_your_requests(self) -> None:
        seen = scenario(self, r"""
put('CANCELLED','',false);start(process.argv[1],'/work/__PROJECT__');await sleep(200);out.a=look();
""")
        self.assertEqual("This project's request was canceled. Look at Your requests on the Work start page for why.", seen["a"]["status"])

    def test_a_failure_arriving_on_a_later_poll_shows_without_a_reload(self) -> None:
        seen = scenario(self, r"""
put('PLANNING','',true);start(process.argv[1],'/work/__PROJECT__');await sleep(200);out.before=look();
put('FAILED','No agent was available.',false);fire(ids.refresh,'click');await sleep(250);out.after=look();
""")
        self.assertEqual("", seen["before"]["status"])
        self.assertEqual("This project's request failed: No agent was available.", seen["after"]["status"])


if __name__ == "__main__":
    unittest.main()
