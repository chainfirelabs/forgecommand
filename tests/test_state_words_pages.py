"""R20-STATE-WORDS: a page that words a stored state itself writes "canceled" and "canceling".

The stored and wire values keep their spelling (``CANCELLED``, ``CANCELLING``).  The real ``dashboard.js`` and ``agent-map.js`` run under node against the fake pages their own tests use.  Without node the
scenarios skip.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_agent_map_actions_page import scenario as map_scenario
from tests.work_page_world import run_scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


REQUEST = r"""
world.requests=[{request_id:'rq-0123456789abcdef',state:'__STATE__',state_label:'Canceled',reason:null,kind:'WORK',text:'Tidy the docs',can_cancel:true,can_switch:false,created_at:'2026-10-26T09:00:00+00:00',
  updated_at:'2026-10-26T09:00:00+00:00',tasks:[],access:{can:{edit:true}}}];
(async()=>{const out={};start(process.argv[1],'/work');await sleep(250);
out.card=ids.requests.textContent;
world.facts={state:'__STATE__'};labelled(ids.requests,'Cancel').click();await sleep(80);
out.sheet=ids['sheet-body'].textContent;
console.log(JSON.stringify(out));process.exit(0);})();
"""


class DashboardStateWordTests(unittest.TestCase):
    def test_a_canceled_request_without_a_reason_reads_canceled(self) -> None:
        seen = run_scenario(self, REQUEST.replace("__STATE__", "CANCELLED"))
        self.assertIn("This request is canceled.", seen["card"])
        self.assertIn("Where it stands nowcanceled", seen["sheet"])

    def test_a_request_still_being_canceled_reads_canceling(self) -> None:
        seen = run_scenario(self, REQUEST.replace("__STATE__", "CANCELLING"))
        self.assertIn("Where it stands nowcanceling", seen["sheet"])


class AgentMapStateWordTests(unittest.TestCase):
    def test_the_stop_set_sheet_words_a_canceled_set_and_step(self) -> None:
        seen = map_scenario(self, """
          facts={set_id:'set-0123456789abcdef',state:'CANCELLED',steps:[{task_id:'T-a',repository_id:'example/second',state:'CANCELLED',current_attempt_id:null}]};
          boot(ROUTES());await sleep(60);
          pick('Stop the whole set\\u2026','Objective of T-a');await sleep(20);
          out.facts=ids['map-sheet-facts'].textContent;out.steps=all(ids['map-sheet-steps'],n=>n.tag==='li').map(n=>n.textContent);
        """)
        self.assertIn("State of the setcanceled", seen["facts"])
        self.assertEqual(["Objective of T-a: example/second, canceled, no attempt yet"], seen["steps"])


if __name__ == "__main__":
    unittest.main()
