"""A ready item that cannot start does not read "Ready to start" in the active work table: the real status.js under node against the fake page."""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_group_pages import run_node
from tests.test_request_pages import FAKE_DOM


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


STATE_CELL = FAKE_DOM + r"""
const src=fs.readFileSync(process.argv[1],'utf8');
const take=name=>{const found=new RegExp('\\n(?:const|function) '+name+'\\b[^\\n]*(?:\\n[ \\t][^\\n]*)*(?:\\n\\})?').exec('\n'+src);if(!found)throw new Error('no '+name);return found[0];};
const code=['labels','rawState','stateLabel','anon','activeStateWords'].map(take).join('\n');
const api=new Function(code+'\nreturn {activeStateWords};')();
const blocked={state:'READY',cannot_start:true,why:'No model server here can take it.'};
console.log(JSON.stringify({
  blocked:api.activeStateWords(blocked),
  plain:api.activeStateWords({state:'READY'}),
  readyNoReason:api.activeStateWords({state:'READY',cannot_start:true}),
  anonymous:api.activeStateWords(Object.assign({anonymous:true},blocked)),
  running:api.activeStateWords({state:'RUNNING',effective_state:'RUNNING'})}));
"""


class CannotStartLabelTests(unittest.TestCase):
    def test_a_ready_item_that_cannot_start_does_not_say_ready_to_start(self) -> None:
        out = run_node(self, STATE_CELL, "status.js")
        self.assertEqual("Cannot start yet", out["blocked"])
        self.assertNotIn("Ready to start", out["blocked"])
        self.assertEqual("Ready to start", out["plain"])
        self.assertEqual("Ready to start", out["readyNoReason"])
        self.assertEqual("Ready to start", out["anonymous"])
        self.assertEqual("Being worked on", out["running"])


if __name__ == "__main__":
    unittest.main()
