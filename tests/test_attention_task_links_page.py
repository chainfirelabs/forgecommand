"""ECO-D-319 A: the waiting-settings item on the Work page links each task id the controller names in its `tasks` field.

Where node is installed, the real dashboard script runs against the tiny hand-rolled DOM: with a `tasks` field every id is a link to that task's
details; without the field the page draws the item as before and builds no link and no id from the words.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest

from tests.test_request_pages import FAKE_DOM, TEMPLATES

SCENARIO = FAKE_DOM + r"""
const WORDS='Wait for the running steps to finish, or cancel them.';
const item=(extra)=>Object.assign({kind:'CONFIGURATION_BLOCKED',subject:'dispatch_configuration',title:'Saved settings wait for 2 running steps to finish',state:'BLOCKED',
  facts:[{label:'Your choice',value:WORDS},{label:'Running steps',value:'First step (task-a): forgecommand task cancel task-a; second step (task-b): forgecommand task cancel task-b'}],evidence:[],choices:[],command:null},extra||{});
function routes(items){return {
 '/api/v1/dashboard':{data:{controller:{rollout_mode:'SHADOW',paused:false,workers_drain:false,emergency_stop:false,data_source:'controller_sqlite'},operator:null,needs_attention:[],work_counts:{}},meta:{collected_at:'t',audit_high_watermark:1}},
 '/api/v1/session':{principal_id:'phone',scopes:['read'],actions:[]},'/api/v1/requests':{requests:[]},'/api/v1/attention':{items:items},'/api/v1/repositories':{data:[]}};}
const links=()=>all(ids['needs-you'],x=>x.tag==='a').map(a=>({text:a.textContent,href:a.getAttribute('href')}));
(async()=>{
  const out={};
  run(process.argv[1],'/dashboard',routes([item({tasks:['task-a','task-b']})]));await sleep(150);
  out.withLinks=links();out.withText=ids['needs-you'].textContent;
  Object.keys(ids).forEach(k=>delete ids[k]);
  run(process.argv[1],'/dashboard',routes([item()]));await sleep(150);
  out.withoutLinks=links();out.withoutText=ids['needs-you'].textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class AttentionTaskLinkTests(unittest.TestCase):
    def run_node(self) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        done = subprocess.run([node, "-e", SCENARIO, str(TEMPLATES / "dashboard.js")], capture_output=True, text=True, timeout=60, env=dict(os.environ, TZ="UTC"))
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_each_task_id_in_the_tasks_field_is_a_link_to_that_task(self) -> None:
        seen = self.run_node()
        self.assertEqual([("task-a", "/status#task=task-a"), ("task-b", "/status#task=task-b")], [(row["text"], row["href"]) for row in seen["withLinks"]])

    def test_without_the_field_no_task_link_and_no_id_is_built_from_the_words(self) -> None:
        seen = self.run_node()
        self.assertEqual([], seen["withoutLinks"])
        self.assertIn("Saved settings wait for 2 running steps", seen["withoutText"])
        self.assertIn("task-a", seen["withoutText"])      # (the words still say what the server wrote; they are only text)


if __name__ == "__main__":
    unittest.main()
