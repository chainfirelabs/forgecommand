"""Stage 18b: the Admin page's Clusters section and the Work page's cluster account, run under node against the tiny fake DOM and a fake controller.

The controller decides everything (see test_kube_cluster.py).  Here the pages are checked to show a cluster's configuration version, its last check, its isolation, its pods against the limit and
the lower-trust marking in words; to offer the approval at the lower trust level only for a pod-only cluster; and to label what the cluster says about a pod as not verified."""
from __future__ import annotations

import unittest
from pathlib import Path

from tests import fast_fixtures
from tests.test_activity_pages import PRELUDE as ACTIVITY_PRELUDE, run_node as run_dashboard_node
from tests.test_machine_pages import MACHINES_NODE
from tests.test_admin_pages import run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


CLUSTERS_NODE = MACHINES_NODE + r"""
const CLUSTERS=[
  {cluster_id:'example-cluster',kind:'KUBERNETES',state:'APPROVED',isolation:'sandbox',lower_trust:false,configuration_version:2,namespace:'example-namespace',
   last_check:{outcome:'PASSED',checked_at:'2026-10-13T10:00:00+00:00'},last_test:{outcome:'PASSED',checked_at:'2026-10-13T10:05:00+00:00'},ready:true,not_ready_because:[],pods_running:1,pods_waiting:2,pods_limit:4},
  {cluster_id:'example-lower',kind:'KUBERNETES',state:'QUARANTINED',isolation:'pod-only',lower_trust:true,configuration_version:1,namespace:'example-namespace',
   last_check:{outcome:'FAILED',checked_at:'2026-10-13T11:00:00+00:00'},last_test:null,ready:false,not_ready_because:['configuration version 1 has not passed its check (forgecommand cluster check --cluster-id example-lower)'],pods_running:0,pods_waiting:0,pods_limit:null}];
const WITH_CLUSTERS=Object.assign({},OVERVIEW,{machines:Object.assign({},MACHINES,{clusters:CLUSTERS,trust_words:Object.assign({},MACHINES.trust_words,{untrusted:'Untrusted (LOWER TRUST: no user namespace): only an administrator may choose it.'}),
  machines:MACHINES.machines.concat([
    {machine_id:'example-cluster',kind:'KUBERNETES',isolation:'sandbox',lower_trust:false,state:'APPROVED',status:'approved',qualification:'PASSED',health:'connected',health_words:'Connected.',last_contact:'3 seconds ago',running_jobs:1,
     certificate_expires_at:null,trust_zone:'restricted',concurrency:4,repositories:['acme/second'],facts:{},self_test:{},endpoints:[],approval:{trust_zone:'restricted',concurrency:4,repositories:['acme/second']},qualification_evidence:null,running:[],events:[]},
    {machine_id:'example-lower',kind:'KUBERNETES',isolation:'pod-only',lower_trust:true,state:'QUARANTINED',status:'waiting for approval',qualification:'NONE',health:'never',health_words:'Never.',last_contact:'never',running_jobs:0,
     certificate_expires_at:null,facts:{},self_test:{},endpoints:[],approval:null,qualification_evidence:null,running:[],events:[],repositories:[]}])})});
"""


class ClustersSectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, CLUSTERS_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_section_shows_each_clusters_version_check_isolation_pods_and_lower_trust_marking(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_CLUSTERS});
          await sleep(150);
          out.all=said_('machines');
          out.box=labelsIn(cardOf('machines','Kubernetes clusters'));
        """)
        for words in ("Kubernetes clusters", "example-cluster · approved · sandbox isolation", "Configuration version 2 · namespace example-namespace · last check: passed ", "test job: passed ",
                      "Pods: 1 running of at most 4 · 2 waiting to start", "Ready for work.", "example-lower · quarantined · pod-only isolation · LOWER TRUST",
                      "last check: did not pass ", "test job: none yet for this version", "Pods: 0 running · 0 waiting to start",
                      "Not ready: configuration version 1 has not passed its check (forgecommand cluster check --cluster-id example-lower)",
                      "LOWER TRUST: no user namespace. The agent runs without the worker's sandbox; only the cluster's network policy restricts its network, and no documents reach it."):
            self.assertIn(words, seen["all"])
        self.assertEqual([], seen["box"], "the cluster details are read-only here; adding and changing is at the workstation")

    def test_a_cluster_whose_configuration_cannot_be_read_is_one_plain_line_and_hides_nothing_else(self) -> None:
        seen = self.scenario("""
          const broken=Object.assign({},WITH_CLUSTERS,{machines:Object.assign({},WITH_CLUSTERS.machines,{clusters:CLUSTERS.concat([{cluster_id:'example-broken',unreadable:true,problem:'The configuration is not readable.'}])})});
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':broken});
          await sleep(150);
          out.all=said_('machines');
        """)
        self.assertIn("example-broken", seen["all"])
        self.assertIn("Configuration unreadable: The configuration is not readable.", seen["all"])
        self.assertIn("example-cluster · approved · sandbox isolation", seen["all"], "the other clusters are still shown")

    def test_the_explanation_of_the_clusters_card_is_behind_an_information_button(self) -> None:
        source = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "admin.js").read_text()
        self.assertIn("infoCard('Kubernetes clusters'", source)
        self.assertNotIn("el('p','quiet','Each cluster runs agents as pods.", source, "S-M3: the sentence is not a plain visible paragraph")

    def test_a_cluster_is_a_machine_card_too_without_a_certificate_and_with_the_lower_trust_marking(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_CLUSTERS});
          await sleep(150);
          out.cluster=all(ids.machines,n=>n.className==='item'&&n.textContent.indexOf('example-cluster · approved')===0).find(n=>n.textContent.includes('Kubernetes cluster')).textContent;
          out.lower=cardOf('machines','example-lower · waiting for approval').textContent;
          out.lowerButtons=labelsIn(cardOf('machines','example-lower · waiting for approval'));
          out.workerStill=cardOf('machines','example-machine-2 · approved').textContent;
        """)
        self.assertIn("Kubernetes cluster", seen["cluster"])
        self.assertNotIn("certificate none", seen["cluster"])
        self.assertIn("LOWER TRUST: no user namespace", seen["lower"])
        self.assertEqual(["Approve", "Refuse", "Revoke"], seen["lowerButtons"])
        self.assertIn("certificate expires", seen["workerStill"], "a worker's card is unchanged")

    def test_a_pod_only_cluster_can_be_approved_only_at_the_lower_trust_level_and_a_worker_cannot(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_CLUSTERS,
            '/api/v1/admin/preview':(url)=>{return PREVIEW('Approve',['x']);},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{}});}});
          await sleep(150);
          buttons(cardOf('machines','example-lower · waiting for approval')).find(b=>b.textContent==='Approve').click();await sleep(30);
          out.zones=all(field('admin-field-zone'),n=>n.tag==='option').map(n=>n.textContent);
          out.defaultZone=field('admin-field-zone').value;
          out.intro=said_('admin-sheet-intro');
          field('admin-field-repositories').boxes[0].checked=true;
          E('admin-review').click();await sleep(60);
          E('admin-confirm').click();await sleep(120);
        """)
        self.assertEqual(["Untrusted (LOWER TRUST: no user namespace): only an administrator may choose it."], seen["zones"])
        self.assertEqual("untrusted", seen["defaultZone"])
        self.assertIn("LOWER TRUST: this cluster cannot give a pod its own user namespace", seen["intro"])
        self.assertEqual(("machine.approve", "example-lower", "untrusted"), (seen["sent"]["intent_type"], seen["sent"]["target"], seen["sent"]["params"]["trust_zone"]))

    def test_a_worker_is_still_offered_restricted_and_managed(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH_CLUSTERS});
          await sleep(150);
          buttons(cardOf('machines','example-machine · waiting for approval')).find(b=>b.textContent==='Approve').click();await sleep(30);
          out.zones=all(field('admin-field-zone'),n=>n.tag==='option').map(n=>n.textContent);
        """)
        self.assertEqual(["Restricted: works without the documents.", "Managed: also given the documents."], seen["zones"])


CLUSTER_PANEL = ACTIVITY_PRELUDE + r"""
const CLUSTER={source:'from the cluster (untrusted)',untrusted:true,cluster_id:'example-cluster',isolation:'pod-only',lower_trust:true,lower_trust_words:'lower trust: no user namespace',
  pod:{name:'fc-job-0123-abcde',phase:'Failed',reason:'OOMKilled',message:'the container used more memory than its limit',exit_code:137,image_id:'registry.example.test/x@sha256:'+'a'.repeat(64)},
  events:[{reason:'Scheduled',message:'assigned to a node',event_type:'Normal'},{reason:'BackOff',message:'restarting <b>failed</b> container',event_type:'Warning'}],
  log_tail:'line one\nline <script>alert(1)</script> two'};
routes['/api/v1/attempts/']=url=>{activityCalls.push(url);return {events:history,next_after:history.length,running:running,truncated:false,event_count:history.length,cluster:CLUSTER};};
"""


class ActivityPanelClusterTests(unittest.TestCase):
    def test_the_panel_labels_the_clusters_account_as_untrusted_and_marks_lower_trust(self) -> None:
        seen = run_dashboard_node(self, CLUSTER_PANEL + r"""
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(400);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const panel=all(card,n=>n.className==='activity-panel')[0];
  const out={text:panel.textContent,block:all(panel,n=>n.className==='feed-cluster').length,warning:all(panel,n=>n.className==='warning').map(n=>n.textContent),
    log:all(panel,n=>n.tag==='pre').map(n=>n.textContent),html:JSON.stringify(Object.values(ids).map(n=>n.innerHTML||'')).includes('<script>')};
  console.log(JSON.stringify(out));process.exit(0);
})();
""")
        self.assertEqual(1, seen["block"])
        self.assertIn("From the cluster (untrusted)", seen["text"])
        self.assertIn("Pod fc-job-0123-abcde is Failed (OOMKilled: the container used more memory than its limit) · exit code 137", seen["text"])
        self.assertIn("BackOff: restarting <b>failed</b> container", seen["text"], "the cluster's words are shown as text, never as markup")
        self.assertTrue(any("Lower trust: no user namespace" in item for item in seen["warning"]))
        self.assertEqual(["line one\nline <script>alert(1)</script> two"], seen["log"])
        self.assertFalse(seen["html"])
        self.assertIn("I will read the config first.", seen["text"], "the agent's own account is still there")

    def test_a_step_that_did_not_run_in_a_cluster_shows_no_cluster_block(self) -> None:
        seen = run_dashboard_node(self, ACTIVITY_PRELUDE + r"""
(async()=>{
  run(process.argv[1],'/dashboard',routes);
  await sleep(400);
  const card=all(ids.requests,n=>n.className.includes('request-card'))[0];
  const panel=all(card,n=>n.className==='activity-panel')[0];
  console.log(JSON.stringify({block:all(panel,n=>n.className==='feed-cluster').length}));process.exit(0);
})();
""")
        self.assertEqual(0, seen["block"])


if __name__ == "__main__":
    unittest.main()
