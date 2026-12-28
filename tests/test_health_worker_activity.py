"""R26-ADMIN-POLISH (ECO-D-309 A): the health summary has a "Worker activity" row, so the top bar cannot say all is healthy while the Status page says a worker may be stuck.

The row uses the one rule the Status page Workers card uses (a worker is quiet when its last activity, else its running time, is past the stale limit and it is not suspended)
and counts only the running workers the reader may read.  A worker the reader may not read adds nothing to the count and is not named.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand import visibility
from forgecommand.database import Database
from forgecommand.queries import QueryService
from tests.test_page_clock import compact
from tests.test_status_pages import STATUS_SCENARIO, TEMPLATES

ONLY_T_SEEN = visibility.Reading(False, False, lambda task_id, repository_id: task_id == "T-seen")
NOBODY_READ = visibility.Reading(False, False, lambda task_id, repository_id: False)


def ago(seconds: float) -> str:
    return (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


class WorkerWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()

    def run_worker(self, task_id: str, *, quiet_seconds: float, lease_state: str = "ACTIVE") -> None:
        """A running worker whose last check-in was ``quiet_seconds`` ago."""
        started = ago(quiet_seconds + 60)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT OR IGNORE INTO policy_profiles VALUES('p','1','p1','{}','now')")
            connection.execute(
                """INSERT OR IGNORE INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                   local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                   publication_targets_json,created_at,updated_at) VALUES('repo','1','github','o','none','none','/x','main','private','none','none','p','change_request','[]','now','now')""")
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) "
                "VALUES(?,'repo','RUNNING','Tidy the notes','LOW','none','[]','[]','now','now')", (task_id,))
            connection.execute(
                "INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,worker_id,state,created_at) VALUES(?,'repo',?,?,?,'abc',?,?,'ACTIVE',?)",
                ("wt-" + task_id, task_id, "att-" + task_id, "b-" + task_id, "/x/wt-" + task_id, "w-" + task_id, started))
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
                "VALUES(?,?,1,?,'abc','/x/r.json','{}','t','t','1','RUNNING',?)", ("att-" + task_id, task_id, "dsp-" + task_id, started))
            connection.execute("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,last_seen,created_at) VALUES(?,'example-adapter','example-model','{}','RUNNING',?,?)",
                               ("w-" + task_id, started, started))
            connection.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES(?,?,?,?,?,?,?,?,?)",
                               ("l-" + task_id, "w-" + task_id, task_id, "att-" + task_id, "wt-" + task_id, started, ago(-3600), ago(quiet_seconds), lease_state))
            connection.commit()

    def row(self, reading: visibility.Reading | None) -> dict:
        summary = QueryService(self.path).project("health-summary", reading=reading)["data"]
        return next(row for row in summary["rows"] if row["area"] == "worker_activity")


class WorkerActivityRowTests(WorkerWorld):
    def test_a_reader_who_may_see_a_quiet_worker_gets_the_row_with_a_count_of_one(self) -> None:
        self.run_worker("T-seen", quiet_seconds=1800)
        row = self.row(ONLY_T_SEEN)
        self.assertEqual(("Worker activity", "DEGRADED", "amber"), (row["label"], row["state"], row["level"]))
        self.assertEqual(1, row["facts"]["stuck_count"])
        self.assertEqual("1 running worker may be stuck: no activity for more than 10 minutes.", row["sentence"])
        self.assertIn("Workers", row["action"])

    def test_a_reader_who_may_not_see_the_quiet_worker_gets_no_count_and_no_hint_of_it(self) -> None:
        self.run_worker("T-hidden", quiet_seconds=1800)
        row = self.row(ONLY_T_SEEN)
        self.assertEqual(("HEALTHY", 0), (row["state"], row["facts"]["stuck_count"]))
        self.assertNotIn("stuck", row["sentence"])
        self.assertNotIn("T-hidden", json.dumps(row))
        self.assertEqual("HEALTHY", self.row(NOBODY_READ)["state"])
        self.assertEqual(1, self.row(None)["facts"]["stuck_count"], "the workstation's own reading sees every worker")

    def test_a_suspended_quiet_worker_is_not_counted(self) -> None:
        self.run_worker("T-seen", quiet_seconds=1800, lease_state="SUSPENDED")
        self.assertEqual(("HEALTHY", 0), (self.row(None)["state"], self.row(None)["facts"]["stuck_count"]))

    def test_a_worker_that_checked_in_lately_is_not_counted_and_two_quiet_ones_are_both_counted(self) -> None:
        self.run_worker("T-seen", quiet_seconds=30)
        self.run_worker("T-other", quiet_seconds=1200)
        self.run_worker("T-third", quiet_seconds=900)
        row = self.row(None)
        self.assertEqual(2, row["facts"]["stuck_count"])
        self.assertEqual("2 running workers may be stuck: no activity for more than 10 minutes.", row["sentence"])

    def test_the_headline_names_the_area_when_a_visible_worker_is_quiet(self) -> None:
        def flagged() -> list[str]:
            rows = QueryService(self.path).project("health-summary", reading=ONLY_T_SEEN)["data"]["rows"]
            return [row["area"] for row in rows if row["level"] != "ok"]
        before = flagged()
        self.assertNotIn("worker_activity", before)
        self.run_worker("T-seen", quiet_seconds=1800)
        self.assertEqual([*before, "worker_activity"], sorted(flagged(), key=lambda area: area == "worker_activity"))      # one more area needs attention, and the headline counts it


class TopBarAndWorkersCardAgreeTests(WorkerWorld):
    """The top bar reads the summary; the Workers card reads the capacity view.  For the same reader they give the same count."""

    PAGE = r"""
const CAP=%s;const SUMMARY=%s;
(async()=>{
  const out={};
  const win=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':{schema_version:'1.0',data:SUMMARY,meta:{}},'/api/v1/capacity':{data:CAP,meta:{}},
    '/api/v1/timeline':url=>response(200,TIMELINE()),'/api/v1/fleet':FLEET,'/api/v1/dashboard':{data:{work_counts:{},active_tasks:[],local_integration:[],publications:[]},meta:{collected_at:'t',audit_high_watermark:3}}});
  await sleep(120);
  out.bar=ids['bar-health']?ids['bar-health'].textContent:'';out.rows=ids['health-rows'].textContent;out.card=ids['hc-workers-pill'].textContent+' '+ids['hc-workers-text'].textContent;out.running=ids.running.textContent;
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

    def test_with_one_visible_quiet_worker_the_top_bar_and_the_workers_card_both_say_one(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        self.run_worker("T-seen", quiet_seconds=1800)
        self.run_worker("T-hidden", quiet_seconds=1800)
        service = QueryService(self.path)
        summary = service.project("health-summary", reading=ONLY_T_SEEN)["data"]
        capacity = visibility.anonymise("capacity", service.project("capacity", reading=ONLY_T_SEEN)["data"], ONLY_T_SEEN)
        scenario = STATUS_SCENARIO.split("(async()=>{")[0] + self.PAGE % (json.dumps(capacity), json.dumps(summary))
        body = scenario.replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js"))).replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace(
            "'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js")))
        done = subprocess.run([node, "-e", body], capture_output=True, text=True, timeout=60, env=dict(os.environ, TZ="UTC"))
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        seen = compact(json.loads(done.stdout.strip().splitlines()[-1]))
        self.assertEqual(1, self.row(ONLY_T_SEEN)["facts"]["stuck_count"])
        self.assertIn("1 running worker may be stuck", seen["rows"])        # the summary row the top bar's headline comes from
        self.assertIn(summary["headline"], seen["bar"])                     # the top bar line itself
        self.assertIn("1 may be stuck", seen["card"])                   # the Workers card line, for the same reader
        self.assertEqual(1, seen["running"].count("it may be stuck"))      # one quiet row listed; the other worker is not shown


if __name__ == "__main__":
    unittest.main()
