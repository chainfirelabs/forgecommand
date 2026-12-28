"""ECO-D-292 (alternative): an environment whose parts are all over, with at least one canceled and at least one accepted, reads
FINISHED_SOME_CANCELED ("Finished, some canceled").

The state is derived when the ledger is read, from the part states; nothing new is stored, so a record written before the change
reads the same way with no migration.  Every part canceled still reads CANCELED, and an environment with no canceled part is unchanged.
"""
from __future__ import annotations

import contextlib
import io
import json
import unittest

from forgecommand import cli
from forgecommand.environment_requests import execution_finished
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests.modal_world import run_scenario
from tests.test_environment_part_cancel import _derive, _event

FINISHED = "FINISHED_SOME_CANCELED"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _cancel(number: int, part: str) -> dict:
    return _event(number, "CANCELED", part, cancel_scope="PART")


class ClosingStateReducerTests(unittest.TestCase):
    def test_canceled_and_accepted_parts_close_the_environment(self) -> None:
        status = _derive([_cancel(1, "part-a"), _event(2, "REVIEW_PASSED", "part-b"), _event(3, "NODE_VERIFIED_NO_CHANGE", "part-c")])
        self.assertEqual(FINISHED, status["state"])
        self.assertTrue(execution_finished(status))

    def test_a_part_that_ran_out_of_repairs_is_over_too(self) -> None:
        status = _derive([_cancel(1, "part-a"), _event(2, "REVIEW_PASSED", "part-b"), _event(3, "REPAIR_EXHAUSTED", "part-c")])
        self.assertEqual(FINISHED, status["state"])

    def test_every_part_canceled_still_reads_canceled(self) -> None:
        status = _derive([_cancel(number, part) for number, part in enumerate(("part-a", "part-b", "part-c"), start=1)])
        self.assertEqual("CANCELED", status["state"])

    def test_no_canceled_part_leaves_the_state_unchanged(self) -> None:
        status = _derive([_event(1, "REVIEW_PASSED", "part-a"), _event(2, "REVIEW_PASSED", "part-b"), _event(3, "REVIEW_PASSED", "part-c")])
        self.assertEqual("STARTED", status["state"])

    def test_a_part_still_queued_or_waiting_for_approval_keeps_it_started(self) -> None:
        self.assertEqual("STARTED", _derive([_cancel(1, "part-a"), _event(2, "REVIEW_PASSED", "part-b")])["state"])
        self.assertEqual("STARTED", _derive([_cancel(1, "part-a"), _event(2, "REVIEW_PASSED", "part-b"), _event(3, "HUMAN_APPROVAL_REQUIRED", "part-c")])["state"])

    def test_canceled_parts_with_no_accepted_part_keep_it_started(self) -> None:
        status = _derive([_cancel(1, "part-a"), _cancel(2, "part-b"), _event(3, "REPAIR_EXHAUSTED", "part-c")])
        self.assertEqual("STARTED", status["state"])

    def test_an_old_whole_environment_cancel_still_reads_canceled(self) -> None:
        status = _derive([_event(1, "REVIEW_PASSED", "part-b"), _event(2, "REVIEW_PASSED", "part-c"), _event(3, "CANCELED", "part-a")])
        self.assertEqual("CANCELED", status["state"])


class ClosingStateReadTests(EnvironmentAdvanceFixture):
    """A stored environment (written the way the controller writes it, with no new record) reads the closing state everywhere."""

    def _closed(self) -> str:
        execution_id, _successor_repo, root, successor, _successor_id = self._queued_two_repository_execution()
        tasks = {row["node_id"]: row["task_id"] for row in self.controller.db.query(
            "SELECT node_id,task_id FROM environment_execution_nodes WHERE execution_id=?", (execution_id,))}
        self.controller.cancel_task(tasks[successor])
        with self.controller.db.transaction() as connection:      # (the part's accepted event only: the read derives the state from events, and a task state change would need a whole attempt)
            self.controller._append_environment_event(connection, execution_id=execution_id, event_type="REVIEW_PASSED",  # noqa: SLF001 - the one event writer
                                                      node_id=root, task_id=tasks[root], attempt_id=None, actor="operator", reason="accepted")
        return execution_id

    def test_the_ledger_read_and_the_status_read_show_it(self) -> None:
        execution_id = self._closed()
        self.assertEqual(FINISHED, self.controller.contract_ledger.environment_execution_status(execution_id)["state"])
        self.assertEqual(FINISHED, self.controller.environment_execution_status(execution_id)["state"])

    def test_the_list_and_detail_reads_show_it(self) -> None:
        execution_id = self._closed()
        reads = QueryService(self.controller.db.path)
        listed = [row for row in reads.project("environments", limit=50)["data"] if row["execution_id"] == execution_id]
        self.assertEqual([FINISHED], [row["state"] for row in listed])
        self.assertEqual(FINISHED, reads.project("environment", identifier=execution_id, limit=50)["data"]["execution"]["state"])

    def test_the_cli_status_shows_it(self) -> None:
        execution_id = self._closed()
        for flags in (["--json"], []):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(["--root", str(self.controller_root), *flags, "environment", "execution-status", execution_id])
            self.assertEqual(0, code)
            self.assertIn(FINISHED, out.getvalue())
            if flags:
                self.assertEqual(FINISHED, json.loads(out.getvalue())["state"])


class ClosingStatePageTests(unittest.TestCase):
    SCENARIO = r"""
const EXECUTION={execution_id:'execution-0123456789abcdef',state:'FINISHED_SOME_CANCELED',recorded_at:'2026-01-01T00:00:00Z'};
const part=(node_id,extra)=>Object.assign({node_id:node_id,state:'QUEUED',depends_on:[]},extra);
const NODES=[part('a-api',{state:'CANCELED',task_id:'task-a'}),part('b-web',{state:'ACCEPTED',task_id:'task-b'})];
const LIST=[{execution_id:EXECUTION.execution_id,saga_id:'saga-1',recorded_at:'2026-01-01T00:00:00Z',state:'FINISHED_SOME_CANCELED'}];
for(let n=0;n<13;n++)LIST.push({execution_id:'execution-1'+String(n).padStart(23,'0'),saga_id:'saga-x'+n,recorded_at:'2026-01-01T00:00:00Z',state:'FINISHED_SOME_CANCELED'});
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[],note:''}];
  if(url.startsWith('/api/v1/environments/execution-0'))return [200,{data:{execution:EXECUTION,nodes:NODES}}];
  if(url.startsWith('/api/v1/environments/execution-1'))return [500,{}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:LIST}];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION([])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
out.listPills=$('env-list').querySelectorAll('.pill').map(n=>n.textContent);
$('env-list').querySelectorAll('button')[0].click();await sleep(300);
out.detail=$('detail-body').textContent;
out.pills=$('detail-body').querySelectorAll('.pill').map(n=>n.textContent);
out.start=$('detail-body').querySelectorAll('button').filter(b=>b.textContent==='Start ready parts').length;
"""

    def test_the_badge_reads_finished_some_canceled_and_nothing_is_offered_to_start(self) -> None:
        seen = run_scenario(self, "environments.html", "/environments", self.SCENARIO)
        self.assertEqual(["✓Finished, some canceled"] * 14, seen["listPills"])      # a row the page did not read in detail takes the list read's state (an ok pill carries its sign)
        self.assertEqual(["✓Finished, some canceled", "⚠Canceled", "✓Accepted"], seen["pills"])
        self.assertIn("One part was canceled. The other parts have finished, so nothing more will start.", seen["detail"])
        self.assertNotIn("keeps running", seen["detail"])
        self.assertEqual(0, seen["start"])


if __name__ == "__main__":
    unittest.main()
