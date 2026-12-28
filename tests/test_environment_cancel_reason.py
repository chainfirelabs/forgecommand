"""ECO-D-294 (b): the environment status read says why each part was canceled.

A part cancel event carries ``"cancel_scope": "PART"`` and, for a part canceled because a part it waited on was canceled,
``"canceled_because_of"``.  The status read turns that into a ``cancel`` entry on the part: its code, the part it waited on, and
the recorded reason (bounded and redacted).  A cancel written before the marker existed has no entry and reads as before.
"""
from __future__ import annotations

import contextlib
import io
import json
import unittest

from forgecommand import cli, environment_saga
from forgecommand.queries import QueryService
from tests import fast_fixtures
from tests.environment_advance_fixture import EnvironmentAdvanceFixture
from tests.modal_world import run_scenario
from tests.test_environment_part_cancel import _derive, _event

SECRET = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _with_reason(event: dict, reason: str) -> dict:
    return {**event, "reason": reason}


def _part(status: dict, node_id: str) -> dict:
    return next(node for node in status["nodes"] if node["node_id"] == node_id)


class CancelReasonReducerTests(unittest.TestCase):
    def test_a_dependency_cancel_names_the_part_it_waited_on(self) -> None:
        status = _derive([_with_reason(_event(1, "CANCELED", "part-a", cancel_scope="PART"), "queued environment task canceled before dispatch"),
                          _with_reason(_event(2, "CANCELED", "part-b", cancel_scope="PART", canceled_because_of="part-a"), environment_saga.DEPENDENCY_CANCELED_WORDS)])
        self.assertEqual({"code": "DEPENDENCY_CANCELED", "canceled_because_of": "part-a", "reason": environment_saga.DEPENDENCY_CANCELED_WORDS},
                         _part(status, "part-b")["cancel"])

    def test_a_person_cancel_reads_as_a_part_cancel(self) -> None:
        status = _derive([_with_reason(_event(1, "CANCELED", "part-a", cancel_scope="PART"), "queued environment task canceled before dispatch")])
        self.assertEqual({"code": "PART_CANCELED", "canceled_because_of": None, "reason": "queued environment task canceled before dispatch"},
                         _part(status, "part-a")["cancel"])

    def test_an_old_record_without_the_marker_reads_as_before(self) -> None:
        status = _derive([_with_reason(_event(1, "CANCELED", "part-a"), "an older cancel")])
        self.assertNotIn("cancel", _part(status, "part-a"))
        self.assertEqual({"node_id", "member_id", "task_id", "state", "blocker"}, set(_part(status, "part-a")))
        self.assertNotIn("cancel", _part(status, "part-b"))

    def test_a_record_with_no_reason_column_still_reads(self) -> None:
        status = _derive([_event(1, "CANCELED", "part-a", cancel_scope="PART")])
        self.assertEqual({"code": "PART_CANCELED", "canceled_because_of": None, "reason": None}, _part(status, "part-a")["cancel"])

    def test_the_reason_is_bounded_and_redacted(self) -> None:
        status = _derive([_with_reason(_event(1, "CANCELED", "part-a", cancel_scope="PART"), f"token {SECRET} " + "x" * 900)])
        reason = _part(status, "part-a")["cancel"]["reason"]
        self.assertNotIn(SECRET, reason)
        self.assertLessEqual(len(reason), 200)


class CancelReasonReadTests(EnvironmentAdvanceFixture):
    def _dependency_canceled(self) -> tuple[str, str, str]:
        execution_id, _successor_repo, root, successor, _successor_id = self._queued_two_repository_execution()
        task = self.controller.db.query("SELECT task_id FROM environment_execution_nodes WHERE execution_id=? AND node_id=?", (execution_id, root))[0]["task_id"]
        self.controller.cancel_task(task)
        self.controller.environment_advance(execution_id)
        return execution_id, root, successor

    def test_the_status_reads_carry_the_reason_for_both_parts(self) -> None:
        execution_id, root, successor = self._dependency_canceled()
        for status in (self.controller.contract_ledger.environment_execution_status(execution_id), self.controller.environment_execution_status(execution_id)):
            self.assertEqual({"code": "DEPENDENCY_CANCELED", "canceled_because_of": root, "reason": environment_saga.DEPENDENCY_CANCELED_WORDS}, _part(status, successor)["cancel"])
            self.assertEqual("PART_CANCELED", _part(status, root)["cancel"]["code"])
            self.assertIsNone(_part(status, root)["cancel"]["canceled_because_of"])

    def test_the_detail_read_carries_the_reason(self) -> None:
        execution_id, root, successor = self._dependency_canceled()
        nodes = QueryService(self.controller.db.path).project("environment", identifier=execution_id, limit=50)["data"]["nodes"]
        self.assertEqual({"code": "DEPENDENCY_CANCELED", "canceled_because_of": root, "reason": environment_saga.DEPENDENCY_CANCELED_WORDS},
                         next(node for node in nodes if node["node_id"] == successor)["cancel"])

    def test_the_cli_status_shows_the_reason(self) -> None:
        execution_id, root, _successor = self._dependency_canceled()
        for flags in (["--json"], []):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(["--root", str(self.controller_root), *flags, "environment", "execution-status", execution_id])
            self.assertEqual(0, code, out.getvalue())
            self.assertIn("DEPENDENCY_CANCELED", out.getvalue())
            self.assertIn(environment_saga.DEPENDENCY_CANCELED_WORDS, out.getvalue())
            if flags:
                codes = sorted(node["cancel"]["code"] for node in json.loads(out.getvalue())["nodes"])
                self.assertEqual(["DEPENDENCY_CANCELED", "PART_CANCELED"], codes)


class CancelReasonPageTests(unittest.TestCase):
    SCENARIO = r"""
const EXECUTION={execution_id:'execution-0123456789abcdef',state:'STARTED',recorded_at:'2026-01-01T00:00:00Z'};
const part=(node_id,extra)=>Object.assign({node_id:node_id,state:'QUEUED',depends_on:[]},extra);
const NODES=[part('a-api',{state:'CANCELED',task_id:'task-a',cancel:{code:'PART_CANCELED',canceled_because_of:null,reason:'queued environment task canceled before dispatch'}}),
  part('b-web',{state:'CANCELED',task_id:'task-b',depends_on:['a-api'],cancel:{code:'DEPENDENCY_CANCELED',canceled_because_of:'a-api',reason:'x'}}),
  part('c-docs',{state:'CANCELED',task_id:'task-c',depends_on:['b-web'],cancel:{code:'DEPENDENCY_CANCELED',canceled_because_of:null,reason:'x'}}),
  part('d-old',{state:'CANCELED',task_id:'task-d'}),part('e-cli',{state:'QUEUED',task_id:'task-e',why:'Ready to start. Ask the controller to start the ready parts.',waiting:false})];
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[],note:''}];
  if(url.startsWith('/api/v1/environments/execution-0'))return [200,{data:{execution:EXECUTION,nodes:NODES}}];
  if(url.startsWith('/api/v1/environments'))return [200,{data:[{execution_id:EXECUTION.execution_id,saga_id:'saga-1',recorded_at:'2026-01-01T00:00:00Z',state:'STARTED'}]}];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION([])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
$('env-list').querySelectorAll('button')[0].click();await sleep(300);
out.rows=$('detail-body').querySelectorAll('.node-row').map(n=>n.textContent);
"""

    def test_each_canceled_part_says_why(self) -> None:
        rows = run_scenario(self, "environments.html", "/environments", self.SCENARIO)["rows"]
        by_part = {key: next(row for row in rows if row.startswith("⚠Canceled" + key) or ("Canceled" + key) in row) for key in ("a-api", "b-web", "c-docs", "d-old")}
        by_part = {key.split("-")[1]: row for key, row in by_part.items()}
        self.assertIn("The part was canceled.", by_part["api"])
        self.assertIn("Canceled because the part it waited on, a-api, was canceled.", by_part["web"])
        self.assertNotIn("The part was canceled.", by_part["web"])
        self.assertIn("Canceled because a part it waited on was canceled.", by_part["docs"])
        self.assertIn("The part was canceled.", by_part["old"])


if __name__ == "__main__":
    unittest.main()
