"""R18-ACP-APPROVAL-MATCH: every terminal command the agent program runs reaches the one-time approval gate first.

A newer agent program honours a per-run ``bash`` pattern whose approval is ``allow`` *before* it asks the client for permission: a
command matching it goes straight to ``terminal/create`` with no ``session/request_permission``.  The generated agent configuration
used to carry exactly such a rule for each required check, so the runner refused the check ("no exact pending allow-once approval")
and every worker case stalled.  For release 18.11.0 or newer (or a version that cannot be read) the configuration now carries no
pre-allowed command: the agent program asks, the gate answers once for exactly that command, and the callback is matched against
it.  Older agent program releases keep their previous settings.  A callback with no approval, or one that differs from its
approval, is still refused, and the refusal carries bounded, content-free evidence of what was compared.
"""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand.database import Database
from forgecommand.runtime.acp import (
    ACPCallbackDispatcher,
    ACPCallbackRefused,
    ACPProtocolError,
    ACPSessionMediator,
    RuntimeRunStore,
    write_omp_acp_configuration,
)
from forgecommand.runtime.workspace_view import WorkspaceView

CHECK = "python3 -m unittest discover -s tests -q"
OTHER_CHECK = "python3 -m unittest discover -s tests"


class RecordingExecutor:
    def __init__(self) -> None:
        self.started: list[str] = []

    def start(self, *, terminal_id, command, timeout_seconds, output_limit):  # noqa: ARG002 - the dispatcher's executor seam
        self.started.append(terminal_id)


class FakeAgentProgram:
    """The callback order the newer agent program sends for its ``bash`` tool (observed on the real program).

    A command matching a configured ``bash`` pattern whose approval is ``allow`` skips the permission request; any other command is
    first sent as ``session/request_permission`` (kind ``execute``, ``rawInput`` = the command text), and only an ``allow_once``
    outcome is followed by ``terminal/create`` with the command wrapped as ``/usr/bin/bash -l -c <command>``."""

    def __init__(self, dispatcher: ACPCallbackDispatcher, base_config: str) -> None:
        self.dispatcher, self.base_config, self.next_id, self.permissions = dispatcher, base_config, 0, 0

    def _send(self, method: str, params: dict) -> dict:
        self.next_id += 1
        return self.dispatcher.dispatch({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})

    def _pre_allowed(self, command: str) -> bool:
        return f"- match: {json.dumps(command)}\n      approval: allow" in self.base_config

    def bash(self, command: str, tool_call_id: str) -> dict:
        if not self._pre_allowed(command):
            self.permissions += 1
            answer = self._send("session/request_permission", {
                "sessionId": "session",
                "toolCall": {"toolCallId": tool_call_id, "title": command, "kind": "execute", "status": "pending", "rawInput": {"command": command}},
                "options": [{"optionId": "allow_once", "kind": "allow_once"}, {"optionId": "allow_always", "kind": "allow_always"},
                            {"optionId": "reject_once", "kind": "reject_once"}, {"optionId": "reject_always", "kind": "reject_always"}],
            })
            if answer.get("outcome", {}).get("optionId") != "allow_once":
                return {"refused": True}
        return self.create(["-l", "-c", command])

    def create(self, args: list[str]) -> dict:
        return self._send("terminal/create", {
            "sessionId": "session", "command": "/usr/bin/bash", "args": args, "cwd": "/workspace", "outputByteLimit": 51200,
            "env": [{"name": "PI_SESSION_ID", "value": "session"}, {"name": "PI_TOOL_CALL_ID", "value": "call"}],
        })


class ApprovalMatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.worktree = self.root / "worktree"
        (self.worktree / "tests").mkdir(parents=True)
        (self.worktree / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        self.database = Database(self.root / "state.sqlite3")
        self.database.migrate()
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                   local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                   publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"),
            )
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("task", "repo", "RUNNING", "x", "LOW", "none", '["calc.py", "tests/**"]', json.dumps([CHECK, OTHER_CHECK]), "now", "now"),
            )
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("attempt", "task", 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1.0", "RUNNING"),
            )
        self.store = RuntimeRunStore(self.database)
        self.store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(self.store.transition("runner", "PREPARED", "STARTING"))
        self.assertTrue(self.store.transition("runner", "STARTING", "READY", session_id="session"))
        packet = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "allowed_write_scope": ["calc.py", "tests/**"], "read_scope": ["calc.py", "tests/**"], "required_checks": [CHECK, OTHER_CHECK],
            "result_path": str(self.root / "result.json"), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
        }
        view = WorkspaceView.create(self.root / "views" / "view", worktree=self.worktree, read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"])
        self.mediator = ACPSessionMediator(database=self.database, task_packet=packet, worktree=self.worktree, runner_id="runner", session_id="session",
                                           worker_identity="worker", model_identity="model", workspace_view=view.root)
        self.executor = RecordingExecutor()
        self.dispatcher = ACPCallbackDispatcher(mediator=self.mediator, executor=self.executor, runner_id="runner")
        config = write_omp_acp_configuration(
            root=self.root / "config", model_identity="example-provider/example-model", inference_url="http://127.0.0.1:9/v1",
            supports_developer_role=False, supports_multiple_system_messages=False, context_capacity=32768, max_output_tokens=4096,
            required_checks=(CHECK, OTHER_CHECK),
        )
        self.base_config = (config / "base.yml").read_text(encoding="utf-8")
        self.agent = FakeAgentProgram(self.dispatcher, self.base_config)

    def approve(self, tool_call_id: str, command: str = CHECK) -> None:
        decision = self.mediator.request_permission({
            "sessionId": "session", "toolCall": {"toolCallId": tool_call_id, "kind": "execute", "rawInput": {"command": command}},
            "options": [{"optionId": "allow_once", "kind": "allow_once"}],
        })
        self.assertEqual("ALLOW_ONCE", decision.decision)

    def test_the_configuration_pre_allows_no_terminal_command(self) -> None:
        self.assertIn("    bash: prompt", self.base_config)
        self.assertIn("  approvalMode: always-ask", self.base_config)
        self.assertNotIn("approval: allow", self.base_config)
        self.assertNotIn("patterns:", self.base_config)

    def test_the_required_check_is_asked_for_then_runs_once(self) -> None:
        result = self.agent.bash(CHECK, "call_1")
        self.assertEqual(1, self.agent.permissions)
        self.assertTrue(result["terminalId"].startswith("terminal-"))
        self.assertEqual([result["terminalId"]], self.executor.started)
        rows = self.database.query("SELECT tool_call_id,approval_id,state FROM terminal_operations")
        self.assertEqual(["call_1"], [row["tool_call_id"] for row in rows])
        self.assertTrue(rows[0]["approval_id"])
        # the same command again needs its own permission: the first approval was used up
        second = self.agent.bash(CHECK, "call_2")
        self.assertEqual(2, self.agent.permissions)
        self.assertEqual(2, len(self.executor.started))
        self.assertNotEqual(result["terminalId"], second["terminalId"])

    def test_a_terminal_callback_with_no_approval_is_refused_with_evidence(self) -> None:
        with self.assertRaisesRegex(ACPCallbackRefused, "no exact pending allow-once approval") as caught:
            self.agent.create(["-l", "-c", CHECK])
        evidence = caught.exception.evidence
        self.assertEqual("terminal/create", evidence["method"])
        self.assertEqual(0, evidence["pending_same_kind"])
        self.assertEqual(0, evidence["permission_requests"])
        self.assertEqual(["executable", "arguments", "cwd"], evidence["compared"])
        self.assertIn("no permission request", evidence["differs"])
        self.assertEqual("/usr/bin/python3", evidence["callback"]["executable"])
        self.assertIn("no permission request", str(caught.exception))
        self.assertEqual([], self.executor.started)
        self.assertIsInstance(caught.exception, ACPProtocolError)

    def test_a_terminal_callback_that_differs_from_its_approval_is_refused_and_names_the_field(self) -> None:
        self.approve("call_1")
        with self.assertRaisesRegex(ACPCallbackRefused, "differs from the pending approval in: arguments") as caught:
            self.agent.create(["-l", "-c", OTHER_CHECK])     # a listed check, but not the one approved
        evidence = caught.exception.evidence
        self.assertEqual(["arguments"], evidence["differs"])
        self.assertEqual(1, evidence["pending_same_kind"])
        self.assertEqual(1, evidence["permission_requests"])
        self.assertNotIn("discover", json.dumps(evidence))     # argument text is compared by digest, never recorded
        self.assertNotIn("discover", str(caught.exception))
        self.assertEqual(5, evidence["callback"]["argument_count"])
        self.assertEqual(6, evidence["nearest_pending"]["argument_count"])
        self.assertEqual([], self.executor.started)
        # the approved command itself still runs, exactly once
        self.assertTrue(self.agent.create(["-l", "-c", CHECK])["terminalId"].startswith("terminal-"))
        with self.assertRaises(ACPCallbackRefused):
            self.agent.create(["-l", "-c", CHECK])
        self.assertEqual(1, len(self.executor.started))


OLD_RULE = f'bash:\n  patterns:\n    - match: "{CHECK}"\n      approval: allow'


class AgentVersionPatternTests(unittest.TestCase):
    """The pre-allowed check pattern is written only for an agent program release proven older than 18.11.0.

    Older releases cancel a check in their own approval layer unless the pattern is there; 18.11.0 and newer skip the client's
    permission request when it is there.  A missing or unreadable version never gets the pattern."""

    def base(self, agent_version: object) -> str:
        with tempfile.TemporaryDirectory() as temp:
            config = write_omp_acp_configuration(
                root=Path(temp) / "config", model_identity="example-provider/example-model", inference_url="http://127.0.0.1:8001/v1",
                supports_developer_role=True, supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384,
                required_checks=(CHECK,), agent_version=agent_version,
            )
            return (config / "base.yml").read_text(encoding="utf-8")

    def test_an_older_release_keeps_the_exact_check_pattern(self) -> None:
        for version in ("omp/18.0.6", "omp/17.0.0", "omp/18.10.99", "omp/9.0.0", "18.0.6"):
            with self.subTest(version=version):
                self.assertIn(OLD_RULE, self.base(version))

    def test_a_newer_missing_or_unreadable_version_gets_no_pattern(self) -> None:
        for version in ("omp/18.11.0", "omp/19.4.0", "omp/100.0.0", None, "", "unknown", "omp/18.0", "omp/18.0.6-beta", "omp/v18.0.6",
                        " omp/18.0.6", "omp/18.0.6\n", "omp/018.0.6", "omp/18.0.6 extra", "omp/18.0.6\nomp/17.0.0", "other/18.0.6", 18):
            with self.subTest(version=version):
                base = self.base(version)
                self.assertNotIn("approval: allow\n", base.replace("    edit: allow\n", "").replace("    write: allow\n", ""))
                self.assertNotIn("match:", base)


class CallerVersionTests(unittest.TestCase):
    def test_the_worker_passes_the_version_of_the_program_it_launches(self) -> None:
        from unittest.mock import MagicMock, patch

        from forgecommand.worker import executor

        class Written(Exception):
            pass

        seen: dict[str, object] = {}

        def written(**kwargs):
            seen.update(kwargs)
            raise Written

        with tempfile.TemporaryDirectory() as temp:
            job = executor.JobExecution.__new__(executor.JobExecution)
            job.packet = {"task_id": "t", "attempt_id": "a", "dispatch_id": "d", "runtime_limit": 60, "read_scope": [], "allowed_write_scope": [],
                          "required_checks": [CHECK]}
            job.config = SimpleNamespace(root=Path(temp), policy=lambda: None)
            job.runner_id, job.runner, job.ledger = "runner", SimpleNamespace(), None
            job.workcopy = SimpleNamespace(work=Path(temp) / "work")
            tool = SimpleNamespace(program=Path(temp) / "agent", version="omp/18.0.6", sha256="0" * 64)
            with patch.object(job, "_refuse_shared_directories", create=True), \
                    patch.object(job, "_qualified_agent_tool", return_value=tool, create=True), \
                    patch.object(job, "_record_launched_tool", create=True), \
                    patch.object(executor, "runner_directory", return_value=Path(temp) / "runner"), \
                    patch.object(executor, "OmpNativesCache", MagicMock()), \
                    patch.object(executor, "OMPACPLaunch", MagicMock(build=MagicMock(return_value=SimpleNamespace(arguments=())))), \
                    patch.object(executor, "record_prepared_run"), \
                    patch.object(executor, "write_omp_acp_configuration", written), \
                    self.assertRaises(Written):
                job._start_agent(SimpleNamespace(model_identity="example/model", url="http://127.0.0.1:8001/v1", supports_developer_role=True,  # noqa: SLF001 - the worker's launch step, as the FC-48d1a worker tests call it
                                                 supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384))
        self.assertEqual("omp/18.0.6", seen.get("agent_version"))
        self.assertEqual([CHECK], seen["required_checks"])


class RefusalRecordTests(unittest.TestCase):
    def test_the_supervisor_keeps_the_refusal_evidence_on_the_failed_run(self) -> None:
        from forgecommand.runtime import acp_supervisor
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "state.sqlite3")
            database.migrate()
            store = RuntimeRunStore(database)
            with database.transaction() as connection:
                connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
                connection.execute(
                    """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                       local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                       publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    ("repo", "1", "github", "o", "none", "none", temp, "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
                connection.execute(
                    "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    ("task", "repo", "RUNNING", "x", "LOW", "none", "[]", "[]", "now", "now"))
                connection.execute(
                    """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    ("attempt", "task", 1, "dispatch", "a" * 40, str(Path(temp) / "result.json"), "{}", "v", "p1", "1.0", "RUNNING"))
            store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
            refusal = ACPCallbackRefused("ACP callback has no exact pending allow-once approval", {"method": "terminal/create", "differs": ["cwd"]})
            acp_supervisor._record_failure(store, "runner", str(refusal), runner_shutdown_proven=True, refusal=refusal.evidence)  # noqa: SLF001 - the supervisor's one failure writer, which has no public entry short of a full run
            evidence = json.loads(database.query("SELECT evidence_json FROM runtime_runs WHERE runner_id='runner'")[0]["evidence_json"])
            self.assertEqual({"method": "terminal/create", "differs": ["cwd"]}, evidence["refusal"])
            from forgecommand import qualification_run
            controller = SimpleNamespace(db=database)
            self.assertEqual({"method": "terminal/create", "differs": ["cwd"]}, qualification_run.runner_refusal(controller, "task"))


if __name__ == "__main__":
    unittest.main()
