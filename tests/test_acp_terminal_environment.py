"""R17-ACP-TERMINAL-ENV: an agent program's terminal request may carry environment variables.

The agent program sends ``env`` (a list of name and value pairs) on ``terminal/create``.  Only a short list of harmless names reaches the
sandboxed command; every other name is dropped (the command keeps the controller's own value) and recorded, by name only, on the
terminal's audit row.  A malformed ``env`` is still a protocol error, so the run stops before anything is approved or started.
"""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgecommand.database import Database
from forgecommand.runtime.acp import (
    ACPCallbackDispatcher,
    ACPProtocolError,
    ACPSessionMediator,
    BubblewrapTerminalExecutor,
    RuntimeRunStore,
)
from forgecommand.runtime import acp
from forgecommand.runtime.workspace_view import WorkspaceView

CHECK = "python3 -m unittest tests/test_envprobe.py"
PROBE = (
    "import os\nimport sys\nimport unittest\n\n\nclass Probe(unittest.TestCase):\n    def test_print(self):\n"
    "        for name in ('TERM', 'PATH', 'NO_COLOR'):\n            sys.stderr.write(f'{name}={os.environ.get(name, \"<unset>\")}\\n')\n"
)


def _sandbox_problem() -> str | None:
    try:
        completed = subprocess.run(["/usr/bin/bwrap", "--unshare-user", "--unshare-net", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
                                    "--symlink", "usr/lib64", "/lib64", "--", "/usr/bin/true"], capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)
    return None if completed.returncode == 0 else completed.stderr.decode(errors="replace")[:200]


SANDBOX_PROBLEM = _sandbox_problem()


class EnvironmentRuleTests(unittest.TestCase):
    def test_allowed_names_pass_and_every_other_name_is_dropped_by_name(self) -> None:
        applied, dropped = acp.normalize_acp_terminal_environment([
            {"name": "TERM", "value": "xterm-256color"}, {"name": "PATH", "value": "/elsewhere"}, {"name": "NO_COLOR", "value": "1"},
            {"name": "LC_MESSAGES", "value": "C"}, {"name": "LANG", "value": "C"}, {"name": "AGENT_SESSION_ID", "value": "abc"},
            {"name": "PAGER", "value": "cat"}, {"name": "GIT_PAGER", "value": "some-program"},
        ])
        self.assertEqual((("TERM", "xterm-256color"), ("NO_COLOR", "1"), ("LC_MESSAGES", "C"), ("PAGER", "cat")), applied)
        self.assertEqual(("PATH", "LANG", "AGENT_SESSION_ID", "GIT_PAGER"), dropped)

    def test_an_empty_or_absent_environment_changes_nothing(self) -> None:
        self.assertEqual(((), ()), acp.normalize_acp_terminal_environment(None))
        self.assertEqual(((), ()), acp.normalize_acp_terminal_environment([]))

    def test_a_value_that_is_too_long_or_has_control_characters_is_dropped_never_applied(self) -> None:
        applied, dropped = acp.normalize_acp_terminal_environment([{"name": "TERM", "value": "x" * 5000}, {"name": "CI", "value": "a\nb"}])
        self.assertEqual((), applied)
        self.assertEqual(("TERM", "CI"), dropped)

    def test_a_malformed_environment_is_a_protocol_error(self) -> None:
        for malformed in ({"TERM": "x"}, "TERM=x", [["TERM", "x"]], [{"name": "TERM"}], [{"name": "TERM", "value": 1}], [{"name": "TERM", "value": "x", "extra": "y"}],
                          [{"name": "term", "value": "x"}], [{"name": "A-B", "value": "x"}], [{"name": "N" * 65, "value": "x"}],
                          [{"name": "TERM", "value": "x"}, {"name": "TERM", "value": "y"}], [{"name": f"V{number}", "value": "x"} for number in range(65)]):
            with self.subTest(malformed=malformed), self.assertRaises(ACPProtocolError):
                acp.normalize_acp_terminal_environment(malformed)


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real sandbox is not usable here: {SANDBOX_PROBLEM}")
class TerminalEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.worktree = self.root / "worktree"
        (self.worktree / "tests").mkdir(parents=True)
        (self.worktree / "src").mkdir()
        (self.worktree / "tests" / "test_envprobe.py").write_text(PROBE, encoding="utf-8")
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
                ("task", "repo", "RUNNING", "x", "LOW", "none", '["src/**"]', json.dumps([CHECK]), "now", "now"),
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
            "allowed_write_scope": ["src/**"], "read_scope": ["src/**", "tests/**"], "required_checks": [CHECK],
            "result_path": str(self.root / "result.json"), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
        }
        view = WorkspaceView.create(self.root / "views" / "view-env", worktree=self.worktree, read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"])
        self.mediator = ACPSessionMediator(database=self.database, task_packet=packet, worktree=self.worktree, runner_id="runner", session_id="session",
                                           worker_identity="worker", model_identity="model", workspace_view=view.root)
        self.dispatcher = ACPCallbackDispatcher(mediator=self.mediator, executor=BubblewrapTerminalExecutor(store=self.store, artifact_dir=self.root / "artifacts"),
                                                runner_id="runner")

    def approve(self, tool_call_id: str) -> None:
        decision = self.mediator.request_permission({
            "sessionId": "session", "toolCall": {"toolCallId": tool_call_id, "kind": "execute", "rawInput": {"command": CHECK}},
            "options": [{"optionId": "allow_once", "kind": "allow_once"}],
        })
        self.assertEqual("ALLOW_ONCE", decision.decision)

    def create(self, environment) -> dict:
        return self.dispatcher.dispatch({"method": "terminal/create", "params": {
            "sessionId": "session", "command": "/usr/bin/bash", "args": ["-l", "-c", CHECK], "env": environment, "outputByteLimit": 51200,
        }})

    def test_the_command_runs_with_the_allowed_name_and_the_dropped_name_is_recorded(self) -> None:
        self.approve("call-1")
        created = self.create([{"name": "TERM", "value": "xterm-256color"}, {"name": "PATH", "value": "/elsewhere"}])
        terminal = created["terminalId"]
        waited = self.dispatcher.dispatch({"method": "terminal/wait_for_exit", "params": {"sessionId": "session", "terminalId": terminal}})
        output = self.dispatcher.dispatch({"method": "terminal/output", "params": {"sessionId": "session", "terminalId": terminal}})["output"]
        self.assertEqual(0, waited["exitCode"], output)
        self.assertIn("TERM=xterm-256color", output)
        self.assertIn("PATH=/usr/bin:/bin", output)
        self.assertNotIn("/elsewhere", output)
        self.assertIn("NO_COLOR=<unset>", output)
        row = self.database.query("SELECT environment_names_json FROM terminal_operations WHERE terminal_operation_id=?", (terminal,))[0]
        self.assertEqual({"applied": ["TERM"], "dropped": ["PATH"]}, json.loads(row["environment_names_json"]))
        self.assertNotIn("/elsewhere", row["environment_names_json"])

    def test_a_malformed_environment_stops_before_the_approval_is_used(self) -> None:
        self.approve("call-2")
        with self.assertRaises(ACPProtocolError):
            self.create({"TERM": "xterm"})
        state = self.database.query("SELECT state,environment_names_json FROM terminal_operations")[0]
        self.assertEqual(("PREPARED", "[]"), (state["state"], state["environment_names_json"]))

    def test_a_request_without_an_environment_records_nothing_new(self) -> None:
        self.approve("call-3")
        terminal = self.create([])["terminalId"]
        self.dispatcher.dispatch({"method": "terminal/wait_for_exit", "params": {"sessionId": "session", "terminalId": terminal}})
        row = self.database.query("SELECT environment_names_json FROM terminal_operations WHERE terminal_operation_id=?", (terminal,))[0]
        self.assertEqual("[]", row["environment_names_json"])


if __name__ == "__main__":
    unittest.main()
