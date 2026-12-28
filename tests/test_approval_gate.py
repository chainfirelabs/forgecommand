import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from forgecommand.approval_gate import ApprovalContext, OperationApprovalGate
from forgecommand.database import Database
from forgecommand.runtime.acp import CommandPolicy, RuntimeRunStore
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OperationApprovalGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.worktree = self.root / "worktree"
        self.worktree.mkdir()
        self.database = Database(self.root / "state.sqlite3")
        self.database.migrate()
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute("""INSERT INTO repositories
                (repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                 local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,
                 integration_strategy,publication_targets_json,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
                    "repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private",
                    "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("""INSERT INTO tasks
                (task_id,repository_id,state,objective,risk_class,documentation_policy,
                 allowed_write_scope_json,required_checks_json,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)""", (
                    "task", "repo", "QUEUED", "x", "LOW", "none", '["src/**"]', "[]", "now", "now"))
            connection.execute("""INSERT INTO attempts
                (attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,
                 controller_version,policy_version,task_template_version,status)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)""", ("attempt", "task", 1, "dispatch", "a" * 40,
                    str(self.root / "result.json"), "{}", "v", "p1", "1", "RUNNING"))
            connection.execute("""INSERT INTO worktrees
                (worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,state,created_at)
                VALUES(?,?,?,?,?,?,?,?,?)""", ("wt", "repo", "task", "attempt", "branch", "a" * 40,
                    str(self.worktree), "ACTIVE", "now"))
        self.gate = OperationApprovalGate(self.database, ApprovalContext(
            "task", "attempt", "dispatch", self.worktree, ("src/**",)), policy_version="p1")

    def tearDown(self):
        self.temp.cleanup()

    def request(self, kind, path, *, options=True):
        return {
            "sessionId": "session", "toolCall": {"toolCallId": "call", "kind": kind, "rawInput": {"path": str(path)}},
            "options": [{"optionId": "allow-once", "kind": "allow_once"}] if options else [],
        }

    def test_in_scope_edit_is_persisted_and_idempotent(self):
        request = self.request("edit", self.worktree / "src" / "file.py")
        first = self.gate.decide(request)
        second = self.gate.decide(request)
        self.assertEqual(first.decision, "ALLOW_ONCE")
        self.assertEqual(first.approval_id, second.approval_id)
        self.assertEqual(first.acp_response()["outcome"]["optionId"], "allow-once")
        self.assertEqual(self.database.query("SELECT COUNT(*) count FROM operation_approvals")[0]["count"], 1)

    def test_out_of_scope_dot_git_missing_and_terminal_are_denied(self):
        for request in (
            self.request("edit", self.worktree / "README.md"),
            self.request("edit", self.worktree / ".git" / "config"),
            self.request("execute", self.worktree / "src" / "file.py"),
            self.request("edit", self.worktree / "src" / "file.py", options=False),
        ):
            decision = self.gate.decide(request)
            self.assertEqual(decision.decision, "DENY")
            self.assertEqual(decision.acp_response()["outcome"]["outcome"], "cancelled")

    def refusal_request(self, kind, path):
        request = self.request(kind, path)
        request["options"].append({"optionId": "refuse", "kind": "reject_once"})
        return request

    def test_a_refused_operation_answers_with_the_refusal_choice_so_the_agent_goes_on(self):
        # The task folder's own git metadata stays out of scope for reads and writes; the agent hears one refused call, not a cancelled turn.
        for kind in ("read", "edit"):
            for path in (self.worktree / ".git", self.worktree / ".git" / "config"):
                with self.subTest(kind=kind, path=path.name):
                    request = self.refusal_request(kind, path)
                    request["toolCall"]["toolCallId"] = f"call-{kind}-{path.name}"
                    decision = self.gate.decide(request)
                    self.assertEqual(decision.decision, "DENY")
                    self.assertIsNone(decision.option_id)
                    self.assertEqual(decision.acp_response(), {"outcome": {"outcome": "selected", "optionId": "refuse"}})
                    self.assertEqual(self.gate.decide(request).acp_response(), decision.acp_response())      # (a replay answers the same way)

    def test_a_refusal_without_one_clear_refusal_choice_is_still_cancelled(self):
        for extra in ([], [{"optionId": "a", "kind": "reject_once"}, {"optionId": "b", "kind": "reject_once"}], [{"optionId": "allow-once", "kind": "reject_once"}]):
            with self.subTest(extra=extra):
                request = self.request("read", self.worktree / ".git")
                request["options"] = request["options"] + extra
                request["toolCall"]["toolCallId"] = "call-" + str(len(extra)) + str(extra[:1])
                self.assertEqual(self.gate.decide(request).acp_response(), {"outcome": {"outcome": "cancelled"}})

    def test_an_allowed_operation_still_selects_the_allow_choice(self):
        decision = self.gate.decide(self.refusal_request("edit", self.worktree / "src" / "file.py"))
        self.assertEqual(decision.acp_response(), {"outcome": {"outcome": "selected", "optionId": "allow-once"}})

    def test_one_time_choice_is_selected_from_a_valid_multi_option_request(self):
        request = self.request("edit", self.worktree / "src" / "file.py")
        request["options"].append({"optionId": "always", "kind": "allow_always"})
        request["options"].append({"optionId": "reject", "kind": "reject_once"})
        decision = self.gate.decide(request)
        self.assertEqual(decision.decision, "ALLOW_ONCE")
        self.assertEqual(decision.option_id, "allow-once")

    def test_ambiguous_or_malformed_options_are_denied(self):
        for options in (
            [{"optionId": "once-a", "kind": "allow_once"}, {"optionId": "once-b", "kind": "allow_once"}],
            [{"optionId": "same", "kind": "allow_once"}, {"optionId": "same", "kind": "reject_once"}],
            [{"optionId": "unknown", "kind": "allow_forever"}],
        ):
            with self.subTest(options=options):
                request = self.request("edit", self.worktree / "src" / "file.py")
                request["options"] = options
                self.assertEqual(self.gate.decide(request).decision, "DENY")

    def test_decisions_leave_a_bounded_audit_record(self):
        self.gate.decide(self.request("edit", self.worktree / "src" / "file.py"))
        details = json.loads(self.database.query("SELECT details_json FROM audit_events")[0]["details_json"])
        self.assertEqual(details["terminal_mediated"], False)
        self.assertEqual(details["paths"], [str(self.worktree / "src" / "file.py")])

    def test_terminal_requires_prevalidated_record_and_gate_binding(self):
        store = RuntimeRunStore(self.database)
        store.prepare(
            runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch",
            configuration_digest="c" * 64, token_digest="t" * 64,
        )
        self.assertTrue(store.transition("runner", "PREPARED", "STARTING"))
        self.assertTrue(store.transition("runner", "STARTING", "READY", session_id="session"))
        request = self.request("terminal", self.worktree / "src" / "file.py")
        check = "python3 -m unittest tests/test_tiny.py"
        policy = CommandPolicy(worktree=self.worktree, required_checks=(check,), write_scope=("src/**",))
        spec = policy.validate("/usr/bin/python3", ("-m", "unittest", "tests/test_tiny.py"), self.worktree)
        terminal_id = store.prepare_terminal(
            runner_id="runner", attempt_id="attempt", dispatch_id="dispatch", session_id="session",
            tool_call_id="call", permission_request=request, spec=spec,
        )
        gate = OperationApprovalGate(self.database, ApprovalContext(
            "task", "attempt", "dispatch", self.worktree, ("src/**",), runner_id="runner", session_id="session",
        ), policy_version="p1")
        decision = gate.decide_terminal(request, terminal_operation_id=terminal_id)
        self.assertEqual(decision.decision, "ALLOW_ONCE")
        row = self.database.query("SELECT decision,approval_id FROM terminal_operations WHERE terminal_operation_id=?", (terminal_id,))[0]
        self.assertEqual(row["decision"], "ALLOW_ONCE")
        self.assertTrue(row["approval_id"])
        self.assertTrue(store.consume_terminal_approval(
            terminal_operation_id=terminal_id, approval_id=row["approval_id"], runner_id="runner",
            attempt_id="attempt", dispatch_id="dispatch", session_id="session", tool_call_id="call",
        ))
        self.assertFalse(store.consume_terminal_approval(
            terminal_operation_id=terminal_id, approval_id=row["approval_id"], runner_id="runner",
            attempt_id="attempt", dispatch_id="dispatch", session_id="session", tool_call_id="call",
        ))


if __name__ == "__main__":
    unittest.main()
