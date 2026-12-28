"""FC-20.4b5a: the step view and the Admin connection rows show whether a connection is loaded, its tools and its call counts by outcome (counts only, read from the gateway ledger)."""
from __future__ import annotations

import json
import unittest
from unittest import mock

from forgecommand import capability_views, skill_loading
from forgecommand.settings_store import MCP_CONNECTIONS
from tests.test_capability_views import GIVEN_CONNECTION, ViewWorld, frozen

ARGS_HASH, RESULT_HASH = "d" * 64, "e" * 64
LOADED_CONNECTION = {**GIVEN_CONNECTION, "loaded": True, "status": skill_loading.LOADED, "tools": ["read_file", "list_dir"]}


class LedgerWorld(ViewWorld):
    serial = 0

    def row(self, kind: str, attempt: str, connection: str = "proj-tools", code: str | None = None, call: str | None = None, task: str = "T1") -> str:
        LedgerWorld.serial += 1
        call_id = call or f"{LedgerWorld.serial:032x}"
        ended = kind == "ENDED"
        with self.db.transaction() as connection_:
            connection_.execute(
                "INSERT INTO tool_gateway_calls(kind,call_id,task_id,attempt_id,runner_id,connection_id,method,tool,cloud,args_sha256,args_size,result_sha256,result_size,code,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (kind, call_id, task, attempt, "runner", connection, "tools/call", "read_file", 0, None if kind == "REFUSED" else ARGS_HASH, 0 if kind == "REFUSED" else 10,
                 RESULT_HASH if ended else None, 5 if ended else 0, code, "2026-11-01T00:00:00+00:00"))
        return call_id

    def call(self, attempt: str, outcome: str | None, connection: str = "proj-tools", task: str = "T1") -> None:
        """A started call that ended with ``outcome``, or (``None``) never ended."""
        call_id = self.row("STARTED", attempt, connection, task=task)
        if outcome is not None:
            self.row("ENDED", attempt, connection, outcome, call_id, task=task)

    def step_view(self, task: str = "T1") -> dict:
        return capability_views._task_capabilities(self.db, task)


class StepCallTests(LedgerWorld):
    def test_counts_per_bucket_with_unknown_and_refused(self) -> None:          # kills: a missing bucket, an unknown call counted as ended, refused rows dropped
        self.attempt("T1", 1, frozen(connections=[LOADED_CONNECTION]))
        a = "attempt-T1-1"
        for outcome in ("ok", "ok", "ok", "tool_error", "timeout", None, None):
            self.call(a, outcome)
        self.row("REFUSED", a, code="call_limit")
        self.row("REFUSED", a, code="bytes_limit")
        (connection,) = self.step_view()["connections"]
        self.assertEqual({"ok": 3, "tool_error": 1, "timeout": 1, "outcome_unknown": 2, "refused": 2}, connection["calls"])
        self.assertEqual(["list_dir", "read_file"], sorted(connection["tools"]))
        self.assertTrue(connection["loaded"])

    def test_an_attempt_sees_only_its_own_rows(self) -> None:          # kills: a query that drops the attempt filter
        self.attempt("T1", 1, frozen(connections=[LOADED_CONNECTION]))
        self.attempt("T1", 2, frozen(connections=[LOADED_CONNECTION]))
        self.call("attempt-T1-1", "ok")
        self.call("attempt-T1-1", "ok")
        self.call("attempt-T1-2", "timeout")
        self.assertEqual({"timeout": 1}, self.step_view()["connections"][0]["calls"])
        self.call("attempt-T1-2", None, connection="other-connection")
        self.assertEqual({"timeout": 1}, self.step_view()["connections"][0]["calls"])          # (another connection's rows are not this one's)

    def test_a_connection_with_no_calls_shows_none_and_a_non_callable_one_has_no_tools(self) -> None:
        self.attempt("T1", 1, frozen(connections=[GIVEN_CONNECTION]))
        (connection,) = self.step_view()["connections"]
        self.assertEqual(([], {}, False), (connection["tools"], connection["calls"], connection["loaded"]))

    def test_no_hash_or_value_appears(self) -> None:          # kills: a view that passes a ledger column through
        self.attempt("T1", 1, frozen(connections=[LOADED_CONNECTION]))
        self.call("attempt-T1-1", "ok")
        self.call("attempt-T1-1", None)
        shown = json.dumps(self.step_view())
        for hidden in (ARGS_HASH, RESULT_HASH, "runner", "tools/call", "2026-11-01"):
            self.assertNotIn(hidden, shown)

    def test_an_unreadable_ledger_gives_null_and_the_view_still_answers(self) -> None:          # kills: an exception that escapes, or zero shown for unknown
        self.attempt("T1", 1, frozen(connections=[LOADED_CONNECTION]))
        with mock.patch("forgecommand.runtime.tool_gateway_record.outcome_counts", side_effect=RuntimeError("no ledger")):
            body = self.step_view()
        (connection,) = body["connections"]
        self.assertIsNone(connection["calls"])
        self.assertEqual(("given", ["list_dir", "read_file"]), (body["status"], sorted(connection["tools"])))

    def test_a_step_with_no_connection_reads_no_ledger(self) -> None:          # kills: a ledger read for a step that has nothing to count
        self.attempt("T1", 1, frozen(skills=[]))
        with mock.patch("forgecommand.runtime.tool_gateway_record.outcome_counts", side_effect=AssertionError("read")):
            self.assertEqual([], self.step_view()["connections"])


class AdminRowTests(LedgerWorld):
    def add_connections(self) -> None:
        record = self.settings.current()
        base = {"owner": "someone", "scope": "deployment", "kind": "external-http", "url": "https://tools.example.test/mcp", "auth_key": None, "command": None, "health": None, "status": "registered"}
        extra = [{**base, "id": "cl-one", "name": "One", "declared_tools": ["read_file", "write_file"], "read_only_tools": ["read_file"]},
                 {**base, "id": "cl-two", "name": "Two", "declared_tools": ["read_file"], "read_only_tools": []},
                 {**base, "id": "cl-three", "name": "Three", "declared_tools": [], "read_only_tools": []}]
        self.settings.change({MCP_CONNECTIONS: [*record.mcp_connections, *extra]}, based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)

    def rows(self) -> dict:
        return {row["id"]: row for row in capability_views.overview(self.db, self.settings.current())["connections"]}

    def test_loaded_callable_tools_and_calls(self) -> None:          # kills: loaded from declared only, an unsorted list, calls of another connection or per-attempt
        self.add_connections()
        for attempt, outcome in (("a1", "ok"), ("a1", "tool_error"), ("a2", "ok"), ("a2", None)):
            self.call(attempt, outcome, connection="cl-one")
        self.row("REFUSED", "a1", "cl-one", "call_limit")
        self.call("a1", "timeout", connection="cl-two")
        rows = self.rows()
        self.assertEqual((True, ["read_file"]), (rows["cl-one"]["loaded"], rows["cl-one"]["callable_tools"]))
        self.assertEqual({"ok": 2, "tool_error": 1, "outcome_unknown": 1, "refused": 1}, rows["cl-one"]["calls"])
        self.assertEqual((False, [], {"timeout": 1}), (rows["cl-two"]["loaded"], rows["cl-two"]["callable_tools"], rows["cl-two"]["calls"]))
        self.assertEqual((False, [], {}), (rows["cl-three"]["loaded"], rows["cl-three"]["callable_tools"], rows["cl-three"]["calls"]))

    def test_one_read_for_many_rows_in_overview_and_projects(self) -> None:          # kills: a query for each row
        self.add_connections()
        with mock.patch("forgecommand.runtime.tool_gateway_record.outcome_counts", wraps=capability_views.tool_gateway_record.outcome_counts) as counted:
            shown = capability_views.overview(self.db, self.settings.current())
            self.assertGreaterEqual(len(shown["connections"]), 4)
            self.assertEqual(1, counted.call_count)
            counted.reset_mock()
            capability_views.projects(self.db, self.settings.current(), ["example/forgecommand"], can_read=lambda _p: True, can_edit=lambda _p: False)
            self.assertLessEqual(counted.call_count, 1)

    def test_no_hash_or_value_appears_and_an_unreadable_ledger_gives_null(self) -> None:          # kills: a pass-through column; an exception that escapes
        self.add_connections()
        self.call("a1", "ok", connection="cl-one")
        self.assertNotIn(ARGS_HASH, json.dumps(self.rows()))
        self.assertNotIn(RESULT_HASH, json.dumps(self.rows()))
        with mock.patch("forgecommand.runtime.tool_gateway_record.outcome_counts", side_effect=RuntimeError("no ledger")):
            rows = self.rows()
        self.assertTrue(all(row["calls"] is None for row in rows.values()))
        self.assertTrue(rows["cl-one"]["loaded"])


class WordingTests(unittest.TestCase):
    def test_the_old_missing_gateway_words_are_gone(self) -> None:          # kills: the old wording
        from forgecommand import agent_configurations
        for text in (skill_loading.NOT_LOADED, skill_loading.TOOLS_NOTE, agent_configurations.MCP_NOTE):
            self.assertNotIn("until the", text)
            self.assertNotIn("exists", text)
        self.assertIn("lists no tool that can be called", skill_loading.NOT_LOADED)
        self.assertIn("none lists a tool that can be called", skill_loading.TOOLS_NOTE)
        self.assertIn("recorded only", agent_configurations.MCP_NOTE)


if __name__ == "__main__":
    unittest.main()
