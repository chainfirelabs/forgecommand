"""FR-33: operator-state mapping gaps (acknowledged failures, unknown capacity, truncation, STALLED, trace parity)."""
from __future__ import annotations

import sqlite3
import unittest
from datetime import UTC, datetime, timedelta

from forgecommand import operator_state as ops
from forgecommand.database import read_only_connection
from forgecommand.errors import ConductorError
from forgecommand.trace import MAX_AUDIT_ROWS, trace_task
from tests import fast_fixtures
from tests.intent_world import REPOSITORY, IntentWorld
from tests.test_stage11b import parse_command


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OperatorStateGapTests(IntentWorld):
    def add_failed_runtimes(self, count: int) -> list[str]:
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        ids = []
        for index in range(count):
            runner_id = f"runner-{index:03d}"
            ids.append(runner_id)
            raw.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (f"attempt-{index}", "T1", 100 + index, f"dispatch-{index}", "a" * 40, "/nonexistent", "{}", "t", "t", "t", "FAILED"))
            raw.execute(
                "INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,completed_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (runner_id, "T1", f"attempt-{index}", f"dispatch-{index}", "omp-acp", 1, "c" * 64, "FAILED", "d" * 64,
                 "2026-01-01T00:00:00+00:00", f"2026-01-01T00:{index // 60:02d}:{index % 60:02d}+00:00"))
        raw.commit()
        return ids

    def view(self, **kwargs):
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            facts = ops.facts_from_connection(connection, **kwargs)
        return facts, ops.classify(facts)

    def failed_item(self, items):
        return next(item for item in items if item["subject"] == "health:failed_runtimes")

    def controller_row(self, integrity: str = "ok") -> dict:
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            summary = ops.status_summary(connection, self.controller.settings, host={}, servers=[], listener=None,
                                         controller={"version": "x", "schema": 1, "integrity": integrity, "rollout_mode": "SHADOW"})
        return next(row for row in summary["rows"] if row["area"] == "controller")

    def test_p10_05_the_controller_card_names_the_acknowledge_command_and_the_restore_guide(self) -> None:
        """P10-05: the Status page's Controller card gives the exact workstation command, never only 'on the workstation'."""
        self.assertIsNone(self.controller_row()["command"])
        unread = self.controller_row("unknown")
        self.assertEqual(("forgecommand doctor", None), (unread["command"], unread["facts"]["guide"]))
        self.add_failed_runtimes(2)
        row = self.controller_row()
        self.assertEqual("forgecommand acknowledge-failures --reason 'Failure reviewed; the preserved result was handled'", row["command"])
        self.assertEqual("Check the failed worker runs (their results were kept), then acknowledge them so they stop counting.", row["action"])   # the page adds the button or the command
        self.assertTrue(row["sentence"].startswith("2 failed worker runs have not been acknowledged;"), row["sentence"])
        self.assertIsNone(row["facts"]["guide"])
        failed = self.controller_row("failed")
        self.assertEqual(("forgecommand doctor", ops.RESTORE_GUIDE_LINK), (failed["command"], failed["facts"]["guide"]))
        self.assertNotIn("(recovery guide)", failed["action"])

    def test_one_failed_run_is_counted_in_the_singular(self) -> None:
        self.add_failed_runtimes(1)
        self.assertTrue(self.controller_row()["sentence"].startswith("1 failed worker run has not been acknowledged;"))

    def test_p10_05_the_controller_row_carries_the_failure_count_only_when_failed_runs_are_the_top_reason(self) -> None:
        """P10-05 rest: the page offers its acknowledge button from this fact, so it is present only for that top reason."""
        self.assertNotIn("unacknowledged_failures", self.controller_row()["facts"])
        self.add_failed_runtimes(2)
        self.assertEqual(2, self.controller_row()["facts"]["unacknowledged_failures"])
        # A worse reason (the failed integrity check) is the top reason, so the button is not offered.
        self.assertNotIn("unacknowledged_failures", self.controller_row("failed")["facts"])

    def test_the_failed_runtime_count_is_a_real_count_of_unacknowledged_failures(self) -> None:
        ids = self.add_failed_runtimes(25)
        facts, items = self.view()
        self.assertEqual(25, facts["health"]["failed_runtimes"], "not capped at the 20-row listing")
        item = self.failed_item(items)
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item["state"])
        self.assertIn("25", item["reason"])
        parse_command(item["next_action"])
        # acknowledging one runner counts one less and changes nothing else
        result = self.service.submit(self.local, self.envelope("runtime.acknowledge_failure", ids[0], {"reason": "handled"}))
        self.assertEqual(("SUCCEEDED", [ids[0]], 24), (result["outcome"], result["result"]["acknowledged"], result["result"]["remaining_unacknowledged"]))
        self.assertEqual(25, self.db.query("SELECT COUNT(*) FROM runtime_runs WHERE state='FAILED'")[0][0], "the failed runtime rows are preserved")
        self.assertEqual(24, self.view()[0]["health"]["failed_runtimes"])
        event = self.audit("RUNTIME_FAILURE_ACKNOWLEDGED")[0]
        self.assertEqual((self.local.principal_id, "handled", ids[0], "T1"), (event["actor"], event["reason"], event["runner_id"], event["task_id"]))
        self.assertTrue(event["intent_id"])

    def test_acknowledging_all_is_idempotent_and_restores_healthy(self) -> None:
        self.add_failed_runtimes(3)
        done = self.service.submit(self.local, self.envelope("runtime.acknowledge_failure", "all", {"reason": "reviewed"}))
        self.assertEqual((3, 0), (done["result"]["count"], done["result"]["remaining_unacknowledged"]))
        again = self.service.submit(self.local, self.envelope("runtime.acknowledge_failure", "all", {"reason": "reviewed again"}))
        self.assertEqual(0, again["result"]["count"])
        self.assertEqual(3, len(self.audit("RUNTIME_FAILURE_ACKNOWLEDGED")))
        _, items = self.view()
        self.assertEqual(ops.HEALTHY, self.failed_item(items)["state"])

    def test_acknowledgement_refuses_unknown_or_not_failed_runners_and_needs_a_reason(self) -> None:
        self.add_failed_runtimes(1)
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id='runner-000'")
        raw.commit()
        missing = self.service.submit(self.local, self.envelope("runtime.acknowledge_failure", "nope", {"reason": "x"}))
        self.assertEqual("FAILED", missing["outcome"]); self.assertIn("not known", missing["error"]["message"])
        running = self.service.submit(self.local, self.envelope("runtime.acknowledge_failure", "runner-000", {"reason": "x"}))
        self.assertEqual("FAILED", running["outcome"]); self.assertIn("has not failed", running["error"]["message"])
        from forgecommand.intents import IntentInvalid
        with self.assertRaises(IntentInvalid):
            self.service.submit(self.local, self.envelope("runtime.acknowledge_failure", "all", {}))
        self.assertEqual([], self.audit("RUNTIME_FAILURE_ACKNOWLEDGED"))

    def test_the_cli_acknowledges_and_status_reports_the_real_count(self) -> None:
        import io
        import json
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch
        from forgecommand.cli import main
        self.add_failed_runtimes(25)
        root = ["--root", str(self.root)]
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            self.assertEqual(0, main(root + ["status"]))
        status = json.loads(output.getvalue())
        self.assertEqual((25, 20), (status["acp_failed_runtime_count"], len(status["acp_failed_runtimes"])))
        self.assertIn("tasks_truncated", status["operator"])
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            self.assertEqual(0, main(root + ["acknowledge-failures", "--runner-id", "runner-000", "--reason", "handled"]), errors.getvalue() + output.getvalue())
            self.assertEqual(0, main(root + ["acknowledge-failures", "--reason", "all reviewed"]))
        self.assertEqual(0, self.view()[0]["health"]["failed_runtimes"])
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(root + ["acknowledge-failures"])  # a reason is required

    def test_the_acknowledge_intent_uses_the_switch_scope_and_is_not_human_only(self) -> None:
        spec = self.service.specs["runtime.acknowledge_failure"]
        self.assertEqual(("control:switch", False), (spec.scope, spec.human_only))

    def test_an_unknown_capacity_policy_is_degraded_with_a_real_command_never_healthy(self) -> None:
        unknown = next(item for item in ops.classify({"tasks": [], "health": {"capacity_policy": "unknown"}}) if item["subject"] == "health:capacity_policy")
        self.assertEqual(ops.DEGRADED, unknown["state"])
        parse_command(unknown["next_action"])

    def test_capacity_policy_reads_unknown_from_an_empty_activation_table(self) -> None:
        import tempfile
        from pathlib import Path
        from forgecommand.database import Database
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.sqlite3"
            database = Database(path); database.migrate()
            with sqlite3.connect(path) as raw:
                raw.execute("PRAGMA foreign_keys=OFF")
                raw.execute("DROP TRIGGER IF EXISTS capacity_policy_activations_immutable_delete")
                raw.execute("DELETE FROM capacity_policy_activations")
            with read_only_connection(path, expected_schema_version=None, verify_integrity=False) as connection:
                self.assertEqual("unknown", ops.facts_from_connection(connection)["health"]["capacity_policy"])

    def test_old_attention_tasks_are_never_hidden_behind_newer_healthy_ones(self) -> None:
        for index in range(12):
            self.controller.add_task(task_id=f"N{index:02d}", repository_id=REPOSITORY, objective="n", risk_class="LOW")
        base = datetime(2026, 1, 1, tzinfo=UTC)
        with self.db.transaction() as connection:
            for index in range(12):
                connection.execute("UPDATE tasks SET state='RUNNING',updated_at=? WHERE task_id=?", ((base + timedelta(hours=index)).isoformat(), f"N{index:02d}"))
            connection.execute("UPDATE tasks SET state='STALLED',updated_at='2000-01-01T00:00:00+00:00' WHERE task_id='T1'")
            connection.execute("UPDATE tasks SET state='BLOCKED',updated_at='2000-01-02T00:00:00+00:00' WHERE task_id='T2'")
        facts, items = self.view(task_limit=5)
        shown = {task["task_id"] for task in facts["tasks"]}
        self.assertTrue({"T1", "T2"} <= shown, "worst-state tasks are always included")
        self.assertTrue(facts["tasks_truncated"])
        self.assertGreater(facts["tasks_total"], len(facts["tasks"]))
        by_subject = {item["subject"]: item for item in items}
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, by_subject["task:T1"]["state"])
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            wide, truncated = ops.operator_view(connection, task_limit=500)
        self.assertFalse(truncated)
        self.assertEqual({"tasks_truncated": True}, {"tasks_truncated": ops.rollup(items, tasks_truncated=True)["tasks_truncated"]})
        self.assertNotIn("tasks_truncated", ops.rollup(items))

    def test_stalled_needs_an_operator_and_every_state_still_maps_once(self) -> None:
        item = ops.classify_task("t", "STALLED", None)
        self.assertEqual((ops.NEEDS_OPERATOR_ACTION, False), (item["state"], item["auto_recoverable"]))
        parse_command(item["next_action"])
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, ops.rollup([item, ops.classify_task("u", "RUNNING", None)])["state"])

    def test_trace_classifies_with_the_same_refusal_facts_as_status(self) -> None:
        import json
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='READY' WHERE task_id='T3'")
            self.db.audit(connection, actor="controller", event_type="DISPATCH_DEFERRED", reason="refused", controller_version="t", policy_version="t",
                          task_id="T3", details={"code": "dispatch_refused", "reason": "no eligible worker capability"})
        facts, items = self.view()
        status_item = next(item for item in items if item["subject"] == "task:T3")
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, status_item["state"])
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            traced = trace_task(connection, "T3")["operator_state"]
        self.assertEqual({key: status_item[key] for key in ("state", "reason", "next_action", "auto_recoverable")}, traced)

    def test_trace_returns_the_newest_audit_rows_oldest_first(self) -> None:
        with self.db.transaction() as connection:
            for index in range(MAX_AUDIT_ROWS + 30):
                self.db.audit(connection, actor="controller", event_type="NOTE", reason="n", controller_version="t", policy_version="t", task_id="T4", details={"index": index})
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            result = trace_task(connection, "T4")
        events = result["audit_events"]
        self.assertEqual(MAX_AUDIT_ROWS, len(events))
        self.assertTrue(result["audit_events_truncated"])
        indexes = [event["details"]["index"] for event in events if event["event_type"] == "NOTE"]
        self.assertEqual(sorted(indexes), indexes, "oldest first within the window")
        self.assertEqual(MAX_AUDIT_ROWS + 29, indexes[-1], "the newest event is included")
        ids = [event["audit_id"] for event in events]
        self.assertEqual(sorted(ids), ids)

    def test_trace_of_a_short_history_is_not_truncated(self) -> None:
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            self.assertFalse(trace_task(connection, "T2")["audit_events_truncated"])


if __name__ == "__main__":
    unittest.main()
