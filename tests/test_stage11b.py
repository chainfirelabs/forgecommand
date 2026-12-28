"""Stage 11B: operator state, correlation and trace, derived metrics, and read-only status/metrics/doctor."""
from __future__ import annotations

import itertools
import shlex
import json
import sqlite3
import shutil
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand import operator_state as ops
from forgecommand.cli import build_parser, main
from forgecommand.database import CORRELATION_KEYS, Database, validate_correlation
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.metrics import derive, flatten
from forgecommand.states import TaskState
from forgecommand.structured_agents import StructuredReview
from forgecommand.trace import trace_task
import tests.test_machine_dispatch as machine_tests
import tests.test_result_transfer as transfer_tests
from tests import fast_fixtures
from tests.job_world import LegacyReviewRouter


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

NOW = datetime(2026, 10, 5, 12, 0, tzinfo=UTC)
LEGACY_PRESENTATION = {  # the mapping Controller._task_presentation had before Stage 11B
    **{s: ("APPROVAL", "WAITING_FOR_APPROVAL") for s in ("HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED")},
    **{s: ("BLOCKED", "BLOCKED") for s in ("BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "POLICY_BLOCKED", "REMOTE_DIVERGENCE", "STALLED", "RECONCILE_PENDING")},
    **{s: ("FAILURE", "FAILED_CHECK") for s in ("FAILED", "REWORK")},
}
HEALTH_VALUES = {
    "database": ("ok", "schema_mismatch", "integrity_failed", "missing", "other", None),
    "emergency_stop": (True, False, None), "paused": (True, False, None), "workers_drain": (True, False, None),
    "capacity_policy": ("VALID", "INVALID", "unknown", None), "capabilities": ("available", "stale", "unavailable", "unknown", None),
    "machines": ("ready", "unready", "none", "unknown", None), "failed_runtimes": (0, 3, -1, True, None),
}


def parse_command(command: str) -> None:
    """A next_action must be a real forgecommand invocation (placeholders such as <why> stand in for values)."""
    words = shlex.split(command.replace("<", "").replace(">", ""))
    assert words[0] == "forgecommand", command
    stderr = StringIO()
    with redirect_stderr(stderr):
        try:
            build_parser().parse_args(words[1:])
        except SystemExit as exc:  # pragma: no cover - failure path
            raise AssertionError(f"{command!r} is not a valid forgecommand command: {stderr.getvalue()[-200:]}") from exc


class OperatorStateTests(unittest.TestCase):
    def test_every_task_state_maps_to_exactly_one_operator_state_with_a_reason_and_a_real_command(self) -> None:
        for state in TaskState:
            items = ops.classify({"tasks": [{"task_id": "t-1", "state": state.value, "updated_at": NOW.isoformat()}], "health": {}}, now=NOW)
            mine = [item for item in items if item["subject"] == "task:t-1"]
            self.assertEqual(1, len(mine), state)
            item = mine[0]
            self.assertIn(item["state"], ops.OPERATOR_STATES, state)
            self.assertTrue(item["reason"].strip() and item["next_action"].strip(), state)
            self.assertEqual("t-1", item["evidence_ref"])
            self.assertIsInstance(item["auto_recoverable"], bool)
            parse_command(item["next_action"])
        self.assertEqual(set(ops._TASK_RULES) | {"RECONCILE_PENDING"}, {state.value for state in TaskState})

    def test_every_health_fact_value_maps_to_exactly_one_item_and_unknown_is_never_healthy(self) -> None:
        self.assertEqual(set(HEALTH_VALUES), set(ops.HEALTH_FACTS))
        for fact, values in HEALTH_VALUES.items():
            for value in values:
                items = [item for item in ops.classify({"tasks": [], "health": {fact: value}}, now=NOW) if item["subject"] == f"health:{fact}"]
                self.assertEqual(1, len(items), (fact, value))
                item = items[0]
                self.assertTrue(item["reason"].strip() and item["next_action"].strip(), (fact, value))
                parse_command(item["next_action"])
                if value in (None, "other", -1, True) and fact in {"database", "failed_runtimes"}:
                    self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item["state"], (fact, value))
        missing = ops.classify({"tasks": [], "health": {}}, now=NOW)
        self.assertEqual({item["state"] for item in missing}, {ops.NEEDS_OPERATOR_ACTION})  # nothing observed is nothing healthy
        self.assertEqual(len(ops.HEALTH_FACTS), len(missing))

    def test_an_unrecognized_task_state_needs_an_operator(self) -> None:
        item = ops.classify_task("t-9", "SOMETHING_NEW", NOW.isoformat(), now=NOW)
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item["state"])
        self.assertIn("does not recognize", item["reason"])

    def test_reconcile_pending_waits_then_asks_for_an_operator(self) -> None:
        fresh = ops.classify_task("t", "RECONCILE_PENDING", (NOW - timedelta(seconds=60)).isoformat(), now=NOW)
        self.assertEqual((ops.WAITING, True), (fresh["state"], fresh["auto_recoverable"]))
        stale = ops.classify_task("t", "RECONCILE_PENDING", (NOW - timedelta(seconds=ops.RECONCILE_STALE_SECONDS + 1)).isoformat(), now=NOW)
        self.assertEqual((ops.NEEDS_OPERATOR_ACTION, False, "forgecommand recover"), (stale["state"], stale["auto_recoverable"], stale["next_action"]))
        for unknown in (None, "not a time", "2026-10-05T12:00:00"):  # an unknown start is never "recent"
            self.assertEqual(ops.NEEDS_OPERATOR_ACTION, ops.classify_task("t", "RECONCILE_PENDING", unknown, now=NOW)["state"], unknown)
        tuned = ops.classify({"tasks": [{"task_id": "t", "state": "RECONCILE_PENDING", "updated_at": (NOW - timedelta(seconds=120)).isoformat()}], "reconcile_stale_seconds": 60, "health": {}}, now=NOW)
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, tuned[0]["state"])

    def test_rollup_reports_the_worst_state_and_its_lead(self) -> None:
        self.assertEqual("HEALTHY", ops.rollup([])["state"])
        items = [ops.classify_task("a", "RUNNING", None), ops.classify_task("b", "HUMAN_APPROVAL_REQUIRED", None), ops.classify_task("c", "BLOCKED", None)]
        rolled = ops.rollup(items)
        self.assertEqual(("NEEDS_OPERATOR_ACTION", "task:b"), (rolled["state"], rolled["lead"]["subject"]))
        self.assertEqual(1, rolled["counts"]["NEEDS_OPERATOR_ACTION"])
        self.assertEqual(1, rolled["counts"]["BLOCKED"])
        self.assertEqual("FAILED", ops.rollup(items + [ops.classify_task("d", "FAILED", None)])["state"])
        self.assertEqual(["[NEEDS_OPERATOR_ACTION] task:b", "[BLOCKED] task:c"], [line.split(":")[0] + ":" + line.split(":")[1] for line in ops.format_lines(items)])

    def test_legacy_attention_wording_is_unchanged_and_one_source(self) -> None:
        from forgecommand import queries
        self.assertIs(ops.ATTENTION_GUIDANCE, queries._ATTENTION_GUIDANCE)
        self.assertEqual(set(queries.ATTENTION_STATES), set(ops.ATTENTION_GUIDANCE))
        self.assertEqual(("Ready for manual publication; not published.", "Use the approved publication process if appropriate."), ops.ATTENTION_GUIDANCE["READY_FOR_MANUAL_PUBLICATION"])
        for state in queries.ATTENTION_STATES:
            self.assertNotEqual(ops.HEALTHY, ops.classify_task("t", state, None)["state"], state)

    def test_notification_pairs_are_exactly_the_ones_the_controller_always_sent(self) -> None:
        from forgecommand.controller import Controller
        from forgecommand.desktop_notifications import _PAIRS
        for state in TaskState:
            expected = LEGACY_PRESENTATION.get(state.value)
            self.assertEqual(expected, ops.task_presentation(state.value), state)
            self.assertEqual(expected, Controller._task_presentation(state), state)
            if expected is not None:
                self.assertIn(expected, _PAIRS)

    def test_doctor_checks_become_items(self) -> None:
        self.assertEqual("HEALTHY", ops.doctor_item("x", "HEALTHY", "fine", None)["state"])
        blocked = ops.doctor_item("x", "BLOCKED", "disk gone", "Mount it.")
        self.assertEqual(("BLOCKED", "forgecommand doctor"), (blocked["state"], blocked["next_action"]))
        self.assertIn("Mount it.", blocked["reason"])
        self.assertEqual("FAILED", ops.doctor_item("x", "INTERNAL_ERROR", "boom", None)["state"])


class CorrelationValidationTests(unittest.TestCase):
    def test_keys_are_fixed_values_are_bounded_identifiers_and_project_defaults_to_the_repository(self) -> None:
        self.assertEqual("repo/x", validate_correlation(None, "repo/x")["project_id"])
        self.assertEqual("p", validate_correlation({"project_id": "p"}, "repo/x")["project_id"])
        good = validate_correlation({"dispatch_id": "dispatch-1", "machine_id": "remote-one", "capability_id": "omp-acp:endpoint", "outcome_class": "SUCCEEDED", "lease_id": None})
        self.assertIsNone(good["lease_id"])
        for bad in ({"colour": "x"}, {"dispatch_id": "has space"}, {"dispatch_id": "x" * 257}, {"dispatch_id": "line\nbreak"}, {"dispatch_id": ""},
                    {"outcome_class": "GREAT"}, {"effective_policy_digest": "short"}, {"machine_id": "password=hunter2 secret"}):
            with self.assertRaises(ConfigurationError, msg=str(bad)):
                validate_correlation(bad)
        self.assertEqual(12, len(CORRELATION_KEYS))

    def test_audit_accepts_only_validated_correlation_and_rows_are_immutable(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            database = Database(Path(directory) / "c.sqlite3")
            database.migrate()
            with database.transaction() as connection:
                audit_id = database.audit(connection, actor="a", event_type="X", reason="r", controller_version="v", policy_version="p",
                                          correlation={"dispatch_id": "d-1", "outcome_class": "PENDING"})
                with self.assertRaises(ConfigurationError):
                    database.audit(connection, actor="a", event_type="X", reason="r", controller_version="v", policy_version="p", correlation={"secret": "x"})
            row = database.query("SELECT dispatch_id,outcome_class,project_id FROM audit_events WHERE audit_id=?", (audit_id,))[0]
            self.assertEqual(("d-1", "PENDING", None), tuple(row))
            for statement in ("UPDATE audit_events SET reason='forged'", "DELETE FROM audit_events"):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    with database.transaction() as connection:
                        connection.execute(statement)
            with database.transaction() as connection:  # NULL correlation (legacy shape) is still allowed
                database.audit(connection, actor="a", event_type="Y", reason="r", controller_version="v", policy_version="p")


class RemoteChainFixture(transfer_tests.TransferFixture):
    """dispatch -> lease -> machine -> transfer -> review -> integration, driven for real on the fake remote adapter."""

    def run_chain(self) -> None:
        self.exit_with(self.build())
        self.transfer()
        self.assertEqual("AUTOMATED_REVIEW", self.controller.verify_attempt(self.attempt_id)["outcome"])
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "reviewed bounded patch", (), ()), "CODEX", "reviewer-identity")
        self.controller.review_router = router
        self.assertEqual("PASS", self.controller.run_automated_review(self.attempt_id)["outcome"])
        self.assertEqual("SIMULATED", self.controller.integrate_task(self.task_id)["outcome"])

    def cli(self, *argv: str) -> tuple[int, dict]:
        out = StringIO()
        with redirect_stdout(out), redirect_stderr(StringIO()):
            status = main(["--root", str(self.root), *argv])
        return status, json.loads(out.getvalue())

    def logical_dump(self) -> list[str]:
        with sqlite3.connect(f"{Path(self.controller.settings.database).as_uri()}?mode=ro", uri=True) as connection:
            return list(connection.iterdump())

    def files(self) -> dict[str, int]:
        return {str(p.relative_to(self.root)): p.stat().st_size for p in self.root.rglob("*") if p.is_file() and "logs/cli" not in p.as_posix() and not p.name.endswith(("-wal", "-shm", ".sqlite3"))}


class CorrelationChainTests(RemoteChainFixture):
    def test_trace_follows_the_remote_chain_from_dispatch_to_integration(self) -> None:
        self.run_chain()
        digest = self.controller.db.query("SELECT effective_policy_digest FROM attempts")[0][0]
        before = self.logical_dump()
        status, trace = self.cli("trace", self.task_id)
        self.assertEqual(0, status)
        self.assertEqual(before, self.logical_dump(), "trace is read-only")
        self.assertTrue(trace["read_only"])
        chain = trace["chain"]
        self.assertEqual([str(self.receipt["dispatch_id"])], chain["dispatches"])
        self.assertIn("remote-one", chain["machines"])
        self.assertEqual([digest], chain["effective_policy_digests"])
        correlated = {event["event_type"]: event["correlation"] for event in trace["audit_events"]}
        for event_type in ("ATTEMPT_CREATED", "ATTEMPT_LEASED", "WORKER_STARTED", "RESULT_TRANSFER_VERIFIED", "REVIEW_DECISION_RECORDED", "INTEGRATION_STARTED", "INTEGRATION_SIMULATED"):
            self.assertIn(event_type, correlated, event_type)
            self.assertEqual(str(self.receipt["dispatch_id"]), correlated[event_type]["dispatch_id"], event_type)
            self.assertEqual(digest, correlated[event_type]["effective_policy_digest"], event_type)
            self.assertEqual("example/forgecommand", correlated[event_type]["project_id"], event_type)
        self.assertEqual("remote-one", correlated["ATTEMPT_LEASED"]["machine_id"])
        self.assertEqual(f"lease-{self.attempt_id}", correlated["ATTEMPT_LEASED"]["lease_id"])
        self.assertEqual(f"runner-{self.attempt_id}", correlated["WORKER_STARTED"]["runner_id"])
        self.assertEqual("remote-runner@remote-one", correlated["CAPABILITY_CAPACITY_ACQUIRED"]["capability_id"])
        decision_id = trace["review_decisions"][0]["decision_id"]
        job_id = trace["integration_jobs"][0]["integration_job_id"]
        self.assertEqual(decision_id, correlated["REVIEW_DECISION_RECORDED"]["review_decision_id"])
        self.assertEqual(job_id, correlated["INTEGRATION_SIMULATED"]["integration_job_id"])
        self.assertEqual("SUCCEEDED", correlated["INTEGRATION_SIMULATED"]["outcome_class"])
        self.assertEqual(digest, trace["review_decisions"][0]["effective_policy_digest"])
        self.assertEqual(digest, trace["integration_jobs"][0]["effective_policy_digest"])
        self.assertEqual(["VERIFIED"], [row["state"] for row in trace["result_transfers"]])
        self.assertEqual(digest, trace["effective_policies"][0]["digest"])
        self.assertEqual(self.task_id, trace["task"]["task_id"])
        self.assertTrue(trace["operator_state"]["next_action"])

    def test_events_filter_by_task_machine_and_dispatch(self) -> None:
        self.run_chain()
        _status, everything = self.cli("events", "--limit", "100")
        by_machine = self.cli("events", "--machine", "remote-one", "--limit", "100")[1]["data"]
        self.assertTrue(by_machine and all(item["machine_id"] == "remote-one" for item in by_machine))
        self.assertLess(len(by_machine), len(everything["data"]))
        by_dispatch = self.cli("events", "--dispatch", str(self.receipt["dispatch_id"]), "--limit", "100")[1]["data"]
        self.assertTrue(by_dispatch and all(item["dispatch_id"] == str(self.receipt["dispatch_id"]) for item in by_dispatch))
        by_task = self.cli("events", "--task", self.task_id, "--limit", "100")[1]["data"]
        self.assertTrue(by_task and all(item["task_id"] == self.task_id for item in by_task))
        self.assertEqual([], self.cli("events", "--task", "no-such-task")[1]["data"])
        self.assertEqual(1, self.cli("events", "--machine", "x" * 300)[0])

    def test_trace_refuses_an_unknown_task_and_a_changed_schema_without_touching_the_database(self) -> None:
        before = self.logical_dump()
        status, error = self.cli("trace", "no-such-task")
        self.assertEqual((1, "TRACE_UNAVAILABLE"), (status, error["error"]["code"]))
        self.assertIn("not known", error["error"]["message"])
        self.assertEqual(before, self.logical_dump())
        with patch("forgecommand.cli._peek_schema_version", return_value=36):
            status, error = self.cli("trace", self.task_id)
        self.assertEqual(1, status)
        self.assertIn("never upgrades a database", error["error"]["message"])

    def test_trace_output_is_redacted(self) -> None:
        with self.controller.db.transaction() as connection:
            self.controller.db.audit(
                connection, actor="operator", event_type="NOTE", reason="token=ghp_" + "a" * 36, controller_version="v", policy_version="p", task_id=self.task_id,
                details={"api_token": "super-secret-value", "password": "hunter2", "authorization": "Bearer abcdefghijklmnopqrstuv", "safe": "visible"})
        _status, trace = self.cli("trace", self.task_id)
        note = next(event for event in trace["audit_events"] if event["event_type"] == "NOTE")
        text = json.dumps(note)
        for secret in ("super-secret-value", "hunter2", "abcdefghijklmnopqrstuv", "ghp_" + "a" * 36):
            self.assertNotIn(secret, text)
        self.assertEqual("visible", note["details"]["safe"])
        self.assertEqual("[redacted]", note["details"]["api_token"])
        self.assertEqual("[redacted]", note["details"]["authorization"])

    def test_status_metrics_and_doctor_summary_change_nothing(self) -> None:
        self.run_chain()
        before, files = self.logical_dump(), self.files()
        code, status = self.cli("status")
        self.assertEqual(0, code)
        self.assertIn("operator", status)
        self.assertEqual(sum(status["operator"]["counts"].values()), len(status["operator"]["items"]) + status["operator"]["counts"]["HEALTHY"])
        code, metrics = self.cli("metrics")
        self.assertEqual(0, code)
        self.assertEqual("1.0", metrics["schema_version"])
        with patch("forgecommand.doctor.endpoint_healthy", return_value=False), patch("forgecommand.doctor.HerdrRuntime") as runtime_cls, patch("forgecommand.doctor.netbird_available", return_value=False), \
                patch("forgecommand.controller.Controller.__init__", side_effect=AssertionError("doctor must not construct a Controller")), patch.object(Database, "migrate", side_effect=AssertionError("doctor must not migrate")):
            runtime_cls.return_value.health.return_value = {"healthy": False}
            out = StringIO()
            with redirect_stdout(out):
                code = main(["--root", str(self.root), "doctor", "--json"])
            report = json.loads(out.getvalue())
        self.assertIn(code, (1, 2))  # probes are unavailable in the sandbox; the point is that it ran read-only
        self.assertIn("operator", report)
        self.assertEqual("HEALTHY", next(c for c in report["checks"] if c["check_id"] == "database.integrity")["status"])
        self.assertEqual(before, self.logical_dump())
        self.assertEqual(files, self.files())
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM metrics")[0][0], "the metrics table is never populated")

    def test_status_metrics_and_doctor_refuse_plainly_on_a_schema_mismatch_and_leave_the_file_alone(self) -> None:
        before = self.logical_dump()
        with patch("forgecommand.cli._peek_schema_version", return_value=35):
            for command in ("status", "metrics"):
                code, error = self.cli(command)
                self.assertEqual(1, code, command)
                self.assertIn("schema version 35", json.dumps(error), command)
        self.assertEqual(before, self.logical_dump())

    def test_doctor_reports_a_missing_or_old_database_as_blocked_without_creating_one(self) -> None:
        from forgecommand.doctor import ReadOnlyDoctorContext, run_doctor
        database = Path(self.controller.settings.database)
        with patch("forgecommand.doctor.endpoint_healthy", return_value=False), patch("forgecommand.doctor.HerdrRuntime") as runtime_cls, patch("forgecommand.doctor.netbird_available", return_value=False):
            runtime_cls.return_value.health.return_value = {"healthy": False}
            context = ReadOnlyDoctorContext(self.root)
            context.db_problem = "the controller database is schema 30 but this release expects 38; doctor never upgrades it"
            report = run_doctor(context)
        by_id = {check["check_id"]: check for check in report["checks"]}
        self.assertEqual("BLOCKED", by_id["database.integrity"]["status"])
        self.assertEqual("BLOCKED", by_id["database.migration"]["status"])
        self.assertIn("never upgrades", by_id["database.integrity"]["reason"])
        self.assertTrue(database.exists())
        missing_root = Path(self.temp.name) / "elsewhere"
        fast_fixtures.copy_config(self.root / "config", missing_root / "config")
        with patch("forgecommand.doctor.endpoint_healthy", return_value=False), patch("forgecommand.doctor.HerdrRuntime") as runtime_cls, patch("forgecommand.doctor.netbird_available", return_value=False):
            runtime_cls.return_value.health.return_value = {"healthy": False}
            context = ReadOnlyDoctorContext(missing_root)
            self.assertIn("no controller database", context.db_problem or "")
        self.assertFalse(Path(context.settings.database).exists())


class MetricsTests(RemoteChainFixture):
    def test_an_empty_database_yields_nulls_never_zeros(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            database = Database(Path(directory) / "empty.sqlite3")
            database.migrate()
            with sqlite3.connect(f"{(Path(directory) / 'empty.sqlite3').as_uri()}?mode=ro", uri=True) as connection:
                report = derive(connection, now=NOW)
        values = dict(flatten(report))
        self.assertTrue(values, "the report has metric leaves")
        self.assertEqual({None}, set(values.values()), values)
        self.assertEqual(0, report["failure_rate_by_class"]["attempts"])
        self.assertEqual(0, report["first_pass_acceptance"]["samples"])
        self.assertEqual({"under_1h": 0, "1h_to_1d": 0, "1d_to_7d": 0, "over_7d": 0}, report["backlog"]["open_by_age"])

    def test_local_machine_utilization_is_time_weighted_over_released_claims(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "util.sqlite3"
            Database(path).migrate()
            start = NOW - timedelta(hours=4)
            with sqlite3.connect(path) as connection:  # raw rows: foreign keys are not enforced on a bare connection
                connection.execute(
                    """INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,
                       slot_count,context_capacity,tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json,machine_id)
                       VALUES('cap-local','1.0','omp-acp','m','[]','AVAILABLE',1,2,4096,'[]','[]','LOW',0,1,?,?,'{}','local')""",
                    (start.isoformat(), (NOW + timedelta(hours=1)).isoformat()))
                for index in range(3):  # work that already finished: one slot for one hour each, back to back
                    connection.execute(
                        "INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at,released_at,machine_id) VALUES(?,?,?,?,1,'RELEASED',?,?,'local')",
                        (f"c{index}", "cap-local", f"t{index}", f"a{index}", (start + timedelta(hours=index)).isoformat(), (start + timedelta(hours=index + 1)).isoformat()))
            with sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True) as connection:
                report = derive(connection, now=NOW)
            local = report["machine_utilization"]["local"]
        # 3 slot-hours claimed over 2 slots * 4 hours of window = 0.375; a point-in-time reading would be 0.0.
        self.assertEqual((0.375, 3), (local["value"], local["samples"]))
        self.assertEqual(4 * 3600, local["window_seconds"])

    def test_metrics_from_a_real_remote_chain_have_samples_and_low_cardinality_labels(self) -> None:
        self.run_chain()
        with sqlite3.connect(f"{Path(self.controller.settings.database).as_uri()}?mode=ro", uri=True) as connection:
            report = derive(connection, now=datetime.now(UTC) + timedelta(hours=2))
        self.assertEqual(1, report["review_yield_by_mode"]["CROSS_MODEL"]["pass_rate"]["samples"])
        self.assertEqual(1.0, report["review_yield_by_mode"]["CROSS_MODEL"]["pass_rate"]["value"])
        self.assertEqual({"remote-one"}, {name for name in report["machine_utilization"] if name != "local"} - {"local"})
        self.assertEqual(1.0, report["result_transfer_success"]["value"])
        self.assertEqual(1, report["result_transfer_success"]["samples"])
        self.assertEqual(1.0, report["remote_dispatch_success"]["value"])
        providers = report["model_provider_utilization"]["provider"]
        self.assertEqual(1.0, sum(item["value"] for item in providers.values()))
        # Nothing per-work is ever a label.
        labels = set(report["machine_utilization"]) | set(providers) | set(report["model_provider_utilization"]["model"]) | set(report["failure_rate_by_class"]["classes"]) | set(report["review_yield_by_mode"])
        self.assertFalse({self.task_id, self.attempt_id, str(self.receipt["dispatch_id"])} & labels)
        self.assertIsNone(report["accepted_changes_per_hour"]["value"], "nothing accepted yet is unknown, not zero")
        self.assertEqual(0, report["accepted_changes_per_hour"]["samples"])
        self.assertIsNone(report["documentation_completion"]["value"])
        self.assertIsNone(report["human_rework"]["rework_required"]["value"])
        self.assertEqual({"day_minus_0", "day_minus_1", "day_minus_2", "day_minus_3", "day_minus_4", "day_minus_5", "day_minus_6"}, set(report["backlog"]["accepted_by_day"]))

    def test_accepted_work_rates_failure_classes_and_recovery_times(self) -> None:
        self.run_chain()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='ACCEPTED',created_at=?,updated_at=?", ((NOW - timedelta(hours=4)).isoformat(), (NOW - timedelta(hours=1)).isoformat()))
            connection.execute("INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,deferred_until,approval_required,status,created_at,applied_at) VALUES('r1','1.0',?,?,'TIMEOUT','RETRY','x','p',1,NULL,0,'APPLIED',?,?)",
                               (self.task_id, self.attempt_id, NOW.isoformat(), (NOW + timedelta(seconds=90)).isoformat()))
        with sqlite3.connect(f"{Path(self.controller.settings.database).as_uri()}?mode=ro", uri=True) as connection:
            report = derive(connection, now=NOW)
        self.assertEqual(0.25, report["accepted_changes_per_hour"]["value"])
        self.assertEqual(1, report["accepted_changes_per_hour"]["samples"])
        self.assertEqual(1.0, report["first_pass_acceptance"]["value"])
        self.assertEqual({"TIMEOUT": 1.0}, {name: item["value"] for name, item in report["failure_rate_by_class"]["classes"].items()})
        self.assertEqual(90.0, report["recovery_time"]["retry_created_to_applied"]["mean_seconds"]["value"])
        self.assertIsNone(report["recovery_time"]["remote_suspend_to_reconcile"]["mean_seconds"]["value"])
        self.assertEqual(1, report["backlog"]["accepted_by_day"]["day_minus_0"])


class RemoteRecoveryTests(machine_tests.MachineFixture):
    def test_suspend_and_reconcile_are_correlated_and_feed_the_recovery_metric(self) -> None:
        task_id, receipt = self.dispatch_remote("recover-me")
        self.expire()
        self.adapter.disconnect("remote-one")
        self.controller.reconcile_runtime()
        status = ops.classify_task(task_id, "RECONCILE_PENDING", datetime.now(UTC).isoformat())
        self.assertEqual(ops.WAITING, status["state"])  # just lost contact: wait, do not alarm
        self.adapter.reconnect("remote-one")
        self.controller.reconcile_runtime()
        rows = {row["event_type"]: row for row in self.controller.db.query(
            "SELECT event_type,dispatch_id,lease_id,machine_id,outcome_class FROM audit_events WHERE event_type IN ('REMOTE_LEASE_SUSPENDED','REMOTE_RECONCILED')")}
        for event_type, outcome in (("REMOTE_LEASE_SUSPENDED", "DEFERRED"), ("REMOTE_RECONCILED", "RECOVERED")):
            self.assertEqual(("remote-one", receipt["dispatch_id"], outcome), (rows[event_type]["machine_id"], rows[event_type]["dispatch_id"], rows[event_type]["outcome_class"]), event_type)
            self.assertEqual(f"lease-{receipt['attempt_id']}", rows[event_type]["lease_id"])
        with sqlite3.connect(f"{Path(self.controller.settings.database).as_uri()}?mode=ro", uri=True) as connection:
            report = derive(connection, now=datetime.now(UTC))
        recovery = report["recovery_time"]["remote_suspend_to_reconcile"]["mean_seconds"]
        self.assertEqual(1, recovery["samples"])
        self.assertGreaterEqual(recovery["value"], 0)

    def test_machine_abandon_is_correlated_to_the_machine(self) -> None:
        task_id, receipt = self.dispatch_remote("abandon-me")
        self.controller.abandon_machine("remote-one", actor="operator", reason="lost for good")
        row = self.controller.db.query("SELECT machine_id,outcome_class FROM audit_events WHERE event_type='MACHINE_ABANDONED'")[0]
        self.assertEqual(("remote-one", "ESCALATED"), tuple(row))


class LocalChainTests(unittest.TestCase):
    def test_local_dispatch_events_carry_lease_machine_and_dispatch(self) -> None:
        from tests.review_world import ReviewWorld

        class World(ReviewWorld):
            def runTest(self) -> None:  # pragma: no cover - driven below  # noqa: N802 - unittest's own hook name
                pass
        world = World()
        world.setUp()
        self.addCleanup(world.doCleanups)
        receipt = world.candidate_attempt()
        events = {row["event_type"]: row for row in world.db.query(
            "SELECT event_type,dispatch_id,lease_id,machine_id,runner_id,project_id,effective_policy_digest FROM audit_events WHERE attempt_id=?", (receipt["attempt_id"],))}
        self.assertEqual("local", events["ATTEMPT_LEASED"]["machine_id"])
        self.assertEqual(receipt["dispatch_id"], events["ATTEMPT_LEASED"]["dispatch_id"])
        self.assertEqual(f"lease-{receipt['attempt_id']}", events["ATTEMPT_LEASED"]["lease_id"])
        self.assertTrue(events["ATTEMPT_CREATED"]["effective_policy_digest"])
        self.assertEqual("example/forgecommand", events["ATTEMPT_CREATED"]["project_id"])
        # Rows written before schema 38 carry no correlation; the id-only trace still finds them.
        with world.db.transaction() as connection:
            connection.execute("DROP TRIGGER audit_events_immutable_update")
            connection.execute("UPDATE audit_events SET dispatch_id=NULL,lease_id=NULL,machine_id=NULL,project_id=NULL,effective_policy_digest=NULL,runner_id=NULL,capability_id=NULL,review_decision_id=NULL,integration_job_id=NULL,publication_intent_id=NULL,outcome_class=NULL")
            connection.execute("CREATE TRIGGER audit_events_immutable_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
        with sqlite3.connect(f"{Path(world.db.path).as_uri()}?mode=ro", uri=True) as connection:
            trace = trace_task(connection, receipt["task_id"])
        self.assertTrue(trace["audit_events"])
        self.assertTrue(all(event["correlation"] == {} for event in trace["audit_events"]))
        self.assertEqual([receipt["dispatch_id"]], trace["chain"]["dispatches"])


if __name__ == "__main__":
    unittest.main()
