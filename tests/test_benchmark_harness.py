"""Stage 10C benchmark harness: subjects, task sets, trials, annotations, derived summaries, comparison, non-promotion."""
from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import re
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import Mock

from forgecommand import benchmark_harness
from forgecommand.adapter_ledger import AdapterEvidenceLedger
from forgecommand.assistant_invocations import AssistantInvocationRunner
from forgecommand.benchmark_harness import BenchmarkHarness
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.structured_agents import StructuredReview
from tests.adapter_world import AdapterWorld
from tests.review_world import ReviewWorld
from tests.test_adapter_lifecycle import intent_for
from tests import fast_fixtures
from tests.job_world import LegacyReviewRouter


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

NOW = "2026-10-05T00:00:00+00:00"


def digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


class HarnessWorld(AdapterWorld):
    """Two registered mock adapters (arbitrary provider and model names) and a harness over the same database."""

    def setUp(self) -> None:
        super().setUp()
        for key in ("orbit", "quill"):
            self.lifecycle.register(self.profile_object(key), profile_type="assistant", actor="operator-one", reason="fixture")
        self.harness = BenchmarkHarness(self.db)
        self.tasks = [digest("task-a"), digest("task-b"), digest("task-c")]

    def subject(self, key: str = "orbit", subject_id: str | None = None, version: str = "1.0"):
        return self.harness.record_subject(subject_id=subject_id or key + "-subject", profile_type="ASSISTANT", adapter_id=self.adapters[key][0], version=version, actor="operator-one", reason="fixture")

    def task_set(self, task_set_id: str = "set-one", scorer_version: str = "1", tasks: list[str] | None = None):
        return self.harness.record_task_set(task_set_id=task_set_id, task_digests=tasks or self.tasks, scorer_id="exact-output", scorer_version=scorer_version, actor="operator-one", reason="fixture")

    def trial(self, trial_id: str, subject: str = "orbit-subject", task_set: str = "set-one", task: int = 0, run: str = "run-1", **overrides):
        values = dict(outcome="SUCCESS", accepted=True, wall_clock_ms=100, retries=0, failure_class=None)
        values.update(overrides)
        return self.harness.record_trial(trial_id=trial_id, subject_id=subject, task_set_id=task_set, task_digest=self.tasks[task], run_id=run, actor="operator-one", reason="fixture", **values)

    def rows(self, table: str) -> list[tuple]:
        return [tuple(row) for row in self.db.query(f"SELECT * FROM {table} ORDER BY rowid")]


class RecordingTests(HarnessWorld):
    def test_subjects_for_mock_adapters_with_arbitrary_names_bind_the_exact_profile_digest(self) -> None:
        for key in ("orbit", "quill"):
            recorded = self.subject(key)
            row = self.db.query("SELECT * FROM benchmark_subjects WHERE subject_id=?", (key + "-subject",))[0]
            profile = self.db.query("SELECT payload_sha256,payload_json FROM assistant_adapter_profiles WHERE adapter_id=?", (self.adapters[key][0],))[0]
            self.assertEqual(("ASSISTANT", self.adapters[key][0], profile["payload_sha256"], "local"), (row["profile_type"], row["assistant_adapter_id"], row["assistant_adapter_digest"], row["machine_id"]))
            self.assertEqual(json.loads(profile["payload_json"])["configuration_digest"], row["configuration_digest"])
            self.assertFalse(recorded["idempotent"])
        self.assertEqual({"acme-cloud", "zeta-labs"}, {json.loads(r["payload_json"])["provider"] for r in self.db.query("SELECT payload_json FROM assistant_adapter_profiles")})
        self.assertTrue(self.subject("orbit")["idempotent"], "an identical replay is idempotent")
        with self.assertRaisesRegex(ConfigurationError, "immutable"):
            self.subject("orbit", version="2.0")
        with self.assertRaisesRegex(ConfigurationError, "not registered"):
            self.harness.record_subject(subject_id="ghost", profile_type="ASSISTANT", adapter_id="ghost-adapter", version="1", actor="op", reason="r")
        with self.assertRaisesRegex(ConfigurationError, "benchmark target"):
            self.harness.record_subject(subject_id="t", profile_type="ASSISTANT", adapter_id=self.adapters["orbit"][0], version="1", benchmark_target_id="nope", actor="op", reason="r")

    def test_task_sets_canonicalize_digests_and_identify_the_scorer(self) -> None:
        first = self.task_set()
        self.assertEqual(first["digest"], self.task_set()["digest"])
        row = self.db.query("SELECT * FROM benchmark_task_sets")[0]
        self.assertEqual((3, "exact-output", "1"), (row["task_count"], row["scorer_id"], row["scorer_version"]))
        shuffled = self.harness.record_task_set(task_set_id="set-shuffled", task_digests=list(reversed(self.tasks)), scorer_id="exact-output", scorer_version="1", actor="op", reason="r")
        self.assertEqual(row["task_set_digest"], self.db.query("SELECT task_set_digest FROM benchmark_task_sets WHERE task_set_id='set-shuffled'")[0]["task_set_digest"], "member order does not change the task set digest")
        self.assertNotEqual(first["digest"], shuffled["digest"])
        for bad in ([], ["short"], [self.tasks[0], self.tasks[0]]):
            with self.subTest(bad), self.assertRaises(ConfigurationError):
                self.harness.record_task_set(task_set_id="bad-set", task_digests=bad, scorer_id="s", scorer_version="1", actor="op", reason="r")

    def test_unreported_measurements_stay_null_and_are_never_zero(self) -> None:
        self.subject(); self.task_set()
        self.trial("t-unknown", outcome="UNKNOWN", accepted=None, wall_clock_ms=None, retries=None)
        row = self.db.query("SELECT * FROM benchmark_trials WHERE trial_id='t-unknown'")[0]
        for column in ("accepted", "wall_clock_ms", "retries", "failure_class", "tokens_input", "tokens_output", "cost_minor", "cost_currency", "memory_bytes",
                       "tokens_input_source", "memory_bytes_source", "review_decision", "review_findings_count", "usage_observation_id"):
            self.assertIsNone(row[column], column)
        self.trial("t-zero", task=1, explicit_usage={"tokens_input": 0, "tokens_output": 0, "memory_bytes": 0}, explicit_source_note="operator stopwatch and meter")
        zero = self.db.query("SELECT * FROM benchmark_trials WHERE trial_id='t-zero'")[0]
        self.assertEqual((0, 0, 0, "EXPLICIT", None, None), (zero["tokens_input"], zero["tokens_output"], zero["memory_bytes"], zero["tokens_input_source"], zero["cost_minor"], zero["cost_minor_source"]))
        summary = self.harness.summarize("orbit-subject")
        self.assertEqual({"known": 1, "unknown": 1, "sum": 0, "mean": 0, "median": 0}, summary["tokens_input"])
        self.assertEqual({"known": 0, "unknown": 2, "sum": None, "mean": None, "median": None}, summary["cost_minor"])
        self.assertEqual({"accepted": 1, "rejected": 0, "unknown": 1, "rate": 1.0}, summary["acceptance"])

    def test_explicit_measurements_need_a_source_and_cost_needs_a_currency(self) -> None:
        self.subject(); self.task_set()
        with self.assertRaisesRegex(ConfigurationError, "source note"):
            self.trial("t1", explicit_usage={"tokens_input": 5})
        with self.assertRaisesRegex(ConfigurationError, "currency"):
            self.trial("t1", explicit_usage={"cost_minor": 5}, explicit_source_note="invoice")
        with self.assertRaisesRegex(ConfigurationError, "unknown explicit usage"):
            self.trial("t1", explicit_usage={"joules": 5}, explicit_source_note="meter")
        with self.assertRaisesRegex(ConfigurationError, "non-negative"):
            self.trial("t1", explicit_usage={"tokens_input": -1}, explicit_source_note="meter")
        with self.assertRaisesRegex(ConfigurationError, "non-negative"):
            self.trial("t1", wall_clock_ms=True)
        with self.assertRaisesRegex(ConfigurationError, "not both"):
            self.trial("t1", explicit_usage={"tokens_input": 5}, explicit_source_note="meter", usage_observation_id="whatever")
        with self.assertRaisesRegex(ConfigurationError, "outcome"):
            self.trial("t1", outcome="MAYBE")
        with self.assertRaisesRegex(ConfigurationError, "not a member"):
            self.harness.record_trial(trial_id="t1", subject_id="orbit-subject", task_set_id="set-one", task_digest=digest("other"), run_id="r", outcome="SUCCESS", accepted=True, wall_clock_ms=1, retries=0, failure_class=None, actor="op", reason="r")
        with self.assertRaisesRegex(ConfigurationError, "not recorded yet"):
            self.trial("t1", subject="ghost-subject")
        self.assertEqual([], self.db.query("SELECT * FROM benchmark_trials"))

    def test_usage_comes_from_adapter_usage_observations_with_provenance_and_nulls_survive(self) -> None:
        self.subject(); self.task_set()
        registry = self.lifecycle.registry
        runner = AssistantInvocationRunner(AdapterEvidenceLedger(self.db, registry), registry=registry, profile_registry=registry)
        from forgecommand.adapter_contracts import AssistantAdapterProfile
        parsed = AssistantAdapterProfile.from_object(self.profile_object("orbit"), registry)
        request = {"fixture": "completion"}
        pending = runner.run(profile=parsed, intent=intent_for(parsed, request, kind="PLANNER", key="bench"), request=request, actor="op", reason="fixture")
        runner.finalize_success(pending, actor="op", reason="fixture")
        reported = self.db.query("SELECT observation_id FROM adapter_usage_observations")[0]["observation_id"]
        self.trial("t-null-usage", usage_observation_id=reported)
        row = self.db.query("SELECT * FROM benchmark_trials WHERE trial_id='t-null-usage'")[0]
        self.assertEqual(reported, row["usage_observation_id"])
        self.assertTrue(all(row[c] is None for c in ("tokens_input", "tokens_output", "cost_minor", "memory_bytes", "tokens_input_source")), "an adapter that reported nothing leaves NULLs, never zeros")
        full = {"observation_id": "usage-full", "invocation_id": "invoke-bench", "runner_id": None, "source": "ADAPTER_REPORTED", "observed_at": NOW, "input_tokens": 11, "output_tokens": 22,
                "cached_tokens": 0, "latency_ms": 5, "cost_minor": 3, "currency": "USD", "memory_bytes": 1024, "utilization": 0.5, "reason": None}
        AdapterEvidenceLedger(self.db, registry).append_usage(full, actor="op")
        self.trial("t-full-usage", task=1, usage_observation_id="usage-full")
        row = self.db.query("SELECT * FROM benchmark_trials WHERE trial_id='t-full-usage'")[0]
        self.assertEqual((11, 22, 3, "USD", 1024, "ADAPTER_USAGE", "ADAPTER_USAGE"), (row["tokens_input"], row["tokens_output"], row["cost_minor"], row["cost_currency"], row["memory_bytes"], row["tokens_input_source"], row["cost_minor_source"]))
        with self.assertRaisesRegex(ConfigurationError, "unknown"):
            self.trial("t-bad", task=2, usage_observation_id="nope")

    def test_records_are_append_only_at_the_database_and_in_the_recorder(self) -> None:
        self.subject(); self.task_set(); self.trial("t1")
        self.harness.record_annotation(annotation_id="a1", trial_id="t1", rework_required=True, rework_minutes=5, note=None, actor="op", reason="r")
        for table in ("benchmark_subjects", "benchmark_task_sets", "benchmark_trials", "benchmark_annotations"):
            for statement in (f"UPDATE {table} SET recorded_by='x'", f"DELETE FROM {table}"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"), self.db.transaction() as connection:
                    connection.execute(statement)
        with self.assertRaisesRegex(ConfigurationError, "immutable"):
            self.trial("t1", outcome="FAILURE", accepted=False)
        self.assertTrue(self.trial("t1")["idempotent"])
        with self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:  # same subject, task set, task and run under a new trial ID
            connection.execute("INSERT INTO benchmark_trials(trial_id,payload_sha256,payload_json,subject_id,subject_digest,task_set_id,task_set_record_digest,task_digest,run_id,source,outcome,recorded_at,recorded_by,reason) "
                               "SELECT 'dup',?,payload_json,subject_id,subject_digest,task_set_id,task_set_record_digest,task_digest,run_id,source,outcome,recorded_at,recorded_by,reason FROM benchmark_trials", (digest("dup"),))

    def test_annotations_append_human_rework_later_without_touching_the_trial(self) -> None:
        self.subject(); self.task_set(); self.trial("t1"); self.trial("t2", task=1)
        before = self.rows("benchmark_trials")
        self.assertEqual({"annotated": 0, "unannotated": 2, "rework_required": 0}, {k: v for k, v in self.harness.summarize("orbit-subject")["human_rework"].items() if k != "rework_minutes"})
        self.harness.record_annotation(annotation_id="a1", trial_id="t1", rework_required=True, rework_minutes=None, note="rewrote the error handling", actor="reviewer-one", reason="post-merge review")
        self.harness.record_annotation(annotation_id="a2", trial_id="t2", rework_required=True, rework_minutes=12, note=None, actor="reviewer-one", reason="post-merge review")
        self.harness.record_annotation(annotation_id="a3", trial_id="t2", rework_required=False, rework_minutes=None, note="turned out fine", actor="reviewer-one", reason="second look")
        self.assertEqual(before, self.rows("benchmark_trials"), "annotating never changes a trial")
        rework = self.harness.summarize("orbit-subject")["human_rework"]
        self.assertEqual((2, 0, 1), (rework["annotated"], rework["unannotated"], rework["rework_required"]), "the latest annotation per trial wins")
        self.assertEqual({"known": 0, "unknown": 2, "sum": None, "mean": None, "median": None}, rework["rework_minutes"], "unknown minutes are not zero")
        self.assertEqual(3, len(self.db.query("SELECT * FROM benchmark_annotations")))
        with self.assertRaisesRegex(ConfigurationError, "unknown"):
            self.harness.record_annotation(annotation_id="a4", trial_id="nope", rework_required=True, rework_minutes=1, note=None, actor="op", reason="r")
        with self.assertRaisesRegex(ConfigurationError, "only make sense"):
            self.harness.record_annotation(annotation_id="a5", trial_id="t1", rework_required=False, rework_minutes=9, note=None, actor="op", reason="r")


class SummaryAndCompareTests(HarnessWorld):
    def setUp(self) -> None:
        super().setUp()
        self.subject("orbit"); self.subject("quill"); self.task_set()
        # orbit: 3 trials; quill: 2 trials, on the same tasks.
        self.trial("o1", "orbit-subject", task=0, wall_clock_ms=100, retries=0)
        self.trial("o2", "orbit-subject", task=1, wall_clock_ms=300, retries=2, accepted=False, outcome="FAILURE", failure_class="FAILED_DETERMINISTIC_CHECK")
        self.trial("o3", "orbit-subject", task=2, wall_clock_ms=200, retries=1, accepted=None, outcome="UNKNOWN")
        self.trial("q1", "quill-subject", task=0, wall_clock_ms=50, retries=0)
        self.trial("q2", "quill-subject", task=1, wall_clock_ms=70, retries=0, failure_class=None)
        # G1 (FR-35): compare refuses subjects measured on different tasks, so the shared fixture measures both on every task.
        self.trial("q9", "quill-subject", task=2, wall_clock_ms=60, retries=0)

    def test_summaries_are_derived_never_stored_and_calling_them_changes_nothing(self) -> None:
        names = {row["name"] for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertFalse({n for n in names if re.search(r"summar|counter|rollup|aggregate", n)}, "no summary or counter table exists")
        before = {t: self.rows(t) for t in ("benchmark_subjects", "benchmark_task_sets", "benchmark_trials", "benchmark_annotations")}
        summary = self.harness.summarize("orbit-subject")
        self.assertEqual({"accepted": 1, "rejected": 1, "unknown": 1, "rate": 0.5}, summary["acceptance"])
        self.assertEqual({"known": 3, "unknown": 0, "sum": 600, "mean": 200.0, "median": 200}, summary["wall_clock_ms"])
        self.assertEqual({"known": 3, "unknown": 0, "sum": 3, "mean": 1.0, "median": 1}, summary["retries"])
        self.assertEqual({"FAILED_DETERMINISTIC_CHECK": 1}, summary["failure_classes"])
        self.assertEqual({"SUCCESS": 1, "FAILURE": 1, "UNKNOWN": 1}, summary["outcomes"])
        self.assertEqual({"reviewed": 0, "unreviewed": 3, "decisions": {}, "findings_total": None, "findings_mean": None}, summary["review"])
        self.trial("o4", "orbit-subject", task=0, run="run-2", wall_clock_ms=400)
        self.assertEqual(4, self.harness.summarize("orbit-subject")["trials"], "a later trial is reflected because the summary is recomputed")
        self.assertEqual(before["benchmark_trials"], self.rows("benchmark_trials")[:len(before["benchmark_trials"])], "earlier rows are untouched")
        self.assertEqual(before["benchmark_subjects"], self.rows("benchmark_subjects"))

    def test_compare_puts_subjects_measured_on_the_same_task_set_and_scorer_side_by_side(self) -> None:
        result = self.harness.compare(["orbit-subject", "quill-subject"], task_set_id="set-one")
        self.assertEqual({"orbit-subject", "quill-subject"}, {item["subject_id"] for item in result["subjects"]})
        self.assertEqual(set(result["basis"]), {"task_set_digest", "scorer_digest", "tasks_measured"})
        by_subject = {item["subject_id"]: item for item in result["subjects"]}
        self.assertEqual(200.0, by_subject["orbit-subject"]["wall_clock_ms"]["mean"]); self.assertEqual(60.0, by_subject["quill-subject"]["wall_clock_ms"]["mean"])
        # The same tasks and scorer recorded under another task set ID are the same basis.
        self.harness.record_task_set(task_set_id="set-twin", task_digests=self.tasks, scorer_id="exact-output", scorer_version="1", actor="op", reason="r")
        self.trial("q4", "quill-subject", task_set="set-twin", task=2, run="run-9")
        self.assertEqual(result["basis"], self.harness.compare(["orbit-subject", "quill-subject"])["basis"])

    def test_compare_refuses_subjects_measured_on_different_tasks_of_the_same_task_set(self) -> None:
        self.subject("quill", "quill-partial")
        self.trial("p1", "quill-partial", task=0)
        with self.assertRaisesRegex(ConfigurationError, "different tasks.*quill-partial: 2 of 3 tasks not measured"):
            self.harness.compare(["orbit-subject", "quill-partial"], task_set_id="set-one")
        self.trial("p2", "quill-partial", task=1); self.trial("p3", "quill-partial", task=2)
        self.assertEqual(3, self.harness.compare(["orbit-subject", "quill-partial"], task_set_id="set-one")["basis"]["tasks_measured"])

    def test_compare_refuses_a_different_task_set_or_scorer_in_plain_language(self) -> None:
        self.harness.record_task_set(task_set_id="set-other", task_digests=self.tasks[:2], scorer_id="exact-output", scorer_version="1", actor="op", reason="r")
        self.subject("quill", "quill-other")
        self.trial("x1", "quill-other", task_set="set-other", task=0)
        with self.assertRaisesRegex(ConfigurationError, "not measured on the same task set and scorer"):
            self.harness.compare(["orbit-subject", "quill-other"])
        self.harness.record_task_set(task_set_id="set-rescored", task_digests=self.tasks, scorer_id="exact-output", scorer_version="2", actor="op", reason="r")
        self.subject("quill", "quill-rescored")
        self.trial("y1", "quill-rescored", task_set="set-rescored", task=0)
        with self.assertRaisesRegex(ConfigurationError, "not measured on the same task set and scorer"):
            self.harness.compare(["orbit-subject", "quill-rescored"])
        # A subject measured on two different bases cannot be compared without naming one.
        self.trial("o9", "orbit-subject", task_set="set-rescored", task=1, run="run-3")
        with self.assertRaisesRegex(ConfigurationError, "not measured on the same task set"):
            self.harness.compare(["orbit-subject", "quill-subject"])
        self.assertEqual(2, len(self.harness.compare(["orbit-subject", "quill-subject"], task_set_id="set-one")["subjects"]), "naming the shared task set resolves it")
        with self.assertRaisesRegex(ConfigurationError, "at least two"):
            self.harness.compare(["orbit-subject", "orbit-subject"])
        with self.assertRaisesRegex(ConfigurationError, "unknown"):
            self.harness.compare(["orbit-subject", "ghost"])
        self.subject("quill", "quill-empty")
        with self.assertRaisesRegex(ConfigurationError, "no trials"):
            self.harness.compare(["orbit-subject", "quill-empty"])

    def test_historical_comparisons_are_preserved_by_later_records(self) -> None:
        first = json.dumps(self.harness.compare(["orbit-subject", "quill-subject"], task_set_id="set-one"), sort_keys=True)
        self.harness.record_task_set(task_set_id="set-later", task_digests=self.tasks[:1], scorer_id="other", scorer_version="9", actor="op", reason="r")
        self.trial("late", "orbit-subject", task_set="set-later", task=0, run="run-late")
        self.subject("orbit", "orbit-v2", version="2.0")
        self.assertEqual(first, json.dumps(BenchmarkHarness(self.db).compare(["orbit-subject", "quill-subject"], task_set_id="set-one"), sort_keys=True))


class NonPromotionTests(HarnessWorld):
    GUARDED = ("adapter_enablement_events", "fleet_manifests", "fleet_activation_events", "fleet_override_events", "qualification_records", "qualification_events",
               "worker_capabilities", "capability_claims", "assistant_adapter_profiles", "runtime_adapter_profiles", "adapter_conformance_intents", "adapter_conformance_events",
               "environment_specs", "endpoint_manifest_imports", "policy_profiles", "review_decisions")

    def snapshot(self) -> dict[str, list]:
        return {table: self.rows(table) for table in self.GUARDED}

    def test_a_full_benchmark_flow_changes_no_enablement_fleet_qualification_or_capability_state(self) -> None:
        self.prove("orbit"); self.enable("orbit")
        selected = self.lifecycle.select("planner")
        before = self.snapshot()
        self.assertTrue(before["adapter_enablement_events"] and before["fleet_activation_events"] and before["qualification_records"], "the guard is not vacuous")
        self.subject("orbit"); self.subject("quill"); self.task_set()
        for index, key in enumerate(("orbit", "quill")):
            self.trial(f"t{index}", key + "-subject", wall_clock_ms=10, retries=0)
        self.harness.record_annotation(annotation_id="a1", trial_id="t0", rework_required=True, rework_minutes=3, note=None, actor="op", reason="r")
        self.harness.summarize("orbit-subject"); self.harness.compare(["orbit-subject", "quill-subject"])
        self.assertEqual(before, self.snapshot())
        self.assertEqual(selected.adapter_id, self.lifecycle.select("planner").adapter_id)
        self.assertIsNone(self.lifecycle.select("reviewer"), "a benchmark can never enable the reviewer that was never enabled")
        self.assertEqual("NONE", self.lifecycle.probe(self.adapters["quill"][0])["state"])

    def test_the_harness_has_no_writer_for_authority_tables_structurally(self) -> None:
        source = Path(benchmark_harness.__file__).read_text(encoding="utf-8")
        written = set(re.findall(r"(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+(\{?\w+)", source, flags=re.I))
        self.assertTrue(written, "the scan found the recorder's writes")
        self.assertTrue(all(name.startswith("benchmark_") or name == "{table" for name in written), written)
        imported = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0] or node.names[0].name)
        modules = {m for m in re.findall(r"from \.(\w+) import", source)}
        self.assertFalse(modules & {"adapter_lifecycle", "fleet_lifecycle", "contract_ledger", "capabilities", "capacity", "adapter_ledger", "controller"}, modules)
        self.assertTrue(all(call in {"benchmark_subjects", "benchmark_task_sets", "benchmark_trials", "benchmark_annotations"} for call in re.findall(r'_append\(connection, "(\w+)"', source)))


class CliTests(HarnessWorld):
    def test_cli_records_subject_task_set_trial_annotation_and_compares_read_only(self) -> None:
        common = ["--actor", "operator-one", "--reason", "fixture"]
        for key in ("orbit", "quill"):
            code, out = self.run_cli("benchmark", "subject", "--subject-id", key + "-subject", "--adapter-id", self.adapters[key][0], "--version", "1.0", *common)
            self.assertEqual((0, False), (code, out["idempotent"]))
        digests = [item for task in self.tasks for item in ("--task-digest", task)]
        self.assertEqual(0, self.run_cli("benchmark", "task-set", "--task-set-id", "set-one", *digests, "--scorer-id", "exact-output", "--scorer-version", "1", *common)[0])
        for key, wall in (("orbit", "120"), ("quill", "80")):
            code, _ = self.run_cli("benchmark", "trial", "--trial-id", "t-" + key, "--subject-id", key + "-subject", "--task-set-id", "set-one", "--task-digest", self.tasks[0], "--run-id", "run-1",
                                   "--outcome", "SUCCESS", "--accepted", "yes", "--wall-clock-ms", wall, "--retries", "0", *common)
            self.assertEqual(0, code)
        code, out = self.run_cli("benchmark", "trial", "--trial-id", "t-bare", "--subject-id", "orbit-subject", "--task-set-id", "set-one", "--task-digest", self.tasks[1], "--run-id", "run-1", *common)
        self.assertEqual(1, code); self.assertIn("--attempt-id", out["error"]["message"])
        code, out = self.run_cli("benchmark", "trial", "--trial-id", "t-cost", "--subject-id", "orbit-subject", "--task-set-id", "set-one", "--task-digest", self.tasks[1], "--run-id", "run-1",
                                 "--outcome", "FAILURE", "--accepted", "no", "--cost-minor", "4", *common)
        self.assertEqual(1, code); self.assertIn("currency", out["error"]["message"])
        self.assertEqual(0, self.run_cli("benchmark", "annotate", "--annotation-id", "a1", "--trial-id", "t-orbit", "--rework", "yes", "--minutes", "7", "--note", "reworked", *common)[0])
        with sqlite3.connect(self.db.path) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        before = self.rows("benchmark_trials")
        code, out = self.run_cli("benchmark", "compare", "--subject-id", "orbit-subject", "--subject-id", "quill-subject")
        self.assertEqual(0, code)
        by_subject = {item["subject_id"]: item for item in out["subjects"]}
        self.assertEqual((120.0, 80.0, 1), (by_subject["orbit-subject"]["wall_clock_ms"]["mean"], by_subject["quill-subject"]["wall_clock_ms"]["mean"], by_subject["orbit-subject"]["human_rework"]["rework_required"]))
        self.assertEqual(before, self.rows("benchmark_trials"))
        # A mismatched basis is refused with exit code 1.
        self.assertEqual(0, self.run_cli("benchmark", "task-set", "--task-set-id", "set-two", "--task-digest", self.tasks[0], "--scorer-id", "exact-output", "--scorer-version", "1", *common)[0])
        self.assertEqual(0, self.run_cli("benchmark", "subject", "--subject-id", "quill-second", "--adapter-id", self.adapters["quill"][0], "--version", "1.1", *common)[0])
        self.assertEqual(0, self.run_cli("benchmark", "trial", "--trial-id", "t-second", "--subject-id", "quill-second", "--task-set-id", "set-two", "--task-digest", self.tasks[0], "--run-id", "run-1", "--outcome", "SUCCESS", *common)[0])
        with sqlite3.connect(self.db.path) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        code, out = self.run_cli("benchmark", "compare", "--subject-id", "orbit-subject", "--subject-id", "quill-second")
        self.assertEqual(1, code); self.assertIn("not measured on the same task set and scorer", out["error"]["message"])

    def test_the_existing_platform_pack_commands_still_work(self) -> None:
        code, out = self.run_cli("benchmark", "packs")
        self.assertEqual((0, "platform-quick-v1"), (code, out["pack_id"]))


class AttemptTrialTests(ReviewWorld):
    """A trial derived from a real controller attempt, its review decision, and its retry history."""

    def setUp(self) -> None:
        super().setUp()
        self.lifecycle.register(self.profile_object("peer"), profile_type="assistant", actor="operator-one", reason="fixture")
        self.harness = BenchmarkHarness(self.db)
        self.task = digest("brief-one")
        self.harness.record_subject(subject_id="peer-subject", profile_type="ASSISTANT", adapter_id=self.adapters["peer"][0], version="1", actor="op", reason="r")
        self.harness.record_task_set(task_set_id="set-one", task_digests=[self.task], scorer_id="controller-acceptance", scorer_version="1", actor="op", reason="r")

    def bind_to_peer(self, receipt: dict) -> None:
        """Fixture preparation: the attempt was dispatched on the capability the peer subject's adapter is qualified for."""
        capability = self.adapters["peer"][1]
        with self.db.transaction() as connection:
            if connection.execute("SELECT 1 FROM worker_capabilities WHERE capability_id=?", (capability,)).fetchone() is None:
                columns = [row["name"] for row in connection.execute("PRAGMA table_info(worker_capabilities)")]
                selected = ",".join("?" if name == "capability_id" else name for name in columns)
                connection.execute(f"INSERT INTO worker_capabilities({','.join(columns)}) SELECT {selected} FROM worker_capabilities "
                                   "WHERE capability_id=(SELECT capability_id FROM capability_claims WHERE attempt_id=?)", (capability, receipt["attempt_id"]))
            connection.execute("UPDATE capability_claims SET capability_id=? WHERE attempt_id=?", (capability, receipt["attempt_id"]))

    def derive(self, receipt: dict, trial_id: str = "from-attempt", *, bind: bool = True):
        if bind:
            self.bind_to_peer(receipt)
        return self.harness.record_trial_from_attempt(trial_id=trial_id, subject_id="peer-subject", task_set_id="set-one", task_digest=self.task, run_id="run-" + trial_id,
                                                      attempt_id=receipt["attempt_id"], actor="op", reason="r")

    def test_a_reviewed_attempt_yields_outcome_retries_and_review_data_from_controller_rows(self) -> None:
        receipt = self.candidate_attempt()
        router = LegacyReviewRouter(); router.legacy.return_value = (StructuredReview("PASS", "reviewed bounded patch", ("looks fine", "one nit"), ()), "CODEX", "gpt-5.6-sol")
        self.controller.review_router = router
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.derive(receipt)
        row = self.db.query("SELECT * FROM benchmark_trials WHERE trial_id='from-attempt'")[0]
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ATTEMPT", receipt["attempt_id"], "SUCCESS", 0, "PASS", 3, decision["decision_id"]),
                         (row["source"], row["attempt_id"], row["outcome"], row["retries"], row["review_decision"], row["review_findings_count"], row["review_decision_id"]))
        self.assertIsNone(row["accepted"], "READY_FOR_INTEGRATION is not acceptance, so acceptance stays unknown")
        self.assertIsNone(row["tokens_input"]); self.assertIsNone(row["cost_minor"])
        self.assertEqual({"reviewed": 1, "unreviewed": 0, "decisions": {"PASS": 1}, "findings_total": 3, "findings_mean": 3.0}, self.harness.summarize("peer-subject")["review"])

    def test_acceptance_and_failure_are_read_from_the_task_state_and_an_unfinished_attempt_is_refused(self) -> None:
        receipt = self.controller_tests.dispatch_run_owned(task_id="unfinished")
        with self.assertRaisesRegex(ConfigurationError, "not complete"):
            self.derive(receipt, "too-early")
        with self.assertRaisesRegex(ConfigurationError, "unknown"):
            self.harness.record_trial_from_attempt(trial_id="x", subject_id="peer-subject", task_set_id="set-one", task_digest=self.task, run_id="r", attempt_id="attempt-none", actor="op", reason="r")
        for state, accepted, outcome in (("ACCEPTED", 1, "SUCCESS"), ("FAILED", 0, "FAILURE"), ("CANCELED", 0, "CANCELED")):
            # Schema 41 makes one attempt exactly one trial, so each outcome is derived from its own attempt.
            with self.db.transaction() as connection:
                if state == "ACCEPTED":
                    target = receipt
                else:
                    target = {"task_id": f"clone-{state.lower()}", "attempt_id": f"attempt-clone-{state.lower()}"}
                    connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at,current_attempt) "
                                       "SELECT ?,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at,current_attempt FROM tasks WHERE task_id=?",
                                       (target["task_id"], receipt["task_id"]))
                    connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                                       "SELECT ?,?,attempt_number,?,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status FROM attempts WHERE attempt_id=?",
                                       (target["attempt_id"], target["task_id"], f"dispatch-clone-{state.lower()}", receipt["attempt_id"]))
                    columns = [row["name"] for row in connection.execute("PRAGMA table_info(capability_claims)")]
                    replaced = {"claim_id": "?", "task_id": "?", "attempt_id": "?"}
                    connection.execute(f"INSERT INTO capability_claims({','.join(columns)}) SELECT {','.join(replaced.get(name, name) for name in columns)} FROM capability_claims WHERE attempt_id=?",
                                       (f"claim-clone-{state.lower()}", target["task_id"], target["attempt_id"], receipt["attempt_id"]))
                connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, target["task_id"]))
            self.derive(target, "state-" + state.lower())
            row = self.db.query("SELECT accepted,outcome,retries FROM benchmark_trials WHERE trial_id=?", ("state-" + state.lower(),))[0]
            self.assertEqual((accepted, outcome, 0), tuple(row))

    def test_one_attempt_is_one_trial(self) -> None:
        """Schema 41: a second trial for the same attempt is refused in plain words; an identical replay is idempotent."""
        receipt = self.controller_tests.dispatch_run_owned(task_id="once")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='ACCEPTED' WHERE task_id=?", (receipt["task_id"],))
        first = self.derive(receipt, "only-trial")
        self.assertTrue(self.derive(receipt, "only-trial")["idempotent"])
        with self.assertRaisesRegex(ConfigurationError, "already backs benchmark trial 'only-trial'.*counted as one trial"):
            self.derive(receipt, "second-trial")
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM benchmark_trials WHERE attempt_id=?", (receipt["attempt_id"],))))
        self.assertFalse(first["idempotent"])
        with self.assertRaises(sqlite3.IntegrityError):  # the database enforces it as well, not only the controller
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO benchmark_trials SELECT NULL,'raw-dup',?,payload_json,subject_id,subject_digest,task_set_id,task_set_record_digest,task_digest,'raw-run',source,attempt_id,"
                                   "outcome,accepted,wall_clock_ms,retries,failure_class,review_decision_id,review_decision,review_findings_count,usage_observation_id,tokens_input,tokens_input_source,"
                                   "tokens_output,tokens_output_source,cost_minor,cost_currency,cost_minor_source,memory_bytes,memory_bytes_source,explicit_source_note,recorded_at,recorded_by,reason "
                                   "FROM benchmark_trials WHERE trial_id='only-trial'", ("f" * 64,))

    def _decision(self, connection, task_id: str, attempt_id: str, failure_class: str, action: str) -> None:
        connection.execute("INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,approval_required,status,created_at) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (f"d-{attempt_id}-{failure_class}", "1.0", task_id, attempt_id, failure_class, action, "fixture", "v", 0, 0, "APPLIED", NOW))

    def test_an_attempt_is_bound_to_the_subject_that_produced_it(self) -> None:
        receipt = self.controller_tests.dispatch_run_owned(task_id="bound")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='ACCEPTED' WHERE task_id=?", (receipt["task_id"],))
        # The attempt ran on the controller's own capability, not the capability this subject is qualified for.
        with self.assertRaisesRegex(ConfigurationError, "ran on capability 'local-small'.*subject 'peer-subject' is capability 'capability-peer'.*subject that produced"):
            self.derive(receipt, "wrong-subject", bind=False)
        self.bind_to_peer(receipt)
        with self.db.transaction() as connection:
            connection.execute("UPDATE capability_claims SET machine_id='elsewhere' WHERE attempt_id=?", (receipt["attempt_id"],))
        with self.assertRaisesRegex(ConfigurationError, "machine 'elsewhere'"):
            self.derive(receipt, "wrong-machine", bind=False)
        with self.db.transaction() as connection:
            connection.execute("UPDATE capability_claims SET machine_id='local' WHERE attempt_id=?", (receipt["attempt_id"],))
        self.derive(receipt, "right-subject", bind=False)
        body = json.loads(self.db.query("SELECT payload_json FROM benchmark_trials WHERE trial_id='right-subject'")[0]["payload_json"])
        self.assertEqual(("capability-peer", "local"), (body["attempt_capability_id"], body["attempt_machine_id"]))
        self.assertEqual(0, len(self.db.query("SELECT 1 FROM benchmark_trials WHERE trial_id IN ('wrong-subject','wrong-machine')")))

    def test_outcome_ignores_the_untrusted_worker_packet_status(self) -> None:
        receipt = self.controller_tests.dispatch_run_owned(task_id="packet")
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=?,completed_at=? WHERE attempt_id=?", (json.dumps({"status": "SUCCESS"}), NOW, receipt["attempt_id"]))
            connection.execute("UPDATE tasks SET state='BLOCKED' WHERE task_id=?", (receipt["task_id"],))
        self.derive(receipt, "packet-only")
        self.assertEqual("UNKNOWN", self.db.query("SELECT outcome FROM benchmark_trials WHERE trial_id='packet-only'")[0]["outcome"],
                         "a worker saying SUCCESS is not evidence; the controller never verified this attempt")

    def test_outcome_is_success_when_the_controller_verified_the_attempt(self) -> None:
        verified = self.controller_tests.dispatch_run_owned(task_id="verified")
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET verification_json=?,completed_at=? WHERE attempt_id=?", (json.dumps({"status": "VERIFIED"}), NOW, verified["attempt_id"]))
            connection.execute("UPDATE tasks SET state='BLOCKED' WHERE task_id=?", (verified["task_id"],))
        self.derive(verified, "controller-verified")
        self.assertEqual("SUCCESS", self.db.query("SELECT outcome FROM benchmark_trials WHERE trial_id='controller-verified'")[0]["outcome"])

    def test_failure_class_is_the_latest_decision_and_retries_exclude_rework(self) -> None:
        first = self.controller_tests.dispatch_run_owned(task_id="history")
        with self.db.transaction() as connection:
            for number, name in ((2, "second"), (3, "third")):
                connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                                   "SELECT ?,task_id,?,?,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status FROM attempts WHERE attempt_id=?",
                                   (f"attempt-{name}", number, f"dispatch-{name}", first["attempt_id"]))
            columns = [row["name"] for row in connection.execute("PRAGMA table_info(capability_claims)")]
            replaced = {"claim_id": "?", "attempt_id": "?"}
            connection.execute(f"INSERT INTO capability_claims({','.join(columns)}) SELECT {','.join(replaced.get(n, n) for n in columns)} FROM capability_claims WHERE attempt_id=?",
                               ("claim-third", "attempt-third", first["attempt_id"]))
            # attempt 1 was retried by the failure policy; attempt 2 was a rework attempt (no retry decision); attempt 3 ends in two decisions.
            self._decision(connection, first["task_id"], first["attempt_id"], "TIMEOUT", "RETRY")
            self._decision(connection, first["task_id"], "attempt-third", "FAILED_DETERMINISTIC_CHECK", "RETRY")
            self._decision(connection, first["task_id"], "attempt-third", "WORKER_CRASH", "FAIL")
            connection.execute("UPDATE tasks SET state='FAILED' WHERE task_id=?", (first["task_id"],))
        self.derive({"attempt_id": "attempt-third", "task_id": first["task_id"]}, "history-trial")
        row = self.db.query("SELECT retries,failure_class FROM benchmark_trials WHERE trial_id='history-trial'")[0]
        self.assertEqual((1, "WORKER_CRASH"), (row["retries"], row["failure_class"]))


if __name__ == "__main__":
    unittest.main()
