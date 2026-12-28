"""Slice 9 release-lane execution coverage.

These cases deliberately compose the established Slice-6 Controller fixtures;
they do not insert terminal task truth or bypass result verification.
"""
import unittest
import json
import hashlib
import os
import subprocess
from pathlib import Path
from unittest.mock import Mock

from forgecommand.controller import Controller
from tests.environment_advance_fixture import EnvironmentAdvanceFixture, run_hand_driven_test


def _base_case(name: str) -> None:
    # Imported here, not at module level, so this module does not collect (and rerun) the Slice-6 tests.
    from tests.test_slice6_environment_advance import EnvironmentAdvanceBoundaryTests
    run_hand_driven_test(EnvironmentAdvanceBoundaryTests, name)


def _composed_changed_successor(*, publish: bool) -> dict[str, object]:
    """Carry one two-repository execution through review and optional receipt."""
    case = EnvironmentAdvanceFixture("runTest")
    previous_dates = {
        name: os.environ.get(name)
        for name in ("GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE")
    }
    os.environ["GIT_AUTHOR_DATE"] = "2026-01-01T00:00:00+0000"
    os.environ["GIT_COMMITTER_DATE"] = "2026-01-01T00:00:00+0000"
    case.setUp()
    try:
        execution_id, successor_repo, root_id, successor_id, successor_repository_id = (
            case._queued_two_repository_execution()
        )
        default_refs = {
            str(repository): subprocess.check_output(
                ["git", "-C", str(repository), "rev-parse", "refs/heads/main"], text=True
            ).strip()
            for repository in (case.repo, successor_repo)
        }
        case._activate_eligible_fleet(
            reviewer=True,
            repository_access=("example/forgecommand", successor_repository_id),
        )

        def fake_start(**kwargs):
            with case.controller.db.transaction() as connection:
                connection.execute(
                    "UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?",
                    (kwargs["runner_id"],),
                )
            return "fake-session", None

        def release(attempt_id: str) -> None:
            with case.controller.db.transaction() as connection:
                connection.execute(
                    "UPDATE capability_claims SET state='RELEASED' WHERE attempt_id=?",
                    (attempt_id,),
                )
                connection.execute(
                    "UPDATE leases SET state='RELEASED' WHERE attempt_id=?",
                    (attempt_id,),
                )

        case.controller._start_acp_runtime = Mock(side_effect=fake_start)
        first = case.controller.environment_advance(execution_id)
        successor_first = next(item for item in first if item["node_id"] == successor_id)
        case.assertEqual(["DEPENDENCIES_PENDING"], successor_first["blocked"])

        root_attempt = case.controller.db.query(
            "SELECT * FROM attempts WHERE task_id=(SELECT task_id FROM environment_execution_nodes WHERE execution_id=? AND node_id=?)",
            (execution_id, root_id),
        )[0]
        root_template = json.loads(root_attempt["task_packet_json"])["result_template"]
        root_result = Path(root_attempt["result_path"])
        root_result.parent.mkdir(parents=True, exist_ok=True)
        root_result.write_text(json.dumps(case._complete_result(
            root_template, status="NO_CHANGE", base_sha=root_attempt["base_sha"],
        )))
        case.controller._release_acp_result_ownership_for_verification = release
        case.controller.environment_advance(execution_id)

        successor_attempt = case.controller.db.query(
            "SELECT * FROM attempts WHERE task_id=(SELECT task_id FROM environment_execution_nodes WHERE execution_id=? AND node_id=?)",
            (execution_id, successor_id),
        )[0]
        successor_worktree = Path(case.controller.db.query(
            "SELECT worktree_path FROM worktrees WHERE attempt_id=?",
            (successor_attempt["attempt_id"],),
        )[0]["worktree_path"])
        changed = successor_worktree / "src" / "fixture.py"
        changed.write_text("value = 'qualified-change'\n")
        successor_template = json.loads(successor_attempt["task_packet_json"])["result_template"]
        successor_result = Path(successor_attempt["result_path"])
        successor_result.parent.mkdir(parents=True, exist_ok=True)
        successor_result.write_text(json.dumps(case._complete_result(
            successor_template,
            status="SUCCESS",
            base_sha=successor_attempt["base_sha"],
            changed_files=["src/fixture.py"],
        )))
        case.controller.environment_review_runner = Mock(return_value={
            "decision": "PASS", "summary": "independent review",
            "findings": [], "rework_instructions": [],
        })
        case.controller.environment_advance(execution_id)

        successor_task = case.controller.db.query(
            "SELECT task_id,state FROM tasks WHERE task_id=?", (successor_attempt["task_id"],)
        )[0]
        case.assertEqual("HUMAN_APPROVAL_REQUIRED", successor_task["state"])
        invocation = case.controller.db.query(
            "SELECT invocation_id,executor_identity_digest,reviewer_identity_digest,evidence_digest FROM environment_review_invocations WHERE execution_id=? AND node_id=?",
            (execution_id, successor_id),
        )[0]
        case.assertNotEqual(invocation["executor_identity_digest"], invocation["reviewer_identity_digest"])
        case.assertEqual(1, len(case.controller.db.query(
            "SELECT * FROM integration_jobs WHERE task_id=?", (successor_attempt["task_id"],)
        )))
        before_restart = case.controller.environment_execution_status(execution_id)["state"]
        restarted = Controller.from_root(case.controller_root)
        case.assertEqual(before_restart, restarted.environment_execution_status(execution_id)["state"])

        if publish:
            subprocess.run(
                ["git", "-C", str(successor_repo), "remote", "add", "origin", "LOCAL_ONLY_PENDING_REVIEW"],
                check=True,
            )
            plan = case.controller.environment_publication_plan(
                execution_id, successor_id, remote="origin",
                ref="refs/heads/workstation-1.0-fixture", expected_ref_sha="ABSENT",
                actor="release-operator",
            )
            approved = case.controller.approve_environment_publication_local(
                plan, confirm=plan["plan_digest"], actor="release-operator",
                reason="local fixture approval",
            )
            case.assertEqual("READY_FOR_MANUAL_PUBLICATION", approved["task_state"])
            case.assertFalse(approved["published"])
            recorded = case.controller.attest_environment_publication(
                approved["intent_id"], idempotency_key="release-attestation",
                attestation="operator executed reviewed fixture command",
                actor="release-operator", reason="fixture receipt",
            )
            case.assertEqual("RECORDED", recorded["receipt_state"])
            integration_sha = case.controller.db.query(
                "SELECT integration_sha FROM environment_publication_intents WHERE intent_id=?",
                (approved["intent_id"],),
            )[0]["integration_sha"]
            case.controller._publication_exact_ref_observer = Mock(
                return_value={"outcome": "OBSERVED", "sha": integration_sha}
            )
            verified = case.controller.verify_environment_publication(
                approved["intent_id"], idempotency_key="release-verification",
                actor="release-operator", reason="independent fixture observation",
            )
            case.assertEqual("VERIFIED", verified["receipt_state"])
            case.assertEqual([], case.controller.db.query("SELECT * FROM remote_operations"))

        for repository in (case.repo, successor_repo):
            case.assertEqual(
                default_refs[str(repository)],
                subprocess.check_output(
                    ["git", "-C", str(repository), "rev-parse", "refs/heads/main"], text=True
                ).strip(),
            )
        event_types = [
            str(row["event_type"])
            for row in case.controller.db.query(
                "SELECT event_type FROM environment_execution_events WHERE execution_id=? ORDER BY sequence_id",
                (execution_id,),
            )
        ]
        receipt_states = [
            str(row["receipt_state"])
            for row in case.controller.db.query(
                "SELECT receipt_state FROM manual_publication_records ORDER BY sequence_id"
            )
        ]
        integration = case.controller.db.query(
            "SELECT integration_sha FROM integration_jobs WHERE task_id=?", (successor_attempt["task_id"],)
        )[0]["integration_sha"]
        integration_tree = subprocess.check_output(
            ["git", "-C", str(successor_repo), "rev-parse", f"{integration}^{{tree}}"], text=True
        ).strip()
        normalized_review_digest = hashlib.sha256(json.dumps({
            "base_shas": {
                "predecessor": root_attempt["base_sha"],
                "successor": successor_attempt["base_sha"],
            },
            "integration_tree_sha": integration_tree,
            "executor_identity_digest": invocation["executor_identity_digest"],
            "reviewer_identity_digest": invocation["reviewer_identity_digest"],
            "decision": "PASS",
            "changed_files": ["src/fixture.py"],
        }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        projection = {
            "schema_version": "1.0", "execution_id_role": "environment-execution",
            "node_roles": {"predecessor": root_id, "successor": successor_id},
            "attempt_roles": {"predecessor": root_attempt["attempt_id"], "successor": successor_attempt["attempt_id"]},
            "base_shas": {"predecessor": root_attempt["base_sha"], "successor": successor_attempt["base_sha"]},
            "integration_tree_sha": integration_tree,
            "reviewer_identity_digest": invocation["reviewer_identity_digest"],
            "review_evidence_digest": normalized_review_digest,
            "publication_intent": {"present": publish}, "publication_receipt": {"present": publish},
        }
        if (not isinstance(execution_id, str) or not execution_id or any(not isinstance(value, str) or len(value) != 40 for value in (root_attempt["base_sha"], successor_attempt["base_sha"], integration))
                or any(set(value) - set("0123456789abcdef") for value in (root_attempt["base_sha"], successor_attempt["base_sha"], integration))
                or any(len(invocation[key]) != 64 for key in ("executor_identity_digest", "reviewer_identity_digest", "evidence_digest"))):
            raise AssertionError("release fixture identity projection is malformed")
        result = {
            "schema_version": "1.0",
            "publish": publish,
            "task_states": sorted(
                str(row["state"]) for row in case.controller.db.query("SELECT state FROM tasks")
            ),
            "event_type_counts": {
                value: event_types.count(value) for value in sorted(set(event_types))
            },
            "attempt_count": len(case.controller.db.query("SELECT attempt_id FROM attempts")),
            "review_invocation_count": len(case.controller.db.query(
                "SELECT invocation_id FROM environment_review_invocations"
            )),
            "integration_job_count": len(case.controller.db.query(
                "SELECT integration_job_id FROM integration_jobs"
            )),
            "receipt_states": receipt_states,
            "remote_operation_count": len(case.controller.db.query("SELECT * FROM remote_operations")),
            "default_refs_unchanged": True,
            "identity_projection": projection,
        }
        handoff = {
            # This is the immutable CI-07 stopping point, before the optional
            # local publication approval mutates the successor task state.
            "schema_version": "1.0", "execution_id": execution_id, "node_ids": {"predecessor": root_id, "successor": successor_id},
            "task_ids": {"predecessor": root_attempt["task_id"], "successor": successor_attempt["task_id"]},
            "attempt_ids": {"predecessor": root_attempt["attempt_id"], "successor": successor_attempt["attempt_id"]},
            "base_shas": {"predecessor": root_attempt["base_sha"], "successor": successor_attempt["base_sha"]},
            "integration_sha": integration, "review_invocation_id": invocation["invocation_id"],
            "reviewer_identity_digest": invocation["reviewer_identity_digest"], "review_evidence_digest": invocation["evidence_digest"],
            "task_states": ["ACCEPTED", "HUMAN_APPROVAL_REQUIRED"],
            "event_type_counts": result["event_type_counts"], "attempt_count": result["attempt_count"],
            "review_invocation_count": result["review_invocation_count"], "integration_job_count": result["integration_job_count"],
            "identity_projection": {**projection, "publication_intent": {"present": False}, "publication_receipt": {"present": False}},
            "remote_operation_count": 0, "default_refs_unchanged": True,
        }
        result["publication_handoff_digest"] = hashlib.sha256(
            (json.dumps(handoff, sort_keys=True, separators=(",", ":")) + "\n").encode()
        ).hexdigest()
        result["publication_handoff"] = handoff
        return result
    finally:
        try:
            case.tearDown()
        finally:
            # setUp() is called by hand here, so its registered cleanups (including patches) are run by hand too.
            case.doCleanups()
        for name, value in previous_dates.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()  # D-013: these tests are not about qualification


class Slice9SingleRepositoryReleaseTests(unittest.TestCase):
    """CI-06: one repository, result-first NO_CHANGE, restart-safe completion."""

    def test_ci06_no_change_acceptance_restart_and_refs(self):
        _base_case("test_result_first_no_change_is_verified_once_then_completed_without_ref_or_remote_mutation")


class Slice9MultiRepositoryReleaseTests(unittest.TestCase):
    """CI-07: dependency DAG, independent review, repair bound, no legacy edge."""

    def test_ci07_two_repository_changed_successor_is_reviewed_integrated_and_stops_for_human(self):
        _composed_changed_successor(publish=False)

    def test_ci07_changed_successor_requires_distinct_reviewer_and_restart(self):
        _base_case("test_distinct_qualified_sol_reviewer_passes_before_shadow_integration_and_replays_exactly")

    def test_ci07_shared_repair_budget_has_no_third_attempt(self):
        _base_case("test_one_total_repair_grant_is_shared_then_exhausted_without_a_third_attempt")


class Slice9PublicationReleaseTests(unittest.TestCase):
    """CI-08: continue the exact two-repository vertical into manual receipts."""

    def test_ci08_changed_successor_continues_to_pending_recorded_and_verified(self):
        _composed_changed_successor(publish=True)

    def test_raw_handoff_identity_binds_one_actual_fixture(self):
        first = _composed_changed_successor(publish=False)
        second = _composed_changed_successor(publish=False)
        self.assertNotEqual(first["publication_handoff_digest"], second["publication_handoff_digest"])
