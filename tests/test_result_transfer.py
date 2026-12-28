"""Stage 9A: remote result transfer and quarantine (fake adapter, real Git bundles, no network)."""
from __future__ import annotations

import hashlib
import json
from contextlib import redirect_stdout
from io import StringIO
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand import result_transfer
from forgecommand.cli import main
from forgecommand.errors import ConductorError
from forgecommand.machines import InspectResult, InspectState, MachineAdapter
from forgecommand.result_transfer import QuarantineImporter, ResultManifest, normalize_result_manifest
from forgecommand.states import TaskState
from forgecommand.structured_agents import StructuredReview
from tests.fake_machine_adapter import FakeRemoteMachineAdapter, FakeRemoteRepository, RemoteResult
from tests.test_machine_dispatch import MachineFixture
from tests import fast_fixtures
from tests.job_world import LegacyReviewRouter


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class TransferFixture(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.remote = FakeRemoteRepository(self.repo, Path(self.temp.name) / "remote")
        self.task_id, self.receipt = self.dispatch_remote()
        self.attempt_id = str(self.receipt["attempt_id"])
        self.runner_id = str(self.receipt["runner_id"])
        attempt = self.one("SELECT task_packet_json,base_sha FROM attempts WHERE attempt_id=?", (self.attempt_id,))
        self.template = json.loads(attempt["task_packet_json"])["result_template"]
        self.assertEqual(self.remote.base, attempt["base_sha"])

    def build(self, files=None, **kwargs):
        self.remote.reset()
        files = files if files is not None else {"feature.txt": "remote change\n"}
        tip = self.remote.commit(files)
        return self.remote.result(
            tip, template=self.template, changed=kwargs.pop("changed", sorted(files)),
            runner_id=self.runner_id, dispatch_id=self.receipt["dispatch_id"], **kwargs,
        )

    def exit_with(self, result) -> None:
        self.adapter.results[("remote-one", self.runner_id)] = result
        self.adapter.runners[("remote-one", self.runner_id)].state = "EXITED"
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        self.assertEqual(1, len(outcome["result_pending"]))
        self.assertEqual(TaskState.RESULT_PENDING, self.one("SELECT state FROM tasks")["state"])

    def transfer(self, **kwargs):
        return self.controller.transfer_result(self.attempt_id, actor="operator", reason="test transfer")

    def transfer_row(self):
        return self.one("SELECT * FROM result_transfers WHERE attempt_id=?", (self.attempt_id,))

    def events(self) -> list[str]:
        return [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM result_transfer_events ORDER BY sequence_id")]

    def git_out(self, *args: str, cwd=None) -> str:
        return subprocess.run(["git", "-C", str(cwd or self.repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def transfer_dir(self, row) -> Path:
        return Path(self.controller.settings.results_dir).parent / "result-transfers" / row["transfer_id"]

    def transfer_files(self, row) -> list[str]:
        directory = self.transfer_dir(row)
        return sorted(path.name for path in directory.iterdir()) if directory.exists() else []

    def checkout_state(self) -> dict[str, str]:
        def git(*a):
            return subprocess.run(["git", "-C", str(self.repo), *a], check=True, capture_output=True, text=True).stdout
        return {"head": git("rev-parse", "HEAD"), "branches": git("for-each-ref", "refs/heads"), "status": git("status", "--porcelain"),
                "index": git("ls-files", "-s"), "symbolic": git("symbolic-ref", "HEAD")}


def local_branch_line(state: dict[str, str]) -> str:
    return next(line for line in state["branches"].splitlines() if "/agent/" in line or "refs/heads/agent/" in line)


def local_branch_line(state: dict[str, str]) -> str:
    return next(line for line in state["branches"].splitlines() if "refs/heads/agent/" in line)


class ValidTransferTests(TransferFixture):
    def test_valid_transfer_quarantines_and_reaches_a_controller_owned_candidate(self) -> None:
        result = self.build()
        self.exit_with(result)
        before = self.checkout_state()
        outcome = self.transfer()
        self.assertEqual("VERIFIED", outcome["outcome"], outcome)
        row = self.transfer_row()
        self.assertEqual("VERIFIED", row["state"])
        self.assertEqual(result.manifest.digest, row["manifest_digest"])
        self.assertEqual(result.manifest.candidate_sha, row["remote_candidate_sha"])
        self.assertEqual(result.manifest.tree_sha, row["remote_tree_sha"])
        self.assertEqual(result.manifest.bundle_sha256, row["artifact_sha256"])
        self.assertEqual(result.manifest.packet_sha256, row["packet_sha256"])
        self.assertEqual("remote-one", row["machine_id"])
        self.assertEqual(self.runner_id, row["source_runner_id"])
        ref = f"refs/forgecommand/quarantine/{self.attempt_id}"
        self.assertEqual(ref, row["quarantine_ref"])
        quarantined = subprocess.run(["git", "-C", str(self.repo), "rev-parse", ref], capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(result.manifest.candidate_sha, quarantined)
        # Quarantine import never touched HEAD, the index, or main; the only new branch is the controller's own candidate branch.
        after = self.checkout_state()
        for key in ("head", "status", "index", "symbolic"):
            self.assertEqual(before[key], after[key], key)
        self.assertEqual(sorted(before["branches"].splitlines() + [local_branch_line(after)]), sorted(after["branches"].splitlines()))
        # The controller's own candidate has the remote tree and a different identity.
        local = row["local_candidate_sha"]
        self.assertNotEqual(result.manifest.candidate_sha, local)
        self.assertEqual(result.manifest.tree_sha, self.git_out("rev-parse", f"{local}^{{tree}}"))
        self.assertEqual(local, self.one("SELECT result_commit_sha FROM attempts")["result_commit_sha"])
        self.assertEqual(self.remote.base, self.git_out("rev-parse", f"{local}^"))
        worktree = self.one("SELECT worktree_path,state FROM worktrees")
        self.assertFalse(worktree["worktree_path"].startswith("remote://"))
        self.assertTrue(Path(worktree["worktree_path"]).is_dir())
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM branches")))
        self.assertEqual("RELEASED", self.one("SELECT state FROM leases")["state"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual(TaskState.RESULT_PENDING, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual(["REQUESTED", "RECEIVED", "QUARANTINED", "VERIFIED"], self.events())
        stored = json.loads(self.one("SELECT result_packet_json FROM attempts")["result_packet_json"])
        self.assertEqual("", stored["result_commit_sha"])  # the remote SHA is provenance only
        self.assertEqual(["bundle", "packet.json"], self.transfer_files(row))
        self.assertEqual(0o700, os.stat(self.transfer_dir(row)).st_mode & 0o777)
        self.assertEqual(0o600, os.stat(self.transfer_dir(row) / "bundle").st_mode & 0o777)

    def test_transferred_candidate_follows_the_normal_gates_and_stops_at_human_approval(self) -> None:
        self.exit_with(self.build())
        self.transfer()
        argv: list[list[str]] = []
        real_run = subprocess.run

        def spy(command, *args, **kwargs):
            argv.append([str(item) for item in command] if isinstance(command, (list, tuple)) else [str(command)])
            return real_run(command, *args, **kwargs)

        with patch("subprocess.run", side_effect=spy):
            verified = self.controller.verify_attempt(self.attempt_id)
            self.assertEqual("AUTOMATED_REVIEW", verified["outcome"])
            router = LegacyReviewRouter()
            router.legacy.return_value = (StructuredReview("PASS", "reviewed bounded patch", (), ()), "CODEX", "reviewer-identity")
            self.controller.review_router = router
            self.assertEqual("PASS", self.controller.run_automated_review(self.attempt_id)["outcome"])
            self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.one("SELECT state FROM tasks")["state"])
            integrated = self.controller.integrate_task(self.task_id)
        self.assertEqual("SIMULATED", integrated["outcome"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.one("SELECT state FROM tasks")["state"])
        self.assertFalse(integrated["idempotent_replay"])
        job = self.one("SELECT verification_json FROM integration_jobs")
        self.assertFalse(json.loads(job["verification_json"])["real_branch_mutated"])
        self.assertFalse(json.loads(job["verification_json"])["remote_mutated"])
        # Review saw the controller-owned candidate, never the remote SHA.
        request = router.legacy.call_args.args[0]
        self.assertEqual(self.transfer_row()["local_candidate_sha"], request.candidate_sha)
        self.assertEqual("main", self.git_out("symbolic-ref", "--short", "HEAD"))
        self.assertFalse([item for item in argv if "push" in item])

    def test_remote_exit_evidence_digest_is_the_canonical_manifest_digest(self) -> None:
        result = self.build()
        self.exit_with(result)
        evidence = json.loads(self.one("SELECT evidence_json FROM runtime_runs")["evidence_json"])
        self.assertEqual(result.manifest.digest, evidence["remote_exit_evidence_digest"])
        self.assertEqual("sha256(canonical ResultManifest 1.0)", evidence["evidence_digest_definition"])
        canonical = json.dumps(result.manifest.canonical(), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), result.manifest.digest)

    def test_packet_only_result_without_code_change_ingests_at_the_base(self) -> None:
        self.remote.reset()
        result = self.remote.result(
            None, template=self.template, changed=[], status="NO_CHANGE", runner_id=self.runner_id,
            dispatch_id=self.receipt["dispatch_id"],
        )
        self.exit_with(result)
        outcome = self.transfer()
        self.assertEqual("VERIFIED", outcome["outcome"], outcome)
        row = self.transfer_row()
        self.assertEqual(result.manifest.packet_sha256, row["artifact_sha256"])
        self.assertIsNone(row["quarantine_ref"])
        self.assertIsNone(row["local_candidate_sha"])
        self.assertEqual(["REQUESTED", "RECEIVED", "VERIFIED"], self.events())
        self.assertEqual(self.remote.base, self.git_out("rev-parse", "HEAD", cwd=self.one("SELECT worktree_path FROM worktrees")["worktree_path"]))
        verified = self.controller.verify_attempt(self.attempt_id)
        self.assertNotEqual("REWORK", verified["outcome"], verified)

    def test_duplicate_transfer_is_an_idempotent_no_op_without_contacting_the_machine(self) -> None:
        self.exit_with(self.build())
        first = self.transfer()
        fetches, events = list(self.adapter.fetches), self.events()
        self.adapter.disconnect("remote-one")
        again = self.transfer()
        self.assertEqual("VERIFIED", again["outcome"])
        self.assertTrue(again["idempotent"])
        self.assertEqual(first["local_candidate_sha"], again["local_candidate_sha"])
        self.assertEqual(fetches, self.adapter.fetches)
        self.assertEqual(events, self.events())
        self.assertEqual(1, len(self.controller.db.query("SELECT 1 FROM result_transfers")))


class FaultyArtifactTests(TransferFixture):
    def _assert_rejected_and_retryable(self, code: str) -> None:
        row = self.transfer_row()
        self.assertEqual("REJECTED", row["state"])
        self.assertEqual(code, row["rejection_code"])
        self.assertTrue(row["rejection_reason"] is not None)
        self.assertEqual(TaskState.RESULT_PENDING, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM leases")["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])
        self.assertIsNone(self.one("SELECT result_packet_json FROM attempts")["result_packet_json"])
        self.assertTrue(self.one("SELECT worktree_path FROM worktrees")["worktree_path"].startswith("remote://"))
        self.assertEqual([], [name for name in self.transfer_files(row) if name.endswith(".partial")])
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM branches")))

    def test_corrupt_bytes_are_rejected_and_the_retry_succeeds(self) -> None:
        result = self.build()
        result.fault = "corrupt"
        self.exit_with(result)
        outcome = self.transfer()
        self.assertEqual("REJECTED", outcome["outcome"])
        self.assertEqual("DIGEST_MISMATCH", outcome["rejection_code"])
        self._assert_rejected_and_retryable("DIGEST_MISMATCH")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type IN ('RESULT_REJECTED','TASK_ACCEPTED')"))
        result.fault = None
        retried = self.transfer()
        self.assertEqual("VERIFIED", retried["outcome"], retried)
        row = self.transfer_row()
        self.assertEqual(2, row["attempt_count"])
        self.assertIsNone(row["rejection_code"])
        self.assertEqual(["REQUESTED", "REJECTED", "RETRY_REQUESTED", "RECEIVED", "QUARANTINED", "VERIFIED"], self.events())

    def test_a_git_timeout_or_os_error_in_quarantine_is_rejected_not_raised_and_the_retry_succeeds(self) -> None:
        # FR-01: only ConductorError used to be mapped; a TimeoutExpired/OSError escaped and stopped the pass.
        result = self.build()
        self.exit_with(result)
        for fault, code in ((subprocess.TimeoutExpired(["git", "bundle", "verify"], 300), "GIT_TIMEOUT"), (OSError("disk unavailable"), "LOCAL_IO")):
            with self.subTest(code=code):
                with patch.object(QuarantineImporter, "verify_bundle", side_effect=fault):
                    outcome = self.transfer()
                self.assertEqual(("REJECTED", code), (outcome["outcome"], outcome["rejection_code"]), outcome)
                self._assert_rejected_and_retryable(code)
        # The maintenance pass keeps going: reconciliation over the rejected transfer does not raise.
        self.controller.reconcile_runtime()
        with patch.object(QuarantineImporter, "verify_bundle", side_effect=subprocess.TimeoutExpired(["git"], 300)):
            self.assertEqual([], self.controller.reconcile_result_transfers())
        self.assertEqual("VERIFIED", self.transfer()["outcome"])

    def test_a_non_controller_exception_while_resuming_a_transfer_is_isolated_per_row(self) -> None:
        result = self.build()
        result.fault = "drop"
        self.exit_with(result)
        self.assertEqual("INTERRUPTED", self.transfer()["outcome"])
        self.assertEqual("REQUESTED", self.transfer_row()["state"])
        with patch.object(self.controller, "transfer_result", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertEqual([], self.controller.reconcile_result_transfers())
        self.assertEqual("REQUESTED", self.transfer_row()["state"])
        faults = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='CONTROLLER_PHASE_FAULT'")
        self.assertEqual(["reconcile_result_transfers.row"], [json.loads(row["details_json"])["phase"] for row in faults])
        result.fault = None
        self.assertEqual("VERIFIED", self.transfer()["outcome"])

    def test_adapter_evidence_after_the_task_left_running_is_refused_not_raised(self) -> None:
        # FR-01: the task moved to REWORK before the machine reported EXITED; _resolve_remote_lease used to raise
        # StateTransitionError out of every reconcile pass.
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='REWORK'")
        self.adapter.results[("remote-one", self.runner_id)] = self.build()
        self.adapter.runners[("remote-one", self.runner_id)].state = "EXITED"
        for _cycle in range(2):
            outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
            self.assertEqual([], outcome["result_pending"])
        self.assertEqual(TaskState.REWORK, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("ACTIVE", self.one("SELECT state FROM leases")["state"])  # the lease stays held
        refusals = self.controller.db.query("SELECT details_json,outcome_class FROM audit_events WHERE event_type='REMOTE_RECONCILE_REFUSED'")
        self.assertEqual(1, len(refusals), "the refusal is audited once per distinct situation")
        self.assertEqual("DENIED", refusals[0]["outcome_class"])
        self.assertEqual("REWORK", json.loads(refusals[0]["details_json"])["task_state"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='CONTROLLER_PHASE_FAULT'"))

    def test_truncated_stream_is_rejected_without_leaving_partial_bytes(self) -> None:
        result = self.build()
        result.fault = "truncated"
        self.exit_with(result)
        self.assertEqual("TRUNCATED", self.transfer()["rejection_code"])
        self._assert_rejected_and_retryable("TRUNCATED")

    def _oversize(self, fault: str) -> None:
        result = self.build()
        result.fault = fault
        self.exit_with(result)
        self.assertEqual("OVERSIZE", self.transfer()["rejection_code"])
        self._assert_rejected_and_retryable("OVERSIZE")
        directory = self.transfer_dir(self.transfer_row())
        self.assertFalse(any(path.stat().st_size > result.manifest.bundle_bytes for path in directory.iterdir() if path.name.startswith("bundle")))

    def test_stream_slightly_longer_than_declared_is_capped_and_rejected_as_oversize(self) -> None:
        self._oversize("oversize")

    def test_unbounded_stream_is_capped_at_the_declared_size(self) -> None:
        self._oversize("oversize_unbounded")

    def test_declared_size_over_the_controller_limit_is_rejected_before_any_bytes_move(self) -> None:
        self.exit_with(self.build())
        with patch.object(type(self.controller), "MAX_RESULT_BUNDLE_BYTES", 16):
            outcome = self.transfer()
        self.assertEqual("OVERSIZE", outcome["rejection_code"])
        self.assertEqual([], self.adapter.fetches)

    def test_connection_drop_leaves_a_requested_row_and_no_partial_file_then_resumes(self) -> None:
        result = self.build()
        result.fault = "drop"
        self.exit_with(result)
        outcome = self.transfer()
        self.assertEqual("INTERRUPTED", outcome["outcome"])
        row = self.transfer_row()
        self.assertEqual("REQUESTED", row["state"])
        self.assertEqual([], [name for name in self.transfer_files(row) if name.endswith(".partial")])
        self.assertEqual(TaskState.RESULT_PENDING, self.one("SELECT state FROM tasks")["state"])
        result.fault = None
        self.assertEqual("VERIFIED", self.transfer()["outcome"])

    def test_conflicting_manifest_is_terminal_and_uses_the_result_rejection_path(self) -> None:
        first = self.build()
        first.fault = "drop"
        self.exit_with(first)
        self.assertEqual("INTERRUPTED", self.transfer()["outcome"])
        second = self.build({"feature.txt": "a different remote result\n"})
        self.adapter.results[("remote-one", self.runner_id)] = second
        with self.controller.db.transaction() as connection:  # the machine re-reported a different exit digest
            connection.execute("UPDATE runtime_runs SET evidence_json=?", (json.dumps({"remote_exit_evidence_digest": second.manifest.digest}),))
        outcome = self.transfer()
        self.assertEqual("CONFLICT", outcome["outcome"])
        row = self.transfer_row()
        self.assertEqual(("REJECTED", "CONFLICTING_DIGEST"), (row["state"], row["rejection_code"]))
        self.assertEqual(first.manifest.digest, row["manifest_digest"])
        self.assertEqual(TaskState.REWORK, self.one("SELECT state FROM tasks")["state"])
        self.assertEqual("RESULT_REJECTED", self.one("SELECT status FROM attempts")["status"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM capability_claims")["state"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM leases")["state"])
        self.assertTrue(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type='RESULT_REJECTED'"))
        self.assertTrue(self.controller.db.query("SELECT 1 FROM retry_decisions"))
        self.assertIn("CONFLICT", self.events())
        with self.assertRaisesRegex(ConductorError, "not RESULT_PENDING"):
            self.transfer()


class MaliciousBundleTests(TransferFixture):
    """Every case is rejected with a stable code, leaves the task RESULT_PENDING, ingests nothing, and imports no branch."""

    def _rejected(self, result: RemoteResult, code: str) -> None:
        self.exit_with(result)
        before = self.checkout_state()
        outcome = self.transfer()
        self.assertEqual("REJECTED", outcome["outcome"], outcome)
        self.assertEqual(code, outcome["rejection_code"], outcome)
        row = self.transfer_row()
        self.assertEqual("REJECTED", row["state"])
        self.assertEqual(TaskState.RESULT_PENDING, self.one("SELECT state FROM tasks")["state"])
        self.assertIsNone(self.one("SELECT result_packet_json FROM attempts")["result_packet_json"])
        self.assertTrue(self.one("SELECT worktree_path FROM worktrees")["worktree_path"].startswith("remote://"))
        self.assertEqual(before, self.checkout_state())
        self.assertEqual("ACTIVE", self.one("SELECT state FROM capability_claims")["state"])

    def assemble(self, tip: str, changed: list[str], **kwargs) -> RemoteResult:
        return self.remote.result(tip, template=self.template, changed=changed, runner_id=self.runner_id,
                                  dispatch_id=self.receipt["dispatch_id"], **kwargs)

    def test_multiple_refs_are_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        data = self.remote.bundle_bytes(tip, extra_refs=(tip,))
        self.assertGreater(data.count(b" refs/heads/"), 1)
        self._rejected(self.assemble(tip, ["feature.txt"], bundle=data), "BUNDLE_HEADER")

    def test_extra_prerequisite_is_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        data = self.remote.bundle_bytes(tip)
        end = data.index(b"\n\n")
        forged = data[:end] + b"\n-" + self.remote.base.encode() + b" duplicate prerequisite" + data[end:]
        self._rejected(self.assemble(tip, ["feature.txt"], bundle=forged), "BUNDLE_HEADER")

    def test_wrong_prerequisite_is_rejected(self) -> None:
        self.remote.reset()
        first = self.remote.commit({"feature.txt": "one\n"})
        tip = self.remote.commit({"feature.txt": "two\n"})
        data = self.remote.bundle_bytes(tip, prerequisite=first)
        self._rejected(self.assemble(tip, ["feature.txt"], bundle=data), "BUNDLE_HEADER")

    def test_filtered_or_unknown_capability_is_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        data = self.remote.bundle_bytes(tip)
        forged = data.replace(b"# v2 git bundle\n", b"# v3 git bundle\n@filter=blob:none\n", 1)
        self._rejected(self.assemble(tip, ["feature.txt"], bundle=forged), "BUNDLE_HEADER")

    def test_two_commit_candidate_is_rejected(self) -> None:
        self.remote.reset()
        self.remote.commit({"feature.txt": "one\n"})
        tip = self.remote.commit({"feature.txt": "two\n"})
        self._rejected(self.assemble(tip, ["feature.txt"]), "ANCESTRY")

    def test_merge_candidate_is_rejected(self) -> None:
        self.remote.reset()
        self.remote.git("checkout", "-q", "-B", "side", self.remote.base)
        self.remote.commit({"feature.txt": "side\n"})
        self.remote.git("checkout", "-q", "-B", "main2", self.remote.base)
        self.remote.commit({"notes.txt": "main\n"})
        self.remote.git("merge", "-q", "--no-ff", "-m", "merge", "side")
        tip = self.remote.git("rev-parse", "HEAD")
        self._rejected(self.assemble(tip, ["feature.txt", "notes.txt"]), "ANCESTRY")

    def test_out_of_scope_path_is_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"other.txt": "outside the write scope\n"})
        self._rejected(self.assemble(tip, ["other.txt"]), "OUT_OF_SCOPE")

    def test_rename_out_of_scope_is_rejected_by_split_paths(self) -> None:
        self.remote.reset()
        self.remote.git("mv", "README.md", "feature.txt")
        self.remote.git("commit", "-q", "-m", "rename out of scope")
        tip = self.remote.git("rev-parse", "HEAD")
        self._rejected(self.assemble(tip, ["feature.txt"]), "OUT_OF_SCOPE")

    def test_out_of_scope_deletion_is_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"README.md": None})
        self._rejected(self.assemble(tip, ["README.md"]), "OUT_OF_SCOPE")

    def test_packet_files_that_differ_from_the_diff_are_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        self._rejected(self.assemble(tip, ["feature.txt", "extra.txt"]), "SCOPE_MISMATCH")

    def test_gitlink_is_rejected(self) -> None:
        self.remote.reset()
        self.remote.git("update-index", "--add", "--cacheinfo", f"160000,{self.remote.base},feature.txt")
        self.remote.git("commit", "-q", "-m", "submodule")
        tip = self.remote.git("rev-parse", "HEAD")
        self._rejected(self.assemble(tip, ["feature.txt"]), "GITLINK")

    def test_escaping_symlink_is_rejected(self) -> None:
        self.remote.reset()
        os.symlink("../../etc/passwd", self.remote.path / "feature.txt")
        self.remote.git("add", "feature.txt")
        self.remote.git("commit", "-q", "-m", "symlink")
        tip = self.remote.git("rev-parse", "HEAD")
        self._rejected(self.assemble(tip, ["feature.txt"]), "UNSAFE_SYMLINK")

    def test_symlink_into_git_metadata_is_rejected(self) -> None:
        self.remote.reset()
        os.symlink("sub/.git/hooks", self.remote.path / "feature.txt")
        self.remote.git("add", "feature.txt")
        self.remote.git("commit", "-q", "-m", "symlink into .git")
        tip = self.remote.git("rev-parse", "HEAD")
        self._rejected(self.assemble(tip, ["feature.txt"]), "UNSAFE_SYMLINK")

    def test_oversized_symlink_blob_is_rejected_without_being_read(self) -> None:
        self.remote.reset()
        blob = self.remote.git("hash-object", "-w", "--stdin", data=b"a" * 5000)
        self.remote.git("update-index", "--add", "--cacheinfo", f"120000,{blob},feature.txt")
        self.remote.git("commit", "-q", "-m", "huge symlink")
        tip = self.remote.git("rev-parse", "HEAD")
        reads: list[list[str]] = []
        real_run = subprocess.run

        def spy(command, *args, **kwargs):
            reads.append([str(item) for item in command] if isinstance(command, (list, tuple)) else [])
            return real_run(command, *args, **kwargs)

        self.exit_with(self.assemble(tip, ["feature.txt"]))
        with patch("subprocess.run", side_effect=spy):
            outcome = self.transfer()
        self.assertEqual(("REJECTED", "UNSAFE_SYMLINK"), (outcome["outcome"], outcome["rejection_code"]))
        self.assertTrue(any("cat-file" in argv and "-s" in argv for argv in reads))
        self.assertFalse(any("cat-file" in argv and "blob" in argv for argv in reads))

    def test_executable_repository_configuration_is_refused_before_the_untrusted_tree_is_checked_out(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        self.exit_with(self.assemble(tip, ["feature.txt"]))
        subprocess.run(["git", "-C", str(self.repo), "config", "--local", "core.hooksPath", "/nonexistent-hooks"], check=True)
        checkouts: list[str] = []
        real_run = subprocess.run

        def spy(command, *args, **kwargs):
            if isinstance(command, (list, tuple)) and "read-tree" in command:
                checkouts.append(" ".join(map(str, command)))
            return real_run(command, *args, **kwargs)

        with patch("subprocess.run", side_effect=spy):
            outcome = self.transfer()
        self.assertEqual("REJECTED", outcome["outcome"], outcome)
        self.assertEqual("LOCAL_TREE_MISMATCH", outcome["rejection_code"])
        self.assertEqual([], checkouts)
        self.assertIn("core.hookspath", str(outcome))
        self.assertNotIn("--unset", str(outcome))      # M2-INT7: the refusal is recorded in the transfer's words, never advice to edit the checkout

    def test_declared_tree_that_is_not_the_candidate_tree_is_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        other_tree = self.remote.git("rev-parse", f"{self.remote.base}^{{tree}}")
        self._rejected(self.assemble(tip, ["feature.txt"], tree_sha=other_tree), "TREE_MISMATCH")

    def test_packet_that_predeclares_an_unrelated_commit_is_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        self._rejected(self.assemble(tip, ["feature.txt"], packet_overrides={"result_commit_sha": "a" * 40}), "PACKET_INVALID")

    def test_packet_that_disagrees_with_the_manifest_about_changes_is_rejected(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        self._rejected(self.assemble(tip, [], status="NO_CHANGE"), "PACKET_MANIFEST_MISMATCH")

    def test_stale_quarantine_ref_with_other_content_is_not_overwritten(self) -> None:
        self.remote.reset()
        tip = self.remote.commit({"feature.txt": "one\n"})
        ref = f"refs/forgecommand/quarantine/{self.attempt_id}"
        subprocess.run(["git", "-C", str(self.repo), "update-ref", ref, self.remote.base], check=True)
        self.exit_with(self.assemble(tip, ["feature.txt"]))
        outcome = self.transfer()
        self.assertEqual("QUARANTINE_REF_CONFLICT", outcome["rejection_code"])
        self.assertEqual(self.remote.base, self.git_out("rev-parse", ref))


class RenameTransferTests(TransferFixture):
    write_scope = ("README.md", "feature.txt")

    def test_a_result_that_renames_a_file_is_accepted_through_the_quarantined_tree(self) -> None:
        self.remote.reset()
        self.remote.git("mv", "README.md", "feature.txt")
        self.remote.git("commit", "-q", "-m", "rename in scope")
        tip = self.remote.git("rev-parse", "HEAD")
        self.exit_with(self.remote.result(
            tip, template=self.template, changed=["README.md", "feature.txt"], runner_id=self.runner_id, dispatch_id=self.receipt["dispatch_id"]))
        outcome = self.transfer()
        self.assertNotEqual("LOCAL_TREE_MISMATCH", outcome.get("rejection_code"), outcome)
        self.assertEqual("VERIFIED", outcome["outcome"], outcome)


class AuthorizationTests(TransferFixture):
    def test_without_an_installed_adapter_the_message_is_plain_and_nothing_happens(self) -> None:
        self.exit_with(self.build())
        self.controller.machine_adapter = None
        with self.assertRaisesRegex(ConductorError, "No remote runtime adapter is installed"):
            self.transfer()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers"))

    def test_task_that_is_not_waiting_for_a_result_is_refused(self) -> None:
        with self.assertRaisesRegex(ConductorError, "not RESULT_PENDING"):
            self.transfer()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers"))

    def test_unknown_or_malformed_descriptions_are_refused_without_a_row(self) -> None:
        result = self.build()
        self.exit_with(result)
        for answer in (None, "garbage", {"x": 1}, ResultManifest("d", "r", "w", "nothex", 1, result.manifest.base_sha)):
            with self.subTest(answer=answer):
                with patch.object(self.adapter, "describe_result", return_value=answer):
                    with self.assertRaisesRegex(ConductorError, "unknown"):
                        self.transfer()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers"))
        self.assertEqual([], self.adapter.fetches)

    def test_description_that_does_not_match_the_exit_evidence_is_refused(self) -> None:
        result = self.build()
        self.exit_with(result)
        other = self.build({"feature.txt": "something else\n"})
        self.adapter.results[("remote-one", self.runner_id)] = other
        with self.assertRaisesRegex(ConductorError, "does not match the exit evidence"):
            self.transfer()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers"))

    def test_description_for_another_dispatch_or_base_is_refused(self) -> None:
        result = self.build()
        self.exit_with(result)
        forged = ResultManifest(**{**result.manifest.__dict__, "dispatch_id": "dispatch-other"})
        self.adapter.results[("remote-one", self.runner_id)] = RemoteResult(forged, result.bundle_bytes, result.packet_bytes)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE runtime_runs SET evidence_json=?", (json.dumps({"remote_exit_evidence_digest": forged.digest}),))
        with self.assertRaisesRegex(ConductorError, "does not match this attempt"):
            self.transfer()

    def test_unreachable_machine_changes_nothing(self) -> None:
        self.exit_with(self.build())
        self.adapter.disconnect("remote-one")
        with self.assertRaisesRegex(ConductorError, "could not be contacted"):
            self.transfer()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM result_transfers"))

    def test_suspended_or_unproven_lease_is_refused(self) -> None:
        self.exit_with(self.build())
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='SUSPENDED'")
        with self.assertRaisesRegex(ConductorError, "not ACTIVE"):
            self.transfer()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE leases SET state='ACTIVE'")
            connection.execute("UPDATE runtime_runs SET state='RUNNING'")
        with self.assertRaisesRegex(ConductorError, "not proven EXITED"):
            self.transfer()

    def test_requested_row_is_durable_before_any_bytes_move(self) -> None:
        self.exit_with(self.build())
        observed = {}
        real = self.adapter.fetch_result_artifact

        def spy(*args, **kwargs):
            rows = self.controller.db.query("SELECT state FROM result_transfers")
            observed["states"] = [row["state"] for row in rows]
            return real(*args, **kwargs)

        with patch.object(self.adapter, "fetch_result_artifact", side_effect=spy):
            self.transfer()
        self.assertEqual(["REQUESTED"], observed["states"])

    def test_adapter_protocol_has_no_push_ref_or_cleanup_method_and_no_push_subprocess_runs(self) -> None:
        names = {name for name in dir(MachineAdapter) if not name.startswith("_")}
        self.assertEqual({"readiness", "launch", "inspect", "request_stop", "describe_result", "fetch_result_artifact"}, names)
        self.assertFalse([name for name in names if any(word in name for word in ("push", "ref", "clean", "release", "delete"))])
        self.exit_with(self.build())
        seen: list[list[str]] = []
        real_run = subprocess.run

        def spy(command, *args, **kwargs):
            seen.append([str(item) for item in command] if isinstance(command, (list, tuple)) else [str(command)])
            return real_run(command, *args, **kwargs)

        with patch("subprocess.run", side_effect=spy):
            self.transfer()
        self.assertTrue(seen)
        self.assertFalse([argv for argv in seen if "push" in argv or "remote" in argv or "ls-remote" in argv])

    def test_repo_hooks_do_not_run_during_the_transfer(self) -> None:
        marker = Path(self.temp.name) / "hook.marker"
        for name in ("post-checkout", "reference-transaction", "post-merge", "pre-commit", "commit-msg"):
            hook = self.repo / ".git" / "hooks" / name
            hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
            hook.chmod(0o755)
        self.exit_with(self.build())
        self.assertEqual("VERIFIED", self.transfer()["outcome"])
        self.assertFalse(marker.exists())


class ResumeTests(TransferFixture):
    def _reopen(self):
        del self.controller
        self.controller = self._open()
        self.controller.machine_adapter = self.adapter

    def test_restart_after_a_crash_mid_stream_discards_the_partial_file_and_resumes(self) -> None:
        result = self.build()
        result.fault = "drop"
        self.exit_with(result)
        self.assertEqual("INTERRUPTED", self.transfer()["outcome"])
        row = self.transfer_row()
        stale = self.transfer_dir(row) / "bundle.partial"
        stale.write_bytes(b"half a bundle left by a crash")
        result.fault = None
        self._reopen()
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        # Stage 18a: the controller itself resumes the interrupted transfer when reconciling the remote step (or, for a row it does not own, the transfer reconciliation does).
        self.assertEqual(1, len(outcome["transferred"]) + len(outcome["result_transfers_resumed"]))
        self.assertFalse(stale.exists())
        self.assertEqual("VERIFIED", self.transfer_row()["state"])
        self.assertIn("PARTIAL_DISCARDED", self.events())

    def test_restart_with_a_received_row_resumes_from_the_verified_files(self) -> None:
        self.exit_with(self.build())
        with patch.object(type(self.controller), "_quarantine_and_ingest", side_effect=RuntimeError("controller crashed")):
            with self.assertRaises(RuntimeError):
                self.transfer()
        self.assertEqual("RECEIVED", self.transfer_row()["state"])
        fetches = len(self.adapter.fetches)
        self._reopen()
        self.assertEqual([f"{self.attempt_id}:VERIFIED"], self.controller.reconcile_result_transfers())
        self.assertEqual(fetches, len(self.adapter.fetches))  # nothing was fetched twice
        self.assertEqual("VERIFIED", self.transfer_row()["state"])

    def test_restart_after_ingestion_but_before_finalization_completes_the_candidate(self) -> None:
        self.exit_with(self.build())
        with patch.object(type(self.controller), "finalize_candidate", side_effect=RuntimeError("controller crashed")):
            with self.assertRaises(RuntimeError):
                self.transfer()
        row = self.transfer_row()
        self.assertEqual("QUARANTINED", row["state"])
        self.assertIsNotNone(self.one("SELECT result_packet_json FROM attempts")["result_packet_json"])
        self.assertEqual("RELEASED", self.one("SELECT state FROM leases")["state"])
        self._reopen()
        self.assertEqual([f"{self.attempt_id}:VERIFIED"], self.controller.reconcile_result_transfers())
        done = self.transfer_row()
        self.assertEqual("VERIFIED", done["state"])
        self.assertEqual(self.remote.base, self.git_out("rev-parse", f"{done['local_candidate_sha']}^"))
        self.assertEqual(done["remote_tree_sha"], self.git_out("rev-parse", f"{done['local_candidate_sha']}^{{tree}}"))

    def test_restart_with_a_corrupted_received_artifact_fetches_again(self) -> None:
        self.exit_with(self.build())
        with patch.object(type(self.controller), "_quarantine_and_ingest", side_effect=RuntimeError("controller crashed")):
            with self.assertRaises(RuntimeError):
                self.transfer()
        bundle = self.transfer_dir(self.transfer_row()) / "bundle"
        original = bundle.read_bytes()
        # Flip every bit of the last byte.  Writing a fixed 0x00 left the bundle intact one time in 256 (when its checksum already ended in 0x00),
        # so the "corrupted" artifact verified and was not fetched again.
        bundle.write_bytes(original[:-1] + bytes([original[-1] ^ 0xFF]))
        self._reopen()
        self.assertEqual([f"{self.attempt_id}:VERIFIED"], self.controller.reconcile_result_transfers())
        self.assertEqual(2, len([item for item in self.adapter.fetches if item[2] == "bundle"]))

    def test_reconcile_without_an_adapter_leaves_open_rows_alone(self) -> None:
        result = self.build()
        result.fault = "drop"
        self.exit_with(result)
        self.transfer()
        self.controller.machine_adapter = None
        self.assertEqual([], self.controller.reconcile_result_transfers())
        self.assertEqual("REQUESTED", self.transfer_row()["state"])


class QuarantineImportTests(TransferFixture):
    def test_import_alone_leaves_branches_head_and_index_unchanged_and_is_create_only(self) -> None:
        result = self.build()
        bundle = Path(self.temp.name) / "candidate.bundle"
        bundle.write_bytes(result.bundle_bytes)
        before = self.checkout_state()
        importer = QuarantineImporter(self.controller.git)
        header = result_transfer.parse_bundle_header(bundle)
        importer.verify_bundle(self.repo, bundle)
        ref = "refs/forgecommand/quarantine/probe"
        importer.import_to_quarantine(self.repo, bundle, source_ref=header.refs[0][1], quarantine_ref=ref, candidate_sha=result.manifest.candidate_sha)
        importer.import_to_quarantine(self.repo, bundle, source_ref=header.refs[0][1], quarantine_ref=ref, candidate_sha=result.manifest.candidate_sha)
        self.assertEqual(before, self.checkout_state())
        self.assertEqual(result.manifest.candidate_sha, self.git_out("rev-parse", ref))
        self.assertEqual("", self.git_out("for-each-ref", "refs/heads/result", "refs/remotes"))
        self.assertFalse((self.repo / ".git" / "FETCH_HEAD").exists())


class ManifestTests(unittest.TestCase):
    BASE = "a" * 40

    def valid(self, **overrides) -> ResultManifest:
        fields = dict(dispatch_id="dispatch-1", source_runner_id="runner-1", source_worktree_id="wt-1",
                      packet_sha256="b" * 64, packet_bytes=10, base_sha=self.BASE, bundle_sha256="c" * 64, bundle_bytes=20,
                      candidate_sha="d" * 40, tree_sha="e" * 40)
        fields.update(overrides)
        return ResultManifest(**fields)

    def test_well_formed_manifests_are_kept_and_digest_is_stable(self) -> None:
        manifest = self.valid()
        self.assertEqual(manifest, normalize_result_manifest(manifest))
        self.assertEqual(manifest.digest, self.valid().digest)
        self.assertNotEqual(manifest.digest, self.valid(tree_sha="f" * 40).digest)
        packet_only = ResultManifest("d", "r", "w", "b" * 64, 5, self.BASE)
        self.assertEqual(packet_only, normalize_result_manifest(packet_only))
        self.assertEqual("b" * 64, packet_only.artifact_sha256)

    def test_canonical_form_validates_against_the_packaged_schema(self) -> None:
        from importlib.resources import files
        from jsonschema import Draft202012Validator
        schema = json.loads(files("forgecommand").joinpath("schemas", "result-manifest-v1.schema.json").read_text())
        validator = Draft202012Validator(schema)
        validator.validate(self.valid().canonical())
        validator.validate(ResultManifest("d", "r", "w", "b" * 64, 5, self.BASE).canonical())
        broken = self.valid().canonical()
        broken["extra"] = 1
        self.assertFalse(validator.is_valid(broken))
        half = self.valid().canonical()
        half["bundle_sha256"] = None
        self.assertFalse(validator.is_valid(half))

    def test_malformed_manifests_are_unknown(self) -> None:
        cases = [
            None, {}, "x", self.valid(packet_sha256="B" * 64), self.valid(packet_sha256="b" * 63), self.valid(base_sha="abc"),
            self.valid(candidate_sha=self.BASE), self.valid(candidate_sha="d" * 41), self.valid(tree_sha="E" * 40),
            self.valid(bundle_bytes=0), self.valid(bundle_bytes=True), self.valid(packet_bytes=0),
            self.valid(packet_bytes=result_transfer.MAX_PACKET_BYTES + 1), self.valid(object_format="md5"),
            self.valid(dispatch_id="bad id"), self.valid(source_runner_id=""), self.valid(bundle_sha256=None),
            self.valid(candidate_sha="d" * 64), self.valid(schema_version="2.0"),
            ResultManifest("d", "r", "w", "b" * 64, 5, self.BASE, "sha1", None, None, "d" * 40, None),
        ]
        for case in cases:
            with self.subTest(case=case):
                self.assertIsNone(normalize_result_manifest(case))


class ExitedEvidenceCompatibilityTests(TransferFixture):
    def test_inspect_still_requires_a_digest_shaped_value_and_the_digest_comes_from_the_manifest(self) -> None:
        result = self.build()
        self.adapter.results[("remote-one", self.runner_id)] = result
        self.adapter.runners[("remote-one", self.runner_id)].state = "EXITED"
        answer = self.adapter.inspect("remote-one", runner_id=self.runner_id, dispatch_id=self.receipt["dispatch_id"])
        self.assertEqual(InspectResult(InspectState.EXITED, result.manifest.digest), answer.normalized())


class ResultCliTests(TransferFixture):
    def run_cli(self, *argv: str) -> tuple[int, str]:
        output = StringIO()
        with redirect_stdout(output):
            status = main(["--root", str(self.root), "result", *argv])
        return status, output.getvalue()

    def state_files(self) -> dict[str, object]:
        """Logical database content (every table's rows): independent of WAL checkpoint timing from other connections."""
        import gc
        gc.collect()
        database = next((self.root / ".runtime" / "state").glob("controller.sqlite3"))
        with sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True) as connection:
            tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            return {name: [tuple(row) for row in connection.execute(f'SELECT * FROM "{name}"')] for name in tables}

    def test_transfer_without_an_installed_adapter_explains_and_touches_nothing(self) -> None:
        self.exit_with(self.build())
        before = self.state_files()
        with patch("forgecommand.controller.Controller.from_root", side_effect=AssertionError("controller must not load")):
            status, text = self.run_cli("transfer", "--attempt-id", self.attempt_id, "--actor", "operator", "--reason", "test")
        self.assertEqual(1, status)
        self.assertIn("No remote runtime adapter is installed", json.loads(text)["error"]["message"])
        self.assertEqual("NO_REMOTE_ADAPTER", json.loads(text)["error"]["code"])
        self.assertEqual(before, self.state_files())

    def test_transfer_with_an_installed_adapter_performs_the_authorized_transfer(self) -> None:
        self.exit_with(self.build())
        del self.controller  # the CLI opens its own controller on the same root
        with patch("forgecommand.cli._installed_machine_adapter", return_value=self.adapter):
            status, text = self.run_cli("transfer", "--attempt-id", self.attempt_id, "--actor", "operator", "--reason", "test")
        self.assertEqual(0, status, text)
        body = json.loads(text)
        self.assertEqual("VERIFIED", body["outcome"])
        self.assertEqual(self.attempt_id, body["attempt_id"])
        with patch("forgecommand.cli._installed_machine_adapter", return_value=self.adapter):
            status, text = self.run_cli("transfer", "--attempt-id", self.attempt_id, "--actor", "operator", "--reason", "again")
        self.assertEqual(0, status)
        self.assertTrue(json.loads(text)["idempotent"])

    def test_transfer_refusal_is_a_plain_language_error_with_a_nonzero_exit(self) -> None:
        del self.controller
        with patch("forgecommand.cli._installed_machine_adapter", return_value=self.adapter):
            status, text = self.run_cli("transfer", "--attempt-id", self.attempt_id, "--actor", "operator", "--reason", "too early")
        self.assertEqual(1, status)
        self.assertIn("not RESULT_PENDING", json.loads(text)["error"]["message"])

    def test_show_is_read_only_and_reports_state_events_and_rejection(self) -> None:
        result = self.build()
        result.fault = "corrupt"
        self.exit_with(result)
        self.transfer()
        del self.controller
        before = self.state_files()
        status, text = self.run_cli("show", "--attempt-id", self.attempt_id)
        self.assertEqual(0, status)
        body = json.loads(text)
        self.assertEqual("REJECTED", body["transfers"][0]["state"])
        self.assertEqual("DIGEST_MISMATCH", body["transfers"][0]["rejection_code"])
        self.assertIn("do not match the digest", body["transfers"][0]["rejection_explanation"])
        self.assertEqual(["REQUESTED", "REJECTED"], [event["event_type"] for event in body["transfers"][0]["events"]])
        self.assertEqual(before, self.state_files())
        status, text = self.run_cli("show", "--attempt-id", "attempt-unknown")
        self.assertEqual(0, status)
        self.assertEqual([], json.loads(text)["transfers"])
        self.assertEqual(before, self.state_files())

    def test_show_without_a_database_creates_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = StringIO()
            with redirect_stdout(output):
                status = main(["--root", str(Path(directory) / "none"), "result", "show", "--attempt-id", "a"])
            self.assertEqual(1, status)
            self.assertFalse((Path(directory) / "none").exists())


if __name__ == "__main__":
    unittest.main()
