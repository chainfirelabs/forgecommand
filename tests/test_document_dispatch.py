"""Stage 17c (D-036): what a worker gets and what verification refuses.

A task that belongs to a request with documents gets them as read-only reference files in its working copy, in a directory that version control ignores; the task packet names the
files (never carries them) and the person's directions.  Verification refuses a worker that added, removed or edited a reference file, and a candidate that carries the directory is
refused whatever its write scope says.  Real Git, real working copies; the runtime is the fake the controller tests use.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand.documents import REFERENCE_DIRECTORY, REFERENCE_PATH, SKILL_PATH, Documents
from forgecommand.errors import ConductorError, ValidationFailure, WriteScopeViolation
from forgecommand.orchestration import PlanSpec
from forgecommand.packets import atomic_write_json
from forgecommand.steering import Directions
from tests import fast_fixtures
from tests.cloud_fixtures import allow_cloud
from tests.test_documents import PDF, PLAN, PNG

REQUEST = "rq-0123456789abcdef"
DIRECTION = "Use the existing helper."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class DispatchWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        allow_cloud(self.controller.db)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True)
        self.documents = Documents(self.controller.db, lambda: self.controller.settings)
        self.started: list[str] = []
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda *args, **kwargs: self.started.append("started") or {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        patcher = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    # ---- helpers
    def plan(self, task_name: str = "change", path: str = "feature.txt") -> tuple[str, str]:
        brief = TaskBrief.legacy(task_id=task_name, repository_id="example/forgecommand", objective="change one bounded file", write_scope=[path], checks=[],
                                 created_at=datetime.now(UTC).isoformat(), submitter_identity="planner")
        spec = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "planner/1", "brief_digest": brief.digest, "repository_id": brief.repository_id,
            "nodes": [{"node_id": "change", "task_type": "implementation", "title": "change one bounded file", "objective": brief.goal, "dependencies": [], "read_scope": [path],
                       "write_scope": [path], "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 32768, "slots": 1, "checks": [],
                       "required_inputs": ["brief"], "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "bounded candidate"}]}]})
        submitted = self.controller.submit_objective(
            brief, risk_class="LOW", plan_spec=spec,
            structured_invocation={"request_digest": "a" * 64, "output_digest": "b" * 64, "mode": "CODEX", "planner_identity": "planner/1", "model_identity": "model-1", "fallback_from": None})
        task_id = self.controller.db.query("SELECT task_id FROM plan_nodes WHERE plan_id=?", (submitted["plan_id"],))[0]["task_id"]
        self.controller.refresh_ready()
        return submitted["plan_id"], task_id

    def attach(self, *files: tuple[str, bytes], plan_id: str | None = None) -> None:
        ids = [self.documents.upload("alex-phone", name, None, data)["document_id"] for name, data in files]
        self.documents.attach("alex-phone", REQUEST, ids)
        if plan_id:
            self.documents.link_plan(REQUEST, plan_id)

    def dispatch(self, task_id: str) -> dict:
        return self.controller.dispatch_task(task_id)

    def git(self, *args: str, cwd: Path | None = None) -> str:
        return subprocess.run(["git", "-C", str(cwd or self.repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def finish_without_change(self, receipt: dict) -> dict:
        attempt = self.controller.db.query("SELECT base_sha,result_path,task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        packet = json.loads(attempt["task_packet_json"])["result_template"]
        packet.update(schema_version="1.0", task_id=receipt["task_id"], attempt_id=receipt["attempt_id"], dispatch_id=receipt["dispatch_id"], status="NO_CHANGE",
                      base_sha=attempt["base_sha"], result_commit_sha=attempt["base_sha"], summary="nothing to change", completed_at="2026-01-01T00:00:01+00:00")
        for name in ("changed_files", "tests_run", "checks_run", "blockers", "assumptions", "warnings"):
            packet[name] = []
        packet.update(test_results={}, check_results={}, resource_usage={})
        atomic_write_json(Path(attempt["result_path"]), packet)
        self.controller.ingest_result(Path(attempt["result_path"]))
        return self.controller.verify_attempt(receipt["attempt_id"])


class ReferenceFilesTests(DispatchWorld):
    def test_documents_become_read_only_files_in_an_ignored_directory_and_the_packet_names_them(self) -> None:
        plan_id, task_id = self.plan()
        self.attach(("plan.md", PLAN), ("shot.png", PNG), ("spec.pdf", PDF), plan_id=plan_id)
        Directions(self.controller.db).add(REQUEST, "alex-phone", DIRECTION, False)
        receipt = self.dispatch(task_id)
        worktree = Path(receipt["worktree_path"])
        reference = worktree / REFERENCE_PATH
        self.assertEqual(["01-plan.md", "02-shot.png", "03-spec.pdf"], sorted(os.listdir(reference)))
        self.assertEqual(PLAN, (reference / "01-plan.md").read_bytes())
        for name in os.listdir(reference):
            self.assertEqual(0o444, stat.S_IMODE((reference / name).stat().st_mode), name)
        # version control ignores the directory, and nothing else in the working copy changed
        status = self.git("status", "--porcelain=v1", "--ignored=matching", "--untracked-files=all", cwd=worktree)
        self.assertEqual(["!! .forgecommand/"], status.splitlines())
        exclude = self.controller.git.info_exclude_path(worktree)
        self.assertIn("/.forgecommand/", exclude.read_text().splitlines())
        # the packet (in the record and on disk) names the files and carries the directions, never the content
        stored = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["task_packet_json"])
        context = stored["request_context"]
        self.assertEqual(REQUEST, context["request_id"])
        self.assertEqual([{"n": 1, "direction": DIRECTION}], context["directions"])
        self.assertEqual([("plan.md", True), ("shot.png", False), ("spec.pdf", False)], [(item["name"], item["readable_by_tool"]) for item in context["documents"]])
        self.assertIn(f"{REFERENCE_PATH}/**", stored["read_scope"])
        self.assertEqual(["feature.txt"], stored["allowed_write_scope"])                      # the write scope is the plan's, untouched
        self.assertNotIn(PLAN.decode(), json.dumps(stored))
        on_disk = (self.controller.settings.runtime_dir / "tasks" / task_id / "attempt-1.json").read_text()
        self.assertIn("request_context", on_disk)
        self.assertNotIn(PLAN.decode(), on_disk)

    def test_work_that_no_request_made_gets_no_reference_directory(self) -> None:
        _plan_id, task_id = self.plan()
        receipt = self.dispatch(task_id)
        self.assertFalse((Path(receipt["worktree_path"]) / REFERENCE_DIRECTORY).exists())
        stored = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["task_packet_json"])
        self.assertNotIn("request_context", stored)

    def test_a_missing_stored_document_stops_the_dispatch_before_a_worker_starts(self) -> None:
        plan_id, task_id = self.plan()
        self.attach(("plan.md", PLAN), plan_id=plan_id)
        for stored in (self.controller.settings.runtime_dir / "documents").iterdir():
            stored.unlink()
        with self.assertRaises(ConductorError) as caught:
            self.dispatch(task_id)
        self.assertIn("could not be opened", str(caught.exception))
        self.assertEqual([], self.started)
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM leases")[0][0])

    def test_every_task_of_a_request_finds_its_documents_and_directions(self) -> None:
        plan_id, first = self.plan("one", "a.txt")
        self.attach(("plan.md", PLAN), plan_id=plan_id)
        second_plan, second = self.plan("two", "b.txt")
        self.documents.link_plan(REQUEST, second_plan)
        Directions(self.controller.db).add(REQUEST, "alex-phone", DIRECTION, False)
        for task_id in (first, second):
            context = self.controller._request_context(task_id)
            self.assertEqual(REQUEST, context["request_id"])
            self.assertEqual(["plan.md"], [item["name"] for item in context["documents"]])
            self.assertEqual([{"n": 1, "direction": DIRECTION}], context["directions"])
        self.assertIsNone(self.controller._request_context("a-task-no-request-made"))
        receipt = self.dispatch(first)
        self.assertEqual(PLAN, (Path(receipt["worktree_path"]) / REFERENCE_PATH / "01-plan.md").read_bytes())


class RemoteWorkersTests(DispatchWorld):
    def test_a_worker_on_another_machine_is_given_the_directions_but_told_the_documents_stay_here(self) -> None:
        plan_id, task_id = self.plan()
        self.attach(("plan.md", PLAN), plan_id=plan_id)
        Directions(self.controller.db).add(REQUEST, "alex-phone", DIRECTION, False)
        packet = {"read_scope": ["feature.txt", f"{REFERENCE_PATH}/**"], "request_context": self.controller._request_context(task_id)}
        remote = self.controller._without_reference_files(packet)
        self.assertEqual(["feature.txt"], remote["read_scope"])
        self.assertNotIn("documents", remote["request_context"])
        self.assertEqual([{"n": 1, "direction": DIRECTION}], remote["request_context"]["directions"])
        self.assertIn("not delivered to workers on other machines", remote["request_context"]["documents_note"])
        self.assertIn("documents", packet["request_context"])                                  # the stored packet is untouched
        plain = {"read_scope": ["feature.txt"], "request_context": {"request_id": REQUEST, "directions": []}}
        self.assertIs(plain, self.controller._without_reference_files(plain))


    def test_the_packet_kept_for_a_remote_attempt_is_the_one_the_worker_was_given(self) -> None:
        plan_id, task_id = self.plan()
        self.attach(("plan.md", PLAN), plan_id=plan_id)
        with self.controller.db.transaction() as connection:
            columns = [row["name"] for row in connection.execute("PRAGMA table_info(worker_capabilities)")]
            selected = ",".join("?" if name == "capability_id" else "?" if name == "machine_id" else name for name in columns)
            source = connection.execute("SELECT capability_id FROM worker_capabilities LIMIT 1").fetchone()
            values = [("remote-cap" if name == "capability_id" else "machine-two" if name == "machine_id" else None) for name in columns if name in {"capability_id", "machine_id"}]
            connection.execute(f"INSERT INTO worker_capabilities({','.join(columns)}) SELECT {selected} FROM worker_capabilities WHERE capability_id=?", (*values, source["capability_id"]))
        real_create, sent = self.controller.create_attempt, {}
        self.controller.create_attempt = lambda task: {**real_create(task), "assigned_capability_id": "remote-cap"}   # type: ignore[method-assign]
        self.controller._dispatch_remote = lambda task, packet, row, **_: sent.update(packet=packet) or {"task_id": task, "state": "RUNNING"}   # type: ignore[method-assign]
        self.controller.dispatch_task(task_id)
        self.assertNotIn("documents", sent["packet"]["request_context"])
        self.assertEqual([], [item for item in sent["packet"]["read_scope"] if item.startswith(REFERENCE_PATH)])
        stored = json.loads(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE attempt_id=?", (sent["packet"]["attempt_id"],))[0]["task_packet_json"])
        self.assertEqual(sent["packet"], stored)                                              # what is on record is what the worker got
        self.assertNotIn("documents", stored["request_context"])
        self.assertIn("not delivered to workers on other machines", stored["request_context"]["documents_note"])


class SkillsBesideDocumentsTests(DispatchWorld):
    """FC-20.4a: the read scope entry of the assigned skills is not the documents' entry, so the document handling leaves it alone."""

    def test_a_worker_on_another_machine_loses_the_documents_entry_and_keeps_the_skills_entry(self) -> None:
        plan_id, task_id = self.plan()
        self.attach(("plan.md", PLAN), plan_id=plan_id)
        packet = {"read_scope": ["feature.txt", f"{REFERENCE_PATH}/**", f"{SKILL_PATH}/**"], "request_context": self.controller._request_context(task_id), "capabilities": {"skills": []}}
        remote = self.controller._without_reference_files(packet)
        self.assertEqual(["feature.txt", f"{SKILL_PATH}/**"], remote["read_scope"])
        self.assertEqual({"skills": []}, remote["capabilities"])

    def test_a_direction_that_arrives_while_the_attempt_waits_keeps_the_skills_entry(self) -> None:
        _plan_id, task_id = self.plan()
        packet = {"attempt_id": "attempt-none", "read_scope": ["feature.txt", f"{REFERENCE_PATH}/**", f"{SKILL_PATH}/**"], "request_context": {"request_id": REQUEST, "documents": [{"path": f"{REFERENCE_PATH}/01-x.txt"}]}}
        refreshed = self.controller._refresh_request_context(task_id, packet)         # (no request made this task any more: the documents' entry goes, the skills' stays)
        self.assertEqual(["feature.txt", f"{SKILL_PATH}/**"], refreshed["read_scope"])
        self.assertNotIn("request_context", refreshed)


class VerificationTests(DispatchWorld):
    def setUp(self) -> None:
        super().setUp()
        self.plan_id, self.task_id = self.plan()
        self.attach(("plan.md", PLAN), ("notes.txt", b"notes"), plan_id=self.plan_id)
        self.receipt = self.dispatch(self.task_id)
        self.worktree = Path(self.receipt["worktree_path"])
        self.reference = self.worktree / REFERENCE_PATH

    def failure_text(self) -> str:
        rows = self.controller.db.query("SELECT reason,details_json FROM audit_events WHERE task_id=? ORDER BY audit_id", (self.task_id,))
        return " ".join(f"{row['reason']} {row['details_json']}" for row in rows) + " " + (self.controller.db.query(
            "SELECT verification_json FROM attempts WHERE attempt_id=?", (self.receipt["attempt_id"],))[0]["verification_json"] or "")

    def test_a_worker_that_left_the_reference_files_alone_is_verified_and_the_task_integrates(self) -> None:
        outcome = self.finish_without_change(self.receipt)
        self.assertNotEqual("REWORK", outcome["outcome"], outcome)
        self.assertEqual("VERIFIED", json.loads(self.controller.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (self.receipt["attempt_id"],))[0]["verification_json"])["status"])
        result = self.controller.integrate_task(self.task_id)
        self.assertEqual("VERIFIED_NO_CHANGE", result["outcome"])

    def test_a_worker_that_edits_a_reference_file_is_refused(self) -> None:
        target = self.reference / "01-plan.md"
        os.chmod(target, 0o644)
        target.write_text("# Plan\n\nNow it says something else.\n")
        outcome = self.finish_without_change(self.receipt)
        self.assertEqual("REWORK", outcome["outcome"])
        self.assertIn("changed the request's reference documents", self.failure_text())

    def test_a_worker_that_removes_or_adds_a_reference_file_is_refused(self) -> None:
        (self.reference / "02-notes.txt").unlink()
        self.assertEqual("REWORK", self.finish_without_change(self.receipt)["outcome"])
        self.assertIn("changed the request's reference documents", self.failure_text())

    def test_a_worker_that_adds_a_file_to_the_directory_is_refused(self) -> None:
        (self.worktree / REFERENCE_DIRECTORY / "extra.txt").write_text("sneaked in")
        self.assertEqual("REWORK", self.finish_without_change(self.receipt)["outcome"])
        self.assertIn("extra.txt", self.failure_text())

    def test_a_candidate_that_carries_the_directory_is_refused_whatever_its_scope_says(self) -> None:
        (self.worktree / "feature.txt").write_text("done\n")
        (self.worktree / REFERENCE_DIRECTORY / "forced.txt").write_text("forced in")
        self.git("add", "feature.txt", cwd=self.worktree)
        self.git("add", "-f", f"{REFERENCE_DIRECTORY}/forced.txt", cwd=self.worktree)
        self.git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "worker candidate", cwd=self.worktree)
        candidate, base = self.git("rev-parse", "HEAD", cwd=self.worktree), self.git("rev-parse", "HEAD~1", cwd=self.worktree)
        with self.assertRaises(WriteScopeViolation) as caught:
            self.controller.git.validate_candidate(self.worktree, base, candidate, ["**"])      # a scope that would allow every path still does not allow this one
        self.assertIn(".forgecommand/", str(caught.exception))
        self.assertIn("reference documents", str(caught.exception))

    def test_a_candidate_without_the_directory_passes_the_scope_check_as_before(self) -> None:
        (self.worktree / "feature.txt").write_text("done\n")
        self.git("add", "feature.txt", cwd=self.worktree)
        self.git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "worker candidate", cwd=self.worktree)
        candidate, base = self.git("rev-parse", "HEAD", cwd=self.worktree), self.git("rev-parse", "HEAD~1", cwd=self.worktree)
        result = self.controller.git.validate_candidate(self.worktree, base, candidate, ["feature.txt"])
        self.assertEqual(("feature.txt",), tuple(result.changed_files))
        self.controller.git.assert_clean_candidate(self.worktree, candidate_sha=candidate)      # the ignored reference directory does not make the working copy "dirty"

    def test_only_the_ignored_reference_directory_is_set_aside_by_the_cleanliness_checks(self) -> None:
        head = self.git("rev-parse", "HEAD", cwd=self.worktree)
        # a link in place of the directory is an untracked entry, not an ignored directory: the working copy is dirty
        subprocess.run(["chmod", "-R", "u+rwX", str(self.worktree / REFERENCE_DIRECTORY)], check=True)
        shutil.rmtree(self.worktree / REFERENCE_DIRECTORY)
        target = Path(self.temp.name) / "elsewhere"
        target.mkdir()
        os.symlink(target, self.worktree / REFERENCE_DIRECTORY)
        with self.assertRaises(ValidationFailure):
            self.controller.git.assert_no_change_candidate(self.worktree, base_sha=head)
        with self.assertRaises(ValidationFailure):
            self.controller.git.assert_clean_candidate(self.worktree, candidate_sha=head)
        os.unlink(self.worktree / REFERENCE_DIRECTORY)
        (self.worktree / REFERENCE_DIRECTORY).write_text("a file where the directory was")          # a plain file is not the ignored directory either
        with self.assertRaises(ValidationFailure):
            self.controller.git.assert_clean_candidate(self.worktree, candidate_sha=head)

    def test_a_candidate_that_adds_a_link_into_the_reference_directory_is_refused(self) -> None:
        (self.worktree / "feature.txt").write_text("done\n")
        os.symlink(f"{REFERENCE_DIRECTORY}/01-plan.md", self.worktree / "innocent.md")           # a link that would put the request's documents in the change
        os.makedirs(self.worktree / "docs", exist_ok=True)
        os.symlink(f"../{REFERENCE_DIRECTORY}", self.worktree / "docs" / "more")
        self.git("add", "feature.txt", "innocent.md", "docs/more", cwd=self.worktree)
        self.git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "worker candidate", cwd=self.worktree)
        candidate, base = self.git("rev-parse", "HEAD", cwd=self.worktree), self.git("rev-parse", "HEAD~1", cwd=self.worktree)
        with self.assertRaises(WriteScopeViolation) as caught:
            self.controller.git.validate_candidate(self.worktree, base, candidate, ["**"])
        self.assertIn("points into .forgecommand/", str(caught.exception))
        self.git("reset", "-q", "--hard", base, cwd=self.worktree)
        (self.worktree / "ordinary-link").symlink_to("feature.txt")                              # a link to something else is fine
        self.git("add", "ordinary-link", cwd=self.worktree)
        self.git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "ok", cwd=self.worktree)
        candidate = self.git("rev-parse", "HEAD", cwd=self.worktree)
        self.assertEqual(("ordinary-link",), tuple(self.controller.git.validate_candidate(self.worktree, base, candidate, ["**"]).changed_files))


if __name__ == "__main__":
    unittest.main()
