"""FC-SHADOW-FOLLOWUP slice 11q-1: the project line, its reference and the commit-tree scan.  Real Git in temporary directories; no model, no network."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import time
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import project_line
from forgecommand.errors import ConductorError
from forgecommand.gitops import GitCoordinator
from forgecommand.repository_context import scan_repository
from tests import test_shadow_dependents as shadow
from tests.test_shadow_dependents import REPOSITORY

PROJECT = "pj-" + "a" * 16
OTHER_PROJECT = "pj-" + "b" * 16


def setUpModule() -> None:
    shadow.setUpModule()


class ProjectLineWorld(shadow.ShadowDependentsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.git_tool = GitCoordinator()
        self.requests = 0

    # ---- records
    def link(self, task_id: str, project: str = PROJECT) -> None:
        """Place the step in a Work project through a request and a plan (rows written directly; foreign keys are not what is under test)."""
        self.requests += 1
        request, plan = f"rq-{self.requests:016x}", f"plan-{task_id}"
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT OR IGNORE INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES(?,?,?,?,?,?)", (project, "example-project", "owner", "ACTIVE", "2026-01-01", "2026-01-01"))
            connection.execute("INSERT INTO work_project_requests(request_id,work_project_id,linked_at,source) VALUES(?,?,?,?)", (request, project, "2026-01-01", "submit"))
            connection.execute("INSERT INTO work_project_plans(plan_id,request_id,work_project_id,recorded_at) VALUES(?,?,?,?)", (plan, request, project, "2026-01-01"))
            connection.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,assigned_capability_id,status) VALUES(?,?,?,?,?,?,?,?)", (plan, "n1", task_id, 0, "[]", "{}", "capability-test", "ASSIGNED"))
            connection.commit()

    def built_on(self, task_id: str, *items: tuple[str, str, str]) -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="ATTEMPT_CREATED", reason="test", controller_version="v", policy_version="p", task_id=task_id,
                          details={"built_on": [{"task_id": t, "kind": k, "commit": c} for t, k, c in items]})

    def approved_step(self, task_id: str, files: dict[str, str], *, built_from: str | None = None, project: str | None = PROJECT, built: tuple[tuple[str, str, str], ...] = ()) -> str:
        self.add(task_id)
        if project:
            self.link(task_id, project)
        if built:
            self.built_on(task_id, *built)
        commit = self.waiting_for_approval(task_id, files, built_from=built_from)
        self.approve(task_id)
        return commit

    def holds(self, task_id: str) -> bool:
        with self.db.transaction(immediate=False) as connection:
            return project_line.approval_holds(connection, task_id)

    def line(self, project: str = PROJECT) -> project_line.ProjectLine:
        with self.db.transaction(immediate=False) as connection:
            return project_line.compute_line(connection, self.git_tool, self.repo, project, REPOSITORY, self.main())

    def included(self) -> list[project_line.IncludedApproval]:
        with self.db.transaction(immediate=False) as connection:
            return project_line.included_approvals(connection, self.git_tool, self.repo, PROJECT, REPOSITORY)

    def tree(self, commit: str) -> set[str]:
        return set(self.git("ls-tree", "-r", "--name-only", commit).splitlines())


class IncludedSetTests(ProjectLineWorld):
    def test_no_approval_gives_the_default_branch_head(self) -> None:
        line = self.line()
        self.assertEqual(self.main(), line.line_sha)
        self.assertTrue(line.is_head)
        self.assertEqual(project_line.line_digest(self.main(), ()), line.digest)

    def test_one_approval_is_used_as_it_is(self) -> None:
        commit = self.approved_step("A", {"a.txt": "a\n"})
        line = self.line()
        self.assertEqual(commit, line.line_sha)
        self.assertEqual((("A", commit),), line.included)

    def test_several_approvals_are_combined_and_ordered(self) -> None:
        first = self.approved_step("B", {"b.txt": "b\n"})
        second = self.approved_step("A", {"a.txt": "a\n"})
        self.assertEqual({"A", "B"}, {item.task_id for item in self.included()})
        line = self.line()
        self.assertNotIn(line.line_sha, (first, second))
        for commit in (first, second, self.main()):
            self.assertTrue(self.git_tool.is_ancestor(self.repo, commit, line.line_sha))
        self.assertTrue({"a.txt", "b.txt", "README.md"} <= self.tree(line.line_sha))
        self.assertEqual((("A", second), ("B", first)), line.included)

    def test_an_approval_already_in_the_default_branch_changes_nothing(self) -> None:
        commit = self.approved_step("A", {"a.txt": "a\n"})
        self.git("merge", "-q", "--ff-only", commit)
        line = self.line()
        self.assertEqual(self.main(), line.line_sha)
        self.assertEqual((), line.included)

    def test_another_project_or_repository_is_not_included(self) -> None:
        self.approved_step("A", {"a.txt": "a\n"}, project=OTHER_PROJECT)
        self.approved_step("B", {"b.txt": "b\n"}, project=None)   # in no project at all
        self.assertEqual([], self.included())
        self.assertTrue(self.line().is_head)

    def test_withdrawn_replaced_and_rejected_approvals_are_excluded(self) -> None:
        self.approved_step("A", {"a.txt": "a\n"})
        self.approved_step("B", {"b.txt": "b\n"})
        self.approved_step("C", {"c.txt": "c\n"})
        self.assertEqual({"A", "B", "C"}, {item.task_id for item in self.included()})
        self.controller.review_task("A", "reject", "Needs another pass")   # rejected: the approval no longer stands
        with self.db.transaction() as connection:   # withdrawn: the step went back to its decision, which needs a new decision
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="test", controller_version="v", policy_version="p", task_id="B", details={"from": "HUMAN_APPROVAL_REQUIRED", "to": "HUMAN_APPROVAL_REQUIRED"})
        with self.db.transaction() as connection:   # replaced: a newer attempt moved the candidate
            connection.execute("UPDATE branches SET head_sha=? WHERE task_id='C'", (self.main(),))
        self.assertEqual([], self.included())

    def test_unreadable_state_is_an_error_never_an_empty_line(self) -> None:
        class Unreadable:
            def execute(self, *_args):
                raise sqlite3.OperationalError("database disk image is malformed")
        with self.assertRaises(project_line.ProjectLineError) as caught:
            project_line.included_approvals(Unreadable(), self.git_tool, self.repo, PROJECT, REPOSITORY)
        self.assertIn("could not read", str(caught.exception))

    def test_a_missing_candidate_commit_is_excluded(self) -> None:
        self.approved_step("A", {"a.txt": "a\n"})
        with self.db.transaction() as connection:
            connection.execute("UPDATE branches SET head_sha=? WHERE task_id='A'", ("1" * 40,))
            connection.execute("UPDATE attempts SET result_commit_sha=? WHERE task_id='A'", ("1" * 40,))
        self.assertEqual([], self.included())


class HoldRuleTests(ProjectLineWorld):
    def test_a_chain_holds_and_a_withdrawn_foundation_removes_everything_built_on_it(self) -> None:
        a = self.approved_step("A", {"a.txt": "a\n"})
        b = self.approved_step("B", {"b.txt": "b\n"}, built_from=a, built=(("A", "approved", a),))
        self.approved_step("C", {"c.txt": "c\n"}, built_from=b, built=(("B", "approved", b),))
        self.assertTrue(all(self.holds(task) for task in "ABC"))
        self.controller.review_task("A", "reject", "Needs another pass")   # A is withdrawn after B was approved
        self.assertEqual([False, False, False], [self.holds(task) for task in "ABC"])
        self.assertEqual([], self.included())

    def test_a_foundation_replaced_by_another_commit_does_not_hold(self) -> None:
        a = self.approved_step("A", {"a.txt": "a\n"})
        self.approved_step("B", {"b.txt": "b\n"}, built_from=a, built=(("A", "approved", "2" * 40),))
        self.assertTrue(self.holds("A"))
        self.assertFalse(self.holds("B"))

    def test_a_cycle_and_an_unknown_foundation_fail_closed(self) -> None:
        a = self.approved_step("A", {"a.txt": "a\n"}, built=(("B", "approved", "3" * 40),))
        b = self.approved_step("B", {"b.txt": "b\n"}, built=(("A", "approved", a),))
        self.assertFalse(self.holds("A"))
        self.assertFalse(self.holds("B"))
        self.approved_step("C", {"c.txt": "c\n"}, built=(("A", "mystery", b),))
        self.assertFalse(self.holds("C"))

    def test_a_chain_longer_than_the_guard_fails_closed(self) -> None:
        previous: tuple[str, str] | None = None
        for index in range(project_line.MAX_DEPTH + 2):
            name = f"S{index}"
            built = () if previous is None else ((previous[0], "approved", previous[1]),)
            previous = (name, self.approved_step(name, {f"f{index}.txt": "x\n"}, built=built))
        self.assertTrue(self.holds("S0"))
        self.assertFalse(self.holds(previous[0]))


class ConflictAndDigestTests(ProjectLineWorld):
    def test_a_conflict_raises_naming_the_steps(self) -> None:
        self.approved_step("A", {"shared.txt": "one\n"})
        self.approved_step("B", {"shared.txt": "two\n"})
        self.approved_step("C", {"c.txt": "c\n"})
        with self.assertRaises(project_line.ProjectLineConflict) as caught:
            self.line()
        self.assertEqual(("A", "B"), caught.exception.task_ids)
        self.assertIn("A, B", str(caught.exception))
        self.assertNotIn("C", str(caught.exception).split("(")[0])

    def test_the_digest_is_stable_whatever_the_order(self) -> None:
        pairs = [("B", "b" * 40), ("A", "a" * 40)]
        head = "c" * 40
        self.assertEqual(project_line.line_digest(head, pairs), project_line.line_digest(head, list(reversed(pairs))))
        self.assertNotEqual(project_line.line_digest(head, pairs), project_line.line_digest("d" * 40, pairs))
        self.assertNotEqual(project_line.line_digest(head, pairs), project_line.line_digest(head, pairs[:1]))

    def test_recomputing_gives_the_same_digest_and_reuses_the_pinned_commit(self) -> None:
        self.approved_step("A", {"a.txt": "a\n"})
        self.approved_step("B", {"b.txt": "b\n"})
        first = project_line.pin_line(self.git_tool, self.repo, self.line())
        second = self.line()
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.line_sha, second.line_sha)


class LineRefTests(ProjectLineWorld):
    def two_approvals(self) -> project_line.ProjectLine:
        self.approved_step("A", {"a.txt": "a\n"})
        self.approved_step("B", {"b.txt": "b\n"})
        return project_line.pin_line(self.git_tool, self.repo, self.line())

    def test_the_line_survives_garbage_collection(self) -> None:
        pinned = self.two_approvals()
        self.assertEqual(f"refs/forgecommand/lines/{pinned.digest}", self.git("for-each-ref", "--format=%(refname)", "refs/forgecommand/lines/"))
        self.git("reflog", "expire", "--expire=now", "--all")
        self.git("gc", "--prune=now", "-q")
        self.assertTrue(self.git_tool.has_commit(self.repo, pinned.line_sha))
        self.assertEqual({"a.txt", "b.txt", "README.md"} & self.tree(pinned.line_sha), {"a.txt", "b.txt", "README.md"})

    def test_an_existing_reference_is_never_moved(self) -> None:
        pinned = self.two_approvals()
        again = project_line.pin_line(self.git_tool, self.repo, project_line.ProjectLine(self.main(), pinned.head_sha, pinned.included, pinned.digest))
        self.assertEqual(pinned.line_sha, again.line_sha)

    def test_a_digest_that_is_not_a_digest_is_refused(self) -> None:
        with self.assertRaises(ConductorError):
            self.git_tool.write_line_ref(self.repo, "../heads/main", self.main())

    def cleanup(self, **kwargs) -> list[str]:
        with self.db.transaction(immediate=False) as connection:
            return project_line.cleanup_line_refs(connection, self.git_tool, self.repo, REPOSITORY, **kwargs)

    def test_cleanup_keeps_a_young_reference_and_removes_an_old_orphan(self) -> None:
        pinned = self.two_approvals()
        self.assertEqual([], self.cleanup())
        self.assertEqual([], self.cleanup(now=time.time() + 60))
        self.assertEqual([pinned.digest], self.cleanup(now=time.time() + 2 * project_line.DEFAULT_GRACE_SECONDS))
        self.assertEqual("", self.git("for-each-ref", "refs/forgecommand/lines/"))

    def test_cleanup_keeps_a_reference_an_unfinished_attempt_or_a_plan_is_based_on(self) -> None:
        pinned = self.two_approvals()
        later = time.time() + 2 * project_line.DEFAULT_GRACE_SECONDS
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET base_sha=? WHERE task_id='A'", (pinned.line_sha,))
        self.assertEqual([], self.cleanup(now=later))
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET status='CANCELED' WHERE task_id='A'")
        self.assertEqual([pinned.digest], self.cleanup(now=later))


class CommitScanTests(ProjectLineWorld):
    def test_a_commit_scan_sees_exactly_that_commits_tree(self) -> None:
        head = self.main()
        line = self.git("commit-tree", "-p", head, "-m", "line", self.tree_with("only-in-line.txt"))
        (self.repo / "only-in-index.txt").write_text("i\n")
        self.git("add", "only-in-index.txt")
        (self.repo / "only-in-working-tree.txt").write_text("w\n")
        self.git("-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit-tree", "-m", "x", self.git("write-tree"))   # sanity: the tool works
        _, scan = scan_repository("example/forgecommand", self.repo, "main", at_commit=line)
        self.assertEqual(line, scan["base_sha"])
        self.assertEqual(["README.md", "only-in-line.txt"], scan["tracked_files_preview"])
        self.assertFalse(scan["dirty"])
        self.assertEqual("commit", scan["scan_source"])
        _, default = scan_repository("example/forgecommand", self.repo, "main")
        self.assertIn("only-in-index.txt", default["tracked_files_preview"])
        self.assertNotIn("only-in-line.txt", default["tracked_files_preview"])
        self.assertTrue(default["dirty"])
        self.assertNotIn("scan_source", default)
        _, at_head = scan_repository("example/forgecommand", self.repo, "main", at_commit=head)
        self.assertEqual(["README.md"], at_head["tracked_files_preview"])

    def tree_with(self, name: str) -> str:
        blob = subprocess.run(["git", "-C", str(self.repo), "hash-object", "-w", "--stdin"], input=b"l\n", capture_output=True, check=True).stdout.decode().strip()
        listing = self.git("ls-tree", "main") + f"\n100644 blob {blob}\t{name}\n"
        return subprocess.run(["git", "-C", str(self.repo), "mktree"], input=listing.encode(), capture_output=True, check=True).stdout.decode().strip()


if __name__ == "__main__":
    unittest.main()
