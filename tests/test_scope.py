"""FR-30: one path-segment-aware scope matcher for every read/write scope decision."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from forgecommand.errors import ConfigurationError, WriteScopeViolation
from tests import fast_fixtures
from forgecommand.gitops import GitCoordinator
from forgecommand.scheduler import conflict_score
from forgecommand.scope import (
    legacy_scope_widening, scope_matches, scope_matches_any, scope_narrowing_warnings, scope_within, scopes_overlap,
    validate_scope_pattern,
)


class MatcherTests(unittest.TestCase):
    def test_star_stops_at_slash_and_double_star_crosses(self) -> None:
        self.assertTrue(scope_matches("src/a.py", "src/*"))
        self.assertFalse(scope_matches("src/a/b.py", "src/*"))
        self.assertTrue(scope_matches("src/a/b.py", "src/**"))
        self.assertTrue(scope_matches("src/a.py", "src/**"))
        self.assertFalse(scope_matches("src", "src/**"), "a trailing ** needs at least one segment")
        self.assertTrue(scope_matches("src/x.py", "src/**/x.py"))
        self.assertTrue(scope_matches("src/a/b/x.py", "src/**/x.py"))
        self.assertTrue(scope_matches("anything/at/all.txt", "**"))
        self.assertTrue(scope_matches("README.md", "**"))
        self.assertTrue(scope_matches("x.py", "**/x.py"))
        self.assertTrue(scope_matches("a/b/x.py", "**/x.py"))
        self.assertFalse(scope_matches("a/b/y.py", "**/x.py"))

    def test_question_mark_is_one_non_slash_character(self) -> None:
        self.assertTrue(scope_matches("a1.py", "a?.py"))
        self.assertFalse(scope_matches("a/.py", "a?.py"))
        self.assertFalse(scope_matches("a12.py", "a?.py"))
        self.assertFalse(scope_matches("a/b", "a?b"))

    def test_character_classes_stay_inside_a_segment(self) -> None:
        self.assertTrue(scope_matches("src/a1.py", "src/a[0-9].py"))
        self.assertFalse(scope_matches("src/ab.py", "src/a[0-9].py"))
        self.assertFalse(scope_matches("src/a/b", "src/a[!x]b"))
        self.assertTrue(scope_matches("a[b", "a[b"), "an unclosed bracket is literal")

    def test_a_class_whose_range_spans_the_separator_never_matches_it(self) -> None:
        # '/' is 0x2F: each of these ranges includes it.  A one-segment pattern must stay one segment.
        self.assertFalse(scope_matches("src/sub/x.py", "src/[!a]*.py"))
        self.assertFalse(scope_matches("src/sub/x.py", "src/sub[ -~]x.py"))
        self.assertFalse(scope_matches("src/x", "src[ -~]x"))
        self.assertFalse(scope_matches("docs/a/b", "docs/a[ -~]b"))
        self.assertFalse(scope_matches("docs/a/b", "docs/a[.-0]b"))
        self.assertFalse(scope_matches("docs/x/y", "docs/x[+-9]y"))
        self.assertFalse(scope_matches("a/b", "a[/]b"))
        # The rest of the range still matches inside a segment.
        self.assertTrue(scope_matches("docs/a.b", "docs/a[ -~]b"))
        self.assertTrue(scope_matches("docs/a0b", "docs/a[.-0]b"))
        self.assertTrue(scope_matches("src/b.py", "src/[!a]*.py"))
        # Containment follows: such a scope is within 'docs/*' only because it can no longer leave the segment.
        self.assertTrue(scope_within("docs/a[ -~]b", "docs/*"))
        for path in ("docs/a/b", "src/sub/x.py"):
            for pattern in ("docs/a[ -~]b", "src/sub[ -~]x.py"):
                if scope_matches(path, pattern):
                    self.fail(f"{pattern!r} reached {path!r} across a folder")

    def test_a_double_star_inside_a_segment_is_an_ordinary_star(self) -> None:
        self.assertTrue(scope_matches("src/a.py", "src/**.py"))
        self.assertFalse(scope_matches("src/a/b.py", "src/**.py"))

    def test_unsafe_paths_and_patterns_never_match(self) -> None:
        for path in ("../x", "/etc/x", "src/../x", "src\\a.py", "", "src//a.py", "./a.py", "a\x00b"):
            with self.subTest(path=path):
                for pattern in ("**", "*", "../*", "/etc/*", "src/**", "**/x"):
                    self.assertFalse(scope_matches(path, pattern))
        for pattern in ("../x", "/etc/x", "src/../x", "src\\a.py", "", "a//b"):
            with self.subTest(pattern=pattern):
                self.assertFalse(scope_matches("x", pattern))
                self.assertFalse(scope_matches(pattern, pattern))
                with self.assertRaises(ConfigurationError):
                    validate_scope_pattern(pattern)
        self.assertEqual("src/**", validate_scope_pattern("src/**"))
        self.assertTrue(scope_matches_any("a.py", ["x", "*.py"]))
        self.assertFalse(scope_matches_any("a.py", []))

    def test_overlap_is_conservative(self) -> None:
        overlapping = [("src/*/x.py", "src/a/*"), ("src/*.py", "src/b.py"), ("src/**", "src/a/b.py"), ("src/**", "src/**/x.py"),
                       ("**", "src/a.py"), ("src/*", "src/a"), ("src/a*/x", "src/*b/x"), ("src/**/x.py", "src/a/**"), ("../x", "src/a"), ("a", "a")]
        for left, right in overlapping:
            with self.subTest(left=left, right=right):
                self.assertTrue(scopes_overlap(left, right) and scopes_overlap(right, left))
        disjoint = [("src/a.py", "src/b.py"), ("src/*", "src/*/x.py"), ("src/**", "docs/**"), ("src/a/*", "src/b/*"),
                    ("src/a.py", "src/*.md"), ("src/**/x.py", "docs/a/*"), ("a/*/x", "a/*/y/z")]
        for left, right in disjoint:
            with self.subTest(left=left, right=right):
                self.assertFalse(scopes_overlap(left, right) or scopes_overlap(right, left))

    def test_conflict_score_serializes_overlapping_globs(self) -> None:
        self.assertEqual(2, conflict_score(["src/*/x.py"], ["src/a/*"]))
        self.assertEqual(2, conflict_score(["src/**"], ["src/a/b.py"]))
        self.assertEqual(2, conflict_score(["../x"], ["src/a"]))
        self.assertEqual(1, conflict_score(["src/a.py"], ["src/b.py"]))
        self.assertEqual(0, conflict_score(["src/a.py"], ["docs/b.py"]))


class MigrationWarningTests(unittest.TestCase):
    FILES = ["src/a.py", "src/a/b.py", "src/a/b/c.py", "docs/x.md"]

    def test_widening_lists_what_the_old_rules_allowed(self) -> None:
        self.assertEqual(["src/a/b.py", "src/a/b/c.py"], legacy_scope_widening("src/*", self.FILES))
        self.assertEqual([], legacy_scope_widening("src/**", self.FILES))

    def test_warnings_are_exact_with_files_and_advisory_without(self) -> None:
        exact = scope_narrowing_warnings(["src/*", "docs/**"], self.FILES)
        self.assertEqual(["NARROWED"], [item["kind"] for item in exact])
        self.assertEqual(2, exact[0]["paths_no_longer_matched"])
        self.assertIn("use '**'", exact[0]["message"])
        advisory = scope_narrowing_warnings(["src/*", "docs/**", "**"])
        self.assertEqual(["MAY_BE_NARROWED"], [item["kind"] for item in advisory])
        refused = scope_narrowing_warnings(["../x", "/etc/x"], self.FILES)
        self.assertEqual(["REFUSED_SHAPE", "REFUSED_SHAPE"], [item["kind"] for item in refused])
        self.assertEqual([], scope_narrowing_warnings(["src/*"], ["src/a.py"]))


class GitScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        for command in (["init", "-q", "-b", "main"], ["config", "user.name", "T"], ["config", "user.email", "t@example.invalid"]):
            subprocess.run(["git", "-C", self.repo, *command], check=True)
        (self.repo / "a.txt").write_text("a\n")
        self.base = self.commit("base")

    def commit(self, message: str) -> str:
        subprocess.run(["git", "-C", self.repo, "add", "-A"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", message], check=True)
        return subprocess.check_output(["git", "-C", self.repo, "rev-parse", "HEAD"], text=True).strip()

    def test_a_single_star_scope_no_longer_admits_a_nested_file(self) -> None:
        (self.repo / "src" / "a").mkdir(parents=True)
        (self.repo / "src" / "a" / "b.py").write_text("x\n")
        head = self.commit("nested")
        with self.assertRaisesRegex(WriteScopeViolation, "src/a/b.py"):
            GitCoordinator().validate_candidate(self.repo, self.base, head, ["src/*"])
        self.assertEqual(("src/a/b.py",), GitCoordinator().validate_candidate(self.repo, self.base, head, ["src/**"]).changed_files)

    def test_finalization_manifest_refuses_traversal_and_nested_paths(self) -> None:
        coordinator = GitCoordinator()
        for path in ("../x", "/etc/x", "src/a/b.py"):
            with self.subTest(path=path), self.assertRaises(WriteScopeViolation):
                coordinator._validate_finalization_manifest(self.repo, base_sha=self.base, expected_paths=[path], allowed_scope=["src/*", "**/../x"])


class ScopeWithinTests(unittest.TestCase):
    """P6-04: a planner's node scope is contained segment by segment, never by string prefix."""

    def test_contained(self):
        for candidate, allowed in [
            ("src/x.py", "src/**"), ("src/a/**", "src/**"), ("src/**", "src/**"), ("src/*/x.py", "src/**"),
            ("src/a.py", "src/*"), ("src/*.py", "src/*"), ("x.py", "*"), ("src/a/b.py", "**"), ("**", "**"),
            ("src/a/x.py", "src/**/x.py"), ("src/x.py", "src/**/x.py"), ("src/a.py", "src/*.py"),
            ("src/*.py", "src/*.py"), ("README.md", "README.md"),
        ]:
            with self.subTest(candidate=candidate, allowed=allowed):
                self.assertTrue(scope_within(candidate, allowed))

    def test_not_contained(self):
        for candidate, allowed in [
            ("src*/x.py", "src/**"), ("src-other/**", "src/**"), ("srcx/a.py", "src/**"), ("src", "src/**"),
            ("src/**", "src"), ("src/**", "*"), ("src/a.py", "*"), ("*", "src/**"), ("src/a/b.py", "src/*"),
            ("src/**", "src/*"), ("src/*", "src/*.py"), ("src/a/**/x.py", "src/*/x.py"), ("ab", "a"),
            ("src/ab", "src/a"), ("src/ab/**", "src/a/**"), ("src/../etc/x", "src/**"), ("/etc/x", "**"),
            ("src/x", "/src/**"), ("src//x", "src/**"), ("./src/x", "src/**"), ("src\\x", "src/**"), ("", "**"),
        ]:
            with self.subTest(candidate=candidate, allowed=allowed):
                self.assertFalse(scope_within(candidate, allowed))

    def test_containment_agrees_with_the_matcher(self):
        paths = ["src/a.py", "src/a/b.py", "src-other/a.py", "srcx/a.py", "a.py", "src/a/b/c/x.py", "src/x.py"]
        patterns = ["src/**", "src/*", "*", "**", "src*/**", "src/*/x.py", "src/**/x.py", "src/*.py", "src-other/**"]
        for candidate in patterns:
            for allowed in patterns:
                if scope_within(candidate, allowed):
                    for path in paths:
                        if scope_matches(path, candidate):
                            with self.subTest(candidate=candidate, allowed=allowed, path=path):
                                self.assertTrue(scope_matches(path, allowed))

    def test_many_double_stars_stay_fast(self):
        self.assertFalse(scope_within("/".join(["a"] * 60) + "/b", "/".join(["**"] * 30) + "/c"))


class EveryScopeCheckUsesTheSharedMatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        (self.root / "src" / "a").mkdir(parents=True)
        (self.root / "src" / "a.py").write_text("a\n")
        (self.root / "src" / "a" / "b.py").write_text("b\n")

    def test_acp_workspace_files_read_and_write_scope(self) -> None:
        from forgecommand.runtime.acp import WorkspaceFiles
        files = WorkspaceFiles(self.root, read_scope=("src/*",), write_scope=("src/*",))
        self.assertEqual("a\n", files.read_text(str(self.root / "src" / "a.py")))
        for forbidden in (self.root / "src" / "a" / "b.py", Path(self.temp.name) / ".." / "x", Path("/etc/passwd")):
            with self.subTest(path=str(forbidden)), self.assertRaises(WriteScopeViolation):
                files.read_text(str(forbidden))
            with self.subTest(write=str(forbidden)), self.assertRaises(WriteScopeViolation):
                files.write_text(str(forbidden), "x")
        deep = WorkspaceFiles(self.root, read_scope=("src/**",), write_scope=("src/**",))
        self.assertEqual("b\n", deep.read_text(str(self.root / "src" / "a" / "b.py")))

    def test_acp_read_scope_selection_follows_segment_semantics(self) -> None:
        from forgecommand.runtime.workspace_view import select_view_files
        narrow = [relative for _path, relative in select_view_files(self.root, ["src/*"])]
        wide = [relative for _path, relative in select_view_files(self.root, ["src/**"])]
        self.assertNotIn("src/a/b.py", narrow)
        self.assertIn("src/a/b.py", wide)

    def test_acp_view_also_holds_write_scope_files_outside_a_narrow_read_scope(self) -> None:
        from forgecommand.runtime.workspace_view import select_view_files
        chosen = [relative for _path, relative in select_view_files(self.root, ["src/*"], ["src/a/**"])]
        self.assertIn("src/a/b.py", chosen)

    def test_approval_gate_scope(self) -> None:
        from forgecommand.approval_gate import ApprovalContext, OperationApprovalGate
        context = ApprovalContext("t", "a", "d", self.root, ("src/*",), ("src/**",))
        gate = OperationApprovalGate.__new__(OperationApprovalGate)
        gate.context = context
        inside, nested = str(self.root / "src" / "a.py"), str(self.root / "src" / "a" / "b.py")
        self.assertTrue(gate._in_scope(inside, context.allowed_write_scope))
        self.assertFalse(gate._in_scope(nested, context.allowed_write_scope))
        self.assertTrue(gate._in_scope(nested, context.read_scope))
        for path in ("/etc/x", str(self.root / ".." / "x"), "../x"):
            self.assertFalse(gate._in_scope(path, ("**",)))

    def test_no_source_module_uses_fnmatch_for_scope_decisions(self) -> None:
        package = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
        # folder_import.py matches one file name against the secret-name list; that is not a scope decision, and the scope matcher would treat a name with a backslash as no match, so the name would pass the secret filter.
        allowed = {"scope.py", "folder_import.py"}
        offenders = [str(path.relative_to(package)) for path in package.rglob("*.py") if path.name not in allowed and "fnmatch" in path.read_text(encoding="utf-8")]
        self.assertEqual([], offenders)


class SchedulerActiveSetTests(unittest.TestCase):
    REPO_ID = "example/forgecommand"

    def setUp(self) -> None:
        import json
        import shutil
        from dataclasses import replace
        from forgecommand.controller import Controller
        from tests import fast_fixtures
        fast_fixtures.use_scratch_databases()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"][self.REPO_ID]["local_checkout"] = str(repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp", worker_limit=4)
        self.controller._refresh_dispatch_configuration = lambda: True
        self.dispatched: list[str] = []
        self.controller.dispatch_task = lambda task_id: self.dispatched.append(task_id) or {"task_id": task_id}

    def add(self, task_id: str, scope: list[str], state: str) -> None:
        self.controller.add_task(task_id=task_id, repository_id=self.REPO_ID, objective=task_id, risk_class="LOW", allowed_write_scope=scope)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))

    def test_reconcile_pending_blocks_an_overlapping_ready_task(self) -> None:
        self.add("held", ["src/*/x.py"], "RECONCILE_PENDING")
        self.add("waiting", ["src/a/*"], "READY")
        self.controller.dispatch_ready()
        self.assertEqual([], self.dispatched)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='CANCELED' WHERE task_id='held'")
        self.controller.dispatch_ready()
        self.assertEqual(["waiting"], self.dispatched)

    def test_disjoint_work_still_runs_beside_a_reconcile_pending_task(self) -> None:
        self.add("held", ["docs/**"], "RECONCILE_PENDING")
        self.add("free", ["src/**"], "READY")
        self.controller.dispatch_ready()
        self.assertEqual(["free"], self.dispatched)

    def test_a_task_holding_a_live_lease_counts_whatever_its_state(self) -> None:
        from forgecommand.dispatch import ACTIVE_SCHEDULER_ROWS_SQL
        self.add("odd", ["src/**"], "BLOCKED")
        self.assertEqual([], [row["task_id"] for row in self.controller.db.query(ACTIVE_SCHEDULER_ROWS_SQL)])
        columns = [row["name"] for row in self.controller.db.query("PRAGMA table_info(leases)") if row["notnull"] and row["dflt_value"] is None]
        self.assertTrue(columns, "the lease table has required columns")
        values = {"lease_id": "lease-x", "task_id": "odd", "attempt_id": "attempt-x", "state": "ACTIVE", "worker_id": "worker-x",
                  "worktree_id": "worktree-x", "lease_started": "2026-01-01T00:00:00+00:00", "lease_expires": "2999-01-01T00:00:00+00:00",
                  "last_heartbeat": "2026-01-01T00:00:00+00:00"}
        missing = [name for name in columns if name not in values]
        if missing:
            self.skipTest(f"lease fixture needs unrecognized required columns {missing}")
        import sqlite3
        raw = sqlite3.connect(self.controller.settings.database)  # a fixture row for a lease whose attempt/worktree are irrelevant here
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute(f"INSERT INTO leases({','.join(columns)}) VALUES({','.join('?' for _ in columns)})", [values[name] for name in columns])
        raw.commit()
        self.assertEqual(["odd"], [row["task_id"] for row in self.controller.db.query(ACTIVE_SCHEDULER_ROWS_SQL)])

    def test_doctor_warns_about_an_unfinished_task_whose_scope_lost_reach(self) -> None:
        import subprocess
        from unittest.mock import patch
        from forgecommand.doctor import ReadOnlyDoctorContext, run_doctor
        checkout = Path(self.controller.registry.get(self.REPO_ID).local_checkout)
        (checkout / "src" / "deep").mkdir(parents=True)
        (checkout / "src" / "deep" / "x.py").write_text("x\n")
        subprocess.run(["git", "-C", str(checkout), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(checkout), "-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "deep"], check=True)
        self.add("narrow", ["src/*"], "READY")
        self.add("wide", ["src/**"], "READY")
        with patch("forgecommand.doctor.endpoint_healthy", return_value=False), patch("forgecommand.doctor.HerdrRuntime") as runtime_cls, patch("forgecommand.doctor.netbird_available", return_value=False):
            runtime_cls.return_value.health.return_value = {"healthy": False}
            report = run_doctor(ReadOnlyDoctorContext(self.root))
        check = {item["check_id"]: item for item in report["checks"]}["scope.semantics"]
        self.assertEqual("DEGRADED", check["status"])
        self.assertEqual(["narrow"], sorted({item["task_id"] for item in check["evidence"]["warnings"]}))
        self.assertIn("src/deep/x.py", check["evidence"]["warnings"][0]["message"])

    def test_an_unsafe_scope_is_refused_at_task_creation(self) -> None:
        for scope in (["../x"], ["/etc/x"], ["src\\a"]):
            with self.assertRaises(ConfigurationError):
                self.controller.add_task(task_id="bad", repository_id=self.REPO_ID, objective="x", risk_class="LOW", allowed_write_scope=scope)


if __name__ == "__main__":
    unittest.main()
