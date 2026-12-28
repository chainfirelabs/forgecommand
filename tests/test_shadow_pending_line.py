"""FC-SHADOW-FOLLOWUP slice 11q-3a: before a request is queued, say when it will build on approved work that is not published yet (SHADOW mode); and review shows only the follow-up's own change.

Real Git in temporary directories; no model, no network.  Fixtures are neutral (``example-project``, ``model-server-1``).
"""
from __future__ import annotations

import json
import sqlite3
from argparse import Namespace
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import cli, project_line, render
from forgecommand.gitops import GitCoordinator
from forgecommand.intents import IntentService
from forgecommand.review_pipeline import ReviewPipelineMixin
from tests import test_project_line as pl
from tests.test_project_line import PROJECT
from tests.test_shadow_dependents import REPOSITORY

TEMPLATES = Path(__file__).resolve().parent.parent / "src" / "forgecommand" / "templates"


def setUpModule() -> None:
    pl.setUpModule()


class PendingWorld(pl.ProjectLineWorld):
    def setUp(self) -> None:
        super().setUp()
        patcher = patch.object(project_line, "LINE_PLANNING_ENABLED", True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def summary(self, repositories=None, *, shadow: bool = True):
        repositories = repositories or [self.controller.registry.get(REPOSITORY)]
        with self.db.transaction(immediate=False) as connection:
            return project_line.pending_summary(connection, self.git_tool, repositories, PROJECT, shadow=shadow)

    def service_read(self):
        reader = SimpleNamespace(db=self.db, _controller=lambda: self.controller)
        return IntentService._shadow_pending(reader, PROJECT, [REPOSITORY])


class PendingSummaryTests(PendingWorld):
    def test_zero_approvals_say_nothing(self) -> None:
        self.link("seed")
        got = self.summary()
        self.assertEqual(("known", 0, [], None), (got["state"], got["count"], got["titles"], got["line"]))

    def test_one_approval_is_counted_and_named(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        got = self.summary()
        self.assertEqual(("known", 1, ["Step A"]), (got["state"], got["count"], got["titles"]))
        self.assertEqual("This request will build on 1 approved change that is not published yet.", got["line"])

    def test_several_approvals_are_counted_and_named(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        self.approved_step("B", {"feature/b.txt": "b\n"})
        got = self.summary()
        self.assertEqual(2, got["count"])
        self.assertEqual({"Step A", "Step B"}, set(got["titles"]))
        self.assertEqual("This request will build on 2 approved changes that are not published yet.", got["line"])

    def test_an_approval_already_in_the_default_branch_is_not_counted(self) -> None:
        commit = self.approved_step("A", {"feature/a.txt": "a\n"})
        self.git("merge", "--ff-only", commit)
        self.assertEqual(0, self.summary()["count"])

    def test_outside_shadow_mode_nothing_applies(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        self.assertIsNone(self.summary(shadow=False))
        self.controller.settings = replace(self.controller.settings, rollout_mode="BRANCH_PUSH")
        self.assertIsNone(self.service_read())

    def test_with_the_switch_off_nothing_applies(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        with patch.object(project_line, "LINE_PLANNING_ENABLED", False):
            self.assertIsNone(self.summary())

    def test_an_unreadable_state_is_unknown_never_zero(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        with patch.object(project_line, "included_approvals", side_effect=project_line.ProjectLineError("unreadable")):
            got = self.summary()
            via_service = self.service_read()
        for item in (got, via_service):
            self.assertEqual("unknown", item["state"])
            self.assertIsNone(item["count"])
            self.assertIn("could not tell", item["line"])
        with patch.object(self.controller.registry, "get", side_effect=RuntimeError("registry unreadable")):
            self.assertEqual("unknown", self.service_read()["state"])

    def test_a_group_project_with_pending_work_is_told_it_will_be_refused(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        other = SimpleNamespace(repository_id="model-server-1", local_checkout=self.repo, default_branch="main")
        got = self.summary([self.controller.registry.get(REPOSITORY), other])
        self.assertEqual(("refused", 1), (got["state"], got["count"]))
        for expected in ("will be refused", "1 approved change that is not published yet", "work across a group", "Publish or withdraw it first", "single-repository project"):
            self.assertIn(expected, got["line"])

    def test_a_group_project_with_nothing_pending_is_not_refused(self) -> None:
        self.link("seed")
        other = SimpleNamespace(repository_id="model-server-1", local_checkout=self.repo, default_branch="main")
        self.assertEqual("known", self.summary([self.controller.registry.get(REPOSITORY), other])["state"])

    def test_the_service_read_carries_the_same_facts(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        self.assertEqual(self.summary(), self.service_read())


class CliLineTests(PendingWorld):
    def run_cli(self, project: str = PROJECT) -> dict:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO work_project_repositories(work_project_id,repository_id,kind,source,actor,intent_id,created_at) VALUES(?,?,'LINKED','selected','owner','i','2026-01-01')", (PROJECT, REPOSITORY))
            connection.commit()
        seen: list[dict] = []
        with patch.object(cli, "_workstation_controller", return_value=(self.controller, None, None)), patch.object(cli, "emit", side_effect=seen.append):
            code = cli._run_work_projects_pending(Namespace(work_project_id=project, root="."))
        return {"code": code, "out": seen[0] if seen else None}

    def test_the_command_prints_the_page_line_before_anything_is_queued(self) -> None:
        self.approved_step("A", {"feature/a.txt": "a\n"})
        self.approved_step("B", {"feature/b.txt": "b\n"})
        ran = self.run_cli()
        self.assertEqual(0, ran["code"])
        text = render.render(("work-projects", "pending"), ran["out"])
        self.assertIn("This request will build on 2 approved changes that are not published yet.", text)
        self.assertIn("Step A", text)
        self.assertEqual(2, len(self.db.query("SELECT 1 FROM tasks")), "reading queued nothing")

    def test_nothing_waiting_and_outside_shadow_mode_are_said_plainly(self) -> None:
        self.link("seed")
        self.assertIn("no approved change is waiting", render.render(("work-projects", "pending"), self.run_cli()["out"]))
        self.controller.settings = replace(self.controller.settings, rollout_mode="BRANCH_PUSH")
        self.assertIn("not in SHADOW mode", render.render(("work-projects", "pending"), {"shadow_pending": None}))

    def test_an_unknown_project_is_refused_in_plain_words(self) -> None:
        errors: list = []
        with patch.object(cli, "_workstation_controller", return_value=(self.controller, None, None)), patch.object(cli, "_emit_error", side_effect=lambda *a, **k: errors.append(a)):
            code = cli._run_work_projects_pending(Namespace(work_project_id="pj-" + "c" * 16, root="."))
        self.assertNotEqual(0, code)
        self.assertEqual("PROJECT_NOT_FOUND", errors[0][0])


class PageAssetTests(PendingWorld):
    def test_the_work_page_shows_the_line_above_queue_with_titles_on_demand(self) -> None:
        html = (TEMPLATES / "dashboard.html").read_text(encoding="utf-8")
        script = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        self.assertLess(html.index('id="composer-note"'), html.index('id="pending-box"'))
        self.assertLess(html.index('id="pending-box"'), html.index('id="mode-queue"'))
        self.assertIn('<details id="pending-box"', html)
        for expected in ("function drawPending()", "P.project.shadow_pending", "pending.line", "pending.titles", "11q-3a"):
            self.assertIn(expected, script)
        self.assertIn("textContent=line", script)
        self.assertNotIn("innerHTML", script[script.index("function drawPending()"):script.index("function drawComposer()")])
        self.assertIn("drawPending();", script[script.index("function drawComposer()"):][:200])


class ReviewShowsOnlyTheFollowUpTests(PendingWorld):
    class Pipeline(ReviewPipelineMixin):
        MAX_REVIEW_DIFF_PREVIEW_BYTES = 16384      # (a class constant of the controller that uses the mixin; any bound above the fixture works)
        def __init__(self, git: GitCoordinator) -> None:
            self.git = git

    def test_review_evidence_of_a_follow_up_holds_only_its_own_change(self) -> None:
        approved = self.approved_step("A", {"feature/a.txt": "approved change\n"})
        with self.db.transaction(immediate=False) as connection:
            line = project_line.compute_line(connection, self.git_tool, self.repo, PROJECT, REPOSITORY, self.main())
        line = project_line.pin_line(self.git_tool, self.repo, line)
        self.assertNotEqual(self.main(), line.line_sha)
        follow_up = self.commit_on_side_branch("agent/follow-up/attempt-1", {"feature/follow.txt": "follow-up change\n"}, start=line.line_sha)
        self.assertEqual({"feature/a.txt", "feature/follow.txt"}, self.tree(follow_up) & {"feature/a.txt", "feature/follow.txt"}, "the follow-up really is built on the approved change")
        row = {"result_packet_json": json.dumps({"model_identity": "model-server-1"}), "result_commit_sha": follow_up, "base_sha": line.line_sha, "worktree_path": str(self.repo),
               "verification_json": json.dumps({"status": "VERIFIED", "candidate_sha": follow_up, "changed_files": ["feature/follow.txt"], "checks": []})}
        _executor, evidence = self.Pipeline(self.git_tool)._review_evidence(row)
        self.assertEqual(["feature/follow.txt"], evidence["changed_files"])
        shown = evidence["candidate_diff"]["preview"]
        self.assertIn("follow-up change", shown)
        self.assertNotIn("approved change", shown)
        self.assertNotIn("feature/a.txt", shown)
        # the control: the same candidate against the default branch would have shown the approved change too
        wrong = self.git_tool.review_diff_bytes(self.repo, self.main(), follow_up).decode()
        self.assertIn("feature/a.txt", wrong)
        self.assertNotEqual(approved, follow_up)
