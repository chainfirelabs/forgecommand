"""Stage 17b.3b (D-042, F-092): in SHADOW mode a step that depends on an approved step builds on the approved change.

An approval is an audit record in SHADOW mode and the step never becomes ACCEPTED, so a step that depends on it used to wait for ever while its words promised it would start by
itself.  Now the dependent step starts from the approved commit (from one commit the controller combines when several steps were approved, from the main branch once the person merged
them), a conflict stops it with plain words before any agent runs, and outside SHADOW mode nothing changes.  Real Git in a temporary directory; no model, no network.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand import dependency_state, queue_reason, stopped_work
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError, PlanDefect
from tests import fast_fixtures
from tests.cloud_fixtures import allow_cloud

REPOSITORY = "example/forgecommand"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ShadowDependentsWorld(unittest.TestCase):
    ROLLOUT = "SHADOW"

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"][REPOSITORY]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        allow_cloud(self.controller.db)
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True, rollout_mode=self.ROLLOUT)
        patcher = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.db = self.controller.db

    # ---- helpers
    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def main(self) -> str:
        return self.git("rev-parse", "main")

    def commit_on_side_branch(self, name: str, files: dict[str, str], *, start: str | None = None) -> str:
        start = start or self.main()
        self.git("checkout", "-q", "-b", name, start)
        for path, text in files.items():
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_text(text)
            self.git("add", path)
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", f"change for {name}")
        commit = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "main")
        return commit

    def add(self, task_id: str, *, after: list[str] | None = None) -> None:
        self.controller.add_task(task_id=task_id, repository_id=REPOSITORY, objective=f"Step {task_id}", risk_class="LOW", dependencies=after or [])

    def waiting_for_approval(self, task_id: str, files: dict[str, str], *, built_from: str | None = None) -> str:
        """The step has a real candidate commit and waits at its human decision (what integration leaves it as); returns the candidate commit."""
        base = built_from or self.main()
        candidate = self.commit_on_side_branch(f"agent/{task_id}/attempt-1", files, start=base)
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_packet_json,result_commit_sha,verification_json,"
                "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f"attempt-{task_id}", task_id, 1, f"dispatch-{task_id}", base, "/nowhere", "{}", "{}", candidate, "{}", "v", "p", "1", "VERIFIED"))
            connection.execute("UPDATE tasks SET current_attempt=1 WHERE task_id=?", (task_id,))
            connection.execute("INSERT INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,head_sha,state) VALUES(?,?,?,?,?,?,?)",
                               (REPOSITORY, f"agent/{task_id}/attempt-1", task_id, f"attempt-{task_id}", base, candidate, "CANDIDATE"))
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id=?", (task_id,))
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="test", controller_version="v", policy_version="p", task_id=task_id,
                          details={"from": "INTEGRATING", "to": "HUMAN_APPROVAL_REQUIRED"})
        return candidate

    def approve(self, task_id: str) -> None:
        self.controller.review_task(task_id, "approve", "Approved after reading the change", actor="alex")

    def state(self, task_id: str) -> str:
        return str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def refs(self) -> str:
        return self.git("for-each-ref", "--format=%(refname) %(objectname)")

    def reason(self, task_id: str) -> dict:
        with self.db.transaction(immediate=False) as connection:
            return queue_reason.for_task(connection, task_id, settings=self.controller.settings)


class ApprovedStepsTests(ShadowDependentsWorld):
    def test_a_dependent_step_waits_for_the_approval_and_then_builds_on_the_approved_commit(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        candidate = self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.assertEqual([], self.controller.refresh_ready(), "an unapproved change does not start a dependent step")
        self.approve("A")
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state("A"), "approving in SHADOW mode never changes the step's state")
        self.assertEqual(candidate, self.db.query("SELECT approved_sha FROM dependencies WHERE task_id='B'")[0]["approved_sha"])
        self.assertEqual(["B"], self.controller.refresh_ready())
        packet = self.controller.create_attempt("B")
        self.assertEqual(candidate, packet["base_sha"])
        self.assertEqual([{"depends_on_task_id": "A", "accepted_sha": None, "satisfied_by": "approved", "change_sha": candidate}], packet["dependencies"])
        self.assertNotEqual(self.main(), packet["base_sha"])
        built = json.loads(self.db.query("SELECT details_json FROM audit_events WHERE task_id='B' AND event_type='ATTEMPT_CREATED'")[0]["details_json"])["built_on"]
        self.assertEqual([{"task_id": "A", "kind": "approved", "commit": candidate}], built)

    def test_several_approved_steps_are_combined_by_the_controller_without_touching_any_branch(self) -> None:
        self.add("A1")
        self.add("A2")
        self.add("B", after=["A1", "A2"])
        first = self.waiting_for_approval("A1", {"one.txt": "one\n"})
        second = self.waiting_for_approval("A2", {"two.txt": "two\n"})
        self.approve("A1")
        self.assertEqual([], self.controller.refresh_ready(), "one of two approvals is not enough")
        self.approve("A2")
        self.assertEqual(["B"], self.controller.refresh_ready())
        refs_before, main_before = self.refs(), self.main()
        packet = self.controller.create_attempt("B")
        base = packet["base_sha"]
        self.assertNotIn(base, {first, second, main_before})
        self.assertEqual({first, second}, set(self.git("rev-list", "--parents", "-n", "1", base).split()[1:]), "a commit with both approved commits as its parents")
        self.assertEqual("one\n", self.git("show", f"{base}:one.txt") + "\n")
        self.assertEqual("two\n", self.git("show", f"{base}:two.txt") + "\n")
        self.assertEqual(refs_before, self.refs(), "no branch was created, moved or deleted")
        self.assertEqual(main_before, self.main())
        self.assertEqual("", self.git("status", "--porcelain"))
        self.assertEqual("", self.git("branch", "--contains", base), "the combined commit is on no branch")

    def test_the_step_starts_from_the_main_branch_once_it_holds_the_approved_commits(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        candidate = self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.approve("A")
        self.git("merge", "-q", "--ff-only", candidate)   # the person took the approved change into the repository themselves
        self.assertEqual(["B"], self.controller.refresh_ready())
        packet = self.controller.create_attempt("B")
        self.assertEqual(self.main(), packet["base_sha"])
        self.assertEqual(candidate, self.main())
        self.assertNotIn("built_on", json.loads(self.db.query("SELECT details_json FROM audit_events WHERE task_id='B' AND event_type='ATTEMPT_CREATED'")[0]["details_json"]))

    def test_two_changes_that_cannot_be_combined_stop_the_step_before_any_agent_runs_with_the_choice_to_plan_again(self) -> None:
        self.add("A1")
        self.add("A2")
        self.add("B", after=["A1", "A2"])
        self.waiting_for_approval("A1", {"README.md": "version one\n"})
        self.waiting_for_approval("A2", {"README.md": "version two\n"})
        self.approve("A1")
        self.approve("A2")
        self.assertEqual(["B"], self.controller.refresh_ready())
        self.controller.herdr.health = lambda: {"healthy": True}
        refs_before = self.refs()
        with self.assertRaises(PlanDefect) as caught:
            self.controller.dispatch_task("B")
        self.assertIn("cannot be combined", str(caught.exception))
        self.assertIn("README.md", str(caught.exception))
        self.assertEqual("STALLED", self.state("B"))
        for table in ("attempts", "worktrees", "branches", "leases"):
            self.assertEqual([], self.db.query(f"SELECT * FROM {table} WHERE task_id='B'"), table)
        self.assertEqual(refs_before, self.refs())
        with self.db.transaction(immediate=False) as connection:
            summary = stopped_work.describe(connection, "B")
        self.assertEqual("PLAN_DEFECT", summary["cause"])
        self.assertIn("cannot be combined", summary["what"])
        self.assertEqual("REPLAN", summary["retry"]["mode"], "only a corrected plan can help: trying the same steps again would stop in the same place")
        self.assertIn("did not come from a request", summary["retry"]["blocked_words"], "(a task made by hand has no request to plan again; one that came from a request is offered Plan again with directions)")
        self.assertIn("planned again so they do not overlap", summary["why"])

    def test_a_change_that_no_longer_matches_its_approval_does_not_start_a_dependent_step(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.approve("A")
        self.assertEqual(["B"], self.controller.refresh_ready())
        self.controller.review_task("A", "reject", "Needs another pass")   # the change is sent back: the approval no longer stands
        with self.assertRaisesRegex(ConductorError, "not contained in the dispatch base: A"):
            self.controller.create_attempt("B")
        self.assertEqual([], self.db.query("SELECT * FROM attempts WHERE task_id='B'"))
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual(["A"], [item.task_id for item in dependency_state.unmet(connection, "B", shadow=True)])

    def test_an_approved_commit_must_descend_from_the_commit_it_was_built_on(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        candidate = self.waiting_for_approval("A", {"a.txt": "from A\n"})
        unrelated = self.commit_on_side_branch("elsewhere", {"other.txt": "other\n"})
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET base_sha=? WHERE task_id='A'", (unrelated,))   # the recorded base is not an ancestor of the candidate
        self.approve("A")
        self.assertEqual(["B"], self.controller.refresh_ready())
        with self.assertRaisesRegex(ConductorError, "does not descend from the commit it was built on"):
            self.controller.create_attempt("B")
        self.assertEqual(candidate, self.git("rev-parse", "agent/A/attempt-1"))


class WordsTests(ShadowDependentsWorld):
    def test_the_waiting_words_say_a_person_must_approve_and_never_promise_an_impossible_start(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        self.waiting_for_approval("A", {"a.txt": "from A\n"})
        reason = self.reason("B")
        self.assertEqual("WAITING_FOR_DEPENDENCIES", reason["code"])
        self.assertFalse(reason["forever"], "(the step that waits for the person is the one that needs attention, not this one)")
        self.assertIn("waiting for your review", reason["words"])
        self.assertIn("as soon as you approve that step", reason["words"])
        self.assertNotIn("starts by itself", reason["words"])
        self.approve("A")
        self.assertEqual(["B"], self.controller.refresh_ready())

    def test_a_dependency_that_stopped_or_failed_is_named_as_needing_a_person(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        for state in ("STALLED", "FAILED"):
            with self.db.transaction() as connection:
                connection.execute("UPDATE tasks SET state=? WHERE task_id='A'", (state,))
            words = self.reason("B")
            self.assertTrue(words["forever"], state)
            self.assertNotIn("starts by itself", words["words"], state)
            self.assertIn("will not start by waiting", words["words"], state)

    def test_an_ordinary_running_dependency_says_what_has_to_happen_for_it_to_start(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='RUNNING' WHERE task_id='A'")
        words = self.reason("B")
        self.assertFalse(words["forever"])
        self.assertIn("It starts once that step has finished and you have approved it, or it finished with no change.", words["words"])   # (S12: accepting never happens in SHADOW mode)
        self.controller.settings = replace(self.controller.settings, rollout_mode="LIVE")
        with self.db.transaction(immediate=False) as connection:
            outside = queue_reason.for_task(connection, "B", settings=self.controller.settings)
        self.assertIn("It starts by itself once they are accepted.", outside["words"], "outside SHADOW mode nothing changes")

    def test_task_show_names_what_the_last_step_was_built_on_and_the_branch_that_holds_all_of_them(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        self.waiting_for_approval("A", {"a.txt": "from A\n"})
        self.approve("A")
        self.controller.refresh_ready()
        self.controller.create_attempt("B")
        with self.db.transaction() as connection:   # B's attempt has a branch of its own once it is dispatched
            attempt = connection.execute("SELECT attempt_id,base_sha FROM attempts WHERE task_id='B'").fetchone()
            connection.execute("INSERT INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,state) VALUES(?,?,?,?,?,?)",
                               (REPOSITORY, "agent/B/attempt-1", "B", attempt["attempt_id"], attempt["base_sha"], "CANDIDATE"))
        detail = self.controller.task_detail("B")
        self.assertEqual("approved", detail["built_on"][0]["kind"])
        self.assertEqual("agent/A/attempt-1", detail["built_on"][0]["branch"])
        self.assertEqual("agent/B/attempt-1", detail["own_branch"])
        from forgecommand.render import _built_on_lines
        lines = " ".join(_built_on_lines(detail))
        self.assertIn("agent/A/attempt-1", lines)
        self.assertIn("agent/B/attempt-1", lines)
        self.assertIn("holds all of them", lines)


class OutsideShadowTests(ShadowDependentsWorld):
    ROLLOUT = "CHANGE_REQUEST"

    def test_outside_shadow_mode_nothing_changes_an_approval_is_not_acceptance(self) -> None:
        self.add("A")
        self.add("B", after=["A"])
        self.waiting_for_approval("A", {"a.txt": "from A\n"})
        with self.assertRaisesRegex(ConductorError, "approval refused"):   # (outside SHADOW mode an approval hands the work to integration, which the policy here does not allow)
            self.approve("A")
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.state("A"))
        self.assertIsNone(self.db.query("SELECT approved_sha FROM dependencies WHERE task_id='B'")[0]["approved_sha"])
        with self.db.transaction() as connection:   # even a recorded approval is only an audit row here: it never starts a dependent step
            self.db.audit(connection, actor="alex", event_type="TASK_APPROVED", reason="x", controller_version="v", policy_version="p", task_id="A", details={})
            connection.execute("UPDATE dependencies SET approved_sha=? WHERE task_id='B'", (self.git("rev-parse", "agent/A/attempt-1"),))
        self.assertEqual([], self.controller.refresh_ready())
        reason = self.reason("B")
        self.assertEqual("WAITING_FOR_DEPENDENCIES", reason["code"])
        self.assertNotIn("as soon as you approve", reason["words"])


if __name__ == "__main__":
    unittest.main()
