"""FC-SHADOW-FOLLOWUP slice 11q-2b (contract amendment A4): integration refuses a step built on earlier approvals the default branch does not hold yet.

A step built on the project line (kind ``project``) or on an approved step (kind ``approved``) carries that unpublished work with it.  Merging it would put the work into the default branch, so
integration (and publication, which needs a finished integration) refuses unless the step's base commit is already in the default branch.  Real Git and the real controller in temporary
directories; no model, no network.  Fixtures are neutral.
"""
from __future__ import annotations

import contextlib
import inspect
from dataclasses import replace
from unittest.mock import patch

from forgecommand import environment_publication, project_line
from forgecommand.errors import ConductorError
from forgecommand.profiles import EffectivePolicy
from tests import test_availability_recovery as recovery
from tests import test_project_line as pl
from tests import test_shadow_dependents as shadow
from tests.test_availability_recovery import HEALTHY_ENDPOINT, RecoveryFixture


def setUpModule() -> None:
    recovery.setUpModule()


class FoundationWorld(RecoveryFixture):
    git = shadow.ShadowDependentsWorld.git
    main = shadow.ShadowDependentsWorld.main
    refs = shadow.ShadowDependentsWorld.refs
    commit_on_side_branch = shadow.ShadowDependentsWorld.commit_on_side_branch
    add = shadow.ShadowDependentsWorld.add
    waiting_for_approval = shadow.ShadowDependentsWorld.waiting_for_approval
    built_on = pl.ProjectLineWorld.built_on

    def setUp(self) -> None:
        super().setUp()
        self.db = self.controller.db

    def approved_earlier_step(self) -> str:
        """Step A: a candidate commit that a person approved (an audit record; in SHADOW mode that is all an approval is)."""
        self.add("A")
        commit = self.waiting_for_approval("A", {"earlier/a.txt": "a\n"})
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="alex", event_type="TASK_APPROVED", reason="Approved after reading the change", controller_version="v", policy_version="p", task_id="A",
                          details={"candidate_sha": commit})
        self.assertTrue(self.holds("A"))
        return commit

    def holds(self, task_id: str) -> bool:
        with self.db.transaction(immediate=False) as connection:
            return project_line.approval_holds(connection, task_id)

    def withdraw(self, task_id: str) -> None:
        """The step goes back to its decision: the earlier approval is no longer current."""
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="test", controller_version="v", policy_version="p", task_id=task_id,
                          details={"from": "HUMAN_APPROVAL_REQUIRED", "to": "HUMAN_APPROVAL_REQUIRED"})
        self.assertFalse(self.holds(task_id))

    def candidate_built_on_unpublished_base(self) -> str:
        """Step D was built on a commit the default branch does not hold (as a candidate built on the project line is): returns that base."""
        base = self.advance_main("line.txt")
        self.verified_candidate("D", "feature.txt")
        self.git("reset", "--hard", "-q", "HEAD~1")
        self.assertNotEqual(base, self.main())
        self.assertEqual(base, self.one("SELECT base_sha FROM attempts WHERE task_id='D'")["base_sha"])
        return base

    @contextlib.contextmanager
    def outside_shadow(self):
        """11q-3b D2: SHADOW integration is exempt from A4, so the refusal is exercised outside SHADOW (with merge authority stood in, which is judged before A4 and is not what is tested here)."""
        before = self.controller.settings
        self.controller.settings = replace(before, rollout_mode="BRANCH_PUSH")
        try:
            with patch.object(EffectivePolicy, "integration_refusal", return_value=None):
                yield
        finally:
            self.controller.settings = before

    def jobs(self) -> int:
        return int(self.one("SELECT COUNT(*) AS n FROM integration_jobs")["n"])

    def assert_refused_without_a_trace(self, pattern: str) -> None:
        refs, main = self.refs(), self.main()
        with self.outside_shadow(), self.assertRaisesRegex(ConductorError, pattern) as raised:
            self.controller.integrate_task("D")
        self.assertIn("Nothing was integrated", str(raised.exception))
        self.assertEqual("READY_FOR_INTEGRATION", self.task_state())
        self.assertEqual(0, self.jobs(), "no integration job was made, so nothing can be published from it")
        self.assertEqual([], self.audit("INTEGRATION_STARTED"))
        self.assertEqual((refs, main), (self.refs(), self.main()))


class RefusalTests(FoundationWorld):
    @HEALTHY_ENDPOINT
    def test_a_step_built_on_the_project_line_is_refused_while_its_base_is_not_in_the_default_branch(self, _health) -> None:
        a_commit = self.approved_earlier_step()
        self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "project", a_commit))
        self.assert_refused_without_a_trace(r"integration refused: .*not in the default branch yet \(\"Step A\"\).*Publish those earlier approvals first")

    @HEALTHY_ENDPOINT
    def test_a_step_built_on_an_approved_step_is_refused_the_same_way(self, _health) -> None:
        a_commit = self.approved_earlier_step()
        self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "approved", a_commit))
        self.assert_refused_without_a_trace(r"integration refused: .*not in the default branch yet")

    @HEALTHY_ENDPOINT
    def test_an_earlier_approval_that_no_longer_holds_is_refused_with_its_own_words(self, _health) -> None:
        a_commit = self.approved_earlier_step()
        self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "project", a_commit))
        self.withdraw("A")
        self.assert_refused_without_a_trace(r"integration refused: .*approved work that no longer holds \(\"Step A\"\).*Plan the step again")

    @HEALTHY_ENDPOINT
    def test_a_record_that_cannot_be_read_is_a_refusal_never_an_allowance(self, _health) -> None:
        self.candidate_built_on_unpublished_base()
        with patch.object(project_line, "_recorded_built_on", return_value=None):   # the audit ledger is immutable, so an unreadable record is stood in for
            self.assert_refused_without_a_trace(r"integration refused: .*cannot read what this step was built on")


class AllowedTests(FoundationWorld):
    @HEALTHY_ENDPOINT
    def test_once_the_earlier_approvals_are_in_the_default_branch_the_step_integrates_as_before(self, _health) -> None:
        a_commit = self.approved_earlier_step()
        base = self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "project", a_commit))
        with self.outside_shadow(), self.assertRaises(ConductorError):
            self.controller.integrate_task("D")
        self.git("merge", "--ff-only", "-q", base)   # the person published what the step was built on
        outcome = self.controller.integrate_task("D")
        self.assertEqual("SIMULATED", outcome["outcome"], outcome)
        self.assertEqual(1, self.jobs())

    @HEALTHY_ENDPOINT
    def test_a_default_branch_that_moved_on_past_the_published_base_still_integrates(self, _health) -> None:
        a_commit = self.approved_earlier_step()
        base = self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "approved", a_commit))
        self.git("merge", "--ff-only", "-q", base)
        self.advance_main("later.txt")
        outcome = self.controller.integrate_task("D")
        self.assertEqual("SIMULATED", outcome["outcome"], outcome)

    @HEALTHY_ENDPOINT
    def test_a_withdrawn_approval_does_not_matter_once_its_work_is_in_the_default_branch(self, _health) -> None:
        a_commit = self.approved_earlier_step()
        base = self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "project", a_commit))
        self.git("merge", "--ff-only", "-q", base)
        self.withdraw("A")
        self.assertEqual("SIMULATED", self.controller.integrate_task("D")["outcome"])

    @HEALTHY_ENDPOINT
    def test_a_step_that_records_nothing_is_unchanged_even_when_its_base_is_not_in_the_default_branch(self, _health) -> None:
        self.candidate_built_on_unpublished_base()
        self.assertEqual("SIMULATED", self.controller.integrate_task("D")["outcome"])

    @HEALTHY_ENDPOINT
    def test_a_step_built_only_on_reviewed_work_is_unchanged(self, _health) -> None:
        self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "reviewed", "0" * 40))
        self.assertEqual("SIMULATED", self.controller.integrate_task("D")["outcome"])


class ShadowExemptionTests(FoundationWorld):
    """11q-3b D2: in SHADOW integration is an isolated merge that preserves the real branch, so A4 refuses publication only."""

    @HEALTHY_ENDPOINT
    def test_shadow_integration_of_a_line_built_step_succeeds_as_simulated_and_leaves_the_default_branch(self, _health) -> None:
        self.assertEqual("SHADOW", self.controller.settings.rollout_mode)
        a_commit = self.approved_earlier_step()
        self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "project", a_commit))
        main = self.main()
        outcome = self.controller.integrate_task("D")
        self.assertEqual("SIMULATED", outcome["outcome"], outcome)
        self.assertEqual(main, self.main(), "the real branch is preserved")

    @HEALTHY_ENDPOINT
    def test_outside_shadow_the_same_step_is_still_refused(self, _health) -> None:
        a_commit = self.approved_earlier_step()
        self.candidate_built_on_unpublished_base()
        self.built_on("D", ("A", "project", a_commit))
        self.assert_refused_without_a_trace(r"integration refused: .*not in the default branch yet")

    def test_publication_keeps_its_own_refusal_whatever_the_mode(self) -> None:
        source = inspect.getsource(environment_publication.EnvironmentPublicationMixin._publication_facts)
        self.assertIn("foundation_refusal(", source)
        self.assertNotIn("rollout_mode", source)
        a_commit = self.approved_earlier_step()
        self.add("D")
        self.built_on("D", ("A", "project", a_commit))
        with self.db.transaction(immediate=False) as connection:
            self.assertIn("not in the default branch yet", str(project_line.foundation_refusal(connection, self.controller.git, self.repo, "D", "f" * 40, self.main())))


class SharedCheckTests(FoundationWorld):
    """Publication applies the same function to the attempt's base and the local default branch head (``environment_publication._publication_facts``)."""

    def refusal(self, base: str, head: str) -> str | None:
        with self.db.transaction(immediate=False) as connection:
            return project_line.foundation_refusal(connection, self.controller.git, self.repo, "D", base, head)

    def test_the_function_is_decided_by_ancestry_of_the_default_head(self) -> None:
        self.add("D")
        a_commit = self.approved_earlier_step()
        base = self.advance_main("line.txt")
        self.built_on("D", ("A", "project", a_commit))
        older = self.git("rev-parse", "HEAD~1")
        self.assertIsNone(self.refusal(base, base))
        self.assertIsNone(self.refusal(older, base))
        self.assertIn("not in the default branch yet", str(self.refusal(base, older)))
        self.assertIn("not in the default branch yet", str(self.refusal("f" * 40, base)), "a base the repository does not hold is a refusal")

    def test_a_step_with_nothing_recorded_is_not_decided_here(self) -> None:
        self.add("D")
        self.assertIsNone(self.refusal("f" * 40, self.main()))
