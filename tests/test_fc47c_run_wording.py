"""FC-47c: a permanent dispatch refusal ends a qualification case at once; truthful role counts, health-failure wording and the health-check notice."""
from __future__ import annotations

import itertools
import unittest
from pathlib import Path

from forgecommand import qualification_run as run, qualification_suite as suite
from tests.test_qualification_run import ALL_ROLES, FakeWorker, RunWorld, _edit, setUpModule as _base_setup


def setUpModule() -> None:
    _base_setup()


class RefusedWorld(RunWorld):
    """One worker role whose task is never started; the seam records the controller's own refusal for it, as the serve loop would."""

    def refused_case(self, message: str, *, capacity: bool = False) -> tuple[str, int]:
        self.import_fleet()
        reads = itertools.count()
        recorded: list[str] = []

        def seam(controller, context) -> None:
            if not recorded:
                recorded.append(context.task_id)
                (controller._record_capacity_refusal if capacity else controller._record_dispatch_deferral)(context.task_id, message)

        status, summary = self.run_quick(request={"roles": ["implementation"]}, worker_seam=seam, maintenance=lambda controller: None, monotonic=lambda: float(next(reads)) * 10.0)
        reason = summary["roles"]["failed"]["implementation"]
        return reason, status


class PermanentRefusalTests(RefusedWorld):
    def test_a_permanent_refusal_ends_the_case_at_once_with_its_reason(self) -> None:
        reason, _ = self.refused_case("attempt limit reached")
        self.assertIn("the controller refused to start the implementation task and will not start it by waiting: attempt limit reached", reason)
        self.assertNotIn("timed out", reason)

    def test_capacity_and_transient_refusals_keep_waiting_to_the_deadline(self) -> None:
        for label, message, capacity in (("capacity", "capacity_pool_exhausted:pool-a", True),
                                         ("transient", "dispatch of task t1 is already in progress; nothing was started by this request", False)):
            with self.subTest(label):
                self.setUp()
                reason, _ = self.refused_case(message, capacity=capacity)
                self.assertIn("timed out after 120 s", reason)
                self.assertNotIn("will not start it by waiting", reason)

    def test_a_case_that_timed_out_after_a_deferral_shows_the_deferral_reason(self) -> None:
        reason, _ = self.refused_case("dispatch of task t1 is already in progress; nothing was started by this request")
        self.assertIn("timed out after 120 s", reason)
        self.assertIn("already in progress", reason)


class HoldVersusFleetChangeTests(RefusedWorld):
    def test_an_endpoint_hold_ends_the_case_at_once(self) -> None:
        from forgecommand.endpoint_hold import EndpointHeld
        reason, _ = self.refused_case(str(EndpointHeld("ep-1", "model_changed")))
        self.assertIn("will not start it by waiting", reason)
        self.assertNotIn("timed out", reason)

    def test_a_fleet_change_refusal_still_waits(self) -> None:
        from forgecommand.dispatch import fleet_changed_while_checked_words
        reason, _ = self.refused_case(fleet_changed_while_checked_words("ep-1", "the task stays ready"))
        self.assertIn("timed out after 120 s", reason)
        self.assertNotIn("will not start it by waiting", reason)


class SummaryWordsTests(RunWorld):
    def test_the_counts_name_what_passed_and_what_failed(self) -> None:
        self.assertEqual("2 roles passed, 1 failed: implementation", run._role_counts_words(["a", "b"], {"implementation": "x"}))
        self.assertEqual("1 role passed", run._role_counts_words(["a"], {}))
        self.assertEqual("No role passed (2 failed: a, b)", run._role_counts_words([], {"b": "x", "a": "y"}))

    def test_a_partial_run_counts_truthfully_and_never_says_no_role_passed(self) -> None:
        self.import_fleet()

        def lazy(worktree: Path, case: suite.RoleCase) -> tuple[str, list[str]]:
            _edit(worktree, "calc.py", lambda text: text + "# looked at it\n")
            return "SUCCESS", ["calc.py"]
        _, summary = self.run_quick(FakeWorker(bounded_repair=lazy))
        self.assertEqual("PARTIAL", summary["result"])
        self.assertEqual(f"{len(ALL_ROLES) - 1} roles passed, 1 failed: bounded_repair.", summary["headline"])
        self.assertTrue(summary["next"][0].startswith(summary["headline"]))
        self.assertNotIn("No role passed", " ".join(summary["next"]))

    def test_a_run_where_no_role_passed_says_so(self) -> None:
        self.import_fleet()
        _, summary = self.run_quick(request={"roles": ["implementation"]}, worker_seam=lambda *_: None, maintenance=lambda c: None, worker_timeout=0.0)
        self.assertEqual("FAIL", summary["result"])
        self.assertTrue(summary["headline"].startswith("No role passed (1 failed: implementation)"))
        self.assertTrue(summary["next"][0].startswith("No role passed (1 failed: implementation), so there is nothing to activate."))


class HealthWordsTests(RunWorld):
    def test_all_cases_passing_but_the_health_rule_failing_says_exactly_that(self) -> None:
        self.import_fleet()
        self.telemetry.restarts_after = 3
        _, summary = self.run_quick(request={"roles": ["implementation"]})
        self.assertEqual("FAIL", summary["result"])
        reason = summary["roles"]["failed"]["implementation"]
        self.assertTrue(reason.startswith("every role's own cases passed; the health rule failed: "), reason)

    def test_the_health_failure_is_said_once_in_the_summary_and_the_next_names_what_to_check(self) -> None:
        self.import_fleet()
        self.telemetry.restarts_after = 3
        _, summary = self.run_quick(request={"roles": ["implementation"]})
        self.assertEqual(summary["roles"]["failed"]["implementation"], summary["health_failure"])
        self.assertNotIn("roles.failed", summary["next"][0])
        self.assertTrue(summary["next"][0].endswith(", then run again."), summary["next"])
        self.assertIn("Check why the model server restarted", summary["next"][0])

    def test_a_role_that_failed_its_own_case_keeps_the_existing_wording_for_the_others(self) -> None:
        self.import_fleet()
        self.telemetry.restarts_after = 3

        def lazy(worktree: Path, case: suite.RoleCase) -> tuple[str, list[str]]:
            _edit(worktree, "calc.py", lambda text: text + "# looked at it\n")
            return "SUCCESS", ["calc.py"]
        _, summary = self.run_quick(FakeWorker(bounded_repair=lazy))
        self.assertTrue(summary["roles"]["failed"]["implementation"].startswith("the telemetry window violates the Fleet health policy: "))

    def test_the_health_check_notice_names_the_wait_when_known_and_its_end(self) -> None:
        self.import_fleet()
        events: list[dict] = []
        self.run_quick(request={"roles": ["implementation"]}, on_progress=events.append)
        kinds = [event["event"] for event in events]
        self.assertEqual(["health_check_started", "health_check_finished"], kinds[-2:])
        self.assertLess(kinds.index("role_finished"), kinds.index("health_check_started"))
        lines: list[str] = []
        printer = run.terminal_progress(lines.append)
        printer({"event": "health_check_started", "expected_seconds": 150})
        printer({"event": "health_check_started"})
        printer({"event": "health_check_finished", "seconds": 12.4})
        self.assertEqual(["All roles' cases are done. Checking the model server's health over the run (about 150 s)…",
                          "All roles' cases are done. Checking the model server's health over the run…",
                          "The health check finished (12 s)."], lines)


if __name__ == "__main__":
    unittest.main()
