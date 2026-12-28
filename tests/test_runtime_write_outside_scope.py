"""FUN-10: a worker whose write outside its file scope was refused by the runtime.

The refusal carries a structured cause (``failure_kind``); the supervisor keeps it on the failed run, the controller puts it on the stop's audit event, and
``task show`` says so under "Why it stopped" with a next step that is never a plain retry.  Fakes only.
"""
from __future__ import annotations

import unittest

from forgecommand import agent_map, cli, render, stopped_work
from forgecommand.runtime import acp, acp_supervisor
from tests import fast_fixtures
from tests.test_stopped_work import StoppedWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ExceptionAndEvidenceTests(unittest.TestCase):
    def test_both_refusals_carry_the_structured_cause(self) -> None:
        self.assertEqual(acp.RUNTIME_WRITE_OUTSIDE_SCOPE, acp.RuntimeWriteOutsideScope("x").failure_kind)
        self.assertEqual(acp.RUNTIME_WRITE_OUTSIDE_SCOPE, acp.WriteOutsideScope("x").failure_kind)
        self.assertIsNone(getattr(acp.WriteScopeViolation("x"), "failure_kind", None))

    def test_the_supervisor_keeps_the_cause_and_next_step_and_ignores_other_errors(self) -> None:
        for error in (acp.RuntimeWriteOutsideScope("refused"), acp.WriteOutsideScope("refused")):
            evidence = acp_supervisor.failure_agent_evidence(None, error, session_ready=True)
            self.assertEqual((acp.RUNTIME_WRITE_OUTSIDE_SCOPE, acp.WRITE_OUTSIDE_SCOPE_NEXT_STEP), (evidence["failure_kind"], evidence["next_step"]))
        self.assertEqual({}, acp_supervisor.failure_agent_evidence(None, acp.ACPProtocolError("other"), session_ready=True))

    def test_the_cause_is_published_as_a_worker_outcome(self) -> None:
        self.assertEqual(stopped_work.WORKER_OUTCOME, agent_map.PUBLISHED_CAUSE[stopped_work.RUNTIME_WRITE_OUTSIDE_SCOPE])


class StoppedTaskTests(StoppedWorld):
    def stalled_outside_scope(self, name: str) -> str:
        self.confirmed()
        task_id = self.fresh(name)
        self.stop(task_id, "none", attempts=1)
        self.event(task_id, "MISSING_RESULT", reason="the run ended", cause=stopped_work.RUNTIME_WRITE_OUTSIDE_SCOPE)
        return task_id

    def test_describe_names_the_cause_and_offers_a_new_plan_never_a_plain_retry(self) -> None:
        described = self.describe(self.stalled_outside_scope("SCOPE-1"))
        self.assertEqual(stopped_work.RUNTIME_WRITE_OUTSIDE_SCOPE, described["cause"])
        self.assertEqual(stopped_work.CAUSE_LABELS[stopped_work.RUNTIME_WRITE_OUTSIDE_SCOPE], described["cause_label"])
        self.assertFalse(described["retry"]["plain"])
        self.assertEqual("REPLAN", described["retry"]["mode"])
        self.assertNotIn("task.retry", [spec["intent"] for spec in stopped_work.choice_specs(described)])
        words = " ".join([described["what"], described["why"], *described["help"]])
        self.assertIn("file scope", words)
        self.assertNotIn("stopped without leaving a result", words)
        self.assertNotIn("retry it", words.lower())

    def test_an_ordinary_missing_result_is_not_this_cause(self) -> None:
        self.confirmed()
        task_id = self.fresh("SCOPE-2")
        self.stop(task_id, "none", attempts=1)
        self.event(task_id, "MISSING_RESULT", reason="the run ended")
        self.assertNotEqual(stopped_work.RUNTIME_WRITE_OUTSIDE_SCOPE, self.describe(task_id)["cause"])

    def test_task_show_says_why_in_plain_words(self) -> None:
        task_id = self.stalled_outside_scope("SCOPE-3")
        shown = render.render(("task", "show"), {**self.controller.task_detail(task_id), "detail": cli._task_show_detail(self.controller, task_id)})  # noqa: SLF001
        self.assertIn("Why it stopped: " + stopped_work.CAUSE_LABELS[stopped_work.RUNTIME_WRITE_OUTSIDE_SCOPE], shown)
        self.assertIn("refused a write outside it", shown)
        self.assertIn("What this means: " + render._WRITE_OUTSIDE_SCOPE_MEANS, shown)  # noqa: SLF001
        self.assertNotIn("stopped making progress", shown)
        self.assertNotIn("stopped without leaving a result", shown)
        self.assertNotIn("retry it", shown.lower())
        self.assertNotIn("The cause is not recorded", shown)


if __name__ == "__main__":
    unittest.main()
