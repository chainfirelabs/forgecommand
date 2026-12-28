"""R17-CLI-OUTPUT: ``jobs assign``, ``jobs qualify``, ``models add`` and ``models edit`` print one summary of what changes, the y/N, and one outcome line.

No repeated summary, no full report after Done, and a next step only when there is a real one.  The words are read from the plain output (what a person sees at a terminal).
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from forgecommand import jobs_cli
from forgecommand.job_qualification import CaseResult
from tests import fast_fixtures
from tests.test_models_jobs_cli import ModelsJobsWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ChangeOutputTests(ModelsJobsWorld):
    def run_plain(self, *args: str) -> tuple[int, str, str]:
        """The person's terminal: the summary and the question on stderr, then the answer on stdout; returns (code, whole transcript, stdout only)."""
        code, out, err = self.cli(*args, answers=["y"], terminal=True, json_output=False)
        self.assertEqual(0, code, out + err)
        return code, err + "\n".join(self.asked) + "\n" + out, out

    def two_tools(self) -> None:
        self.assertEqual(0, self.add_tool("assistant-1")[0])
        self.assertEqual(0, self.add_tool("assistant-2")[0])
        self.qualify_tool("assistant-1", "reviewer")
        self.qualify_tool("assistant-2", "approval_recommender")

    def test_jobs_assign_prints_one_summary_one_question_and_one_outcome_line(self) -> None:
        self.two_tools()
        self.assertEqual(0, self.cli("jobs", "assign", "reviewer", "assistant-1", "--yes")[0])
        self.assertEqual(0, self.add_tool("assistant-3")[0])
        self.assertEqual(0, self.cli("models", "edit", "assistant-1", "--model", "other-model", "--yes")[0])      # the reviewer list now holds an entry that cannot be used
        _code, text, out = self.run_plain("jobs", "assign", "approval_recommender", "assistant-2")
        self.assertEqual(1, text.count("Approval advice:"), text)                       # the one job, said once
        self.assertNotIn("Job lists", text)                                              # not all four lists, before and after
        self.assertNotIn("Reviewer:", text)                                              # an unrelated job is not part of this change
        self.assertNotIn("Cannot be used", text)                                         # an unrelated entry and its Next line stay in `jobs show`
        self.assertNotIn("See the result with", text)
        self.assertNotIn("What to do next", text)
        self.assertIn("Approval advice now uses assistant-2", out)
        self.assertRegex(out, r"[Ss]ettings version \d+", out)
        self.assertLessEqual(len(text.splitlines()), 8, text)

    def test_jobs_assign_names_the_entry_that_cannot_be_used_and_its_next_step(self) -> None:
        self.two_tools()
        self.assertEqual(0, self.cli("jobs", "assign", "reviewer", "assistant-1", "--yes")[0])
        self.assertEqual(0, self.cli("settings", "set", "cloud.connections", "off", "--yes")[0])           # every cloud entry is skipped from here
        code, out, err = self.cli("jobs", "assign", "approval_recommender", "assistant-2", answers=["y"], terminal=True, json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertEqual(1, out.count("cannot be used"), out)
        self.assertIn("cloud connections are off", out)
        self.assertEqual(1, out.count("What to do next"), out)

    def test_models_add_prints_the_summary_once(self) -> None:
        _code, text, out = self.run_plain("models", "add", "assistant-1", "--kind", "codex-cli", "--model", "example-model", "--executable", self.tool_path)
        self.assertEqual(1, text.count("Add the connection"), text)                       # before the question only
        self.assertNotIn("Add the connection", out)
        self.assertNotIn("Model connections:", text)
        self.assertNotIn("See the result with", text)
        self.assertIn("assistant-1", out)
        self.assertRegex(out, r"version \d+", out)

    def test_models_edit_prints_the_summary_once(self) -> None:
        self.assertEqual(0, self.add_tool("assistant-1")[0])
        _code, text, out = self.run_plain("models", "edit", "assistant-1", "--model", "other-model")
        self.assertEqual(1, text.count("Change the connection"), text)
        self.assertNotIn("Change the connection", out)
        self.assertNotIn("Model connections:", text)
        self.assertNotIn("See the result with", text)
        self.assertIn("assistant-1", out)

    def test_a_passing_jobs_qualify_does_not_point_at_jobs_assign(self) -> None:
        self.assertEqual(0, self.add_tool("assistant-1")[0])
        self.turn_cloud_on()
        passed = [CaseResult("synthetic", True, None)]
        with patch.object(jobs_cli.jq, "run_job_cases", lambda *a, **k: passed), \
                patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            code, out, err = self.cli("jobs", "qualify", "assistant-1", "reviewer", answers=["y"], terminal=True, json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Qualified.", out)
        self.assertNotIn("Put it to work", out)
        self.assertNotIn("What to do next", out)

    def test_a_failing_jobs_qualify_keeps_its_real_next_step(self) -> None:
        self.assertEqual(0, self.add_tool("assistant-1")[0])
        self.turn_cloud_on()
        failed = [CaseResult("synthetic", False, "the answer was empty")]
        with patch.object(jobs_cli.jq, "run_job_cases", lambda *a, **k: failed), \
                patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            code, out, err = self.cli("jobs", "qualify", "assistant-1", "reviewer", answers=["y"], terminal=True, json_output=False)
        self.assertIn("Not qualified.", out)
        self.assertIn("What to do next", out)


if __name__ == "__main__":
    unittest.main()
