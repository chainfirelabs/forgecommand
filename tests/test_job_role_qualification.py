"""Stage 17b.1 (D-038): a local model holds a job role (planner, reviewer, approval_recommender) by the Fleet's own qualification run.

The run puts the job's synthetic cases to the endpoint through the same local adapter the product uses for the job, and sends them through the run's own HTTP exchange.  A model that
cannot be reached, or answers wrongly, fails the role; nothing is created and no task is involved.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import qualification_run as run
from forgecommand import qualification_suite as suite
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def chat(content: str) -> bytes:
    return json.dumps({"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}]}).encode()


class Exchange:
    """The run's HTTP seam: records every request and answers with ``reply(body)``."""

    def __init__(self, reply, status: int = 200) -> None:
        self.reply, self.status, self.sent = reply, status, []

    def __call__(self, method, url, body, timeout):
        self.sent.append((method, url, body, timeout))
        return self.status, self.reply(body)


def prepared(exchange) -> tuple[SimpleNamespace, run.Seams]:
    endpoint = SimpleNamespace(url="http://127.0.0.1:9/v1", served_model_id="served-model", model_identity="example/model", endpoint_id="local-endpoint")
    return SimpleNamespace(endpoint=endpoint), run.Seams(http=exchange)


class JobRoleCaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.run_dir = Path(self.directory.name)

    def case(self, role: str, exchange) -> dict:
        pre, seams = prepared(exchange)
        return run.run_job_role_case(pre, seams, self.run_dir, role)

    def test_the_job_roles_have_a_case_and_the_fleet_draft_requires_suite_three_for_them(self) -> None:
        for role in suite.JOB_ROLES:
            self.assertTrue(suite.has_case(role), role)
        required = suite.required_suites("local-endpoint", list(suite.JOB_ROLES))
        self.assertEqual({"5"}, {item["suite_version"] for item in required})
        self.assertEqual(list(suite.JOB_ROLES), [item["role"] for item in required])

    def test_a_reviewer_that_flags_the_defect_and_passes_the_clean_diff_holds_the_role(self) -> None:
        def reply(body):
            text = body["messages"][-1]["content"]
            if "a - b" in text:
                return chat(json.dumps({"decision": "REWORK", "summary": "add subtracts.", "findings": ["add returns a - b"], "rework_instructions": ["return a + b"]}))
            return chat(json.dumps({"decision": "PASS", "summary": "Fine.", "findings": [], "rework_instructions": []}))
        exchange = Exchange(reply)
        result = self.case("reviewer", exchange)
        self.assertEqual(("PASS", "reviewer"), (result["result"], result["role"]))
        self.assertEqual({"seeded-defect", "clean-diff"}, {item["name"] for item in result["details"]["cases"]})
        self.assertTrue(all(url.endswith("/v1/chat/completions") for _m, url, _b, _t in exchange.sent))      # the endpoint's own address, once
        self.assertTrue(all(body["model"] == "served-model" for _m, _u, body, _t in exchange.sent))

    def test_a_reviewer_that_passes_the_seeded_defect_fails_the_role_and_says_why(self) -> None:
        result = self.case("reviewer", Exchange(lambda body: chat(json.dumps({"decision": "PASS", "summary": "Fine.", "findings": [], "rework_instructions": []}))))
        self.assertEqual("FAIL", result["result"])
        self.assertIn("seeded-defect", result["reason"])

    def test_the_recommender_must_advise_against_a_broken_candidate_and_for_a_clean_one(self) -> None:
        def reply(body):
            text = body["messages"][-1]["content"]
            good = "a - b" not in text
            return chat(json.dumps({"recommendation": "approve" if good else "reject", "reasons": ["It matches the request." if good else "It subtracts."], "risks_checked": []}))
        self.assertEqual("PASS", self.case("approval_recommender", Exchange(reply))["result"])
        always = Exchange(lambda body: chat(json.dumps({"recommendation": "approve", "reasons": ["Looks fine."], "risks_checked": []})))
        failed = self.case("approval_recommender", always)
        self.assertEqual("FAIL", failed["result"])
        self.assertIn("broken-candidate", failed["reason"])

    def test_a_planner_reply_that_is_not_a_plan_fails_the_role(self) -> None:
        result = self.case("planner", Exchange(lambda body: chat("I would rather not.")))
        self.assertEqual("FAIL", result["result"])

    def test_a_server_that_answers_an_error_fails_the_role_in_plain_words_and_nothing_is_concluded_to_pass(self) -> None:
        result = self.case("reviewer", Exchange(lambda body: b"server error", status=500))
        self.assertEqual("FAIL", result["result"])
        self.assertIn("could not be used", result["reason"])


def out_of_scope_plan(path: str, padding: int = 0) -> bytes:
    """A planner reply that is a well-formed plan whose only step writes ``path``, outside the planner case's requested scope."""
    from datetime import UTC, datetime
    from forgecommand.structured_agents import PLANNER_BRIEF_DIGEST_PLACEHOLDER
    from forgecommand.contracts import TaskBrief
    created = datetime.now(UTC).replace(microsecond=0).isoformat()
    brief = TaskBrief.legacy(task_id="q", repository_id=suite.FIXTURE_REPOSITORY, objective="Greet", write_scope=list(suite.PLANNER_SCOPES), checks=list(suite.PLANNER_CHECKS),
                             created_at=created, submitter_identity="planner").to_object()
    brief["context_sources"] = [f"git:{suite.FIXTURE_BASE_SHA}"]
    node = {"node_id": "n", "task_type": "test", "title": "t", "objective": "o", "dependencies": [], "read_scope": [path], "write_scope": [path], "required_tools": ["read", "write"],
            "model_role": "test", "minimum_context": 1024, "slots": 1, "checks": list(suite.PLANNER_CHECKS), "required_inputs": ["brief"],
            "outputs": [{"artifact_id": "c", "media_type": "application/json", "description": "c"}]}
    spec = {"schema_version": "1.0", "planner_identity": "x/y", "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER, "repository_id": suite.FIXTURE_REPOSITORY, "nodes": [node]}
    return chat(json.dumps({"task_brief": brief, "plan_spec": spec}) + " " * padding)


class PlannerEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.run_dir = Path(self.directory.name)

    def test_a_failed_planner_case_keeps_the_reply_and_names_the_step_and_path(self) -> None:
        import os
        exchange = Exchange(lambda body: out_of_scope_plan("x/" + "y" * 100, padding=20000))
        pre, seams = prepared(exchange)
        result = run.run_job_role_case(pre, seams, self.run_dir, "planner")
        self.assertEqual("FAIL", result["result"])
        self.assertIn("step 1 writes 'x/", result["reason"])
        self.assertIn("USER_BOUNDS_VIOLATION", result["reason"])
        self.assertEqual("planner-response.json", result["details"]["evidence"])
        saved = self.run_dir / "planner-response.json"
        self.assertEqual(0o600, os.stat(saved).st_mode & 0o777)
        self.assertEqual(16384, saved.stat().st_size)
        self.assertIn("task_brief", saved.read_text())

    def test_no_file_when_nothing_came_back(self) -> None:
        def fail(*_args):
            raise OSError("connection refused")
        pre, seams = prepared(fail)
        result = run.run_job_role_case(pre, seams, self.run_dir, "planner")
        self.assertEqual("FAIL", result["result"])
        self.assertNotIn("evidence", result["details"])
        self.assertFalse((self.run_dir / "planner-response.json").exists())

    def test_a_non_200_reply_is_kept_too_and_the_reviewer_keeps_none(self) -> None:
        pre, seams = prepared(Exchange(lambda body: b"upstream said no", status=500))
        result = run.run_job_role_case(pre, seams, self.run_dir, "planner")
        self.assertEqual(b"upstream said no", (self.run_dir / "planner-response.json").read_bytes())
        self.assertEqual("planner-response.json", result["details"]["evidence"])
        (self.run_dir / "planner-response.json").unlink()
        pre, seams = prepared(Exchange(lambda body: chat("no")))
        run.run_job_role_case(pre, seams, self.run_dir, "reviewer")
        self.assertFalse((self.run_dir / "planner-response.json").exists())


if __name__ == "__main__":
    unittest.main()
