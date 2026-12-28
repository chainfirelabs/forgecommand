import hashlib
import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

from forgecommand.contracts import TaskBrief
from forgecommand.structured_agents import (CODEX_STRUCTURED_RESPONSE_SCHEMA, REVIEW_RESPONSE_SCHEMA, Clarification, PlannerRequest,
    LocalReviewAdapter, LocalStructuredAdapter, StructuredAgentMalformed, StructuredAgentRateLimited,
    StructuredAgentConfiguration, StructuredAgentUnavailable, StructuredPlan, ReviewRequest, StructuredReview,
    LOCAL_MAX_TOKENS, LOCAL_REASONING_EFFORT, LOCAL_THINKING_BUDGET_TOKENS,
    LOCAL_TIMEOUT_SECONDS,
    PLANNER_BRIEF_DIGEST_PLACEHOLDER, StructuredAgentTimedOut, decode_codex_structured_response,
    inspect_codex_cli_identity, validate_review_response, validate_structured_response,
    LIFECYCLE_REVIEW_PROMPT_CODEC_DIGEST, LIFECYCLE_REVIEW_PROMPT_FIELDS,
    REVIEW_PROMPT_CODEC_DIGEST, REVIEW_PROMPT_FIELDS, REVIEW_PROMPT_INSTRUCTION,
    planning_contract, review_prompt, BOUNDED_REVIEW_PROMPT_INSTRUCTION, bounded_review_prompt)


class StructuredAgentTests(unittest.TestCase):
    def setUp(self):
        self.base = "a" * 40
        self.request = PlannerRequest(
            repository_id="example/repo", base_sha=self.base, prompt="Improve tests",
            context={"files": ["tests/test_example.py"], "requested_write_scope": ["tests/**"],
                     "requested_checks": ["python3 -m unittest"], "risk_class": "LOW"},
            created_at=datetime(2026, 9, 23, tzinfo=UTC).isoformat(),
        )

    def response(self):
        brief = TaskBrief.legacy(
            task_id="structured-plan", repository_id="example/repo", objective="Improve tests",
            write_scope=["tests/**"], checks=["python3 -m unittest"],
            created_at=self.request.created_at, submitter_identity="planner",
        ).to_object()
        brief["context_sources"] = [f"git:{self.base}"]
        return {"task_brief": brief, "plan_spec": {
            "schema_version": "1.0", "planner_identity": "example-cli/example-model-a",
            "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER, "repository_id": "example/repo",
            "nodes": [{
                "node_id": "tests", "task_type": "test", "title": "Improve tests",
                "objective": "Improve tests", "dependencies": [], "read_scope": ["tests/**"],
                "write_scope": ["tests/**"], "required_tools": ["read", "write", "bash"],
                "model_role": "test", "minimum_context": 1024, "slots": 1,
                "checks": ["python3 -m unittest"], "required_inputs": ["brief"],
                "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "candidate"}],
            }],
        }}

    def test_codex_cli_identity_inspection_binds_build_and_executable_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "codex"
            executable.write_bytes(b"bounded-codex-fixture")
            executable.chmod(0o755)
            runner = Mock(return_value=subprocess.CompletedProcess(
                [], 0, stdout="codex-cli 0.153.4\n", stderr="",
            ))
            identity = inspect_codex_cli_identity(str(executable), runner=runner)
            self.assertEqual("codex-cli 0.153.4", identity["build"])
            self.assertEqual(hashlib.sha256(executable.read_bytes()).hexdigest(), identity["harness_digest"])
            self.assertEqual(str(executable.resolve()), identity["executable_path"])
            self.assertEqual([str(executable.resolve()), "--version"], runner.call_args.args[0])
            executable.chmod(0o775)
            with self.assertRaisesRegex(StructuredAgentUnavailable, "unsafe"):
                inspect_codex_cli_identity(str(executable), runner=runner)

    def codex_plan_response(self):
        body = self.response()
        return {
            "kind": "PLAN", "questions": [],
            "task_brief_json": json.dumps(body["task_brief"], sort_keys=True),
            "plan_spec_json": json.dumps(body["plan_spec"], sort_keys=True),
        }

    def test_response_is_exactly_questions_or_valid_immutable_contracts(self):
        result = validate_structured_response(self.response(), self.request)
        self.assertIsInstance(result, StructuredPlan)
        self.assertEqual(result.plan_spec.brief_digest, PLANNER_BRIEF_DIGEST_PLACEHOLDER)
        questions = validate_structured_response({"questions": ["Which test target?"]}, self.request)
        self.assertEqual(questions, Clarification(("Which test target?",)))
        longest = "q" * 499 + "!"
        self.assertEqual(validate_structured_response({"questions": [longest]}, self.request), Clarification((longest,)))
        with self.assertRaises(StructuredAgentMalformed):
            validate_structured_response({"questions": ["x"], "task_brief": {}}, self.request)

    def test_base_scope_and_malformed_response_fail_closed(self):
        body = self.response()
        body["task_brief"]["context_sources"] = []
        with self.assertRaisesRegex(StructuredAgentMalformed, "contracts"):
            validate_structured_response(body, self.request)
        with self.assertRaises(StructuredAgentMalformed):
            validate_structured_response({"questions": ["x" * 501]}, self.request)

    def test_planning_contract_mirrors_all_immutable_shapes_and_has_a_valid_example(self):
        contract = planning_contract(self.request)
        self.assertEqual(contract["id_rule"], {"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", "max_length": 128})
        brief = contract["task_brief"]
        self.assertEqual(set(brief["exact_fields"]), set(self.response()["task_brief"]))
        self.assertEqual(brief["created_at_must_equal_controller_created_at"], self.request.created_at)
        self.assertEqual(brief["context_sources_must_include"], f"git:{self.base}")
        self.assertEqual(brief["string_list_rules"]["acceptance_criteria"]["min_items"], 1)
        self.assertEqual(brief["string_list_rules"]["requested_write_scope"]["min_items"], 1)
        self.assertEqual(set(brief["string_list_rules"]), {
            "acceptance_criteria", "non_goals", "context_sources", "documentation_references",
            "asset_references", "open_questions", "requested_write_scope", "requested_checks",
        })
        self.assertEqual(brief["title_max_length"], 300)
        self.assertEqual(brief["created_at_rule"], "timezone-aware ISO-8601 timestamp")
        self.assertEqual(contract["plan_spec"]["nodes_min_items"], 1)
        self.assertEqual(contract["plan_spec"]["nodes_max_items"], 32)
        node = contract["node"]
        self.assertEqual(set(node["exact_fields"]), set(self.response()["plan_spec"]["nodes"][0]))
        self.assertEqual(node["string_list_rules"]["dependencies"]["items"], "unique non-empty strings")
        self.assertEqual(set(node["string_list_rules"]), {
            "dependencies", "read_scope", "write_scope", "required_tools", "checks", "required_inputs",
        })
        self.assertEqual(node["minimum_context"], "positive integer")
        self.assertEqual(node["root_input_rule"], "nodes with no dependencies may require only built-ins brief and/or repository_context")
        self.assertEqual(node["allowed_tools"], ["bash", "edit", "read", "write"])
        self.assertEqual(node["allowed_roles"], ["bounded_repair", "documentation", "implementation", "refactor", "test", "verification"])
        self.assertEqual(contract["artifact"]["outputs_min_items"], 1)
        self.assertIn("unique across plan", contract["artifact"]["artifact_id"])
        self.assertIn("overlapping write_scope", contract["plan_rules"][2])
        self.assertIn("ancestor dependency", contract["plan_rules"][1])
        example = contract["example"]
        self.assertEqual(example["task_brief"]["created_at"], self.request.created_at)
        self.assertEqual(example["task_brief"]["repository_id"], self.request.repository_id)
        self.assertEqual(example["plan_spec"]["brief_digest"], PLANNER_BRIEF_DIGEST_PLACEHOLDER)
        self.assertEqual(example["plan_spec"]["nodes"][0]["outputs"][0]["artifact_id"], "candidate")
        self.assertIsInstance(validate_structured_response(example, self.request), StructuredPlan)



    def test_codex_wire_schema_is_strict_without_root_combinators(self):
        schema = CODEX_STRUCTURED_RESPONSE_SCHEMA
        self.assertEqual(schema["type"], "object")
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["required"]), {"kind", "questions", "task_brief_json", "plan_spec_json"})
        self.assertNotIn("oneOf", schema)
        self.assertNotIn("anyOf", schema)
        self.assertIsInstance(decode_codex_structured_response(self.codex_plan_response(), self.request), StructuredPlan)
        clarification = {"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}
        self.assertEqual(decode_codex_structured_response(clarification, self.request), Clarification(("Which file?",)))

    def test_codex_wire_rejects_mixed_ambiguous_nested_and_oversize_variants(self):
        mixed = self.codex_plan_response(); mixed["questions"] = ["Which file?"]
        with self.assertRaisesRegex(StructuredAgentMalformed, "mixes"):
            decode_codex_structured_response(mixed, self.request)
        malformed = self.codex_plan_response(); malformed["task_brief_json"] = "{"
        with self.assertRaises(StructuredAgentMalformed):
            decode_codex_structured_response(malformed, self.request)
        oversize = self.codex_plan_response(); oversize["plan_spec_json"] = "x" * 30_001
        with self.assertRaisesRegex(StructuredAgentMalformed, "exceeds"):
            decode_codex_structured_response(oversize, self.request)
        with self.assertRaises(StructuredAgentMalformed):
            decode_codex_structured_response({"kind": "PLAN", "questions": [], "task_brief_json": "", "plan_spec_json": ""}, self.request)

    def test_adapter_retains_only_the_controller_placeholder_digest(self):
        result = validate_structured_response(self.response(), self.request)
        self.assertEqual(result.plan_spec.brief_digest, PLANNER_BRIEF_DIGEST_PLACEHOLDER)
        supplied = self.response()
        supplied["plan_spec"]["brief_digest"] = "1" * 64
        with self.assertRaisesRegex(StructuredAgentMalformed, "PLAN_SHAPE_INVALID"):
            validate_structured_response(supplied, self.request)

    def test_contract_failure_categories_are_safe_and_non_secret(self):
        cases = (
            ("TASK_BRIEF_INVALID", lambda body: body["task_brief"].update({"title": "x" * 301})),
            ("IDENTITY_BINDING_INVALID", lambda body: body["task_brief"].update({"repository_id": "private/other"})),
            ("PLAN_SHAPE_INVALID", lambda body: body["plan_spec"]["nodes"][0].update({"outputs": []})),
            ("USER_BOUNDS_VIOLATION", lambda body: body["plan_spec"]["nodes"][0].update({"write_scope": ["outside/**"]})),
            ("TOOL_ROLE_VIOLATION", lambda body: body["plan_spec"]["nodes"][0].update({"required_tools": ["network"]})),
        )
        for category, mutate in cases:
            body = self.response()
            mutate(body)
            with self.subTest(category=category), self.assertRaisesRegex(StructuredAgentMalformed, rf"\[{category}\]") as raised:
                validate_structured_response(body, self.request)
            self.assertNotIn("private/other", str(raised.exception))
            if category != "USER_BOUNDS_VIOLATION":   # that category names the item, by design (R4-8)
                self.assertNotIn("outside/**", str(raised.exception))
            self.assertNotIn("network", str(raised.exception))

    def bounds_message(self, mutate, request=None):
        body = self.response()
        mutate(body)
        with self.assertRaises(StructuredAgentMalformed) as raised:
            validate_structured_response(body, request or self.request)
        return str(raised.exception)

    def test_bounds_violations_name_the_rule_and_the_item(self):
        def node(body):
            return body["plan_spec"]["nodes"][0]
        message = self.bounds_message(lambda body: node(body).update({"write_scope": ["tests/**", "tests/__init__.py", "src/x.py"]}))
        self.assertTrue(message.endswith("[USER_BOUNDS_VIOLATION]"))
        self.assertIn("step 1 writes 'src/x.py', outside the requested scope", message)
        message = self.bounds_message(lambda body: node(body).update({"checks": ["other"]}))
        self.assertIn("step 1 does not run the requested check 'python3 -m unittest'", message)
        self.assertTrue(message.endswith("[USER_BOUNDS_VIOLATION]"))
        message = self.bounds_message(lambda body: body["task_brief"].update({"requested_write_scope": ["x"]}))
        self.assertIn("the brief writes 'x', outside the requested scope", message)
        message = self.bounds_message(lambda body: body["task_brief"].update({"requested_checks": ["c"]}))
        self.assertIn("the brief does not request the requested check 'python3 -m unittest'", message)
        bad = PlannerRequest(repository_id="example/repo", base_sha=self.base, prompt="p", created_at=self.request.created_at,
                             context={"requested_write_scope": "tests/**", "requested_checks": []})
        self.assertIn("the request's bounds are not lists [USER_BOUNDS_VIOLATION]", self.bounds_message(lambda body: None, bad))

    def test_the_second_step_is_reported_by_its_position(self):
        def two_steps(body):
            first = body["plan_spec"]["nodes"][0]
            second = dict(first, node_id="more", dependencies=["tests"], outputs=[{"artifact_id": "more", "media_type": "application/json", "description": "more"}], write_scope=["tests/__init__.py", "docs/a.md"])
            body["plan_spec"]["nodes"].append(second)
        self.assertIn("step 2 writes 'docs/a.md'", self.bounds_message(two_steps))

    def test_untrusted_items_are_printable_and_bounded_inside_the_message_limit(self):
        long_path = "z/" + "q" * 500
        message = self.bounds_message(lambda body: body["plan_spec"]["nodes"][0].update({"write_scope": ["src/\x1b[31mred\x07"]}))
        self.assertNotIn("\x1b", message)
        self.assertNotIn("\x07", message)
        self.assertIn("src/?[31mred?", message)
        message = self.bounds_message(lambda body: body["plan_spec"]["nodes"][0].update({"write_scope": [long_path]}))
        self.assertIn("'z/" + "q" * 58 + "…'", message)
        self.assertNotIn("q" * 59, message)
        self.assertLessEqual(len(message), 200)

    def test_created_at_must_echo_the_controller_value(self):
        body = self.response()
        body["task_brief"]["created_at"] = datetime(2026, 9, 24, tzinfo=UTC).isoformat()
        with self.assertRaisesRegex(StructuredAgentMalformed, "TASK_BRIEF_INVALID"):
            validate_structured_response(body, self.request)

    def test_local_and_codex_share_the_same_placeholder_contract_validation(self):
        class Response:
            def __init__(self, data): self.data = data
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, _limit): return self.data
        body = self.response()
        body["task_brief"]["requested_write_scope"] = ["outside/**"]
        local_adapter = LocalStructuredAdapter(
            base_url="http://127.0.0.1:8003", model="example-model",
            opener=Mock(return_value=Response(json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(body)}}]}).encode())),
        )
        with self.assertRaises(StructuredAgentMalformed):
            local_adapter.complete(self.request)
        codex = self.codex_plan_response()
        codex["task_brief_json"] = json.dumps(body["task_brief"])
        with self.assertRaises(StructuredAgentMalformed):
            decode_codex_structured_response(codex, self.request)





    def test_local_adapter_parses_openai_compatible_structured_content(self):
        class Response:
            def __init__(self, data): self.data = data
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, _limit): return self.data
        content = json.dumps(self.response())
        opener = Mock(return_value=Response(json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": content}}]}).encode()))
        adapter = LocalStructuredAdapter(base_url="http://127.0.0.1:8003", model="example-model", opener=opener)
        self.assertIsInstance(adapter.complete(self.request), StructuredPlan)
        request = opener.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:8003/v1/chat/completions")
        self.assertIn(b'"model":"example-model"', request.data)
        payload = json.loads(request.data)
        self.assertEqual(payload["max_tokens"], LOCAL_MAX_TOKENS)
        self.assertEqual(payload["thinking_budget_tokens"], LOCAL_THINKING_BUDGET_TOKENS)
        self.assertEqual(payload["chat_template_kwargs"], {
            "enable_thinking": True, "reasoning_effort": LOCAL_REASONING_EFFORT,
        })
        self.assertNotIn("reasoning_effort", {key for key in payload if key != "chat_template_kwargs"})
        self.assertEqual(opener.call_args.kwargs["timeout"], LOCAL_TIMEOUT_SECONDS)
        prompt = json.loads(payload["messages"][0]["content"])
        self.assertEqual(prompt["planning_contract"]["plan_spec"]["brief_digest_must_equal_placeholder"], PLANNER_BRIEF_DIGEST_PLACEHOLDER)

    def test_local_reviewer_uses_the_same_bounded_generation_controls(self):
        class Response:
            def __init__(self, data): self.data = data
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, _limit): return self.data
        request = ReviewRequest("plan", "task", "attempt", self.base, "b" * 40, "example-id-1", {})
        review = {"decision": "PASS", "summary": "bounded review", "findings": [], "rework_instructions": []}
        opener = Mock(return_value=Response(json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(review)}}]}).encode()))
        self.assertEqual(LocalReviewAdapter(base_url="http://127.0.0.1:8003", model="example-model", opener=opener).review(request).decision, "PASS")
        payload = json.loads(opener.call_args.args[0].data)
        self.assertEqual(payload["max_tokens"], LOCAL_MAX_TOKENS)
        self.assertEqual(payload["thinking_budget_tokens"], LOCAL_THINKING_BUDGET_TOKENS)
        self.assertEqual(payload["chat_template_kwargs"], {
            "enable_thinking": True, "reasoning_effort": LOCAL_REASONING_EFFORT,
        })
        self.assertEqual(opener.call_args.kwargs["timeout"], LOCAL_TIMEOUT_SECONDS)
        prompt = json.loads(payload["messages"][0]["content"])
        # FR-18: the automated reviewers use the bounded codec (the frozen instruction plus the evidence data boundary).
        self.assertEqual(prompt["instruction"], BOUNDED_REVIEW_PROMPT_INSTRUCTION)
        self.assertTrue(prompt["instruction"].startswith(REVIEW_PROMPT_INSTRUCTION))
        self.assertEqual(prompt["request"], json.loads(request.canonical_bytes()))
        self.assertEqual(prompt["schema"], REVIEW_RESPONSE_SCHEMA)

    def test_review_prompt_codec_is_canonical_and_has_two_frozen_request_bindings(self):
        request = ReviewRequest("plan", "task", "attempt", self.base, "b" * 40, "example-id-1", {"note": "café"})
        detached = json.loads(request.canonical_bytes())
        prompt = review_prompt(detached)
        self.assertEqual(prompt, json.dumps({"instruction": REVIEW_PROMPT_INSTRUCTION, "request": detached},
                                            sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        self.assertNotIn("seeded-off-by-one", prompt)
        self.assertEqual(hashlib.sha256(json.dumps({"instruction": REVIEW_PROMPT_INSTRUCTION,
                                                     "fields": list(REVIEW_PROMPT_FIELDS)},
                                                    sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest(),
                         REVIEW_PROMPT_CODEC_DIGEST)
        self.assertEqual(hashlib.sha256(json.dumps({"instruction": REVIEW_PROMPT_INSTRUCTION,
                                                     "fields": list(LIFECYCLE_REVIEW_PROMPT_FIELDS)},
                                                    sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest(),
                         LIFECYCLE_REVIEW_PROMPT_CODEC_DIGEST)

    def test_local_timeout_is_distinct_and_redacted(self):
        for error in (TimeoutError("secret timeout detail"), URLError(TimeoutError("secret URL timeout"))):
            with self.subTest(error=type(error).__name__):
                adapter = LocalStructuredAdapter(base_url="http://127.0.0.1:8003", model="example-model", opener=Mock(side_effect=error))
                with self.assertRaises(StructuredAgentTimedOut) as raised:
                    adapter.complete(self.request)
            self.assertEqual(raised.exception.failure_class.value, "TIMEOUT")
            self.assertNotIn("secret", str(raised.exception))

    def test_local_oversize_response_stays_a_validation_error(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, _limit): return b"x" * (65_536 + 1)
        planner = LocalStructuredAdapter(base_url="http://127.0.0.1:8003", model="example-model", opener=Mock(return_value=Response()))
        request = ReviewRequest("plan", "task", "attempt", self.base, "b" * 40, "example-id-1", {})
        reviewer = LocalReviewAdapter(base_url="http://127.0.0.1:8003", model="example-model", opener=Mock(return_value=Response()))
        with self.assertRaisesRegex(StructuredAgentMalformed, "exceeds bound"):
            planner.complete(self.request)
        with self.assertRaisesRegex(StructuredAgentMalformed, "exceeds bound"):
            reviewer.review(request)

    def test_local_empty_or_length_limited_content_and_harness_error_fail_closed(self):
        class Response:
            def __init__(self, body): self.body = body
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, _limit): return json.dumps(self.body).encode()
        request = ReviewRequest("plan", "task", "attempt", self.base, "b" * 40, "example-id-1", {})
        cases = [
            ({"choices": [{"finish_reason": "stop", "message": {"content": ""}}]}, "no visible content"),
            ({"choices": [{"finish_reason": "length", "message": {"content": "secret response"}}]}, "output limit"),
            ({"choices": [{"finish_reason": None, "message": {"content": "secret response"}}]}, "not completed"),
            ({"choices": [{"finish_reason": "tool_calls", "message": {"content": "secret response"}}]}, "not completed"),
            ({"choices": [{"finish_reason": "content_filter", "message": {"content": "secret response"}}]}, "not completed"),
            ({"error": {"message": "secret harness detail"}}, "harness error"),
        ]
        for body, message in cases:
            with self.subTest(message=message):
                planner = LocalStructuredAdapter(base_url="http://127.0.0.1:8003", model="example-model", opener=Mock(return_value=Response(body)))
                reviewer = LocalReviewAdapter(base_url="http://127.0.0.1:8003", model="example-model", opener=Mock(return_value=Response(body)))
                with self.assertRaisesRegex(StructuredAgentMalformed, message) as planner_error:
                    planner.complete(self.request)
                with self.assertRaisesRegex(StructuredAgentMalformed, message) as reviewer_error:
                    reviewer.review(request)
            self.assertNotIn("secret", str(planner_error.exception))
            self.assertNotIn("secret", str(reviewer_error.exception))

    def test_local_schema_or_config_http_400_is_safe_validation_failure(self):
        opener = Mock(side_effect=HTTPError(
            "http://127.0.0.1:8003/v1/chat/completions", 400,
            "invalid schema response detail", None, None,
        ))
        adapter = LocalStructuredAdapter(base_url="http://127.0.0.1:8003", model="example-model", opener=opener)
        with self.assertRaises(StructuredAgentConfiguration) as raised:
            adapter.complete(self.request)
        self.assertEqual(raised.exception.failure_class.value, "VALIDATION_FAILURE")
        self.assertNotIn("response detail", str(raised.exception))

    def test_review_contract_is_bounded(self):
        request = ReviewRequest("plan", "task", "attempt", self.base, "b" * 40, "example-id-1", {
            "base_sha": self.base, "candidate_sha": "b" * 40, "changed_files": ["src/a.py"],
            "checks": [{"command": "python -m unittest", "passed": True, "returncode": 0}],
        })
        body = {"decision": "REWORK", "summary": "add a bounded regression", "findings": ["missing edge case"],
                "rework_instructions": ["add the edge-case regression"]}
        self.assertEqual(validate_review_response(body).decision, "REWORK")
        self.assertEqual(validate_review_response({**body, "decision": "ESCALATE", "rework_instructions": []}).decision, "ESCALATE")
        with self.assertRaises(StructuredAgentMalformed):
            validate_review_response({**body, "extra": "no"})

    def test_qualified_review_v2_binds_semantics_to_exact_evidence(self):
        from forgecommand.structured_agents import validate_qualified_review_response
        evidence = {"diff": "src/limits.py:18: if index <= length: return values[index]",
                    "checks": {"boundary": "UNCOVERED"}}
        body = {"response_version": "2.0", "decision": "REWORK", "summary": "bounded defect",
                "findings": ["src/limits.py:18 boundary defect"],
                "rework_instructions": ["tighten the bound"],
                "semantic_findings": [
                    {"evidence_ref": "/diff", "evidence_id": "src/limits.py:18", "finding_type": "DEFECT", "condition": "BOUNDARY_INCLUSIVE", "observed": "TRUE", "effect": "OUT_OF_RANGE_ACCESS"},
                    {"evidence_ref": "/checks/boundary", "evidence_id": "boundary", "finding_type": "COVERAGE_GAP", "condition": "COVERAGE_STATUS", "observed": "UNCOVERED", "effect": "NONE"},
                ],
                "semantic_actions": [
                    {"evidence_ref": "/diff", "evidence_id": "src/limits.py:18", "action_type": "TIGHTEN_BOUND", "target": "UPPER_BOUND", "required_state": "STRICT_LESS_THAN"},
                    {"evidence_ref": "/checks/boundary", "evidence_id": "boundary", "action_type": "ADD_TEST", "target": "BOUNDARY_CASE", "required_state": "REJECT_EQUAL_BOUND"},
                ]}
        self.assertEqual("REWORK", validate_qualified_review_response(body, evidence).decision)
        with self.assertRaises(StructuredAgentMalformed):
            validate_qualified_review_response({**body, "semantic_findings": [*body["semantic_findings"], body["semantic_findings"][0]]}, evidence)
        with self.assertRaises(StructuredAgentMalformed):
            validate_qualified_review_response({**body, "semantic_findings": [{**body["semantic_findings"][1], "observed": "PASS"}]}, evidence)

    def test_qualified_review_v2_binds_production_check_list_by_index(self):
        from forgecommand.structured_agents import validate_qualified_review_response
        evidence = {"checks": [{"command": "python -m unittest", "passed": True, "returncode": 0}]}
        body = {"response_version": "2.0", "decision": "ESCALATE", "summary": "check evidence requires review",
                "findings": ["python -m unittest check requires review"], "rework_instructions": [],
                "semantic_findings": [{"evidence_ref": "/checks/0", "evidence_id": "python -m unittest",
                                         "finding_type": "BLOCKER", "condition": "CHECK_STATUS",
                                         "observed": "PASS", "effect": "VERIFICATION_UNAVAILABLE"}],
                "semantic_actions": []}
        self.assertEqual("ESCALATE", validate_qualified_review_response(body, evidence).decision)
        with self.assertRaises(StructuredAgentMalformed):
            validate_qualified_review_response({**body, "semantic_findings": [{**body["semantic_findings"][0], "evidence_id": "0"}]}, evidence)
        with self.assertRaises(StructuredAgentMalformed):
            validate_qualified_review_response({**body, "semantic_findings": [{**body["semantic_findings"][0], "observed": "NOT_RUN"}]}, evidence)

    def test_qualified_review_v2_enforces_documented_identifier_and_pointer_bounds(self):
        from forgecommand.structured_agents import validate_qualified_review_response
        identifier = "x" * 160
        pointer = "/" + "k" * 255
        evidence = {pointer[1:]: identifier + ": retained evidence"}
        body = {"response_version": "2.0", "decision": "ESCALATE", "summary": "bounded evidence requires review",
                "findings": ["bounded evidence requires review"], "rework_instructions": [],
                "semantic_findings": [{"evidence_ref": pointer, "evidence_id": identifier,
                                         "finding_type": "BLOCKER", "condition": "CHECK_STATUS",
                                         "observed": "TRUE", "effect": "VERIFICATION_UNAVAILABLE"}],
                "semantic_actions": []}
        self.assertEqual("ESCALATE", validate_qualified_review_response(body, evidence).decision)
        with self.assertRaises(StructuredAgentMalformed):
            validate_qualified_review_response({**body, "semantic_findings": [{**body["semantic_findings"][0], "evidence_id": identifier + "x"}]}, evidence)
        with self.assertRaises(StructuredAgentMalformed):
            validate_qualified_review_response({**body, "semantic_findings": [{**body["semantic_findings"][0], "evidence_ref": pointer + "k"}]}, evidence)
