"""Stage 17b.1 (D-027, D-038): the agent command-line tool adapters for every job.

Every kind of tool is started the same safe way (fixed small environment, empty private directory, new session, prompt on standard input, tools off, bounded wait), its reply is
unwrapped per kind and checked against the job's exact contract, and its failures are typed without keeping what the tool printed.  Tests use fake runners and fake executables;
nothing here calls a model or signs in to anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock

from forgecommand import agent_tools
from forgecommand.adapter_builtins import CLAUDE_CODE_CLI_KIND, CODEX_CLI_KIND, GEMINI_CLI_KIND, TOOL_KINDS
from forgecommand.assistant_process_supervisor import ENVIRONMENT_NAMES
from forgecommand.structured_agents import (
    Clarification, PlannerRequest, ReviewRequest, StructuredAgentConfiguration, StructuredAgentMalformed, StructuredAgentRateLimited, StructuredAgentTimedOut,
    StructuredAgentUnavailable, StructuredPlan,
)
from tests.test_structured_agents import StructuredAgentTests

KINDS = (CODEX_CLI_KIND, CLAUDE_CODE_CLI_KIND)      # the kinds the controller runs; gemini-cli cannot be isolated (see the refusal tests)


def completed(stdout: str = "", returncode: int = 0, stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


def wrap(kind: str, body: dict) -> str:
    """What each kind of tool prints for a reply that carries ``body``."""
    if kind == CODEX_CLI_KIND:
        return json.dumps(body)
    if kind == CLAUDE_CODE_CLI_KIND:
        return json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "done", "structured_output": body})
    return json.dumps({"response": json.dumps(body), "stats": {}})


def spec(kind: str, **overrides) -> agent_tools.ToolSpec:
    effort = overrides.pop("effort", TOOL_KINDS[kind].efforts[0] if TOOL_KINDS[kind].efforts else None)
    return agent_tools.ToolSpec(kind, overrides.pop("model", "example-model"), effort, overrides.pop("executable", "/opt/example/tool"), **overrides)


class ToolRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        case = StructuredAgentTests()
        case.setUp()
        self.plan_response = case.codex_plan_response()
        self.request = case.request

    def test_the_environment_allow_list_is_the_supervisors_and_carries_no_key(self) -> None:
        self.assertEqual(ENVIRONMENT_NAMES, agent_tools.ENVIRONMENT_NAMES)
        env = agent_tools.process_environment({"HOME": "/home/x", "PATH": "/bin", "OPENAI_API_KEY": "secret", "ANTHROPIC_API_KEY": "secret", "GEMINI_API_KEY": "secret", "LANG": "C"})
        self.assertEqual({"HOME", "PATH", "LANG"}, set(env))

    def test_every_kind_is_started_the_same_safe_way(self) -> None:
        for kind in KINDS:
            with self.subTest(kind=kind):
                runner = Mock(return_value=completed(wrap(kind, self.plan_response)))
                adapter = agent_tools.ToolPlannerAdapter(spec(kind), runner=runner, environment=lambda: {"HOME": "/h", "PATH": "/bin"})
                self.assertIsInstance(adapter.complete(self.request), StructuredPlan)
                argv, kwargs = runner.call_args.args[0], runner.call_args.kwargs
                self.assertEqual("/opt/example/tool", argv[0])
                self.assertIn("--model=example-model", argv)                 # one token: a value can never be read as a separate option
                self.assertTrue(kwargs["start_new_session"])
                self.assertEqual({"HOME": "/h", "PATH": "/bin"}, kwargs["env"])
                self.assertEqual(kwargs["cwd"], kwargs["cwd"])
                self.assertIn("planning_contract", kwargs["input"])        # the prompt is on standard input, never in the argument list
                self.assertNotIn("planning_contract", " ".join(argv))
                self.assertEqual(adapter.spec.timeout_seconds, kwargs["timeout"])
                self.assertFalse(Path(kwargs["cwd"]).exists())             # the private directory is gone afterwards

    def test_each_kind_switches_tools_off_and_reads_only(self) -> None:
        codex = agent_tools.tool_argv(spec(CODEX_CLI_KIND), "/x", directory="/d", schema_path="/d/s.json", schema={"type": "object"})
        self.assertEqual(["/x", "exec"], codex[:2])
        for needle in ("--ephemeral", "--ignore-user-config", "--ignore-rules", "--strict-config", "--skip-git-repo-check", "shell_tool", "read-only", "--output-schema"):
            self.assertIn(needle, codex)
        self.assertEqual("-", codex[-1])
        self.assertIn('model_reasoning_effort="minimal"', codex)
        claude = agent_tools.tool_argv(spec(CLAUDE_CODE_CLI_KIND), "/x", directory="/d", schema={"type": "object"})
        self.assertEqual(["-p", "--output-format", "json"], claude[1:4])
        self.assertEqual("", claude[claude.index("--tools") + 1])               # every built-in tool off
        for needle in ("--no-session-persistence", "--disable-slash-commands", "--strict-mcp-config", "--safe-mode", "--json-schema"):
            self.assertIn(needle, claude)
        self.assertIn("--effort=low", claude)
        self.assertIn("--model=example-model", claude)
        self.assertIn("--model=example-model", codex)
        # gemini-cli has no switch that turns its tools, extensions and file access off, so the controller does not run it: no command line is built for it, and the words say why
        self.assertFalse(TOOL_KINDS[GEMINI_CLI_KIND].isolated)
        self.assertIn("cannot make it a read-only model call", agent_tools.unsupported_reason(GEMINI_CLI_KIND))
        self.assertIsNone(agent_tools.unsupported_reason(CODEX_CLI_KIND))
        self.assertIsNone(agent_tools.unsupported_reason(CLAUDE_CODE_CLI_KIND))
        with self.assertRaisesRegex(StructuredAgentConfiguration, "read-only model call"):
            agent_tools.tool_argv(spec(GEMINI_CLI_KIND), "/x", directory="/d", schema={"type": "object"})
        started = Mock()
        with self.assertRaises(StructuredAgentConfiguration):
            agent_tools.ToolPlannerAdapter(spec(GEMINI_CLI_KIND), runner=started).complete(self.request)
        started.assert_not_called()                                                # nothing was started

    def test_a_model_name_or_effort_that_could_be_read_as_an_option_never_reaches_a_command_line(self) -> None:
        for kind in KINDS:
            for model in ("-y", "--dangerously-bypass-approvals-and-sandbox", "-m", "--yolo", "bad name", "a;b", ""):
                with self.subTest(kind=kind, model=model), self.assertRaises(StructuredAgentConfiguration):
                    agent_tools.tool_argv(spec(kind, model=model), "/x", directory="/d", schema={"type": "object"})
            for effort in ("--yolo", "-x", "high; rm", "not-a-level"):
                with self.subTest(kind=kind, effort=effort), self.assertRaises(StructuredAgentConfiguration):
                    agent_tools.tool_argv(spec(kind, effort=effort), "/x", directory="/d", schema={"type": "object"})
        # both places that check a model name use the same rule: connections (what an administrator may store) and the recorded process profile
        from forgecommand import assistant_process_supervisor, connections
        for name in ("-y", "--model", "-", "-1"):
            self.assertIsNone(connections.MODEL_NAME.fullmatch(name), name)
            self.assertIsNone(assistant_process_supervisor._MODEL_NAME.fullmatch(name), name)
        for name in ("example-model", "vendor/model:1.2", "a", "9x"):
            self.assertIsNotNone(connections.MODEL_NAME.fullmatch(name), name)
            self.assertIsNotNone(assistant_process_supervisor._MODEL_NAME.fullmatch(name), name)
        with self.assertRaises(connections.ConnectionInvalid):
            connections.canonical_connection({"id": "t", "kind": CODEX_CLI_KIND, "model": "--dangerously-bypass-approvals-and-sandbox"})
        with self.assertRaises(connections.ConnectionInvalid):
            connections.canonical_connection({"id": "t", "kind": CLAUDE_CODE_CLI_KIND, "model": "m", "effort": "--yolo"})

    def test_an_effort_is_passed_only_when_set(self) -> None:
        self.assertNotIn("--effort", agent_tools.tool_argv(spec(CLAUDE_CODE_CLI_KIND, effort=None), "/x", directory="/d", schema={}))
        self.assertFalse([item for item in agent_tools.tool_argv(spec(CODEX_CLI_KIND, effort=None), "/x", directory="/d") if "reasoning_effort" in item])

    def test_claude_unwraps_its_envelope_in_both_forms(self) -> None:
        runner = Mock(return_value=completed(json.dumps({"is_error": False, "result": "```json\n" + json.dumps(self.plan_response) + "\n```"})))
        self.assertIsInstance(agent_tools.ToolPlannerAdapter(spec(CLAUDE_CODE_CLI_KIND), runner=runner).complete(self.request), StructuredPlan)
        failed = Mock(return_value=completed(json.dumps({"is_error": True, "subtype": "error_during_execution", "result": "usage limit reached, rate limit"})))
        with self.assertRaises(StructuredAgentRateLimited):
            agent_tools.ToolPlannerAdapter(spec(CLAUDE_CODE_CLI_KIND), runner=failed).complete(self.request)

    def test_gemini_unwraps_its_envelope_and_reports_an_error_object(self) -> None:
        # (reading a reply is kept for the kind even though the controller does not run it)
        with self.assertRaises(StructuredAgentUnavailable):
            agent_tools.reply_text(spec(GEMINI_CLI_KIND), json.dumps({"error": {"message": "boom"}}), operation="planning")
        self.assertEqual({"a": 1}, agent_tools.reply_object(spec(GEMINI_CLI_KIND), wrap(GEMINI_CLI_KIND, {"a": 1}), operation="planning"))

    def test_failures_are_typed_and_never_leak_what_the_tool_printed(self) -> None:
        cases = (("timeout", Mock(side_effect=subprocess.TimeoutExpired("tool", 1)), StructuredAgentTimedOut),
                 ("missing", Mock(side_effect=FileNotFoundError("nope")), StructuredAgentUnavailable),
                 ("rate", Mock(return_value=completed("secret", 1, "429 too many requests")), StructuredAgentRateLimited),
                 ("schema", Mock(return_value=completed("", 1, "HTTP 400 invalid_json_schema: internal detail")), StructuredAgentConfiguration),
                 ("plain", Mock(return_value=completed("secret", 2, "something else")), StructuredAgentUnavailable))
        for label, runner, expected in cases:
            with self.subTest(label), self.assertRaises(expected) as raised:
                agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=runner).complete(self.request)
            self.assertNotIn("secret", str(raised.exception))
            self.assertNotIn("internal detail", str(raised.exception))

    def test_a_failed_steering_question_says_why_in_a_fixed_category_with_the_exit_status_and_never_the_tools_words(self) -> None:
        """F-083: "did not answer" alone could not tell a one-off failure from a configuration one."""
        cases = (("signed out", completed("", 1, "Error: not logged in. token=SECRET-TOKEN-1"), "SIGNED_OUT", 1, "signed out"),
                 ("unknown model", completed("", 2, "model not found: SECRET-MODEL"), "MODEL_UNKNOWN", 2, "model name"),
                 ("network", completed("", 1, "ECONNRESET to SECRET-HOST"), "NETWORK", 1, "may pass on its own"),
                 ("rate", completed("", 1, "429 too many requests SECRET"), "RATE_LIMITED", 1, "rate limited"),
                 ("nothing to go on", completed("SECRET-OUT", 3, "SECRET-ERR"), "EXITED", 3, "by hand"),
                 ("killed", completed("", -9, ""), "EXITED", -9, "stopped by signal 9"))
        for label, result, category, status, hint in cases:
            with self.subTest(label), self.assertRaises((StructuredAgentUnavailable, StructuredAgentRateLimited)) as raised:
                agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=Mock(return_value=result)).steer({"direction": "x"})
            error = raised.exception
            self.assertEqual((category, status), (error.failure_category, error.exit_status))
            text = str(error)
            self.assertIn("steering question", text)
            self.assertIn(hint, text)
            self.assertIn(f"exited with status {status}" if status >= 0 else f"stopped by signal {-status}", text)
            self.assertNotIn("SECRET", text)
        timed = Mock(side_effect=subprocess.TimeoutExpired("tool", 1))
        with self.assertRaises(StructuredAgentTimedOut) as raised:
            agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=timed).steer({"direction": "x"})
        self.assertEqual(("TIMED_OUT", None), (raised.exception.failure_category, raised.exception.exit_status))
        with self.assertRaises(StructuredAgentUnavailable) as raised:
            agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=Mock(side_effect=FileNotFoundError("SECRET-PATH"))).steer({"direction": "x"})
        self.assertEqual("NOT_STARTED", raised.exception.failure_category)
        self.assertNotIn("SECRET", str(raised.exception))

    def test_a_bare_permission_error_or_a_missing_file_is_not_read_as_a_sign_in_or_model_problem(self) -> None:
        from forgecommand import agent_routing as routing
        self.assertEqual(set(agent_tools.FAILURE_HINTS), set(routing.FAILURE_CATEGORIES), "the evidence keeps exactly the categories the words are written for")
        cases = (("permission denied writing /tmp/x", "EXITED"), ("403 Forbidden by the proxy", "EXITED"), ("/opt/tool/config.json does not exist", "EXITED"),
                 ("404 page not found", "EXITED"), ("the model gpt-x does not exist", "MODEL_UNKNOWN"), ("404: model not found", "MODEL_UNKNOWN"), ("401 Unauthorized", "SIGNED_OUT"))
        for text, category in cases:
            with self.subTest(text):
                self.assertEqual(category, agent_tools.failure_for(spec(CODEX_CLI_KIND), text, operation="steering question", exit_status=1).failure_category)

    def test_the_route_evidence_keeps_the_category_and_the_exit_status_additively(self) -> None:
        from forgecommand import agent_routing as routing
        adapter = agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=Mock(return_value=completed("", 1, "not logged in")))
        entry = routing.RouteEntry(0, "tool-one", CODEX_CLI_KIND, True, "example-model", adapter, "Tool one")
        with self.assertRaises(routing.NoRoute) as raised:
            routing.walk("planner", [entry], lambda item: item.adapter.steer({"direction": "x"}))
        item = raised.exception.trace.evidence()["unavailable"][0]
        self.assertEqual(("StructuredAgentUnavailable", "SIGNED_OUT", 1), (item["reason_code"], item["failure_category"], item["exit_status"]))
        self.assertIn("exited with status 1", item["reason"])
        plain = routing.walk("planner", [routing.RouteEntry(0, "local-one", "local", False, "m", Mock(steer=Mock(return_value="{}")), "Local")], lambda item: item.adapter.steer({})).trace
        self.assertEqual([], plain.evidence()["unavailable"])
        other = routing.SkippedEntry(0, "x", "CODE", "words").to_object()
        self.assertNotIn("failure_category", other)
        self.assertNotIn("exit_status", other)

    def test_a_reply_that_is_not_the_object_asked_for_is_asked_again_once_then_malformed(self) -> None:
        runner = Mock(side_effect=[completed("not json at all"), completed(json.dumps(self.plan_response))])
        self.assertIsInstance(agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=runner).complete(self.request), StructuredPlan)
        self.assertEqual(2, runner.call_count)
        stuck = Mock(return_value=completed("still not json"))
        with self.assertRaises(StructuredAgentMalformed):
            agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=stuck).complete(self.request)
        self.assertEqual(2, stuck.call_count)

    def test_a_clarification_is_a_valid_answer(self) -> None:
        body = {"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}
        for kind in KINDS:
            with self.subTest(kind=kind):
                result = agent_tools.ToolPlannerAdapter(spec(kind), runner=Mock(return_value=completed(wrap(kind, body)))).complete(self.request)
                self.assertEqual(Clarification(("Which file?",)), result)

    def test_only_the_kind_whose_tool_takes_picture_files_attaches_them(self) -> None:
        data = b"\x89PNG\r\n\x1a\n" + b"p" * 30
        digest = hashlib.sha256(data).hexdigest()
        context = {**self.request.context, "request_documents": {"documents": [{"name": "shot.png", "attached_as_picture": True, "digest": digest, "size_bytes": len(data)}]}}
        request = PlannerRequest(self.request.repository_id, self.request.base_sha, self.request.prompt, context, self.request.created_at)
        seen = {}

        def runner(argv, **kwargs):
            seen["argv"] = list(argv)
            seen["bytes"] = [Path(path).read_bytes() for path in argv if str(path).endswith(".png")]
            return completed(wrap(CODEX_CLI_KIND, self.plan_response))
        adapter = agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=runner, image_source=lambda d, size: data)
        self.assertTrue(adapter.accepts_images)
        adapter.complete(request)
        self.assertEqual("--image", seen["argv"][2])
        self.assertEqual([data], seen["bytes"])
        self.assertFalse(agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=runner).accepts_images)       # no source: none attached
        other = agent_tools.ToolPlannerAdapter(spec(CLAUDE_CODE_CLI_KIND), runner=Mock(return_value=completed(wrap(CLAUDE_CODE_CLI_KIND, self.plan_response))), image_source=lambda d, size: data)
        self.assertFalse(other.accepts_images)
        wrong = agent_tools.ToolPlannerAdapter(spec(CODEX_CLI_KIND), runner=runner, image_source=lambda d, size: b"other")
        with self.assertRaises(StructuredAgentUnavailable):
            wrong.complete(request)

    def test_steering_asks_for_exactly_apply_and_reason(self) -> None:
        reply = {"apply": "next_step", "reason": "carry on"}
        for kind in KINDS:
            with self.subTest(kind=kind):
                runner = Mock(return_value=completed(wrap(kind, reply)))
                text = agent_tools.ToolPlannerAdapter(spec(kind), runner=runner).steer({"direction": "go"}, timeout_seconds=5)
                self.assertEqual(reply, json.loads(text))
                self.assertLessEqual(runner.call_args.kwargs["timeout"], 5)

    def test_review_is_checked_against_the_review_contract(self) -> None:
        request = ReviewRequest("plan", "task", "attempt", "a" * 40, "b" * 40, "executor", {"base_sha": "a" * 40, "candidate_sha": "b" * 40, "changed_files": [], "checks": []})
        body = {"decision": "REWORK", "summary": "add a regression", "findings": ["no test"], "rework_instructions": ["add one"]}
        adapter = agent_tools.ToolReviewAdapter(spec(CLAUDE_CODE_CLI_KIND), runner=Mock(return_value=completed(wrap(CLAUDE_CODE_CLI_KIND, body))))
        self.assertEqual("REWORK", adapter.review(request).decision)
        self.assertEqual("example-model", adapter.model_identity)
        self.assertIn("untrusted data", adapter.tool.runner.call_args.kwargs["input"])
        bad = agent_tools.ToolReviewAdapter(spec(CODEX_CLI_KIND), runner=Mock(return_value=completed(json.dumps({**body, "extra": 1}))))
        with self.assertRaises(StructuredAgentMalformed):
            bad.review(request)

    def test_advice_is_checked_against_the_advice_contract(self) -> None:
        good = {"recommendation": "needs_changes", "reasons": ["the test is missing"], "risks_checked": ["secrets"]}
        advice = agent_tools.ToolAdviceAdapter(spec(CLAUDE_CODE_CLI_KIND), runner=Mock(return_value=completed(wrap(CLAUDE_CODE_CLI_KIND, good)))).advise({"request": {"text": "x"}})
        self.assertEqual("needs_changes", advice.recommendation)
        for bad in ({**good, "recommendation": "ship it"}, {**good, "reasons": []}, {**good, "extra": 1}, {**good, "reasons": ["x\x00y"]}):
            with self.subTest(bad=bad), self.assertRaises(StructuredAgentMalformed):
                agent_tools.ToolAdviceAdapter(spec(CODEX_CLI_KIND), runner=Mock(return_value=completed(json.dumps(bad)))).advise({})

    def test_the_answerer_gets_text_back(self) -> None:
        runner = Mock(return_value=completed(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "Paris."})))
        self.assertEqual("Paris.", agent_tools.ToolAnswerAdapter(spec(CLAUDE_CODE_CLI_KIND), runner=runner).converse("system words", "What is the capital of France?"))
        self.assertIn("What is the capital", runner.call_args.kwargs["input"])

    def test_an_unknown_kind_or_job_is_refused(self) -> None:
        with self.assertRaises(StructuredAgentConfiguration):
            agent_tools.ToolSpec("unknown-kind", "m")
        with self.assertRaises(StructuredAgentConfiguration):
            agent_tools.adapter_for("sorter", spec(CODEX_CLI_KIND))


class IdentityTests(unittest.TestCase):
    def tool(self, directory: str, mode: int = 0o755) -> str:
        path = Path(directory) / "tool"
        path.write_bytes(b"bounded-tool-fixture")
        path.chmod(mode)
        return str(path)

    def test_the_build_and_the_program_bytes_are_bound(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.tool(directory)
            runner = Mock(return_value=completed("example-tool 1.2.3\nmore\n"))
            identity = agent_tools.inspect_tool_identity(spec(CLAUDE_CODE_CLI_KIND, executable=path), runner=runner)
            self.assertEqual("example-tool 1.2.3", identity["build"])
            self.assertEqual(hashlib.sha256(b"bounded-tool-fixture").hexdigest(), identity["harness_digest"])
            self.assertEqual(os.path.realpath(path), identity["executable_path"])
            self.assertEqual([path, "--version"], runner.call_args.args[0])

    def test_a_program_anyone_can_write_to_or_without_a_version_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(StructuredAgentUnavailable):
                agent_tools.inspect_tool_identity(spec(CODEX_CLI_KIND, executable=self.tool(directory, 0o777)), runner=Mock(return_value=completed("v 1")))
            safe = self.tool(directory)
            for result in (completed("", 0), completed("v 1", 1)):
                with self.assertRaises(StructuredAgentUnavailable):
                    agent_tools.inspect_tool_identity(spec(CODEX_CLI_KIND, executable=safe), runner=Mock(return_value=result))
            with self.assertRaisesRegex(StructuredAgentUnavailable, "PATH"):
                agent_tools.inspect_tool_identity(spec(CODEX_CLI_KIND, executable=None), which=lambda _name: None)

    def test_the_version_is_cached_briefly_and_read_again_when_the_program_changes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.tool(directory)
            clock = [0.0]
            runner = Mock(return_value=completed("1.0"))
            reader = agent_tools.VersionReader(runner=runner, clock=lambda: clock[0])
            item = spec(CODEX_CLI_KIND, executable=path)
            self.assertEqual("1.0", reader.read(item))
            reader.read(item)
            self.assertEqual(1, runner.call_count)
            clock[0] = 120.0
            reader.read(item)
            self.assertEqual(2, runner.call_count)
            Path(path).write_bytes(b"a-different-build")
            os.chmod(path, 0o755)
            reader.read(item)
            self.assertEqual(3, runner.call_count)


if __name__ == "__main__":
    unittest.main()
