"""Additional deterministic contract checks for the isolated supervisor."""
from __future__ import annotations

import signal
import json
import os
import stat
import tempfile
import threading
import unittest

from forgecommand.adapter_contracts import AdapterRegistry
from forgecommand.assistant_control import AssistantCancelRequest, AssistantTelemetryRequest
from forgecommand.assistant_process_supervisor import (
    CANCELLATION_POLICY_DIGEST, CodexEnvironmentReviewProcessSupervisor, CodexPlannerProcessSupervisor, IdentityRead, _inspect_native,
    ProcessIdentity,
)
from forgecommand.errors import ConfigurationError
from forgecommand.environment_contracts import payload_sha256
from forgecommand.structured_agents import (
    CODEX_STRUCTURED_RESPONSE_SCHEMA, LIFECYCLE_REVIEW_PROMPT_CODEC_DIGEST,
    REVIEW_PROMPT_CODEC_ID, REVIEW_PROMPT_INSTRUCTION, PlannerRequest, planning_contract,
)

from tests import test_assistant_process_supervisor as helpers
from tests import test_structured_agents as structured_helpers


class SupervisorContractTests(unittest.TestCase):
    def _supervisor(self, authority, spawned, *, output=None):
        return helpers.ProcessSupervisorTests()._supervisor(authority, spawned, output=output)

    def test_full_literal_launch_configuration_and_prompt_are_bounded(self):
        profile = helpers._profile(); request = helpers._request(); digest = payload_sha256(request)
        spawned = []; captured = []
        supervisor = self._supervisor(helpers._Authority(helpers._permit(profile, digest)), spawned,
                                     output=b'{"kind":"CLARIFICATION","questions":["Which file?"],"task_brief_json":"","plan_spec_json":""}')
        original = supervisor._process_factory
        def factory(*args, **kwargs):
            process = original(*args, **kwargs); captured.append(process); return process
        supervisor._process_factory = factory
        result = supervisor.complete(request)
        self.assertEqual(result.outcome, "CLARIFICATION")
        argv, kwargs = spawned[0]
        argv = argv[0]
        self.assertEqual(argv[0], "/opt/codex")
        self.assertEqual(argv[1:], ["exec", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--strict-config", "--sandbox", "read-only", "--skip-git-repo-check", "--disable", "shell_tool", "--disable", "browser_use", "--disable", "computer_use", "--disable", "apps", "--disable", "multi_agent", "--disable", "skill_search", "--model", "example-model-a", "--config", 'model_reasoning_effort="high"', "--output-schema", "/fake/schema.json", "--color", "never", "--cd", "/fake/cwd", "-"])
        self.assertEqual(kwargs["env"], {"HOME": "secret-home", "PATH": "secret-path"})
        self.assertEqual({name: kwargs[name] for name in ("stdin", "stdout", "stderr", "shell", "close_fds", "start_new_session", "bufsize")}, {"stdin": -1, "stdout": -1, "stderr": -1, "shell": False, "close_fds": True, "start_new_session": True, "bufsize": 0})
        parsed = PlannerRequest(**request)
        expected_prompt = {"instruction": "Return only JSON matching the supplied schema. Read repository context only. For CLARIFICATION use nonempty questions and empty task_brief_json/plan_spec_json; for PLAN use empty questions and JSON-encoded TaskBrief/PlanSpec strings.", "planning_contract": planning_contract(parsed), "request": request}
        from forgecommand.environment_contracts import canonical_json_bytes
        self.assertEqual(bytes(captured[0].stdin.writes), canonical_json_bytes(expected_prompt))
        self.assertNotIn(b"secret-home", bytes(captured[0].stdin.writes))
        literal_config = supervisor.configuration_object("/opt/codex", "a" * 64, "codex-cli test", "gpt-5.6-sol", 30)
        self.assertEqual(literal_config["limits"], {"cleanup_reserve_ms": 7000, "drain_chunk_bytes": 8192, "drain_reap_reserve_ms": 1000, "identity_poll_ms": 50, "input_bytes": 1048576, "kill_grace_ms": 3000, "max_concurrency": 1, "stderr_bytes": 65536, "stdout_bytes": 65536, "term_grace_ms": 3000, "timeout_seconds": 30})
        self.assertEqual(payload_sha256(literal_config), "d504db09a7dd51bde3fa40ca301aab7d73f935e925a2996259206c2e64477bbc")

    def test_environment_reviewer_literal_profile_prompt_argv_digest_and_decisions(self):
        """The qualified-reviewer facade has a distinct, closed codec."""
        profile, request = helpers._reviewer_profile(), helpers._review_request()
        digest, spawned, captured = payload_sha256(request), [], []
        outcomes = (
            ({"decision": "PASS", "summary": "clean", "findings": [], "rework_instructions": []}, "PASS"),
            ({"decision": "REWORK", "summary": "fix it", "findings": ["edge"], "rework_instructions": ["add test"]}, "REWORK"),
            ({"decision": "ESCALATE", "summary": "human decision", "findings": ["policy"], "rework_instructions": []}, "ESCALATE"),
        )
        for response, decision in outcomes:
            with self.subTest(decision=decision):
                authority = helpers._Authority(helpers._reviewer_permit(profile, digest))
                def factory(*args, **kwargs):
                    process = helpers._Process(json.dumps(response).encode())
                    spawned.append((args, kwargs, process)); return process
                supervisor = CodexEnvironmentReviewProcessSupervisor(
                    profile, helpers.InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test"),
                    authority, reviewer_identity=helpers._reviewer_identity(), process_factory=factory,
                    identity_reader=lambda _pid, expected: IdentityRead("MATCH", expected),
                    executable_inspector=lambda _path: (7, 8, "a" * 64),
                    temporary_factory=lambda: helpers._Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
                    environment={"HOME": "fake-home", "PATH": "fake-path", "UNRELATED": "never"},
                )
                result = supervisor.complete(request)
                self.assertEqual((result.outcome, result.failure_class, result.output["decision"]), ("SUCCEEDED", None, decision))
                argv, kwargs, process = spawned[-1]
                self.assertEqual(argv[0][0:8], ["/opt/codex", "exec", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--strict-config", "--sandbox", "read-only"])
                self.assertEqual(argv[0][argv[0].index("--output-schema") + 1], "/fake/review.schema.json")
                self.assertEqual(kwargs["env"], {"HOME": "fake-home", "PATH": "fake-path"})
                self.assertEqual(json.loads(bytes(process.stdin.writes)), {
                    "instruction": REVIEW_PROMPT_INSTRUCTION,
                    "request": request,
                })
                self.assertEqual(authority.calls[0][:2], (digest, profile.envelope.payload["configuration_digest"]))
                self.assertGreater(authority.calls[0][2], 20_000)
        literal = CodexEnvironmentReviewProcessSupervisor.configuration_object(
            "/opt/codex", "a" * 64, "codex-cli test", "example-model-a", 30,
            helpers._reviewer_binding(), helpers._reviewer_identity())
        self.assertEqual(literal["implementation_id"], "codex-environment-review-v1")
        self.assertEqual(literal["prompt_codec_id"], REVIEW_PROMPT_CODEC_ID)
        self.assertEqual(literal["prompt_codec_digest"], LIFECYCLE_REVIEW_PROMPT_CODEC_DIGEST)
        self.assertEqual(literal["response_schema"], helpers.REVIEW_RESPONSE_SCHEMA)
        self.assertEqual(literal["response_schema_digest"], payload_sha256(helpers.REVIEW_RESPONSE_SCHEMA))
        self.assertEqual(profile.envelope.payload["configuration_digest"], payload_sha256(literal))

    def test_environment_reviewer_malformed_output_and_null_telemetry_are_closed(self):
        profile, request = helpers._reviewer_profile(), helpers._review_request()
        digest = payload_sha256(request)
        supervisor = CodexEnvironmentReviewProcessSupervisor(
            profile, helpers.InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test"),
            helpers._Authority(helpers._reviewer_permit(profile, digest)), reviewer_identity=helpers._reviewer_identity(),
            process_factory=lambda *_args, **_kwargs: helpers._Process(b'{"decision":"REWORK","summary":"missing","findings":[],"rework_instructions":[]}'),
            identity_reader=lambda _pid, expected: IdentityRead("MATCH", expected),
            executable_inspector=lambda _path: (7, 8, "a" * 64),
            temporary_factory=lambda: helpers._Temporary("/fake/cwd", "/fake/review.schema.json", lambda: None),
            environment={"HOME": "fake", "PATH": "fake"},
        )
        self.assertEqual((supervisor.complete(request).outcome, supervisor.complete(request).failure_class), ("FAILED", "MALFORMED_RESULT"))
        telemetry = AssistantTelemetryRequest("invoke-review", "d" * 64, "session-review", "instance-review", "binding-review", "c" * 64)
        self.assertEqual(supervisor.telemetry(telemetry).to_object()["reason"], "NOT_REPORTED_BY_ADAPTER")

    def test_telemetry_denial_and_malformed_proof_fail_closed(self):
        profile = helpers._profile(); request = AssistantTelemetryRequest("invoke-one", "d" * 64, "session-one", "instance-one", "binding-one", "c" * 64)
        authority = helpers._Authority(helpers._permit(profile))
        supervisor = self._supervisor(authority, [])
        authority.authorize_telemetry = lambda _request: {"wrong": "proof"}
        with self.assertRaises(ConfigurationError): supervisor.telemetry(request)

    def test_binding_proof_precedes_first_prompt_byte_and_default_files_are_exact(self):
        profile = helpers._profile(); request = helpers._request(); digest = payload_sha256(request)
        permit = helpers._permit(profile, digest); lease = helpers._Lease(permit); authority = helpers._Authority(permit)
        process_box = {}; events = []
        original_commit = lease.commit_binding
        def commit(evidence):
            self.assertEqual(bytes(process_box["process"].stdin.writes), b"")
            events.append("bound")
            return original_commit(evidence)
        lease.commit_binding = commit
        authority.launch_lease = lambda *_args: lease
        spawned = []
        supervisor = self._supervisor(authority, spawned, output=b'{"kind":"CLARIFICATION","questions":["Which file?"],"task_brief_json":"","plan_spec_json":""}')
        original_factory = supervisor._process_factory
        def factory(*args, **kwargs):
            process = original_factory(*args, **kwargs); process_box["process"] = process; return process
        supervisor._process_factory = factory
        self.assertEqual(supervisor.complete(request).outcome, "CLARIFICATION")
        self.assertEqual(events, ["bound"])
        self.assertTrue(process_box["process"].stdin.writes)

        observed = {}
        supervisor = self._supervisor(helpers._Authority(helpers._permit(profile, digest)), [], output=b'{"kind":"CLARIFICATION","questions":["Which file?"],"task_brief_json":"","plan_spec_json":""}')
        supervisor._temporary_factory = None
        original_factory = supervisor._process_factory
        def inspect_factory(*args, **kwargs):
            schema_path = args[0][args[0].index("--output-schema") + 1]
            observed["directory_mode"] = stat.S_IMODE(os.stat(kwargs["cwd"]).st_mode)
            observed["schema_mode"] = stat.S_IMODE(os.stat(schema_path).st_mode)
            with open(schema_path, "rb") as schema_file:
                observed["schema"] = schema_file.read()
            return original_factory(*args, **kwargs)
        supervisor._process_factory = inspect_factory
        self.assertEqual(supervisor.complete(request).outcome, "CLARIFICATION")
        self.assertEqual(observed["directory_mode"], 0o700)
        self.assertEqual(observed["schema_mode"], 0o600)
        from forgecommand.environment_contracts import canonical_json_bytes
        self.assertEqual(observed["schema"], canonical_json_bytes(CODEX_STRUCTURED_RESPONSE_SCHEMA))
        authority.authorize_telemetry = lambda _request: None
        with self.assertRaises(ConfigurationError): supervisor.telemetry(request)

    def test_cancel_identity_tuple_mutations_never_signal(self):
        supervisor, _process, request, _clock = helpers.ProcessSupervisorTests()._active_live()
        sent = []; supervisor._signal_sender = lambda _pgid, sig: sent.append(sig)
        mutations = (("invocation_id", "other"), ("invocation_digest", "e" * 64), ("session_id", "other-session"), ("instance_id", "other-instance"), ("process_binding_id", "other-binding"), ("process_binding_digest", "e" * 64), ("pid", 92), ("boot_id", "11111111-1111-1111-1111-111111111111"), ("process_start_ticks", "2"), ("process_group_id", 92))
        for field, value in mutations:
            changed = request.to_object(); changed[field] = value
            if field == "pid": changed["process_group_id"] = value
            if field == "process_group_id": changed["pid"] = value
            self.assertEqual(supervisor.cancel(AssistantCancelRequest.from_object(changed)).outcome, "UNKNOWN", field)
        self.assertEqual(sent, [])

    def test_same_root_replay_and_conflicting_root_are_conservative(self):
        supervisor, process, request, _clock = helpers.ProcessSupervisorTests()._active_live()
        sent = []
        def sender(_pgid, sig): sent.append(sig); process.returncode = -signal.SIGTERM
        supervisor._identity_reader = lambda _pid, expected: IdentityRead("ABSENT") if process.returncode is not None else IdentityRead("MATCH", expected)
        supervisor._signal_sender = sender
        first = supervisor.cancel(request); second = supervisor.cancel(request)
        self.assertEqual((first.outcome, second.outcome), ("STOP_PROVEN", "STOP_PROVEN"))
        self.assertEqual(sent, [signal.SIGTERM])

        supervisor, _process, request, _clock = helpers.ProcessSupervisorTests()._active_live()
        supervisor._signal_sender = lambda _pgid, sig: sent.append(sig)
        changed = request.to_object(); changed["cancellation_id"] = "other-cancel"
        self.assertEqual(supervisor.cancel(AssistantCancelRequest.from_object(changed)).outcome, "UNKNOWN")

    def test_supervisor_isolated_registry_registration_is_explicit(self):
        profile = helpers._profile(); supervisor = self._supervisor(helpers._Authority(helpers._permit(profile)), [])
        registry = AdapterRegistry((supervisor,))
        self.assertIs(registry.compiled_assistant_implementation(profile), supervisor)

    def test_native_inspector_rejects_script_writable_and_directory_variants(self):
        with tempfile.NamedTemporaryFile() as artifact:
            artifact.write(b"#!/bin/sh\necho no\n"); artifact.flush()
            with self.assertRaises(ConfigurationError): _inspect_native(artifact.name)
            os.chmod(artifact.name, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            with self.assertRaises(ConfigurationError): _inspect_native(artifact.name)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ConfigurationError): _inspect_native(directory)

    def test_valid_plan_response_is_reaped_and_detached(self):
        fixture = structured_helpers.StructuredAgentTests(); fixture.setUp()
        request = fixture.request.__dict__.copy(); profile = helpers._profile(); digest = payload_sha256(request)
        body = json.dumps(fixture.codex_plan_response(), sort_keys=True).encode()
        supervisor = self._supervisor(helpers._Authority(helpers._permit(profile, digest)), [], output=body)
        result = supervisor.complete(request)
        self.assertEqual(result.outcome, "SUCCEEDED")
        self.assertEqual(set(result.output), {"task_brief", "plan_spec"})
        result.output["task_brief"]["title"] = "detached"  # type: ignore[index]
        self.assertNotEqual(fixture.response()["task_brief"]["title"], "detached")

    def test_malformed_output_matrix_is_closed(self):
        request = helpers._request(); profile = helpers._profile(); digest = payload_sha256(request)
        valid = {"kind": "PLAN", "questions": [], "task_brief_json": "{}", "plan_spec_json": "{}"}
        variants = [
            b"\xff\xfe", b"{", b"[]", json.dumps({"kind": "NOPE"}).encode(),
            json.dumps({**valid, "task_brief_json": "{"}).encode(),
            json.dumps({**valid, "questions": ["unexpected"]}).encode(),
            json.dumps(valid).encode() + json.dumps(valid).encode(),
        ]
        for output in variants:
            with self.subTest(output=output[:20]):
                supervisor = self._supervisor(helpers._Authority(helpers._permit(profile, digest)), [], output=output)
                result = supervisor.complete(request)
                self.assertEqual((result.outcome, result.failure_class), ("FAILED", "MALFORMED_RESULT"))
                self.assertIsNone(result.output)

    def test_binding_failure_retains_capacity_for_live_child(self):
        profile = helpers._profile(); request = helpers._request(); digest = payload_sha256(request)
        spawned = []; child = helpers._LiveProcess()
        authority = helpers._Authority(helpers._permit(profile, digest), bind_fail=True)
        supervisor = self._supervisor(authority, spawned)
        supervisor._process_factory = lambda *args, **kwargs: (spawned.append(child) or child)
        first = supervisor.complete(request)
        self.assertEqual(first.outcome, "UNKNOWN")
        self.assertIsNotNone(supervisor._active)
        self.assertEqual(supervisor.complete(request).failure_class, "CAPACITY_EXHAUSTION")
        child.returncode = -15
        for thread in supervisor._active.workers.threads or []:
            thread.join(1)

    def test_internal_stop_kinds_and_authority_guards_map_without_extra_signals(self):
        profile = helpers._profile()
        for kind, failure in (("TIMEOUT", "TIMEOUT"), ("STDOUT_LIMIT", "MALFORMED_RESULT"), ("STDERR_LIMIT", "MALFORMED_RESULT"), ("CONTROLLER_ABORT", "INTERNAL_CONTROLLER_FAILURE")):
            supervisor, process, _request, _clock = helpers.ProcessSupervisorTests()._active_live()
            proof = supervisor._active.proof
            supervisor.authority.request_cancel = lambda bound, request_kind, remaining: AssistantCancelRequest("1.0", "cancel-one", bound.invocation_id, bound.invocation_digest, bound.session_id, bound.instance_id, bound.process_binding_id, bound.process_binding_digest, bound.pid, bound.boot_id, bound.process_start_ticks, bound.process_group_id, request_kind, "root-one", "f" * 64, CANCELLATION_POLICY_DIGEST, min(remaining, 7000))
            supervisor._identity_reader = lambda _pid, expected: IdentityRead("ABSENT") if process.returncode is not None else IdentityRead("MATCH", expected)
            supervisor._signal_sender = lambda _pgid, _sig: setattr(process, "returncode", -15)
            result = supervisor._internal_cancel(supervisor._active, kind, supervisor._clock() + 7)
            self.assertEqual((result.outcome, result.failure_class), ("FAILED", failure), kind)

        supervisor, process, request, _clock = helpers.ProcessSupervisorTests()._active_live(); sent = []
        supervisor.authority.request_cancel = lambda bound, request_kind, remaining: request
        supervisor.authority.authorize_cancel = lambda _request: (_ for _ in ()).throw(ConfigurationError("denied"))
        supervisor._signal_sender = lambda _pgid, sig: sent.append(sig)
        self.assertEqual(supervisor._internal_cancel(supervisor._active, "TIMEOUT", supervisor._clock() + 7).outcome, "UNKNOWN")
        self.assertEqual(sent, [])

    def test_failed_or_non_eof_drainers_retain_owned_capacity(self):
        class FailedStream:
            def read(self, _size): raise OSError("drainer failed")
            def close(self): pass
        profile = helpers._profile(); request = helpers._request(); digest = payload_sha256(request); spawned = []
        supervisor = self._supervisor(helpers._Authority(helpers._permit(profile, digest)), spawned)
        def factory(*args, **kwargs):
            process = helpers._Process(b"")
            process.stdout = FailedStream(); spawned.append(process); return process
        supervisor._process_factory = factory
        result = supervisor.complete(request)
        self.assertEqual(result.outcome, "UNKNOWN")
        self.assertIsNotNone(supervisor._active)
        for thread in supervisor._active.workers.threads or []: thread.join(1)

    def test_live_identity_mutations_and_replaced_executable_never_signal(self):
        fields = ("pid", "boot_id", "process_start_ticks", "process_group_id", "executable_path", "executable_digest", "executable_device", "executable_inode")
        for field in fields:
            supervisor, _process, request, _clock = helpers.ProcessSupervisorTests()._active_live(); sent = []
            supervisor._signal_sender = lambda _pgid, sig: sent.append(sig)
            def reader(_pid, expected, field=field):
                values = expected.__dict__.copy(); values[field] = {"pid": 92, "boot_id": "11111111-1111-1111-1111-111111111111", "process_start_ticks": "2", "process_group_id": 92, "executable_path": "/other", "executable_digest": "e" * 64, "executable_device": 99, "executable_inode": 99}[field]
                return IdentityRead("MATCH", ProcessIdentity(**values))
            supervisor._identity_reader = reader
            self.assertEqual(supervisor.cancel(request).outcome, "UNKNOWN", field)
            self.assertEqual(sent, [], field)

        profile = helpers._profile(); digest = payload_sha256(helpers._request()); spawned = []
        supervisor = self._supervisor(helpers._Authority(helpers._permit(profile, digest)), spawned)
        supervisor._inspect = lambda _path: (7, 8, "e" * 64)
        self.assertEqual(supervisor.complete(helpers._request()).failure_class, "VALIDATION_FAILURE")
        self.assertEqual(spawned, [])

    def test_complete_cancel_race_has_one_stop_outcome_and_no_post_term_success(self):
        supervisor, process, cancel_request, _clock = helpers.ProcessSupervisorTests()._active_live()
        entered = threading.Event(); release = threading.Event()
        ticks = [0.0]
        def monotonic(): return ticks[0]
        def bounded_sleep(_seconds):
            entered.set(); release.wait(1); ticks[0] += 0.001
        supervisor._clock = monotonic; supervisor._sleep = bounded_sleep
        supervisor._identity_reader = lambda _pid, expected: IdentityRead("ABSENT") if process.returncode is not None else IdentityRead("MATCH", expected)
        signals = []
        def send(_pgid, sig):
            signals.append(sig); process.returncode = -15
        supervisor._signal_sender = send
        result_box = []
        parsed = __import__("forgecommand.structured_agents", fromlist=["PlannerRequest"]).PlannerRequest(**helpers._request())
        worker = threading.Thread(target=lambda: result_box.append(supervisor._observe_complete(parsed, 30.0)))
        worker.start()
        self.assertTrue(entered.wait(1))
        cancel_result = supervisor.cancel(cancel_request)
        release.set(); worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(cancel_result.outcome, "STOP_PROVEN")
        self.assertEqual(signals, [signal.SIGTERM])
        self.assertEqual(len(result_box), 1)
        self.assertNotIn(result_box[0].outcome, {"SUCCEEDED", "CLARIFICATION"})
        for thread in supervisor._active.workers.threads if supervisor._active is not None else []:
            thread.join(1)
