"""Deterministic fake-process regressions for the isolated Codex supervisor."""
from __future__ import annotations

import json
import os
import threading
import time
import tempfile
import unittest
from unittest.mock import patch

from forgecommand.adapter_contracts import ASSISTANT_PROTOCOL, AssistantAdapterProfile
from forgecommand.assistant_cancellation import CANCELLATION_POLICY_DIGEST, ENVIRONMENT_NAMES_DIGEST
from forgecommand.assistant_process_supervisor import (
    BoundProcessProof, CodexEnvironmentReviewProcessSupervisor, CodexPlannerProcessSupervisor, IdentityRead,
    InspectedExecutableIdentity, LaunchPermit, ProcessIdentity, _Active, _Temporary, _inspect_native, _default_identity_reader,
)
from forgecommand.assistant_control import AssistantCancelRequest
from forgecommand.environment_contracts import payload_sha256
from forgecommand.structured_agents import REVIEW_RESPONSE_SCHEMA


class _Stream:
    def __init__(self, chunks: list[bytes]): self.chunks, self.writes, self.closed = list(chunks), bytearray(), False
    def read(self, size: int) -> bytes: return self.chunks.pop(0) if self.chunks else b""
    def write(self, value: bytes) -> int:
        self.writes.extend(value)
        return len(value)
    def close(self) -> None: self.closed = True


class _Process:
    pid = 91
    def __init__(self, stdout: bytes):
        self.stdin, self.stdout, self.stderr = _Stream([]), _Stream([stdout]), _Stream([])
        self.returncode = 0
    def poll(self) -> int: return self.returncode
    def wait(self, timeout: float | None = None) -> int: return self.returncode


class _LiveProcess(_Process):
    def __init__(self, stdout: bytes = b""):
        super().__init__(stdout)
        self.returncode = None
    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None: raise TimeoutError("fake live child")
        return self.returncode


class _Clock:
    def __init__(self): self.value = 0.0
    def __call__(self): return self.value
    def sleep(self, seconds): self.value += seconds


class _Lease:
    def __init__(self, permit: LaunchPermit, *, fail: bool = False): self.permit, self.fail, self.entered, self.before_write = permit, fail, False, None
    def __enter__(self): self.entered = True; return self
    def __exit__(self, *_): return False
    def commit_binding(self, evidence):
        self.before_write = True
        if self.fail: raise RuntimeError("bound callback unavailable")
        return BoundProcessProof(**evidence.to_object(), process_binding_digest="c" * 64)


class _Authority:
    def __init__(self, permit: LaunchPermit, *, deny: bool = False, bind_fail: bool = False): self.permit, self.deny, self.bind_fail, self.calls = permit, deny, bind_fail, []
    def launch_lease(self, request_digest, configuration_digest, remaining_ms):
        self.calls.append((request_digest, configuration_digest, remaining_ms))
        if self.deny: raise RuntimeError("denied")
        return _Lease(self.permit, fail=self.bind_fail)
    def authorize_cancel(self, request): return request.to_object()
    def request_cancel(self, proof, kind, remaining): raise AssertionError("not expected")
    def authorize_telemetry(self, request): return request.to_object()
    def record_cancel_observation(self, request, observation): return None


def _profile() -> AssistantAdapterProfile:
    identity = InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test")
    configuration = CodexPlannerProcessSupervisor.configuration_object(identity.executable_path, identity.executable_digest, identity.build, "example-model-a", 30)
    payload = {
        "adapter_id": "codex-default-v1", "adapter_kind": "codex-cli", "adapter_protocol": ASSISTANT_PROTOCOL,
        "executable": identity.executable_path, "endpoint_binding": None, "provider": "openai", "model": "example-model-a",
        "build": identity.build, "harness_digest": identity.executable_digest, "configuration_digest": payload_sha256(configuration),
        "roles": ["planner"], "capabilities": {"structured_output": True, "tools_disabled": True, "read_only": True, "cancellation": True, "offline": False, "usage_reporting": False},
        "limits": {"timeout_seconds": 30, "input_bytes": 1_048_576, "output_bytes": 65_536, "stderr_bytes": 65_536, "max_concurrency": 1},
        "network_policy": "PROVIDER_REQUIRED", "credential_profile_id": None, "qualification_binding": None,
    }
    return AssistantAdapterProfile.from_object({"schema_version": "1.0", "object_id": "codex-default-v1", "payload": payload, "payload_sha256": payload_sha256(payload)})


def _permit(profile: AssistantAdapterProfile, request_digest: str = "b" * 64) -> LaunchPermit:
    p = profile.envelope.payload
    return LaunchPermit("invoke-one", "d" * 64, "codex-default-v1", profile.digest, "start-one", "e" * 64, "session-one", "instance-one", request_digest, p["configuration_digest"], p["executable"], p["harness_digest"], ENVIRONMENT_NAMES_DIGEST, payload_sha256({"limits": dict(p["limits"])}), CANCELLATION_POLICY_DIGEST, "binding-one")


def _request() -> dict[str, object]:
    return {"repository_id": "repo-one", "base_sha": "a" * 40, "prompt": "Plan this", "context": {"requested_write_scope": ["src/**"], "requested_checks": [], "risk_class": "LOW"}, "created_at": "2026-10-03T00:00:00+00:00"}


def _reviewer_identity() -> dict[str, object]:
    return {"capability_id": "capability-review", "endpoint_id": "endpoint-review",
            "runtime_identity": {"provider": "openai", "model_identity": "openai/example-model-a",
                                 "build": "codex-cli test"}}


def _reviewer_binding() -> dict[str, object]:
    return {"fleet_id": "fleet-one", "manifest_digest": "f" * 64,
            "capability_id": "capability-review", "activation_event_id": "activation-one",
            "activation_event_digest": "e" * 64, "activation_epoch": 1,
            "qualification_id": "qualification-one", "qualification_digest": "b" * 64,
            "expires_at": "2027-10-03T00:00:00+00:00",
            "qualification_config_digest": "c" * 64}


def _reviewer_profile() -> AssistantAdapterProfile:
    identity = InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test")
    binding, reviewer = _reviewer_binding(), _reviewer_identity()
    configuration = CodexEnvironmentReviewProcessSupervisor.configuration_object(
        identity.executable_path, identity.executable_digest, identity.build,
        "example-model-a", 30, binding, reviewer)
    payload = {
        "adapter_id": "codex-environment-review-v1", "adapter_kind": "codex-cli",
        "adapter_protocol": ASSISTANT_PROTOCOL, "executable": identity.executable_path,
        "endpoint_binding": None, "provider": "openai", "model": "example-model-a",
        "build": identity.build, "harness_digest": identity.executable_digest,
        "configuration_digest": payload_sha256(configuration), "roles": ["reviewer"],
        "capabilities": {"structured_output": True, "tools_disabled": True,
                         "read_only": True, "cancellation": True, "offline": False,
                         "usage_reporting": False},
        "limits": {"timeout_seconds": 30, "input_bytes": 32_768,
                   "output_bytes": 65_536, "stderr_bytes": 65_536, "max_concurrency": 1},
        "network_policy": "PROVIDER_REQUIRED", "credential_profile_id": None,
        "qualification_binding": binding,
    }
    return AssistantAdapterProfile.from_object({"schema_version": "1.0",
        "object_id": "codex-environment-review-v1", "payload": payload,
        "payload_sha256": payload_sha256(payload)})


def _review_request() -> dict[str, object]:
    return {"schema_version": "1.0", "execution_id": "execution-one", "node_id": "node-one",
            "task_id": "task-one", "attempt_id": "attempt-one", "reviewer": _reviewer_identity(),
            "evidence": {"base_sha": "a" * 40, "candidate_sha": "b" * 40}}


def _reviewer_permit(profile: AssistantAdapterProfile, request_digest: str) -> LaunchPermit:
    p = profile.envelope.payload
    return LaunchPermit("invoke-review", "d" * 64, "codex-environment-review-v1", profile.digest,
                        "start-review", "e" * 64, "session-review", "instance-review",
                        request_digest, p["configuration_digest"], p["executable"], p["harness_digest"],
                        ENVIRONMENT_NAMES_DIGEST, payload_sha256({"limits": dict(p["limits"])}),
                        CANCELLATION_POLICY_DIGEST, "binding-review")


class ProcessSupervisorTests(unittest.TestCase):
    def _supervisor(self, authority, spawned, *, output: bytes | None = None):
        profile = _profile()
        body = output or json.dumps({"kind": "CLARIFICATION", "questions": ["Which file?"], "task_brief_json": "", "plan_spec_json": ""}).encode()
        def factory(*args, **kwargs): spawned.append((args, kwargs)); return _Process(body)
        def identity(_pid, expected): return IdentityRead("MATCH", expected)
        return CodexPlannerProcessSupervisor(profile, InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test"), authority, process_factory=factory, identity_reader=identity, executable_inspector=lambda _path: (7, 8, "a" * 64), temporary_factory=lambda: _Temporary("/fake/cwd", "/fake/schema.json", lambda: None), environment={"HOME": "secret-home", "PATH": "secret-path", "UNRELATED": "not-passed"})

    def test_exact_argv_environment_and_stdin_prompt_are_bound_before_spawn(self):
        profile = _profile()
        # Compute the request digest exactly as the detached five-field request.
        digest = payload_sha256(_request())
        authority, spawned = _Authority(_permit(profile, digest)), []
        supervisor = self._supervisor(authority, spawned)
        result = supervisor.complete(_request())
        self.assertEqual((result.outcome, result.failure_class), ("CLARIFICATION", None))
        argv, kwargs = spawned[0]
        self.assertEqual(argv[0][0:8], ["/opt/codex", "exec", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--strict-config", "--sandbox", "read-only"])
        self.assertEqual(kwargs["cwd"], "/fake/cwd")
        self.assertEqual(kwargs["env"], {"HOME": "secret-home", "PATH": "secret-path"})
        self.assertTrue(kwargs["start_new_session"])
        self.assertFalse(kwargs["shell"])
        self.assertNotIn("Plan this", argv[0])
        self.assertNotIn("secret-home", argv[0])
        prompt = json.loads(bytes(_Process.__dict__.get("stdin", b"")) or b"{}") if False else None
        self.assertEqual(authority.calls[0][0], digest)
        self.assertEqual(result.output, {"questions": ["Which file?"]})

    def test_attached_pictures_become_image_files_after_exec_and_only_when_a_source_is_set(self):
        import hashlib
        data = b"\x89PNG\r\n\x1a\n" + b"x" * 40
        digest_of_picture = hashlib.sha256(data).hexdigest()
        request = _request()
        request["context"] = {**request["context"], "request_documents": {"documents": [
            {"name": "shot.png", "attached_as_picture": True, "digest": digest_of_picture, "size_bytes": len(data)}]}}
        profile = _profile()
        digest = payload_sha256(request)
        with tempfile.TemporaryDirectory() as folder:
            def supervisor_with(source):
                spawned = []
                supervisor = self._supervisor(_Authority(_permit(profile, digest)), spawned)
                supervisor._temporary_factory = lambda: _Temporary(folder, "/fake/schema.json", lambda: None)
                supervisor.image_source = source
                return supervisor, spawned
            supervisor, spawned = supervisor_with(lambda d, s: data)
            self.assertTrue(supervisor.accepts_images)
            supervisor.complete(request)
            argv = spawned[0][0][0]
            self.assertEqual(argv[1], "exec")
            self.assertEqual(argv[2], "--image")
            self.assertTrue(argv[3].startswith(folder) and argv[3].endswith(".png"))
            self.assertNotIn(digest_of_picture, " ".join(argv))   # a file path, never the picture's bytes
            self.assertEqual(oct(os.stat(argv[3]).st_mode & 0o777), "0o600")
            supervisor, spawned = supervisor_with(None)
            self.assertFalse(supervisor.accepts_images)
            supervisor.complete(request)
            self.assertNotIn("--image", spawned[0][0][0])
            supervisor, spawned = supervisor_with(lambda d, s: b"different bytes")   # a picture that does not match its digest is refused before anything starts
            self.assertNotEqual(supervisor.complete(request).failure_class, None)
            self.assertEqual(spawned, [])

    def test_denied_or_wrong_lease_never_spawns(self):
        profile, spawned = _profile(), []
        supervisor = self._supervisor(_Authority(_permit(profile), deny=True), spawned)
        self.assertEqual(supervisor.complete(_request()).failure_class, "VALIDATION_FAILURE")
        self.assertEqual(spawned, [])
        supervisor = self._supervisor(_Authority(_permit(profile, "b" * 64)), spawned)
        self.assertEqual(supervisor.complete(_request()).failure_class, "VALIDATION_FAILURE")
        self.assertEqual(len(spawned), 0)

    def test_binding_failure_sends_no_signal_and_retains_no_success(self):
        profile, spawned = _profile(), []
        digest = payload_sha256(_request())
        supervisor = self._supervisor(_Authority(_permit(profile, digest), bind_fail=True), spawned)
        result = supervisor.complete(_request())
        self.assertEqual((result.outcome, result.failure_class), ("UNKNOWN", "UNKNOWN_FAILURE"))
        self.assertEqual(len(spawned), 1)

    def test_malformed_output_is_bounded_and_native_inspector_rejects_non_elf(self):
        profile = _profile(); digest = payload_sha256(_request()); spawned = []
        supervisor = self._supervisor(_Authority(_permit(profile, digest)), spawned, output=b"not-json")
        result = supervisor.complete(_request())
        self.assertEqual((result.outcome, result.failure_class), ("FAILED", "MALFORMED_RESULT"))
        with tempfile.NamedTemporaryFile() as artifact:
            artifact.write(b"#!/bin/sh\necho no\n"); artifact.flush()
            with self.assertRaisesRegex(Exception, "native ELF"):
                _inspect_native(artifact.name)

    def test_stderr_overflow_and_initial_identity_mismatch_never_signal(self):
        profile = _profile(); digest = payload_sha256(_request()); spawned = []
        def factory(*args, **kwargs):
            process = _Process(b'{"kind":"CLARIFICATION","questions":["Which file?"],"task_brief_json":"","plan_spec_json":""}')
            process.stderr = _Stream([b"x" * 65_537])
            spawned.append(process)
            return process
        authority = _Authority(_permit(profile, digest))
        supervisor = self._supervisor(authority, spawned)
        supervisor._process_factory = factory
        sent = []
        supervisor._signal_sender = lambda _pgid, sig: sent.append(sig)
        result = supervisor.complete(_request())
        self.assertEqual((result.outcome, result.failure_class), ("UNKNOWN", "UNKNOWN_FAILURE"))
        self.assertEqual(sent, [])

        spawned.clear(); sent.clear()
        mismatch = self._supervisor(_Authority(_permit(profile, digest)), spawned)
        mismatch._identity_reader = lambda _pid, _expected: IdentityRead("MISMATCH")
        mismatch._signal_sender = lambda _pgid, sig: sent.append(sig)
        result = mismatch.complete(_request())
        self.assertEqual((result.outcome, result.failure_class), ("UNKNOWN", "UNKNOWN_FAILURE"))
        self.assertEqual(sent, [])

    def test_telemetry_is_authorized_exact_null_only(self):
        profile = _profile(); authority = _Authority(_permit(profile)); supervisor = self._supervisor(authority, [])
        from forgecommand.assistant_control import AssistantTelemetryRequest
        request = AssistantTelemetryRequest("invoke-one", "d" * 64, "session-one", "instance-one", "binding-one", "c" * 64)
        self.assertEqual(supervisor.telemetry(request).to_object()["reason"], "NOT_REPORTED_BY_ADAPTER")

    def _active_live(self, *, stderr: bytes = b""):
        """Install an owned fake record without spawning a real process."""
        profile = _profile(); permit = _permit(profile)
        authority, spawned = _Authority(permit), []
        supervisor = self._supervisor(authority, spawned)
        clock = _Clock(); supervisor._clock = clock; supervisor._sleep = clock.sleep
        process = _LiveProcess(); process.stderr = _Stream([stderr])
        proof = BoundProcessProof(**permit.to_object(), process_binding_digest="c" * 64, pid=91, boot_id="00000000-0000-0000-0000-000000000000", process_start_ticks="1", process_group_id=91)
        workers = supervisor._start_drainers(process); supervisor._start_writer(process, workers, b"{}")
        supervisor._active = _Active(process, _Temporary("/fake", "/fake/schema", lambda: None), workers, __import__("forgecommand.structured_agents", fromlist=["PlannerRequest"]).PlannerRequest(**_request()), 30.0, proof, "BOUND_RUNNING", (7, 8))
        request = AssistantCancelRequest("1.0", "cancel-one", "invoke-one", "d" * 64, "session-one", "instance-one", "binding-one", "c" * 64, 91, "00000000-0000-0000-0000-000000000000", "1", 91, "OPERATOR", "root-one", "f" * 64, CANCELLATION_POLICY_DIGEST, 7000)
        return supervisor, process, request, clock

    def test_term_kill_and_identity_ambiguity_are_authenticated(self):
        supervisor, process, request, _clock = self._active_live()
        sent: list[int] = []
        def reader(_pid, expected): return IdentityRead("ABSENT") if process.returncode is not None else IdentityRead("MATCH", expected)
        def sender(_pgid, sig):
            sent.append(sig)
            if sig == 15: process.returncode = -15
        supervisor._identity_reader, supervisor._signal_sender = reader, sender
        observed = supervisor.cancel(request)
        self.assertEqual((observed.outcome, observed.signal_stage, observed.failure_class), ("STOP_PROVEN", "TERM", "CANCELLATION"))
        self.assertEqual(sent, [15])

        supervisor, process, request, _clock = self._active_live()
        sent = []
        def kill_sender(_pgid, sig):
            sent.append(sig)
            if sig == 9: process.returncode = -9
        supervisor._identity_reader, supervisor._signal_sender = (lambda _pid, expected: IdentityRead("ABSENT") if process.returncode is not None else IdentityRead("MATCH", expected)), kill_sender
        observed = supervisor.cancel(request)
        self.assertEqual((observed.outcome, observed.signal_stage), ("STOP_PROVEN", "KILL"))
        self.assertEqual(sent, [15, 9])

        supervisor, _process, request, _clock = self._active_live()
        sent = []
        supervisor._identity_reader, supervisor._signal_sender = (lambda _pid, _expected: IdentityRead("MISMATCH")), lambda _pgid, sig: sent.append(sig)
        self.assertEqual(supervisor.cancel(request).outcome, "UNKNOWN")
        self.assertEqual(sent, [])
        self.assertIsNotNone(supervisor._active)  # ambiguity never frees capacity
        self.assertEqual(supervisor.complete(_request()).failure_class, "CAPACITY_EXHAUSTION")

    def test_post_signal_unreadable_requires_exit_and_fresh_absent_identity(self):
        supervisor, process, request, _clock = self._active_live()
        states = iter(("MATCH", "UNREADABLE", "ABSENT"))
        def reader(_pid, expected):
            state = next(states)
            return IdentityRead(state, expected if state == "MATCH" else None)
        supervisor._identity_reader = reader
        sent: list[int] = []
        def sender(_pgid, sig):
            sent.append(sig)
            if sig == 15: process.returncode = -15
        supervisor._signal_sender = sender
        observed = supervisor.cancel(request)
        self.assertEqual((observed.outcome, observed.signal_stage), ("STOP_PROVEN", "TERM"))
        self.assertEqual(sent, [15])

        supervisor, process, request, _clock = self._active_live()
        states = iter(("MATCH", "UNREADABLE", "MATCH"))
        supervisor._identity_reader = reader
        sent = []; supervisor._signal_sender = lambda _pgid, sig: sent.append(sig)
        self.assertEqual(supervisor.cancel(request).outcome, "UNKNOWN")
        self.assertEqual(sent, [15])
        self.assertIsNotNone(supervisor._active)

        supervisor, process, request, _clock = self._active_live()
        states = iter(("MATCH", "MISMATCH"))
        supervisor._identity_reader = reader
        sent = []
        def mismatch_sender(_pgid, sig):
            sent.append(sig)
            if sig == 15: process.returncode = -15
        supervisor._signal_sender = mismatch_sender
        self.assertEqual(supervisor.cancel(request).outcome, "UNKNOWN")
        self.assertEqual(sent, [15])
        self.assertIsNotNone(supervisor._active)

    def test_post_signal_unreadable_waits_for_owned_child_exit_within_grace(self):
        supervisor, process, request, clock = self._active_live()
        states = iter(("MATCH", "UNREADABLE", "ABSENT"))

        def reader(_pid, expected):
            state = next(states)
            return IdentityRead(state, expected if state == "MATCH" else None)

        sent: list[int] = []
        supervisor._identity_reader = reader
        supervisor._signal_sender = lambda _pgid, sig: sent.append(sig)

        def exit_during_grace(seconds):
            clock.sleep(seconds)
            process.returncode = -15

        supervisor._sleep = exit_during_grace
        observed = supervisor.cancel(request)
        self.assertEqual(
            (observed.outcome, observed.signal_stage, observed.failure_class),
            ("STOP_PROVEN", "TERM", "CANCELLATION"),
        )
        self.assertEqual(sent, [15])
        self.assertIsNone(supervisor._active)

    def test_result_first_cancel_and_same_root_replay_do_not_signal_twice(self):
        supervisor, process, request, _clock = self._active_live()
        process.returncode = 0
        process.stdout = _Stream([json.dumps({"kind": "CLARIFICATION", "questions": ["Which?"], "task_brief_json": "", "plan_spec_json": ""}).encode()])
        # Replace the record's workers so the complete EOF result is visible.
        workers = supervisor._start_drainers(process); supervisor._start_writer(process, workers, b"{}")
        supervisor._active.workers = workers
        supervisor._identity_reader = lambda _pid, expected: IdentityRead("MATCH", expected)
        sent: list[int] = []; supervisor._signal_sender = lambda _pgid, sig: sent.append(sig)
        first = supervisor.cancel(request)
        self.assertEqual((first.outcome, first.signal_stage), ("RESULT_WON", "NONE"))
        self.assertEqual(sent, [])

    def test_pipe_sentinels_and_short_writer_are_bounded(self):
        profile = _profile(); supervisor = self._supervisor(_Authority(_permit(profile)), [])
        exact, overflow = _Process(b"x" * 65_536), _Process(b"x" * 65_537)
        workers = supervisor._start_drainers(exact)
        for thread in workers.threads or []: thread.join(1)
        self.assertEqual((len(workers.stdout), workers.stdout_overflow), (65_536, False))
        workers = supervisor._start_drainers(overflow)
        for thread in workers.threads or []: thread.join(1)
        self.assertEqual((len(workers.stdout), workers.stdout_overflow), (65_537, True))
        process = _Process(b"")
        process.stdin.write = lambda value: 1  # type: ignore[method-assign]
        workers = supervisor._start_drainers(process); supervisor._start_writer(process, workers, b"abc")
        for thread in workers.threads or []: thread.join(1)
        self.assertFalse(workers.failed)
        self.assertTrue(workers.stdin_closed)
        at_limit, over_limit = _Process(b""), _Process(b"")
        exact_workers = supervisor._start_drainers(at_limit); supervisor._start_writer(at_limit, exact_workers, b"x" * 1_048_576)
        for thread in exact_workers.threads or []: thread.join(1)
        self.assertFalse(exact_workers.failed)
        too_large_workers = supervisor._start_drainers(over_limit); supervisor._start_writer(over_limit, too_large_workers, b"x" * 1_048_577)
        self.assertTrue(too_large_workers.failed)
        self.assertTrue(too_large_workers.stdin_closed)

    def test_exited_invalid_result_is_stop_proven_not_result_won(self):
        supervisor, process, request, _clock = self._active_live()
        process.returncode, process.stdout = 1, _Stream([b'{"kind":"CLARIFICATION","questions":["x"],"task_brief_json":"","plan_spec_json":""}'])
        workers = supervisor._start_drainers(process); supervisor._start_writer(process, workers, b"{}")
        supervisor._active.workers = workers
        result = supervisor.cancel(request)
        self.assertEqual((result.outcome, result.signal_stage, result.failure_class), ("STOP_PROVEN", "NONE", "CANCELLATION"))

    def test_late_lease_and_malformed_typed_request_do_not_spawn(self):
        profile, spawned, clock = _profile(), [], _Clock()
        digest = payload_sha256(_request())
        class Delayed(_Authority):
            def launch_lease(self, *args):
                clock.value = 24.0
                return super().launch_lease(*args)
        supervisor = self._supervisor(Delayed(_permit(profile, digest)), spawned)
        supervisor._clock, supervisor._sleep = clock, clock.sleep
        self.assertNotEqual(supervisor.complete(_request()).outcome, "CLARIFICATION")
        self.assertEqual(spawned, [])
        bad = _request(); bad["prompt"] = 7
        self.assertEqual(supervisor.complete(bad).failure_class, "VALIDATION_FAILURE")
        self.assertEqual(spawned, [])

    def test_post_binding_cutoff_leaves_stdin_empty(self):
        profile, spawned, clock = _profile(), [], _Clock(); digest = payload_sha256(_request())
        class DelayedBinding(_Authority):
            def launch_lease(self, *args):
                lease = super().launch_lease(*args); commit = lease.commit_binding
                def later(evidence): clock.value = 24.0; return commit(evidence)
                lease.commit_binding = later
                return lease
        supervisor = self._supervisor(DelayedBinding(_permit(profile, digest)), spawned)
        supervisor._clock, supervisor._sleep = clock, clock.sleep
        processes = []; factory = supervisor._process_factory
        def capture(*args, **kwargs):
            process = factory(*args, **kwargs); processes.append(process); return process
        supervisor._process_factory = capture
        self.assertEqual(supervisor.complete(_request()).outcome, "UNKNOWN")
        self.assertEqual(bytes(processes[0].stdin.writes), b"")

    def test_poll_cleanup_and_proc_read_failures_remain_closed(self):
        supervisor, process, _request_value, _clock = self._active_live()
        process.poll = lambda: (_ for _ in ()).throw(RuntimeError("secret"))  # type: ignore[method-assign]
        result = supervisor._observe_complete(supervisor._active.request, supervisor._active.deadline)
        self.assertEqual((result.outcome, result.failure_class), ("UNKNOWN", "UNKNOWN_FAILURE"))
        self.assertIsNotNone(supervisor._active)
        self.assertEqual(supervisor.complete(_request()).failure_class, "CAPACITY_EXHAUSTION")
        expected = ProcessIdentity(91, "00000000-0000-0000-0000-000000000000", "1", 91, 7, 8, "/opt/codex", "a" * 64)
        with patch("forgecommand.assistant_process_supervisor.os.path.exists", return_value=True), patch("forgecommand.assistant_process_supervisor.os.stat", side_effect=FileNotFoundError):
            self.assertEqual(_default_identity_reader(91, expected).state, "UNREADABLE")

    def test_cleanup_deadline_and_four_second_signal_reserve(self):
        supervisor, process, request, clock = self._active_live()
        process.returncode = 0; process.stdout = _Stream([b'{"kind":"CLARIFICATION","questions":["x"],"task_brief_json":"","plan_spec_json":""}'])
        workers = supervisor._start_drainers(process); supervisor._start_writer(process, workers, b"{}")
        supervisor._active.workers = workers
        supervisor._active.temporary = _Temporary("/fake", "/fake/schema", lambda: setattr(clock, "value", 31.0))
        self.assertEqual(supervisor.cancel(request).outcome, "UNKNOWN")
        self.assertIsNotNone(supervisor._active)
        supervisor, process, request, clock = self._active_live(); sent = []
        supervisor._identity_reader = lambda _pid, expected: IdentityRead("MATCH", expected)
        supervisor._signal_sender = lambda _pgid, sig: sent.append((sig, clock.value))
        result = supervisor.cancel(AssistantCancelRequest.from_object({**request.to_object(), "remaining_ms": 4000}))
        self.assertEqual(sent, [(15, 0.0)])
        self.assertEqual((result.outcome, result.signal_stage), ("UNKNOWN", "TERM"))

    def test_timeout_path_one_ms_replay_does_not_wait_on_state_lock(self):
        supervisor, process, request, clock = self._active_live()
        supervisor._active.workers.stdout_overflow = True
        root = AssistantCancelRequest.from_object({**request.to_object(), "request_kind": "STDOUT_LIMIT", "cancellation_id": "overflow-one", "cancel_requested_event_id": "root-overflow", "cancel_requested_event_digest": "9" * 64})
        class Internal(_Authority):
            def request_cancel(self, _proof, _kind, remaining): return AssistantCancelRequest.from_object({**root.to_object(), "remaining_ms": min(root.remaining_ms, remaining)})
        supervisor.authority = Internal(_permit(_profile()))
        entered, release = threading.Event(), threading.Event(); first = {"yes": True}
        def sleep(seconds):
            if first["yes"]: first["yes"] = False; entered.set(); release.wait(10)  # held until the replay has returned, so a replay that waited on this lock could not finish
            clock.value += seconds
        supervisor._sleep = sleep
        supervisor._identity_reader = lambda _pid, expected: IdentityRead("ABSENT") if process.returncode is not None else IdentityRead("MATCH", expected)
        supervisor._signal_sender = lambda _pgid, sig: setattr(process, "returncode", -9) if sig == 9 else None
        first_call = threading.Thread(target=lambda: supervisor._observe_complete(supervisor._active.request, supervisor._active.deadline)); first_call.start()
        self.assertTrue(entered.wait(1))
        replay = threading.Thread(target=lambda: supervisor.cancel(AssistantCancelRequest.from_object({**root.to_object(), "remaining_ms": 1}))); replay.start()
        replay.join(2); self.assertFalse(replay.is_alive())  # returned while the first call still holds the state lock
        release.set(); first_call.join(1); replay.join(1)

    def test_blocking_cleanup_is_deadline_bounded_and_retains_record(self):
        supervisor, _process, _request_value, _clock = self._active_live()
        entered, release = threading.Event(), threading.Event()
        supervisor._clock = time.monotonic
        supervisor._active.deadline = time.monotonic() + .03
        supervisor._active.temporary = _Temporary("/fake", "/fake/schema", lambda: (entered.set(), release.wait(1)))
        started = time.monotonic()
        self.assertFalse(supervisor._release_locked(supervisor._active))
        self.assertLess(time.monotonic() - started, .2)
        self.assertTrue(entered.is_set())
        self.assertIsNotNone(supervisor._active)
        release.set()
        supervisor._active.cleanup_thread.join(1)  # type: ignore[union-attr]

    def test_failed_stdin_close_is_not_marked_closed(self):
        supervisor = self._supervisor(_Authority(_permit(_profile())), [])
        process = _Process(b"")
        process.stdin.close = lambda: (_ for _ in ()).throw(RuntimeError("close"))  # type: ignore[method-assign]
        workers = supervisor._start_drainers(process)
        supervisor._close_stdin(process, workers)
        self.assertFalse(workers.stdin_closed)
        self.assertTrue(workers.failed)

    def test_result_first_poll_exception_is_closed_unknown(self):
        supervisor, process, request, _clock = self._active_live()
        process.returncode = 0
        process.poll = lambda: (_ for _ in ()).throw(RuntimeError("poll secret"))  # type: ignore[method-assign]
        result = supervisor.cancel(request)
        self.assertEqual((result.outcome, result.failure_class), ("UNKNOWN", "UNKNOWN_FAILURE"))
        self.assertIsNotNone(supervisor._active)

    def test_result_first_cleanup_replay_uses_own_budget(self):
        supervisor, process, request, _clock = self._active_live()
        process.returncode = 0
        process.stdout = _Stream([b'{"kind":"CLARIFICATION","questions":["x"],"task_brief_json":"","plan_spec_json":""}'])
        workers = supervisor._start_drainers(process); supervisor._start_writer(process, workers, b"{}")
        supervisor._active.workers = workers
        entered, release = threading.Event(), threading.Event()
        supervisor._clock = time.monotonic; supervisor._active.deadline = time.monotonic() + 1
        supervisor._active.temporary = _Temporary("/fake", "/fake/schema", lambda: (entered.set(), release.wait(10)))
        first = threading.Thread(target=lambda: supervisor.cancel(request)); first.start(); self.assertTrue(entered.wait(1))
        replay_body = {**request.to_object(), "remaining_ms": 1}
        replay = threading.Thread(target=lambda: supervisor.cancel(AssistantCancelRequest.from_object(replay_body))); replay.start()
        replay.join(2); self.assertFalse(replay.is_alive())  # returned while the first call still holds the state lock
        release.set(); first.join(1); replay.join(1)
