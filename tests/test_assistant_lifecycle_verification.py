"""Independent deterministic verification for the original lifecycle R1-R8 paths.

The contract and repair modules cover the common happy paths.  These checks use
their fixture through a module alias so unittest does not rediscover its
imported TestCase classes.
"""
from __future__ import annotations

import threading
import unittest
import copy
from contextlib import contextmanager
from dataclasses import replace

from forgecommand.assistant_control import AssistantCancelObservation
from forgecommand.assistant_invocations import AssistantInvocationRunner
from forgecommand.assistant_lifecycle import AssistantCancellationCommand, RestartIdentityRead, RestartProcessIdentity
from forgecommand.errors import ConfigurationError

import tests.test_assistant_lifecycle_contract as _contract
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class LifecycleIndependentVerification(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = _contract.LifecycleContractFixture(
            "test_real_supervised_runner_commits_started_before_process_and_pending_finalizes"
        )
        self.fixture.setUp()

    def tearDown(self) -> None:
        self.fixture.tearDown()

    def _command(self, body: dict, *, cancellation_id: str = "verify-cancel", root_id: str = "verify-root", remaining_ms: int = 7000) -> AssistantCancellationCommand:
        digest = self.fixture.db.query(
            "SELECT payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?",
            (body["invocation_id"],),
        )[0]["payload_sha256"]
        return AssistantCancellationCommand(
            "1.0", cancellation_id, root_id, body["invocation_id"], digest,
            body["session_id"], body["instance_id"], "OPERATOR", remaining_ms,
        )

    def test_r1_restart_commits_root_before_term_and_reuses_exact_target(self) -> None:
        body, _request, _pending = self.fixture._run("verify-r1-bound")
        identity = self.fixture.db.query(
            "SELECT pid,boot_id,process_start_ticks,process_group_id,executable_path,executable_digest FROM assistant_process_bindings WHERE invocation_id=?",
            (body["invocation_id"],),
        )[0]
        process_identity = self.fixture.controller._restart_identity_reader
        expected_identity = RestartProcessIdentity(
            identity["pid"], identity["boot_id"], identity["process_start_ticks"],
            identity["process_group_id"], identity["executable_path"], identity["executable_digest"],
        )
        reads = [RestartIdentityRead("MATCH", expected_identity), RestartIdentityRead("ABSENT")]
        self.fixture.controller._restart_identity_reader = lambda _identity: reads.pop(0)
        seen: list[tuple[int, int]] = []
        self.fixture.controller._signal_sender = lambda pgid, _sig: seen.append((pgid, len(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE event_type='CANCEL_REQUESTED'"))))
        try:
            result = self.fixture.controller.reconcile(actor="operator", reason="restart", remaining_ms=7000)
        finally:
            self.fixture.controller._restart_identity_reader = process_identity
        self.assertEqual(len(result), 1)
        self.assertEqual(seen, [(-identity["process_group_id"], 1)])
        self.assertEqual(self.fixture.db.query("SELECT count(*) AS n FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (body["invocation_id"],))[0]["n"], 1)

    def test_r2_bound_external_cancel_is_not_misclassified_as_unbound(self) -> None:
        body, _request, _pending = self.fixture._run("verify-r2-bound")
        result = self.fixture.runner.cancel(self._command(body), actor="operator", reason="operator requested")
        self.assertIn(result.state, {"TERMINAL", "IN_PROGRESS"})
        self.assertEqual(self.fixture.db.query("SELECT count(*) AS n FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (body["invocation_id"],))[0]["n"], 1)
        self.assertNotEqual(result.state, "RESULT_PENDING")

    def test_r5_completed_lifecycle_terminal_replays_without_active_handle(self) -> None:
        body, request, pending = self.fixture._run("verify-r5-terminal")
        first = self.fixture.runner.finalize_clarification(pending, actor="operator", reason="accept")
        self.assertEqual(first.event_type, "CLARIFICATION")
        replay = self.fixture.runner.run(profile=self.fixture.profile, intent=body, request=request, actor="operator", reason="retry")
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.event_type, "CLARIFICATION")

    def test_r6_generic_runner_cannot_finalize_lifecycle_owned_pending_after_root(self) -> None:
        body, _request, pending = self.fixture._run("verify-r6-owned")
        record = self.fixture.controller._records[body["invocation_id"]]
        self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
        root = self.fixture.controller.request_cancel(record.proof, "TIMEOUT", 7000)
        self.assertEqual(root.request_kind, "TIMEOUT")
        generic = AssistantInvocationRunner(
            self.fixture.evidence,
            implementation=lambda _request: None,
            clock=lambda: "2026-10-03T00:00:00+00:00",
            id_factory=lambda: "generic-id",
        )
        with self.assertRaises(ConfigurationError):
            generic.finalize_clarification(pending, actor="operator", reason="must arbitrate")
        self.assertEqual(
            [row["event_type"] for row in self.fixture.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))],
            ["STARTED"],
        )

    def test_r7_stop_proven_unknown_clears_capacity_for_next_launch(self) -> None:
        body, _request, terminal = self.fixture._run_with_cancel_observation(
            "verify-r7-proven", "TIMEOUT", AssistantCancelObservation("UNKNOWN", "KILL", True, None, "UNKNOWN_FAILURE")
        )
        self.assertEqual(terminal.event_type, "UNKNOWN")
        _next_body, _next_request, pending = self.fixture._run("verify-r7-next")
        self.assertFalse(pending.replayed)
        self.assertEqual(self.fixture.db.query("SELECT stop_proven FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='UNKNOWN'", (body["invocation_id"],))[0]["stop_proven"], 1)

    def test_r8_stolen_context_and_cross_thread_internal_root_are_rejected(self) -> None:
        body, _request, _pending = self.fixture._run("verify-r8-context")
        context = self.fixture.controller._records[body["invocation_id"]].context
        with self.assertRaises(ConfigurationError):
            self.fixture.controller._install_context(context)
        errors: list[Exception] = []
        def invoke() -> None:
            try:
                self.fixture.controller.request_cancel(object(), "TIMEOUT", 7000)
            except Exception as exc:  # deterministic authority denial
                errors.append(exc)
        worker = threading.Thread(target=invoke)
        worker.start(); worker.join(1)
        self.assertEqual(len(errors), 1)
        self.assertEqual(self.fixture.db.query("SELECT count(*) AS n FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))[0]["n"], 0)

    def test_g2_builder_cannot_use_authority_before_seal(self) -> None:
        calls: list[str] = []
        retained: list[object] = []
        def builder(authority):
            with self.assertRaises(ConfigurationError):
                _ = authority.supervisor
            calls.append("checked")
            retained.append(authority)
            raise ConfigurationError("deliberate construction failure")
        with self.assertRaises(ConfigurationError):
            type(self.fixture.controller).create(
                self.fixture.cancellation, builder,
                wall_clock=lambda: "2026-10-03T00:00:00+00:00", monotonic=lambda: 0.0,
                id_factory=lambda: "id", restart_identity_reader=lambda _i: RestartIdentityRead("ABSENT"),
                signal_sender=lambda *_a: None, waiter=lambda _s: None,
            )
        self.assertEqual(calls, ["checked"])
        with self.assertRaises(ConfigurationError):
            retained[0].launch_lease("a" * 64, "b" * 64, 1)
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_invocation_intents"), [])

    def test_g2_runtime_projection_negatives_fail_before_any_rows_and_failed_authority_stays_dead(self) -> None:
        from forgecommand.adapter_contracts import AssistantAdapterProfile
        from forgecommand.assistant_process_supervisor import CodexPlannerProcessSupervisor, InspectedExecutableIdentity, IdentityRead, _Temporary
        base = self.fixture.profile.to_object()
        captured: list[object] = []
        for label, mutate in (
            ("configuration", lambda payload: payload.__setitem__("configuration_digest", "a" * 64)),
            ("executable", lambda payload: payload.__setitem__("executable", "/opt/other-codex")),
            ("limits", lambda payload: payload["limits"].__setitem__("timeout_seconds", payload["limits"]["timeout_seconds"] + 1)),
        ):
            with self.subTest(label=label):
                value = copy.deepcopy(base)
                mutate(value["payload"])
                try:
                    bad_profile = AssistantAdapterProfile.from_object(value)
                except ConfigurationError:
                    continue
                def builder(authority, profile=bad_profile):
                    captured.append(authority)
                    return CodexPlannerProcessSupervisor(
                        profile, InspectedExecutableIdentity("/opt/codex", "a" * 64, "codex-cli test"), authority,
                        process_factory=lambda *_a, **_k: None,
                        identity_reader=lambda _pid, expected: IdentityRead("MATCH", expected),
                        executable_inspector=lambda _path: (7, 8, "a" * 64),
                        temporary_factory=lambda: _Temporary("/fake", "/fake/schema", lambda: None), environment={},
                    )
                before = self.fixture.db.query("SELECT * FROM assistant_invocation_intents")
                with self.assertRaises(ConfigurationError):
                    type(self.fixture.controller).create(
                        self.fixture.cancellation, builder,
                        wall_clock=lambda: "2026-10-03T00:00:00+00:00", monotonic=lambda: 0.0,
                        id_factory=lambda: "id", restart_identity_reader=lambda _i: RestartIdentityRead("ABSENT"),
                        signal_sender=lambda *_a: None, waiter=lambda _s: None,
                    )
                self.assertEqual(before, self.fixture.db.query("SELECT * FROM assistant_invocation_intents"))
                if captured:
                    with self.assertRaises(ConfigurationError):
                        captured[-1].supervisor
    def test_g2_runner_attachment_rejects_distinct_database_before_rows(self) -> None:
        import tempfile
        from pathlib import Path
        from forgecommand.adapter_ledger import AdapterEvidenceLedger
        from forgecommand.database import Database
        with tempfile.TemporaryDirectory() as directory:
            other = Database(Path(directory) / "other.db"); other.migrate()
            with self.assertRaises(ConfigurationError):
                AssistantInvocationRunner(AdapterEvidenceLedger(other), implementation=self.fixture.controller.supervisor, lifecycle=self.fixture.controller)
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_invocation_intents"), [])

    def test_g3_lifecycle_run_changes_only_frozen_authority_tables(self) -> None:
        before = {row["name"]: self.fixture.db.query(f"SELECT * FROM {row['name']}") for row in self.fixture.db.query("SELECT name FROM sqlite_master WHERE type='table'")}
        self.fixture._run("verify-g3-snapshot")
        after = {row["name"]: self.fixture.db.query(f"SELECT * FROM {row['name']}") for row in self.fixture.db.query("SELECT name FROM sqlite_master WHERE type='table'")}
        changed = {name for name in before if before[name] != after[name]}
        self.assertTrue(changed <= {"assistant_adapter_profiles", "assistant_invocation_intents", "assistant_invocation_events", "assistant_process_bindings", "adapter_usage_observations", "sqlite_sequence"})

    def test_g4_process_factory_and_prompt_callbacks_run_outside_database_transaction(self) -> None:
        active = {"count": 0, "seen": []}
        original_transaction = self.fixture.db.transaction
        @contextmanager
        def tracked(*args, **kwargs):
            with original_transaction(*args, **kwargs) as connection:
                active["count"] += 1
                try:
                    yield connection
                finally:
                    active["count"] -= 1
        self.fixture.db.transaction = tracked
        original_factory = self.fixture.controller.supervisor._process_factory
        def factory(*args, **kwargs):
            active["seen"].append(("spawn", active["count"]))
            return original_factory(*args, **kwargs)
        self.fixture.controller.supervisor._process_factory = factory
        try:
            self.fixture._run("verify-g4-boundary")
        finally:
            self.fixture.db.transaction = original_transaction
            self.fixture.controller.supervisor._process_factory = original_factory
        self.assertEqual(active["seen"], [("spawn", 0)])

    def test_g3_separate_connection_sees_started_before_process_factory(self) -> None:
        from forgecommand.database import Database
        original_factory = self.fixture.controller.supervisor._process_factory
        snapshots: list[tuple[int, int, int]] = []
        def factory(*args, **kwargs):
            other = Database(self.fixture.db.path)
            snapshots.append((
                len(other.query("SELECT * FROM assistant_invocation_intents")),
                len(other.query("SELECT * FROM assistant_invocation_events WHERE event_type='STARTED'")),
                len(other.query("SELECT * FROM assistant_process_bindings")),
            ))
            return original_factory(*args, **kwargs)
        self.fixture.controller.supervisor._process_factory = factory
        try:
            self.fixture._run("verify-g3-independent")
        finally:
            self.fixture.controller.supervisor._process_factory = original_factory
        self.assertEqual(snapshots, [(1, 1, 0)])

    def test_g4_restart_signal_and_wait_callbacks_run_outside_transaction(self) -> None:
        body, _request, _pending = self.fixture._run("verify-g4-restart")
        binding = self.fixture.db.query("SELECT * FROM assistant_process_bindings WHERE invocation_id=?", (body["invocation_id"],))[0]
        from forgecommand.assistant_lifecycle import RestartIdentityRead, RestartProcessIdentity
        identity = RestartProcessIdentity(binding["pid"], binding["boot_id"], binding["process_start_ticks"], binding["process_group_id"], binding["executable_path"], binding["executable_digest"])
        active = {"count": 0, "calls": []}
        original_transaction = self.fixture.db.transaction
        @contextmanager
        def tracked(*args, **kwargs):
            with original_transaction(*args, **kwargs) as connection:
                active["count"] += 1
                try:
                    yield connection
                finally:
                    active["count"] -= 1
        self.fixture.db.transaction = tracked
        reads = iter((RestartIdentityRead("MATCH", identity), RestartIdentityRead("ABSENT")))
        self.fixture.controller._restart_identity_reader = lambda _identity: next(reads)
        self.fixture.controller._signal_sender = lambda pgid, sig: active["calls"].append(("signal", pgid, sig, active["count"]))
        self.fixture.controller._waiter = lambda seconds: active["calls"].append(("wait", active["count"]))
        try:
            self.fixture.controller.reconcile(actor="operator", reason="restart", remaining_ms=7000)
        finally:
            self.fixture.db.transaction = original_transaction
        self.assertTrue(active["calls"])
        self.assertTrue(all(call[-1] == 0 for call in active["calls"]))

    def test_g4_all_provider_io_identity_cleanup_and_validation_callbacks_are_outside_transaction(self) -> None:
        active = {"count": 0, "calls": []}
        original_transaction = self.fixture.db.transaction
        @contextmanager
        def tracked(*args, **kwargs):
            with original_transaction(*args, **kwargs) as connection:
                active["count"] += 1
                try:
                    yield connection
                finally:
                    active["count"] -= 1
        self.fixture.db.transaction = tracked
        supervisor = self.fixture.controller.supervisor
        original_factory = supervisor._process_factory
        original_identity = supervisor._identity_reader
        original_temporary = supervisor._temporary_factory
        original_publish = supervisor._publish_result
        original_sleep = supervisor._sleep
        def mark(name, value=None):
            active["calls"].append((name, active["count"]))
            return value
        def factory(*args, **kwargs):
            process = original_factory(*args, **kwargs)
            old_write, old_out, old_err = process.stdin.write, process.stdout.read, process.stderr.read
            def write(value):
                result = old_write(value); mark("stdin.write"); return result
            def read_out(size):
                result = old_out(size); mark("stdout.read"); return result
            def read_err(size):
                result = old_err(size); mark("stderr.read"); return result
            process.stdin.write, process.stdout.read, process.stderr.read = write, read_out, read_err
            mark("Popen"); return process
        def identity(*args, **kwargs):
            result = original_identity(*args, **kwargs); mark("identity"); return result
        def temporary():
            item = original_temporary()
            old_cleanup = item.cleanup
            def cleanup():
                result = old_cleanup(); mark("temporary.cleanup"); return result
            item.cleanup = cleanup
            return item
        supervisor._process_factory = factory
        supervisor._identity_reader = identity
        supervisor._temporary_factory = temporary
        def publish(active_item, request):
            result = original_publish(active_item, request); mark("validate-output"); return result
        supervisor._publish_result = publish
        def sleep(seconds):
            result = original_sleep(seconds); mark("wait"); return result
        supervisor._sleep = sleep
        try:
            self.fixture._run("verify-g4-all-callbacks")
        finally:
            self.fixture.db.transaction = original_transaction
            supervisor._process_factory = original_factory
            supervisor._identity_reader = original_identity
            supervisor._temporary_factory = original_temporary
            supervisor._publish_result = original_publish
            supervisor._sleep = original_sleep
        names = {name for name, _count in active["calls"]}
        self.assertTrue({"Popen", "stdin.write", "stdout.read", "stderr.read", "identity", "temporary.cleanup", "validate-output"} <= names)
        self.assertTrue(all(count == 0 for _name, count in active["calls"]))

    def test_g7_root_append_failure_leaves_no_root_or_signal(self) -> None:
        body, _request, _pending = self.fixture._run("verify-g7-root-fault")
        command = self._command(body)
        original = self.fixture.cancellation.append_cancellation_event
        def fail_root(*args, **kwargs):
            raise ConfigurationError("injected root append failure")
        self.fixture.cancellation.append_cancellation_event = fail_root
        try:
            with self.assertRaises(ConfigurationError):
                self.fixture.runner.cancel(command, actor="operator", reason="fault")
        finally:
            self.fixture.cancellation.append_cancellation_event = original
        self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])

    def test_g5_entered_unbound_cancel_does_not_fabricate_process_absence(self) -> None:
        import threading
        entered, release = threading.Event(), threading.Event()
        supervisor = self.fixture.controller.supervisor
        original_factory = supervisor._process_factory
        def gated_factory(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(2))
            return original_factory(*args, **kwargs)
        supervisor._process_factory = gated_factory
        body = None
        result_box = []
        try:
            request = _contract._request()
            body_obj = _contract.intent(self.fixture.profile, request, invocation_id="verify-g5-unbound", key="key-verify-g5-unbound")
            body = body_obj
            worker = threading.Thread(target=lambda: result_box.append(self.fixture.runner.run(profile=self.fixture.profile, intent=body_obj, request=request, actor="operator", reason="run")))
            worker.start()
            self.assertTrue(entered.wait(2))
            cancel = self.fixture.runner.cancel(self._command(body_obj, remaining_ms=1), actor="operator", reason="race")
            self.assertEqual(cancel.state, "IN_PROGRESS")
            self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body_obj["invocation_id"],)), [])
            release.set(); worker.join(2)
            self.assertFalse(worker.is_alive())
        finally:
            release.set()
            supervisor._process_factory = original_factory

    def test_g5_lease_before_cancel_commits_binding_before_root(self) -> None:
        entered, release, cancelled = threading.Event(), threading.Event(), []
        supervisor = self.fixture.controller.supervisor
        original_factory = supervisor._process_factory
        def gated_factory(*args, **kwargs):
            process = original_factory(*args, **kwargs)
            entered.set()
            self.assertTrue(release.wait(2))
            return process
        supervisor._process_factory = gated_factory
        request = _contract._request()
        body = _contract.intent(self.fixture.profile, request, invocation_id="verify-g5-lease", key="key-g5-lease")
        run_errors: list[Exception] = []
        def run() -> None:
            try:
                self.fixture.runner.run(profile=self.fixture.profile, intent=body, request=request, actor="operator", reason="run")
            except Exception as exc:
                run_errors.append(exc)
        worker = threading.Thread(target=run)
        worker.start()
        try:
            self.assertTrue(entered.wait(2))
            canceller = threading.Thread(target=lambda: cancelled.append(self.fixture.runner.cancel(self._command(body), actor="operator", reason="cancel")))
            canceller.start()
            self.assertEqual(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])
            release.set(); worker.join(2); canceller.join(2)
            self.assertFalse(canceller.is_alive())
        finally:
            release.set(); supervisor._process_factory = original_factory
        self.assertEqual(self.fixture.db.query("SELECT count(*) AS n FROM assistant_process_bindings WHERE invocation_id=?", (body["invocation_id"],))[0]["n"], 1)
        roots = self.fixture.db.query("SELECT process_present FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='CANCEL_REQUESTED'", (body["invocation_id"],))
        self.assertEqual([row["process_present"] for row in roots], [1])
        self.assertTrue(not run_errors or isinstance(run_errors[0], ConfigurationError))

    def test_g18_completed_unknown_capacity_is_exactly_state_dependent(self) -> None:
        for number, state in enumerate(("MATCH", "MISMATCH", "UNREADABLE", "ABSENT"), 1):
            with self.subTest(state=state):
                fixture = _contract.LifecycleContractFixture("test_real_supervised_runner_commits_started_before_process_and_pending_finalizes")
                fixture.setUp()
                try:
                    body, _request, terminal = fixture._run_with_cancel_observation(
                        f"verify-g18-{number}", "TIMEOUT", AssistantCancelObservation("UNKNOWN", "NONE", False, None, "UNKNOWN_FAILURE"))
                    self.assertEqual(terminal.event_type, "UNKNOWN")
                    binding = fixture.db.query("SELECT * FROM assistant_process_bindings WHERE invocation_id=?", (body["invocation_id"],))[0]
                    identity = RestartProcessIdentity(binding["pid"], binding["boot_id"], binding["process_start_ticks"], binding["process_group_id"], binding["executable_path"], binding["executable_digest"])
                    fixture.controller._restart_identity_reader = lambda _identity, s=state, i=identity: RestartIdentityRead(s, i if s == "MATCH" else None)
                    before = len(fixture.spawned)
                    fixture.controller.reconcile(actor="operator", reason="capacity", remaining_ms=7000)
                    if state == "ABSENT":
                        _body, _next_request, pending = fixture._run(f"verify-g18-next-{number}")
                        from forgecommand.assistant_invocations import PendingAssistantInvocation
                        self.assertIsInstance(pending, PendingAssistantInvocation)
                        self.assertEqual(len(fixture.spawned), before + 1)
                    else:
                        request = _contract._request()
                        next_body = _contract.intent(fixture.profile, request, invocation_id=f"verify-g18-next-{number}", key=f"key-g18-next-{number}")
                        blocked = fixture.runner.run(profile=fixture.profile, intent=next_body, request=request, actor="operator", reason="blocked")
                        # Capacity denial is mapped through the existing
                        # runner's closed terminal path; it is never a pending
                        # provider result and cannot spawn a second child.
                        self.assertEqual(blocked.event_type, "FAILED")
                        self.assertEqual(len(fixture.spawned), before)
                finally:
                    fixture.tearDown()

    def test_g17_external_cancel_identity_mutations_are_denied_before_signal(self) -> None:
        mutations = ("invocation_digest", "session_id", "instance_id")
        for number, field in enumerate(mutations, 1):
            with self.subTest(field=field):
                fixture = _contract.LifecycleContractFixture(
                    "test_real_supervised_runner_commits_started_before_process_and_pending_finalizes"
                )
                fixture.setUp()
                try:
                    body, _request, _pending = fixture._run(f"verify-g17-command-{number}")
                    baseline = self._command_for_fixture(fixture, body)
                    changed = {"invocation_digest": "b" * 64, "session_id": "wrong-session", "instance_id": "wrong-instance", "cancel_requested_event_id": "wrong-root"}[field]
                    command = replace(baseline, **{field: changed})
                    with self.assertRaises(ConfigurationError):
                        fixture.runner.cancel(command, actor="operator", reason="mutated")
                    self.assertEqual(fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)), [])
                finally:
                    fixture.tearDown()

        fixture = _contract.LifecycleContractFixture(
            "test_real_supervised_runner_commits_started_before_process_and_pending_finalizes"
        )
        fixture.setUp()
        try:
            body, _request, _pending = fixture._run("verify-g17-root-baseline")
            baseline = self._command_for_fixture(fixture, body)
            first = fixture.runner.cancel(baseline, actor="operator", reason="baseline")
            self.assertIn(first.state, {"TERMINAL", "IN_PROGRESS"})
            before = (
                fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)),
                fixture.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],)),
            )
            with self.assertRaises(ConfigurationError):
                fixture.runner.cancel(replace(baseline, cancellation_id="changed-cancel", cancel_requested_event_id="changed-root"), actor="operator", reason="mutated")
            after = (
                fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],)),
                fixture.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],)),
            )
            self.assertEqual(before, after)
        finally:
            fixture.tearDown()

    @staticmethod
    def _command_for_fixture(fixture, body):
        digest = fixture.db.query("SELECT payload_sha256 FROM assistant_invocation_intents WHERE invocation_id=?", (body["invocation_id"],))[0]["payload_sha256"]
        return AssistantCancellationCommand("1.0", "verify-cancel", "verify-root", body["invocation_id"], digest, body["session_id"], body["instance_id"], "OPERATOR", 7000)

    def test_g18_non_absent_reconcile_is_idempotent_and_does_not_add_evidence(self) -> None:
        body, _request, _pending = self.fixture._run("verify-g18-mismatch")
        self.fixture.controller._restart_identity_reader = lambda _identity: RestartIdentityRead("UNREADABLE")
        sent: list[int] = []
        self.fixture.controller._signal_sender = lambda pgid, _sig: sent.append(pgid)
        first = self.fixture.controller.reconcile(actor="operator", reason="first", remaining_ms=7000)
        counts = (
            len(self.fixture.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))),
            len(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))),
        )
        second = self.fixture.controller.reconcile(actor="operator", reason="second", remaining_ms=7000)
        self.assertEqual((len(first), len(second)), (1, 0))
        self.assertEqual(counts, (
            len(self.fixture.db.query("SELECT * FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))),
            len(self.fixture.db.query("SELECT * FROM assistant_cancellation_events WHERE invocation_id=?", (body["invocation_id"],))),
        ))
        self.assertEqual(sent, [])

    def test_g8_changed_or_missing_cancel_observation_fails_closed(self) -> None:
        body, _request, _pending = self.fixture._run("verify-g8-observation")
        record = self.fixture.controller._records[body["invocation_id"]]
        self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
        request = self.fixture.controller.request_cancel(record.proof, "TIMEOUT", 7000)
        first = AssistantCancelObservation("UNKNOWN", "NONE", False, None, "UNKNOWN_FAILURE")
        self.fixture.controller.record_cancel_observation(request, first)
        with self.assertRaises(ConfigurationError):
            self.fixture.controller.record_cancel_observation(request, AssistantCancelObservation("STOP_PROVEN", "TERM", True, -15, "TIMEOUT"))
        self.assertEqual(self.fixture.db.query("SELECT count(*) AS n FROM assistant_invocation_events WHERE invocation_id=?", (body["invocation_id"],))[0]["n"], 1)

    def test_g8_missing_supervisor_callback_preserves_root_and_denies_terminal(self) -> None:
        original = self.fixture.controller.request_cancel
        supervisor = self.fixture.controller.supervisor
        saved = supervisor.complete
        def complete(request):
            value = supervisor.__class__.complete(supervisor, request)
            context = self.fixture.controller._current()
            record = self.fixture.controller._records[context.invocation_id]
            original(record.proof, "TIMEOUT", 1)
            return value
        supervisor.complete = complete
        try:
            with self.assertRaisesRegex(ConfigurationError, "observation is unavailable"):
                self.fixture._run("verify-g8-missing")
        finally:
            supervisor.complete = saved
        self.assertEqual([row["event_type"] for row in self.fixture.db.query("SELECT event_type FROM assistant_invocation_events WHERE invocation_id='verify-g8-missing' ORDER BY sequence_id")], ["STARTED"])
        self.assertEqual(self.fixture.db.query("SELECT count(*) AS n FROM assistant_cancellation_events WHERE invocation_id='verify-g8-missing' AND event_type='CANCEL_REQUESTED'")[0]["n"], 1)

    def test_g10_unknown_observations_preserve_all_stage_and_proof_combinations(self) -> None:
        cases = (("NONE", False), ("TERM", True), ("KILL", False))
        for number, (stage, proven) in enumerate(cases, 200):
            with self.subTest(stage=stage, proven=proven):
                fixture = _contract.LifecycleContractFixture(
                    "test_real_supervised_runner_commits_started_before_process_and_pending_finalizes"
                )
                fixture.setUp()
                try:
                    body, _request, result = fixture._run_with_cancel_observation(
                        f"verify-g10-{number}", "TIMEOUT",
                        AssistantCancelObservation("UNKNOWN", stage, proven, None, "UNKNOWN_FAILURE"),
                    )
                    self.assertEqual(result.event_type, "UNKNOWN")
                    row = fixture.db.query("SELECT event_type,signal_stage,stop_proven,exit_code FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='UNKNOWN'", (body["invocation_id"],))[0]
                    self.assertEqual((row["event_type"], row["signal_stage"], bool(row["stop_proven"]), row["exit_code"]), ("UNKNOWN", stage, proven, None))
                finally:
                    fixture.tearDown()

    def test_g11_losing_unknown_terminal_is_replayed_by_owned_finalizer(self) -> None:
        body, _request, pending = self.fixture._run("verify-g11-loser")
        record = self.fixture.controller._records[body["invocation_id"]]
        self.fixture.controller._install_context(record.context, self.fixture.controller._runner_capability)
        request = self.fixture.controller.request_cancel(record.proof, "TIMEOUT", 7000)
        self.fixture.controller.record_cancel_observation(request, AssistantCancelObservation("UNKNOWN", "NONE", False, None, "UNKNOWN_FAILURE"))
        durable = self.fixture.controller.terminal_from_observation(body["invocation_id"], actor="operator", reason="loser")
        replay = self.fixture.runner.finalize_clarification(pending, actor="operator", reason="replay")
        self.assertEqual((durable.event_type, replay.event_type, replay.replayed), ("UNKNOWN", "UNKNOWN", True))

    def test_g17_restart_mismatch_never_signals_and_records_unproven_unknown(self) -> None:
        body, _request, _pending = self.fixture._run("verify-g17-mismatch")
        sent: list[int] = []
        self.fixture.controller._restart_identity_reader = lambda _identity: RestartIdentityRead("MISMATCH")
        self.fixture.controller._signal_sender = lambda pgid, _sig: sent.append(pgid)
        result = self.fixture.controller.reconcile(actor="operator", reason="restart", remaining_ms=7000)
        self.assertEqual(len(result), 1)
        self.assertEqual(sent, [])
        row = self.fixture.db.query("SELECT event_type,signal_stage,stop_proven FROM assistant_cancellation_events WHERE invocation_id=? AND event_type='UNKNOWN'", (body["invocation_id"],))[0]
        self.assertEqual((row["event_type"], row["signal_stage"], bool(row["stop_proven"])), ("UNKNOWN", "NONE", False))

    def test_r3_internal_root_budget_is_retained_on_exact_retry(self) -> None:
        original = self.fixture.controller.request_cancel
        def complete(request):
            value = self.fixture.controller.supervisor.__class__.complete(self.fixture.controller.supervisor, request)
            context = self.fixture.controller._current()
            record = self.fixture.controller._records[context.invocation_id]
            original(record.proof, "TIMEOUT", 1)
            # This assertion is intentionally a release-gate regression: the
            # retained first budget must reject a larger exact-root retry.
            with self.assertRaises(ConfigurationError):
                original(record.proof, "TIMEOUT", 7000)
            return value
        supervisor = self.fixture.controller.supervisor
        saved = supervisor.complete
        supervisor.complete = complete
        try:
            # Direct authority-root injection deliberately omits the
            # supervisor callback; the root remains protected and run fails
            # closed rather than fabricating a cancellation terminal.
            with self.assertRaisesRegex(ConfigurationError, "observation is unavailable"):
                self.fixture._run("verify-r3-retained")
        finally:
            supervisor.complete = saved


if __name__ == "__main__":
    unittest.main()
