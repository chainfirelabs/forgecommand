from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from forgecommand.database import Database
from forgecommand.controller import Controller
from forgecommand.states import TaskState
from forgecommand.desktop_notifications import (
    DesktopNotificationPump, EVENT_TYPE, NotifySendBackend, canonical_bytes,
    presentation_details, read_events, render,
)
from forgecommand.service import serve
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class DesktopNotificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(); self.path = Path(self.temp.name) / "state.sqlite3"
        self.db = Database(self.path); self.db.migrate()

    def tearDown(self) -> None: self.temp.cleanup()

    def _event(self) -> None:
        details = presentation_details("APPROVAL", "WAITING_FOR_APPROVAL", "TASK_STATE", "1")
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=EVENT_TYPE,
                          reason="operator presentation condition", controller_version="test", policy_version="test", details=details)

    def test_renderer_is_fixed_and_rejects_secret_bearing_or_noncanonical_details(self) -> None:
        details = presentation_details("APPROVAL", "WAITING_FOR_APPROVAL", "TASK_STATE", "1")
        self.assertEqual("ForgeCommand needs your approval", render(canonical_bytes(details))[0])
        forged = {**details, "secret": "opaque-secret-123"}
        self.assertIsNone(render(json.dumps(forged)))
        self.assertNotIn("opaque-secret-123", " ".join(render(canonical_bytes(details))))

    def test_query_only_reader_is_one_snapshot_and_writes_nothing(self) -> None:
        self._event(); before = hashlib.sha256(self.path.read_bytes()).hexdigest()
        maximum, rows = read_events(self.path, 0)
        self.assertEqual(1, maximum); self.assertEqual(1, len(rows)); self.assertEqual(before, hashlib.sha256(self.path.read_bytes()).hexdigest())

    def test_reader_rejects_empty_database_replacement_during_open(self) -> None:
        """The cursor identity must describe the inode SQLite actually opened."""
        replacement = Path(self.temp.name) / "replacement.sqlite3"
        Database(replacement).migrate()
        real_connect = sqlite3.connect
        replaced = False
        def replace_before_open(*args, **kwargs):
            nonlocal replaced
            if not replaced:
                replaced = True
                os.replace(replacement, self.path)
            return real_connect(*args, **kwargs)
        with mock.patch("forgecommand.desktop_notifications.sqlite3.connect", side_effect=replace_before_open):
            with self.assertRaisesRegex(ValueError, "changed while opening"):
                read_events(self.path, 0)

    def test_cursor_is_persisted_before_fake_delivery_and_duplicate_key_is_suppressed(self) -> None:
        self._event()
        sent: list[tuple[str, str]] = []
        class Backend:
            def send(self, title: str, body: str) -> bool:
                cursor = json.loads((Path(root) / "notifications" / "desktop-v1.json").read_text())
                self_outer.assertEqual(1, cursor["last_audit_id"]); sent.append((title, body)); return False
        root = Path(self.temp.name) / "presentation"; self_outer = self
        pump = DesktopNotificationPump(self.path, root, backend=Backend())
        self.assertTrue(pump.initialize())
        cursor_path = root / "notifications" / "desktop-v1.json"; cursor = json.loads(cursor_path.read_text()); cursor["last_audit_id"] = 0; cursor_path.write_bytes(canonical_bytes(cursor))
        pump.poll(); pump.poll(); pump.close()
        self.assertEqual(1, len(sent))

    def test_invalid_or_failed_delivery_is_acknowledged_then_backs_off_once(self) -> None:
        root = Path(self.temp.name) / "presentation"; now = [100.0]; logger = mock.Mock()
        sent: list[str] = []
        class Backend:
            def send(self, title: str, body: str) -> bool:
                sent.append(title); return False
        pump = DesktopNotificationPump(self.path, root, backend=Backend(), clock=lambda: now[0], logger=logger)
        self.assertTrue(pump.initialize())
        self._event()
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=EVENT_TYPE,
                          reason="operator presentation condition", controller_version="test", policy_version="test",
                          details={"noncanonical": True})
        cursor_path = root / "notifications" / "desktop-v1.json"
        cursor = json.loads(cursor_path.read_text()); cursor["last_audit_id"] = 0; cursor_path.write_bytes(canonical_bytes(cursor))
        pump.poll()
        self.assertEqual(["ForgeCommand needs your approval"], sent)
        self.assertEqual(2, json.loads(cursor_path.read_text())["last_audit_id"])
        self.assertEqual(1, pump._failures); self.assertEqual(102.0, pump._next_poll_at)
        logger.warning.assert_called_once_with("desktop presentation pump unavailable")
        # Neither the rejected audit nor the declined desktop delivery is
        # replayed after the bounded delay; generic warning stays rate-limited.
        now[0] = 102.0; pump.poll()
        self.assertEqual(["ForgeCommand needs your approval"], sent)
        logger.warning.assert_called_once()
        pump.close()

    def test_missing_backend_or_session_never_spawns(self) -> None:
        popen = mock.Mock()
        backend = NotifySendBackend(popen=popen)
        with mock.patch.object(backend, "_open_verified", return_value=None):
            self.assertFalse(backend.send("fixed", "fixed"))
        popen.assert_not_called()

    def test_restart_preserves_valid_cursor_and_only_delivers_new_event(self) -> None:
        root = Path(self.temp.name) / "presentation"; sent: list[str] = []
        class Backend:
            def send(self, title: str, body: str) -> bool: sent.append(title); return True
        first = DesktopNotificationPump(self.path, root, backend=Backend())
        self.assertTrue(first.initialize()); self._event(); first.poll(); first.close()
        second = DesktopNotificationPump(self.path, root, backend=Backend())
        self.assertTrue(second.initialize()); second.poll(); self.assertEqual(1, len(sent))
        details = presentation_details("BLOCKED", "BLOCKED", "TASK_STATE", "2")
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=EVENT_TYPE, reason="operator presentation condition", controller_version="test", policy_version="test", details=details)
        second.poll(); second.close(); self.assertEqual(2, len(sent))

    def test_batch_over_eight_uses_fixed_summary_without_database_content(self) -> None:
        root = Path(self.temp.name) / "presentation"; sent: list[tuple[str, str]] = []
        class Backend:
            def send(self, title: str, body: str) -> bool: sent.append((title, body)); return True
        pump = DesktopNotificationPump(self.path, root, backend=Backend()); self.assertTrue(pump.initialize())
        with self.db.transaction() as connection:
            for index in range(10):
                details = presentation_details("BLOCKED", "BLOCKED", "TASK_STATE", str(index))
                self.db.audit(connection, actor="controller", event_type=EVENT_TYPE, reason="operator presentation condition", controller_version="test", policy_version="test", details=details)
        cursor_path = root / "notifications" / "desktop-v1.json"; cursor = json.loads(cursor_path.read_text()); cursor["last_audit_id"] = 0; cursor_path.write_bytes(canonical_bytes(cursor))
        pump.poll(); pump.close(); self.assertEqual(9, len(sent)); self.assertEqual("ForgeCommand has more items needing attention", sent[-1][0]); self.assertNotIn("10", sent[-1][1])

    def test_unsafe_cursor_is_disabled_without_delivery(self) -> None:
        root = Path(self.temp.name) / "presentation"; pump = DesktopNotificationPump(self.path, root, backend=object()); self.assertTrue(pump.initialize())
        cursor = root / "notifications" / "desktop-v1.json"; cursor.chmod(0o644)
        self.assertIsNone(pump._cursor()); pump.close()

    def test_cursor_symlink_fifo_oversize_and_concurrent_lock_disable_only_pump(self) -> None:
        root = Path(self.temp.name) / "presentation"; first = DesktopNotificationPump(self.path, root, backend=object()); self.assertTrue(first.initialize())
        second = DesktopNotificationPump(self.path, root, backend=object()); self.assertFalse(second.initialize())
        cursor = root / "notifications" / "desktop-v1.json"; cursor.unlink(); cursor.symlink_to("/etc/passwd")
        self.assertIsNone(first._cursor()); cursor.unlink(); os.mkfifo(cursor); self.assertIsNone(first._cursor()); cursor.unlink()
        cursor.write_bytes(b"x" * (24 * 1024 + 1)); self.assertIsNone(first._cursor()); first.close()

    def test_secure_directory_traversal_uses_path_only_descriptors(self) -> None:
        if not hasattr(os, "O_PATH"):
            self.skipTest("Linux O_PATH is unavailable")
        root = Path(self.temp.name) / "presentation"
        observed: list[tuple[object, int]] = []
        real_open = os.open

        def recording_open(path, flags, *args, **kwargs):
            observed.append((path, flags))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch("forgecommand.desktop_notifications.os.open", side_effect=recording_open):
            pump = DesktopNotificationPump(self.path, root, backend=object())
            self.assertTrue(pump.initialize())
            pump.close()
        root_open = next(flags for path, flags in observed if path == root.anchor)
        self.assertTrue(root_open & os.O_PATH)
        self.assertFalse(root_open & os.O_RDONLY)

    def test_invalid_utf8_and_unsafe_lock_nodes_fail_closed(self) -> None:
        root = Path(self.temp.name) / "presentation"
        directory = root / "notifications"; directory.mkdir(parents=True); root.chmod(0o700); directory.chmod(0o700)
        lock = directory / ".desktop-v1.lock"
        lock.symlink_to("/etc/passwd")
        self.assertFalse(DesktopNotificationPump(self.path, root, backend=object()).initialize())
        lock.unlink(); os.mkfifo(lock)
        self.assertFalse(DesktopNotificationPump(self.path, root, backend=object()).initialize())
        lock.unlink(); lock.write_bytes(b""); lock.chmod(0o644)
        self.assertFalse(DesktopNotificationPump(self.path, root, backend=object()).initialize())
        lock.unlink()
        pump = DesktopNotificationPump(self.path, root, backend=object()); self.assertTrue(pump.initialize())
        cursor = root / "notifications" / "desktop-v1.json"; cursor.write_bytes(b"\xff")
        self.assertIsNone(pump._cursor()); pump.close()

    def test_fsync_failure_acknowledges_no_delivery_and_busy_or_corrupt_db_stays_lossy(self) -> None:
        root = Path(self.temp.name) / "presentation"; sent: list[str] = []
        class Backend:
            def send(self, title: str, body: str) -> bool: sent.append(title); return True
        pump = DesktopNotificationPump(self.path, root, backend=Backend()); self.assertTrue(pump.initialize()); self._event()
        cursor_path = root / "notifications" / "desktop-v1.json"; cursor = json.loads(cursor_path.read_text()); cursor["last_audit_id"] = 0; cursor_path.write_bytes(canonical_bytes(cursor))
        with mock.patch("forgecommand.desktop_notifications.os.fsync", side_effect=OSError("disk unavailable")):
            pump.poll()
        self.assertEqual([], sent)  # delivery is impossible until its cursor is durable
        pump._next_poll_at = 0.0
        with mock.patch("forgecommand.desktop_notifications._snapshot", side_effect=sqlite3.OperationalError("busy")):
            pump.poll()
        self.assertEqual([], sent); pump.close()
        broken = Path(self.temp.name) / "corrupt.sqlite3"; broken.write_bytes(b"not sqlite")
        self.assertFalse(DesktopNotificationPump(broken, Path(self.temp.name) / "corrupt-state", backend=Backend()).initialize())

    def test_thirty_three_rows_processes_thirty_two_then_continues(self) -> None:
        root = Path(self.temp.name) / "presentation"; sent: list[str] = []
        class Backend:
            def send(self, title: str, body: str) -> bool: sent.append(title); return True
        pump = DesktopNotificationPump(self.path, root, backend=Backend()); self.assertTrue(pump.initialize())
        with self.db.transaction() as connection:
            for index in range(33):
                self.db.audit(connection, actor="controller", event_type=EVENT_TYPE, reason="operator presentation condition", controller_version="test", policy_version="test", details=presentation_details("BLOCKED", "BLOCKED", "TASK_STATE", str(index)))
        cursor_path = root / "notifications" / "desktop-v1.json"; cursor = json.loads(cursor_path.read_text()); cursor["last_audit_id"] = 0; cursor_path.write_bytes(canonical_bytes(cursor))
        pump.poll(); self.assertEqual(32, json.loads(cursor_path.read_text())["last_audit_id"])
        pump.poll(); self.assertEqual(33, json.loads(cursor_path.read_text())["last_audit_id"]); pump.close()
        self.assertEqual(10, len(sent))  # 8 + summary, then final row

    def test_future_schema_reader_and_backend_timeout_fail_closed(self) -> None:
        from forgecommand.database import CURRENT_SCHEMA_VERSION
        with sqlite3.connect(self.path) as connection: connection.execute(f"PRAGMA user_version={CURRENT_SCHEMA_VERSION + 1}")
        with self.assertRaises(ValueError): read_events(self.path, 0)
        calls: list[tuple[int, int]] = []
        class Child:
            pid = 123
            calls = 0
            def wait(self, timeout: float) -> int:
                self.calls += 1
                raise subprocess.TimeoutExpired("notify-send", timeout)
        backend = NotifySendBackend(popen=lambda *args, **kwargs: Child())
        with mock.patch.object(backend, "_open_verified", return_value=os.open("/dev/null", os.O_RDONLY)), mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=True), mock.patch("forgecommand.desktop_notifications.os.killpg", side_effect=lambda pid, sig: calls.append((pid, sig))):
            self.assertFalse(backend.send("fixed", "fixed"))
        self.assertEqual([(123, 15), (123, 9)], calls)

    def test_worker_success_state_is_not_a_presentation_condition(self) -> None:
        self.assertIsNone(Controller._task_presentation(TaskState.ACCEPTED))
        self.assertIsNone(Controller._task_presentation(TaskState.RESULT_PENDING))
        self.assertEqual(("FAILURE", "FAILED_CHECK"), Controller._task_presentation(TaskState.REWORK))

    def test_direct_transition_mapping_rejects_unknown_and_unqualified_conditions(self) -> None:
        self.assertIsNone(render(canonical_bytes({"schema_version": "1.0", "category": "CAPABILITY_UNAVAILABLE", "condition": "UNQUALIFIED", "source_kind": "CAPABILITY_AVAILABILITY", "source_event_key": "0" * 64})))
        self.assertIsNone(render(canonical_bytes({"schema_version": "1.0", "category": "UNKNOWN", "condition": "UNKNOWN", "source_kind": "TASK_STATE", "source_event_key": "0" * 64})))

    def test_cursor_uses_normative_database_identity_digest_and_replaced_history_is_silent(self) -> None:
        root = Path(self.temp.name) / "presentation"
        pump = DesktopNotificationPump(self.path, root, backend=object())
        self.assertTrue(pump.initialize())
        cursor = json.loads((root / "notifications" / "desktop-v1.json").read_text())
        self.assertEqual(set(cursor), {"schema_version", "database_identity_digest", "last_audit_id", "recent_source_event_keys", "updated_at"})
        replacement = Path(self.temp.name) / "replacement.sqlite3"; replacement.write_bytes(self.path.read_bytes())
        pump.database_path = replacement
        pump.poll()
        self.assertEqual([], json.loads((root / "notifications" / "desktop-v1.json").read_text())["recent_source_event_keys"])
        pump.close()

    def test_empty_cursor_transitions_to_same_file_history_once(self) -> None:
        sent: list[tuple[str, str]] = []
        class Backend:
            def send(self, title: str, body: str) -> bool:
                sent.append((title, body)); return True
        root = Path(self.temp.name) / "presentation"
        pump = DesktopNotificationPump(self.path, root, backend=Backend())
        self.assertTrue(pump.initialize())
        self._event()
        pump.poll(); pump.poll(); pump.close()
        self.assertEqual(1, len(sent))

    def test_details_over_two_kibibytes_are_rejected_before_json_materialization(self) -> None:
        oversized = b"{" + (b"x" * 2048) + b"}"
        self.assertIsNone(render(oversized))

    def test_reader_sql_bounds_overlong_details_before_materialization(self) -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="UNRELATED", reason="test",
                          controller_version="test", policy_version="test", details={"opaque": "x" * 5000})
        maximum, rows = read_events(self.path, 0)
        self.assertEqual(1, maximum); self.assertEqual([(1, "UNRELATED", None)], rows)

    def test_notify_send_probe_uses_no_follow_stat_and_rejects_unavailable_binary(self) -> None:
        observed: dict[str, object] = {}
        def fake_open(path: str, *args: object, **kwargs: object) -> object:
            observed["path"] = path; observed["args"] = args; observed.update(kwargs)
            raise OSError("missing")
        backend = NotifySendBackend()
        with mock.patch("forgecommand.desktop_notifications.os.open", side_effect=fake_open):
            self.assertFalse(backend.available())
        self.assertEqual("/usr/bin/notify-send", observed["path"])
        self.assertTrue(int(observed["args"][0]) & os.O_NOFOLLOW)

    def test_unverified_notify_binary_never_spawns(self) -> None:
        called = []
        backend = NotifySendBackend(popen=lambda *args, **kwargs: called.append((args, kwargs)))
        with mock.patch.object(backend, "_open_verified", return_value=None), mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=True):
            self.assertFalse(backend.send("fixed", "fixed"))
        self.assertEqual([], called)

    def test_backend_uses_fixed_argv_devnull_and_allowlisted_environment(self) -> None:
        observed: dict[str, object] = {}
        class Child:
            pid = os.getpid()
            def wait(self, timeout: float) -> int: return 0
        def fake_popen(argv, **kwargs): observed["argv"] = argv; observed.update(kwargs); return Child()
        backend = NotifySendBackend(popen=fake_popen)
        old = os.environ.get("DISPLAY"); os.environ["DISPLAY"] = ":99"; os.environ["SECRET_TOKEN"] = "opaque-secret-123"
        try:
            with mock.patch.object(backend, "_open_verified", return_value=os.open("/dev/null", os.O_RDONLY)):
                self.assertTrue(backend.send("fixed title", "fixed body"))
        finally:
            if old is None: del os.environ["DISPLAY"]
            else: os.environ["DISPLAY"] = old
            del os.environ["SECRET_TOKEN"]
        self.assertEqual(["/usr/bin/notify-send", "--app-name=ForgeCommand", "--urgency=normal", "--expire-time=10000", "fixed title", "fixed body"], observed["argv"])
        self.assertTrue(observed["start_new_session"]); self.assertNotIn("SECRET_TOKEN", observed["env"])

    def test_serve_initializes_pump_before_recovery_and_stops_it_boundedly(self) -> None:
        order: list[object] = []; handlers: dict[int, object] = {}
        class Pump:
            def __init__(self, *args, **kwargs): pass
            def initialize(self) -> bool: order.append("initialize"); return True
            def close(self) -> None: order.append("close")
            def poll(self) -> None: raise RuntimeError("presentation failure is isolated")
        class Server:
            timeout = 0.0
            def serve_forever(self, poll_interval: float = 0.5) -> None: pass
            def shutdown(self) -> None: pass

            def handle_request(self) -> None:
                order.append("request"); handlers[15](15, None)
            def server_close(self) -> None: order.append("server-close")
        other_starts: list[str] = []
        class Thread:
            def __init__(self, *, target, name, daemon):
                self.target = target
                self.name = name

            def is_pump(self) -> bool:
                return self.name == "forgecommand-desktop-presentation"

            def start(self) -> None:
                if self.is_pump():
                    order.append("pump-start")
                    return
                # PX-R7: e.g. the start-time reader-ceiling load; it finishes at once and holds nothing.
                other_starts.append(self.name)
                self.target()

            def join(self, timeout: float) -> None:
                if self.is_pump():
                    order.append(("pump-join", timeout))
        settings = types.SimpleNamespace(rollout_mode="SHADOW", worker_limit=1, inference_slots=1,
                                         inference_primary_harness="test", inference_endpoints=(),
                                         omp_execution_transport="acp", trusted_proxies=(), api_allow_origins=())
        controller = types.SimpleNamespace(
            db=types.SimpleNamespace(path=self.path), settings=settings,
            recover=lambda: order.append("recover"), apply_due_retries=lambda: order.append("retries"), refresh_ready=lambda: order.append("refresh"),
            reconcile_runtime=lambda: order.append("reconcile"), dispatch_ready=lambda: order.append("dispatch"),
            integrate_ready=lambda: order.append("integrate"),
        )
        instance = Server()
        with mock.patch("forgecommand.service.ThreadingHTTPServer", return_value=instance), \
             mock.patch("forgecommand.service._maintenance_sleep", side_effect=lambda stopping, seconds: instance.handle_request()), \
             mock.patch("forgecommand.service.BackgroundServer", lambda server, name: types.SimpleNamespace(start=lambda: None, stop=lambda: None)), \
             mock.patch("forgecommand.service.make_handler", return_value=object()), \
             mock.patch("forgecommand.service.DesktopNotificationPump", Pump), \
             mock.patch("forgecommand.service.threading.Thread", Thread), \
             mock.patch("forgecommand.service.signal.signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)):
            serve(controller, desktop_notifications=True, desktop_state_root=str(Path(self.temp.name) / "presentation"))
        self.assertLess(order.index("initialize"), order.index("recover"))
        self.assertLess(order.index("recover"), order.index("pump-start"))
        self.assertIn(("pump-join", 3), order); self.assertEqual("close", order[-1])
        self.assertEqual(["reader-ceiling-load"], other_starts)  # the ceiling load starts, is not the pump, and does not hold the start

    def test_serve_requires_absolute_notification_state_root_and_uses_bounded_interval(self) -> None:
        from forgecommand import service
        settings = types.SimpleNamespace(rollout_mode="SHADOW", worker_limit=1, inference_slots=1,
                                         inference_primary_harness="test", inference_endpoints=(),
                                         omp_execution_transport="acp", trusted_proxies=(), api_allow_origins=())
        controller = types.SimpleNamespace(db=types.SimpleNamespace(path=self.path), settings=settings)
        with self.assertRaises(Exception) as raised:
            serve(controller, desktop_notifications=True, desktop_state_root="relative-state")
        self.assertIn("absolute", str(raised.exception))
        self.assertGreater(service.DESKTOP_POLL_INTERVAL_SECONDS, 0)
        self.assertLessEqual(service.DESKTOP_POLL_INTERVAL_SECONDS, 5)

    def _seed_pump(self, count: int, *, clock=None, backend=None):
        root = Path(self.temp.name) / "presentation"
        pump = DesktopNotificationPump(self.path, root, backend=backend or types.SimpleNamespace(send=lambda title, body: True), **({} if clock is None else {"clock": clock}))
        self.assertTrue(pump.initialize())
        with self.db.transaction() as connection:
            for index in range(count):
                self.db.audit(connection, actor="controller", event_type=EVENT_TYPE, reason="operator presentation condition", controller_version="test", policy_version="test",
                              details=presentation_details("BLOCKED", "BLOCKED", "TASK_STATE", f"seed-{index}"))
        cursor_path = root / "notifications" / "desktop-v1.json"
        cursor = json.loads(cursor_path.read_text()); cursor["last_audit_id"] = 0; cursor_path.write_bytes(canonical_bytes(cursor))
        return pump, cursor_path

    def test_cursor_is_written_and_synced_once_per_page_before_delivery(self) -> None:
        """FR-41: one cursor write per page (file fsync plus directory fsync), not one per row, and still before any delivery."""
        order: list[str] = []
        class Backend:
            def send(self, title: str, body: str) -> bool: order.append("send"); return True
        pump, cursor_path = self._seed_pump(1, backend=Backend())
        pump.poll()  # the first poll also records the empty-to-history identity transition; measure only the next page
        order.clear()
        with self.db.transaction() as connection:
            for index in range(1, 21):
                self.db.audit(connection, actor="controller", event_type=EVENT_TYPE, reason="operator presentation condition", controller_version="test", policy_version="test",
                              details=presentation_details("BLOCKED", "BLOCKED", "TASK_STATE", f"seed-{index}"))
        real_write, real_fsync = pump._write_cursor, os.fsync
        writes: list[int] = []; syncs: list[int] = []
        def counting_write(value): order.append("cursor"); writes.append(1); return real_write(value)
        pump._write_cursor = counting_write
        with mock.patch("forgecommand.desktop_notifications.os.fsync", lambda fd: (syncs.append(fd), real_fsync(fd))[1]):
            pump.poll()
        pump.close()
        self.assertEqual(1, len(writes)); self.assertEqual(2, len(syncs))
        self.assertEqual("cursor", order[0]); self.assertEqual(21, json.loads(cursor_path.read_text())["last_audit_id"])
        self.assertEqual(9, order.count("send"))  # eight notifications and the fixed summary

    def test_delivery_is_rate_limited_over_a_window_not_only_per_poll(self) -> None:
        sent: list[str] = []
        now = [500.0]
        class Backend:
            def send(self, title: str, body: str) -> bool: sent.append(title); return True
        pump, cursor_path = self._seed_pump(30, clock=lambda: now[0], backend=Backend())
        pump.poll()   # 30 rows: eight notifications and the summary use nine of the ten tokens
        with self.db.transaction() as connection:
            for index in range(30, 40):
                self.db.audit(connection, actor="controller", event_type=EVENT_TYPE, reason="operator presentation condition", controller_version="test", policy_version="test",
                              details=presentation_details("BLOCKED", "BLOCKED", "TASK_STATE", f"seed-{index}"))
        pump.poll()   # a second burst in the same window: only the one remaining token is spent; the rest is lossy by design
        self.assertEqual(10, len(sent))
        self.assertEqual(40, json.loads(cursor_path.read_text())["last_audit_id"], "the cursor still advances past dropped notifications")
        now[0] += 120.0
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=EVENT_TYPE, reason="operator presentation condition", controller_version="test", policy_version="test",
                          details=presentation_details("BLOCKED", "BLOCKED", "TASK_STATE", "after-window"))
        pump.poll(); pump.close()
        self.assertEqual(11, len(sent))
