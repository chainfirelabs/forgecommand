"""PX-R6 S6 and S7 (ECO-D-143, findings PX11-R5 S6 and S7): the persisted reader-ceiling record is read ONCE, when the controller starts, on its own thread and within a deadline,
and the result is kept in memory; no HTTP request path ever opens the file.  A read that never returns leaves ``could_not_be_recorded`` with reason ``read_timeout`` and never holds
the start, ``/health`` or any other route.  Whenever the event's values are not known the event has the exact shape ``{"state": "could_not_be_recorded", "reason": <a fixed code>,
"at": None, "ceiling": None, "live": None, "refusals": None}``.

A permanently blocked read is real here: the record is a FIFO with no writer, so ``open`` itself blocks until the test releases it at cleanup.
"""

from __future__ import annotations

import builtins
import io
import json
import os
import threading
import time
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from forgecommand import service, worker_routes
from forgecommand.operator_state import CEILING_NOT_RECORDED, input_reader_ceiling_event
from forgecommand.worker_routes import (CEILING_REASONS, READER_CEILING_EVENTS, READER_CEILING_FILE, _CeilingEvents, read_ceiling_record)
from tests import fast_fixtures
from tests.admin_world import AdminWorld

ROOT = Path(__file__).resolve().parents[1]
AT = "2026-11-24T10:00:00+00:00"
RECORD = {"at": AT, "ceiling": 64, "live": 64, "refusals": 3}
REACHED = {"state": "reached", **RECORD}
TIMED_OUT = {"state": CEILING_NOT_RECORDED, "reason": "read_timeout", "at": None, "ceiling": None, "live": None, "refusals": None}
#: An answer this slow is not "prompt": the blocked read is never waited on by a request.
PROMPT_SECONDS = 3.0


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def blocked_fifo(test: unittest.TestCase, path: Path) -> None:
    """Make ``path`` a FIFO with no writer (an ``open`` for reading blocks until one comes); at cleanup a writer opens and closes it, so the blocked reader thread ends."""
    path.unlink(missing_ok=True)
    os.mkfifo(path)

    def release() -> None:
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        except OSError:
            pass      # (no reader is blocked on it any more)
        else:
            os.close(descriptor)
        path.unlink(missing_ok=True)
    test.addCleanup(release)


class LoadOnceTests(unittest.TestCase):
    """``_CeilingEvents.load_persisted`` itself: bounded, never raising, its result kept, a late result discarded."""

    def setUp(self) -> None:
        self.events = _CeilingEvents()
        self.folder = "/nonexistent/px-r6-s6"

    def test_s6_a_read_that_never_returns_is_read_timeout_within_the_deadline_and_its_late_result_is_discarded(self) -> None:
        release, finished = threading.Event(), threading.Event()

        def stuck(_folder):
            release.wait(30)
            finished.set()
            return dict(RECORD)
        self.addCleanup(release.set)
        started = time.monotonic()
        self.assertEqual({"reason": "read_timeout"}, self.events.load_persisted(self.folder, timeout=0.2, reader=stuck))
        self.assertLess(time.monotonic() - started, 2.0, "the start waits at most its deadline")
        self.assertEqual({"reason": "read_timeout"}, self.events.persisted(self.folder))
        release.set()
        self.assertTrue(finished.wait(10))
        time.sleep(0.05)
        self.assertEqual({"reason": "read_timeout"}, self.events.persisted(self.folder), "the record is read once: a late answer never replaces the kept result")

    def test_s6_a_reader_that_raises_or_answers_an_unknown_reason_is_unreadable(self) -> None:
        def boom(_folder):
            raise RuntimeError("/secret/path: Permission denied")
        self.assertEqual({"reason": "unreadable"}, self.events.load_persisted(self.folder, reader=boom))
        self.assertEqual({"reason": "unreadable"}, self.events.load_persisted(self.folder, reader=lambda _f: {"reason": "[Errno 13] /secret"}))
        self.assertIsNone(self.events.load_persisted(self.folder, reader=lambda _f: None))
        self.assertIsNone(self.events.persisted(self.folder), "no record: never reached")

    def test_s6_forget_drops_what_the_start_loaded(self) -> None:
        self.events.load_persisted(self.folder, reader=lambda _f: dict(RECORD))
        self.assertEqual(RECORD, self.events.persisted(self.folder))
        self.events.forget(self.folder)
        self.assertIsNone(self.events.persisted(self.folder))

    def test_s6_the_classifier_codes_are_the_fixed_set(self) -> None:
        self.assertEqual({"unreadable", "not_json", "bad_shape", "read_timeout", "write_failed"}, set(CEILING_REASONS))
        self.assertIsNone(read_ceiling_record("/nonexistent/px-r6-s6"))


class ServeLoadsOnceTests(unittest.TestCase):
    def test_s6_serve_loads_the_record_once_before_the_loop_and_a_blocked_read_never_holds_it(self) -> None:
        order: list[str] = []
        folder = Path("/nonexistent/px-r6-s6-serve")
        controller = types.SimpleNamespace(db=types.SimpleNamespace(path=str(folder / "forgecommand.sqlite3")))
        release = threading.Event()
        self.addCleanup(release.set)

        def stuck(_folder):
            release.wait(30)
            return None
        real_load = READER_CEILING_EVENTS.load_persisted

        def load(path, **kwargs):
            order.append(f"load:{path}")
            return real_load(path, timeout=0.2, reader=stuck)
        self.addCleanup(READER_CEILING_EVENTS.forget, folder)
        lock = types.SimpleNamespace(release=lambda: order.append("release"))
        with mock.patch.object(service, "acquire_controller_lock", return_value=lock), mock.patch.object(service.docs_sync, "ensure_folder"), \
                mock.patch.object(READER_CEILING_EVENTS, "load_persisted", side_effect=load), \
                mock.patch.object(service, "_serve_loop", side_effect=lambda *a, **k: order.append("loop")):
            started = time.monotonic()
            service.serve(controller)  # type: ignore[arg-type]
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual([f"load:{folder}", "loop", "release"], order)
        self.assertEqual({"reason": "read_timeout"}, READER_CEILING_EVENTS.persisted(folder))


class NoRequestOpensTheFileTests(AdminWorld):
    """Over real HTTP: the signed-in listener and the loopback listener."""

    def setUp(self) -> None:
        super().setUp()
        self.folder = Path(self.controller.settings.database).parent
        self.record = self.folder / READER_CEILING_FILE
        READER_CEILING_EVENTS.forget(self.folder)
        self.addCleanup(READER_CEILING_EVENTS.forget, self.folder)
        self.addCleanup(self.record.unlink, missing_ok=True)
        self.port = self.api(settings_provider=lambda: self.controller.settings)

    def health(self) -> dict:
        status, _headers, body = self.get("/health", self.people["alex-reader"])
        self.assertEqual(200, status)
        return body["data"]["input_reader_ceiling"]

    def status_fact(self) -> dict | None:
        status, _headers, body = self.get("/api/v1/health-summary", self.people["alex-reader"])
        self.assertEqual(200, status)
        return next(row for row in body["data"]["rows"] if row["area"] == "controller")["facts"]["input_reader_ceiling"]

    def test_s6_no_route_opens_the_record(self) -> None:
        self.record.write_text(json.dumps(RECORD), encoding="utf-8")
        READER_CEILING_EVENTS.load_persisted(self.folder)      # the start
        self.assertEqual(REACHED, self.health())
        opened: list[str] = []
        real_open, real_io_open, real_os_open = builtins.open, io.open, os.open

        def note(path) -> None:
            if str(path).endswith(READER_CEILING_FILE):
                opened.append(threading.current_thread().name)

        def spy_open(file, *args, **kwargs):
            note(file)
            return real_open(file, *args, **kwargs)

        def spy_io_open(file, *args, **kwargs):
            note(file)
            return real_io_open(file, *args, **kwargs)

        def spy_os_open(path, *args, **kwargs):
            note(path)
            return real_os_open(path, *args, **kwargs)
        matrix = json.loads((ROOT / "tests" / "fixtures" / "route_matrix.json").read_text(encoding="utf-8"))
        paths = sorted({key.split("|")[3] for key in matrix if key.split("|")[2] == "GET"})
        self.assertGreater(len(paths), 100, "the premise: every GET route of the recorded matrix")
        loopback = self.loopback()
        with mock.patch.object(builtins, "open", spy_open), mock.patch.object(io, "open", spy_io_open), mock.patch.object(os, "open", spy_os_open):
            for path in paths:
                for device in ("alex-phone", "alex-reader"):      # an administrator, a read-only device
                    self.get(path, self.people[device])
                self.lo(loopback, "GET", path)
            self.assertEqual(REACHED, self.health())
            self.assertEqual(REACHED, self.status_fact())
        self.assertEqual([], opened, "no request path opens the persisted record")
        self.record.write_text(json.dumps({**RECORD, "at": "2030-01-01T00:00:00+00:00"}), encoding="utf-8")
        self.assertEqual(REACHED, self.health(), "a record written after the start is not read by a request")

    def test_s6_a_permanently_blocked_read_leaves_read_timeout_and_every_route_answers_promptly(self) -> None:
        blocked_fifo(self, self.record)
        started = time.monotonic()
        self.assertEqual({"reason": "read_timeout"}, READER_CEILING_EVENTS.load_persisted(self.folder, timeout=0.3))      # the real reader, really blocked in open()
        self.assertLess(time.monotonic() - started, 2.0, "the start is never held by the read")
        self.assertTrue(any(thread.name == "reader-ceiling-load" and thread.is_alive() for thread in threading.enumerate()), "the premise: the read is still blocked")
        loopback = self.loopback()

        def timed(call) -> tuple[float, int]:
            began = time.monotonic()
            status = call()[0]
            return time.monotonic() - began, status
        calls = [lambda: self.get("/health", self.people["alex-reader"])] * 24
        calls += [lambda route=route: self.get(route, self.people["alex-phone"]) for route in ("/api/v1/status", "/api/v1/dashboard", "/api/v1/health-summary", "/api/v1/overview")]
        calls += [lambda route=route: self.lo(loopback, "GET", route) for route in ("/health", "/api/v1/health-summary", "/api/v1/status")]
        with ThreadPoolExecutor(max_workers=12) as pool:
            answers = list(pool.map(timed, calls))
        self.assertEqual([200] * len(calls), [status for _elapsed, status in answers])
        self.assertLess(max(elapsed for elapsed, _status in answers), PROMPT_SECONDS, answers)
        self.assertEqual(TIMED_OUT, self.health(), "S7: the exact shape, nothing made up")
        self.assertEqual(TIMED_OUT, self.status_fact())
        self.assertTrue(any(thread.name == "reader-ceiling-load" and thread.is_alive() for thread in threading.enumerate()), "the read is still blocked: nothing waited on it")

    def test_s7_every_reason_has_the_exact_shape_on_health_and_status(self) -> None:
        cases = {"not_json": "not json", "bad_shape": json.dumps({"at": AT, "ceiling": "64", "live": 64, "refusals": 1})}
        for reason, content in cases.items():
            self.record.write_text(content, encoding="utf-8")
            READER_CEILING_EVENTS.forget(self.folder)
            READER_CEILING_EVENTS.load_persisted(self.folder)
            expected = {"state": CEILING_NOT_RECORDED, "reason": reason, "at": None, "ceiling": None, "live": None, "refusals": None}
            self.assertEqual(expected, self.health(), reason)
            self.assertEqual(expected, self.status_fact(), reason)
            self.assertEqual(expected, input_reader_ceiling_event(self.controller.settings.database), reason)
        self.record.unlink()
        self.record.mkdir()
        self.addCleanup(self.record.rmdir)
        READER_CEILING_EVENTS.forget(self.folder)
        READER_CEILING_EVENTS.load_persisted(self.folder)
        shown = self.health()
        self.assertEqual({"state": CEILING_NOT_RECORDED, "reason": "unreadable", "at": None, "ceiling": None, "live": None, "refusals": None}, shown)
        self.assertNotIn(str(self.folder), json.dumps(shown), "never a path")
        self.assertNotIn("Errno", json.dumps(shown), "never an OS error")

    def test_s7_an_in_memory_event_without_its_values_is_never_made_up(self) -> None:
        with mock.patch.object(worker_routes.READER_CEILING_EVENTS, "get", return_value={"at": AT, "ceiling": None, "live": 64, "refusals": 1, "write_failed": True}):
            self.assertEqual({"state": CEILING_NOT_RECORDED, "reason": "write_failed", "at": None, "ceiling": None, "live": None, "refusals": None}, self.health())


if __name__ == "__main__":
    unittest.main()
