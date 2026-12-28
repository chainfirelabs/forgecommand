"""PX-11 P4 S4 (ECO-D-142, finding PX11-R4 S4): the reader-ceiling event is kept in the controller's process memory and shown through the authenticated ``/health`` and the
signed-in Status page; ``READER_CEILING_FILE`` is only its persisted copy, read back once when the controller starts (PX-R6 S6, ECO-D-143).

``input_reader_ceiling`` is ``null`` only when the ceiling was never reached (nothing in memory, no persisted record).  A persisted copy that could not be written, or exists but
cannot be read after a restart, reads ``"could_not_be_recorded"``, never ``null``.  D-126: a signed-in reader only; the loopback listener (no sign-in) and the hub's narrow token
get what they had before.  The ceiling is reached through the real ``_ReaderSlots.claim`` (and, in one test, through ``WorkerRoutes.emit_input``) on a fresh register patched in
for the test, so an earlier test's report cannot rate-limit this one's.
"""

from __future__ import annotations

import json
import socket
import threading
import types
import unittest
from datetime import UTC, datetime
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from forgecommand import worker_routes
from forgecommand.operator_state import CEILING_NOT_RECORDED, CEILING_REACHED, input_reader_ceiling_event, status_summary
from forgecommand.service import BackgroundServer, make_handler
from forgecommand.worker_routes import (BUSY_READER_CEILING, MAX_LIVE_INPUT_READERS, READER_CEILING_EVENTS, READER_CEILING_FILE, WorkerRoutes, describe_failure)
from forgecommand.worker_service import WorkerRefusal
from tests import fast_fixtures
from tests import test_project_cache_fence as fence
from tests import test_technical_details as details
from tests.admin_world import AdminWorld

AT = "2026-11-24T10:00:00+00:00"
AT_SHOWN = "2026-11-24 10:00"      # batch 22 (POLISH-2 row 79): the page shows the time through the shell clock, as the harness shell renders it
NO_SIGN_IN_HEALTH = {"loopback_only", "database_schema_version"}
NO_SIGN_IN_CONTROLLER = {"version", "schema", "integrity", "rollout_mode", "paused", "workers_drain", "emergency_stop", "guide"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


#: A fresh register of the shipped class and ceiling for each test (the process's own may hold an earlier test's report, which would rate-limit this one's).
ReaderSlots = type(worker_routes.READER_SLOTS)


def fill(slots: ReaderSlots) -> list:
    """Take every place on ``slots`` through the real claim path; returns the releases."""
    releases = []
    for index in range(slots.ceiling):
        release, reason, report = slots.claim((f"job-p4-{index}", "bundle"))
        assert release is not None and reason is None and report is None
        releases.append(release)
    return releases


class HealthAndStatusTests(AdminWorld):
    """Over real HTTP: the signed-in listener (readers, the hub's token, no credential) and the loopback listener (no sign-in)."""

    def setUp(self) -> None:
        super().setUp()
        self.slots = ReaderSlots(MAX_LIVE_INPUT_READERS)
        patcher = mock.patch.object(worker_routes, "READER_SLOTS", self.slots)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.folder = Path(self.controller.settings.database).parent
        self.record = self.folder / READER_CEILING_FILE
        self.record.unlink(missing_ok=True)
        READER_CEILING_EVENTS.forget(self.folder)
        self.addCleanup(READER_CEILING_EVENTS.forget, self.folder)
        self.hub, _ = self.token_principal("hub-poller", "automation", "hub:read")
        self.port = self.api(settings_provider=self.settings)
        stub = types.SimpleNamespace(now=lambda: datetime(2026, 11, 24, 10, 0, tzinfo=UTC), db=types.SimpleNamespace(path=self.controller.settings.database))
        self.routes = WorkerRoutes(stub)  # type: ignore[arg-type]

    def settings(self) -> object:
        return self.controller.settings

    def restart(self) -> None:
        """A restart (PX-R6 S6): process memory is gone and the controller's start reads the persisted record once, as ``service.serve`` does."""
        READER_CEILING_EVENTS.forget(self.folder)
        READER_CEILING_EVENTS.load_persisted(self.folder)

    def reach(self, *, wait: bool = True) -> threading.Thread:
        """Fill the register, then the 65th claim is refused at the ceiling and its report is made exactly as ``emit_input`` makes it."""
        releases = fill(self.slots)
        self.addCleanup(lambda: [release() for release in releases])
        release, reason, report = self.slots.claim(("job-p4-65th", "bundle"))
        self.assertEqual((None, BUSY_READER_CEILING), (release, reason))
        self.assertEqual({"ceiling": 64, "live": 64, "refusals": 1}, report)
        thread = self.routes.report_ceiling(report)
        if wait:
            thread.join(10)
            self.assertFalse(thread.is_alive())
        return thread

    def health(self, device: str) -> dict:
        status, _headers, body = self.get("/health", self.people[device] if device != "hub" else self.hub)
        self.assertEqual(200, status, device)
        return body["data"]

    def status_fact(self, device: str = "alex-reader") -> tuple[dict | None, str | None]:
        status, _headers, body = self.get("/api/v1/health-summary", self.people[device])
        self.assertEqual(200, status, device)
        facts = next(row for row in body["data"]["rows"] if row["area"] == "controller")["facts"]
        return facts["input_reader_ceiling"], facts["input_reader_ceiling_reached_at"]

    def plain_loopback(self) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port, intents=self.service, emergency_admin=True,
                                                                         settings_provider=self.settings))
        self.addCleanup(BackgroundServer(server, "test-loopback").start().stop)
        return port

    def test_p4_never_reached_is_null_on_health_and_status(self) -> None:
        for device in ("alex-reader", "alex-phone", "team-phone"):
            self.assertEqual(NO_SIGN_IN_HEALTH | {"input_reader_ceiling"}, set(self.health(device)), device)
            self.assertIsNone(self.health(device)["input_reader_ceiling"], device)
        self.assertEqual((None, None), self.status_fact())

    def test_p4_reaching_the_ceiling_shows_on_health_and_status_from_memory(self) -> None:
        self.reach()
        expected = {"state": CEILING_REACHED, "at": AT, "ceiling": 64, "live": 64, "refusals": 1}
        for device in ("alex-reader", "alex-phone", "team-phone"):      # a read-only device, an administrator, an operator
            self.assertEqual(expected, self.health(device)["input_reader_ceiling"], device)
            self.assertEqual((expected, AT), self.status_fact(device), device)
        self.assertEqual(AT, json.loads(self.record.read_text(encoding="utf-8"))["at"], "the persisted copy was written too")
        self.record.unlink()
        self.assertEqual(expected, self.health("alex-reader")["input_reader_ceiling"], "memory is authoritative: the file is only the persisted copy")

    def test_p4_the_event_is_in_memory_before_the_file_is_written(self) -> None:
        entered, release = threading.Event(), threading.Event()

        def held_dump(*args, **kwargs):
            entered.set()
            release.wait(10)
            return json.dump(*args, **kwargs)
        with mock.patch.object(worker_routes, "json", types.SimpleNamespace(dump=held_dump, dumps=json.dumps, loads=json.loads)):
            thread = self.reach(wait=False)
            self.addCleanup(thread.join, 10)
            self.addCleanup(release.set)
            self.assertTrue(entered.wait(10), "the premise: the persisted write is held")
            self.assertFalse(self.record.exists())
            self.assertEqual(CEILING_REACHED, self.health("alex-reader")["input_reader_ceiling"]["state"], "a stalled write never hides the event")
            self.assertEqual(AT, self.status_fact()[1])
            release.set()
            thread.join(10)
        self.assertTrue(self.record.exists())

    def test_p4_a_failed_write_reads_could_not_be_recorded_on_health_and_status_and_after_restart(self) -> None:
        self.record.mkdir()      # (the persisted copy cannot replace a directory: the write fails, deterministically)
        self.addCleanup(self.record.rmdir)
        with self.assertLogs("forgecommand", level="WARNING"):
            self.reach()
        expected = {"state": CEILING_NOT_RECORDED, "reason": "write_failed", "at": AT, "ceiling": 64, "live": 64, "refusals": 1}
        self.assertEqual(expected, self.health("alex-reader")["input_reader_ceiling"])
        self.assertEqual((expected, AT), self.status_fact())
        self.restart()      # a restart: memory is gone, and what is on disk (a directory) cannot be read as a record
        lost = {"state": CEILING_NOT_RECORDED, "reason": "unreadable", "at": None, "ceiling": None, "live": None, "refusals": None}
        self.assertEqual(lost, self.health("alex-reader")["input_reader_ceiling"], "explicit, never null")
        self.assertEqual((lost, None), self.status_fact())

    def test_p4_after_a_restart_the_persisted_record_is_read_back(self) -> None:
        self.reach()
        self.restart()
        expected = {"state": CEILING_REACHED, "at": AT, "ceiling": 64, "live": 64, "refusals": 1}
        self.assertEqual(expected, self.health("alex-reader")["input_reader_ceiling"])
        self.assertEqual((expected, AT), self.status_fact())

    def test_p4_an_unreadable_record_at_restart_is_explicit(self) -> None:
        cases = (("not json", "not_json"), ("{" * 5000, "not_json"), (json.dumps(["at"]), "bad_shape"), (json.dumps({"at": 5}), "bad_shape"),
                 (json.dumps({"at": AT}), "bad_shape"), (json.dumps({"at": AT, "ceiling": 64, "live": True, "refusals": 1}), "bad_shape"))
        for content, reason in cases:
            self.record.write_text(content, encoding="utf-8")
            self.restart()
            lost = {"state": CEILING_NOT_RECORDED, "reason": reason, "at": None, "ceiling": None, "live": None, "refusals": None}      # (S7: the exact shape, nothing made up)
            self.assertEqual(lost, self.health("alex-reader")["input_reader_ceiling"], content[:20])
            self.assertEqual((lost, None), self.status_fact(), content[:20])
        self.record.write_bytes(b"\xff\xfe not text")
        self.restart()
        self.assertEqual("unreadable", self.health("alex-reader")["input_reader_ceiling"]["reason"])

    def test_p4_the_hub_token_and_callers_without_sign_in_never_get_it_and_their_payloads_are_unchanged(self) -> None:
        port = self.plain_loopback()
        controller = lambda data: next(row for row in data["rows"] if row["area"] == "controller")      # noqa: E731 - (the rest of the summary holds live disk figures)
        pick = {"/health": lambda data: data, "/api/v1/health-summary": controller}
        before = {route: pick[route](self.lo(port, "GET", route)[2]["data"]) for route in pick}
        hub_before = self.health("hub")
        self.reach()
        self.assertEqual(NO_SIGN_IN_HEALTH, set(hub_before))
        self.assertEqual(hub_before, self.health("hub"), "the hub's token (hub:read, no read) is not a signed-in reader")
        status, _headers, _body = self.get("/health", "")
        self.assertEqual(401, status)
        for route in ("/health", "/api/v1/health-summary"):
            status, _headers, body = self.lo(port, "GET", route)
            self.assertEqual(200, status, route)
            self.assertEqual(before[route], pick[route](body["data"]), f"{route}: the payload without sign-in is unchanged by the event")
            self.assertNotIn("input_reader_ceiling", json.dumps(body), route)
            self.assertNotIn(AT, json.dumps(body), route)
        self.assertEqual(NO_SIGN_IN_HEALTH, set(before["/health"]))
        self.assertEqual(NO_SIGN_IN_CONTROLLER, set(before["/api/v1/health-summary"]["facts"]))


class ThroughEmitInputTests(fence.FenceWorld):
    """The 65th request through ``WorkerRoutes.emit_input`` itself (the same caller as the shipped listener) puts the event in memory, where health and Status read it."""

    def setUp(self) -> None:
        super().setUp()
        self.slots = ReaderSlots(MAX_LIVE_INPUT_READERS)
        patcher = mock.patch.object(worker_routes, "READER_SLOTS", self.slots)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.folder = Path(self.db.path).parent
        READER_CEILING_EVENTS.forget(self.folder)
        self.addCleanup(READER_CEILING_EVENTS.forget, self.folder)

    def test_p4_the_65th_emit_input_records_the_event_for_health_and_status(self) -> None:
        releases = fill(self.slots)
        self.addCleanup(lambda: [release() for release in releases])
        job = self.big_job("job-p4-emit", mib=1)
        with self.assertRaises(WorkerRefusal) as caught:
            self.routes.emit_input(self.tls, self.route(job), fence.Receiver(fence.Flight()))
        self.addCleanup(self.routes.last_ceiling_report.join, 10)      # (before the world's folder is removed)
        status, body = describe_failure(caught.exception)
        self.assertEqual((503, "busy", BUSY_READER_CEILING), (status, body["error"]["code"], body["error"]["reason"]))
        event = input_reader_ceiling_event(self.db.path)      # (memory: read at once, before the report thread may have written the file)
        self.assertEqual((CEILING_REACHED, 64, 64, 1), (event["state"], event["ceiling"], event["live"], event["refusals"]))
        self.routes.last_ceiling_report.join(10)
        settings = types.SimpleNamespace(database=self.db.path)
        with self.db.transaction(immediate=False) as connection:
            summary = status_summary(connection, settings, host={}, servers=[], listener=None, signed_in=True,
                                     controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"})
        facts = next(row for row in summary["rows"] if row["area"] == "controller")["facts"]
        self.assertEqual(event, facts["input_reader_ceiling"])
        self.assertEqual(event["at"], facts["input_reader_ceiling_reached_at"])
        self.assertEqual(json.loads((self.folder / READER_CEILING_FILE).read_text(encoding="utf-8"))["at"], event["at"], "the persisted copy matches")


STATUS_EVENT = details.STATUS_HEAD + r"""
(async()=>{
  const out={};
  const put=async c=>{rows=ALLOK();rows[0]=R('controller','ok',{facts:Object.assign({},FACTS,{input_reader_ceiling_reached_at:c&&c.at||null,input_reader_ceiling:c})});await start([]);return tech().lines;};
  out.reached=await put({state:'reached',at:'2026-11-24T10:00:00+00:00',ceiling:64,live:64,refusals:3});
  out.unsaved=await put({state:'could_not_be_recorded',at:'2026-11-24T10:00:00+00:00',ceiling:64,live:64,refusals:1});
  out.lost=await put({state:'could_not_be_recorded',reason:'unreadable',at:null,ceiling:null,live:null,refusals:null});
  for(const reason of ['not_json','bad_shape','read_timeout','write_failed','constructor','<b>x</b>'])out['lost_'+reason]=await put({state:'could_not_be_recorded',reason,at:null,ceiling:null,live:null,refusals:null});
  out.never=await put(null);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class StatusPageTests(unittest.TestCase):
    """The Status page's Controller Technical details show the event: its time, the ceiling, the readers live, the refusals, or that it could not be recorded."""

    def test_p4_the_status_page_shows_the_event_or_that_it_could_not_be_recorded(self) -> None:
        seen = details.run_status_node(self, STATUS_EVENT)
        facts = [["Version", "0.1.0"], ["Database schema", "43"], ["Integrity check", "ok"], ["Rollout mode", "SHADOW"], ["Paused", "No"], ["Workers paused", "Yes"], ["Emergency stop", "No"]]
        self.assertEqual(facts + [["Input reader ceiling last reached", AT_SHOWN], ["Input readers live then", "64 of at most 64"], ["Downloads refused at the ceiling", "3"]], seen["reached"])
        unsaved = seen["unsaved"]
        self.assertEqual(facts + [["Input reader ceiling last reached", AT_SHOWN], ["Input readers live then", "64 of at most 64"], ["Downloads refused at the ceiling", "1"]], unsaved[:-1])
        self.assertEqual("Input reader ceiling record", unsaved[-1][0])
        self.assertIn("could not be recorded", unsaved[-1][1])
        lost = seen["lost"]
        self.assertEqual(facts + [["Input reader ceiling last reached", "Not recorded"]], lost[:-1])
        self.assertIn("could not be recorded", lost[-1][1])
        self.assertEqual(facts + [["Input reader ceiling last reached", "Never reached"]], seen["never"])
        # PX-R6 S7 (ECO-D-143): the exact rendering of each reason: the time "Not recorded", no numbers, and the fixed sentence for the code (an unknown code reads as unreadable)
        why = {"unreadable": "its saved record cannot be read.", "not_json": "its saved record is not readable as a record.",
               "bad_shape": "its saved record is not in the form the controller writes.", "read_timeout": "its saved record did not answer in time when the controller started.",
               "write_failed": "its saved record could not be written.", "constructor": "its saved record cannot be read.", "<b>x</b>": "its saved record cannot be read."}
        lead = "The ceiling was reached before the controller restarted, but the event could not be recorded: "
        for reason, sentence in why.items():
            self.assertEqual(facts + [["Input reader ceiling last reached", "Not recorded"], ["Input reader ceiling record", lead + sentence]],
                             seen["lost" if reason == "unreadable" else "lost_" + reason], reason)


if __name__ == "__main__":
    unittest.main()
