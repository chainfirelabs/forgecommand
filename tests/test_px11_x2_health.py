"""PX-11 X2 (ECO-D-139): the controller's health (the Status page's Controller row) names when the worker listener last reached its input reader ceiling.

The new fact ``input_reader_ceiling_reached_at`` is additive: every existing fact and the row's level are unchanged; ``null`` when the ceiling was never reached or the record is unreadable.
D-126: it goes to a signed-in reader only.  A caller without sign-in (the loopback listener) gets the Controller facts it already had and nothing more.
"""

from __future__ import annotations

import json
import socket
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from forgecommand.operator_state import input_reader_ceiling, status_summary
from forgecommand.service import BackgroundServer, make_handler
from forgecommand.worker_routes import READER_CEILING_EVENTS, READER_CEILING_FILE
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.intent_world import IntentWorld

ROOT = Path(__file__).resolve().parents[1]
SIGNED_IN_ONLY = ("input_reader_ceiling_reached_at", "input_reader_ceiling")      # P4 S4 (ECO-D-142) added the second signed-in-only fact; "additive" now leaves out both


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ControllerRowTests(IntentWorld):
    def controller_row(self, *, signed_in: bool = True) -> dict:
        with self.db.transaction(immediate=False) as connection:
            summary = status_summary(connection, self.controller.settings, host={}, servers=[], listener=None, signed_in=signed_in,
                                     controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"})
        return next(row for row in summary["rows"] if row["area"] == "controller")

    def record_path(self) -> Path:
        return Path(self.controller.settings.database).parent / READER_CEILING_FILE

    def restart(self) -> None:
        """PX-R6 S6: the record is read once when the controller starts (``service.serve``), never by a request; a test that writes it then starts again."""
        READER_CEILING_EVENTS.forget(self.record_path().parent)
        READER_CEILING_EVENTS.load_persisted(self.record_path().parent)
        self.addCleanup(READER_CEILING_EVENTS.forget, self.record_path().parent)

    def test_x2_never_reached_is_null_and_the_existing_facts_and_level_are_unchanged(self) -> None:
        self.record_path().unlink(missing_ok=True)
        self.restart()
        row = self.controller_row()
        self.assertIsNone(row["facts"]["input_reader_ceiling_reached_at"])
        before = {key: value for key, value in row["facts"].items() if key not in SIGNED_IN_ONLY}
        self.record_path().write_text(json.dumps({"at": "2026-11-24T10:00:00+00:00", "ceiling": 64, "live": 64, "refusals": 3}), encoding="utf-8")
        self.restart()
        after = self.controller_row()
        self.assertEqual("2026-11-24T10:00:00+00:00", after["facts"]["input_reader_ceiling_reached_at"])
        self.assertEqual(before, {key: value for key, value in after["facts"].items() if key not in SIGNED_IN_ONLY}, "additive: no existing fact changed")
        self.assertEqual((row["state"], row["level"], row["sentence"]), (after["state"], after["level"], after["sentence"]), "informational: the level is unchanged")

    def test_x2_an_unreadable_record_is_null(self) -> None:
        for content in ("not json", json.dumps(["at"]), json.dumps({"at": 5})):
            self.record_path().write_text(content, encoding="utf-8")
            self.restart()
            self.assertIsNone(self.controller_row()["facts"]["input_reader_ceiling_reached_at"], content)
        self.assertIsNone(input_reader_ceiling(None), "no settings: unknown")

    def test_x2_without_sign_in_the_fact_is_left_out_and_the_rest_is_unchanged(self) -> None:
        self.record_path().write_text(json.dumps({"at": "2026-11-24T10:00:00+00:00", "ceiling": 64, "live": 64, "refusals": 3}), encoding="utf-8")
        self.restart()
        signed_in = self.controller_row()
        anonymous = self.controller_row(signed_in=False)
        self.assertNotIn("input_reader_ceiling_reached_at", anonymous["facts"])
        self.assertNotIn("input_reader_ceiling", anonymous["facts"])
        self.assertEqual({key: value for key, value in signed_in["facts"].items() if key not in SIGNED_IN_ONLY}, anonymous["facts"])
        with self.db.transaction(immediate=False) as connection:      # the default is the caller without sign-in
            default = status_summary(connection, self.controller.settings, host={}, servers=[], listener=None,
                                     controller={"version": "x", "schema": 1, "integrity": "ok", "rollout_mode": "SHADOW"})
        self.assertNotIn("input_reader_ceiling_reached_at", next(row for row in default["rows"] if row["area"] == "controller")["facts"])

    def test_x2_the_status_page_shows_it_in_the_controller_technical_details(self) -> None:
        script = (ROOT / "src" / "forgecommand" / "templates" / "status.js").read_text(encoding="utf-8")
        self.assertIn("['Input reader ceiling last reached',f.input_reader_ceiling_reached_at?clock(f.input_reader_ceiling_reached_at):f.input_reader_ceiling_reached_at]", script)
        self.assertIn("if(Object.prototype.hasOwnProperty.call(f,'input_reader_ceiling_reached_at'))lines.push(", script, "the line is shown only when the server sent the fact")


class OverHttpTests(AdminWorld):
    """The same fact through the routes: the signed-in listener sends it to every signed-in reader; the loopback listener (no sign-in) never does."""

    AT = "2026-11-24T10:00:00+00:00"

    def setUp(self) -> None:
        super().setUp()
        (Path(self.controller.settings.database).parent / READER_CEILING_FILE).write_text(
            json.dumps({"at": self.AT, "ceiling": 64, "live": 64, "refusals": 3}), encoding="utf-8")
        folder = Path(self.controller.settings.database).parent      # (PX-R6 S6: read once at the start, as ``service.serve`` does)
        READER_CEILING_EVENTS.forget(folder)
        READER_CEILING_EVENTS.load_persisted(folder)
        self.addCleanup(READER_CEILING_EVENTS.forget, folder)
        self.port = self.api(settings_provider=self.settings)      # both listeners know the settings, as the service starts them, so the record is readable to each

    def settings(self) -> object:
        return self.controller.settings

    def plain_loopback(self, *, emergency: bool) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port, intents=self.service, emergency_admin=emergency,
                                                                         settings_provider=self.settings))
        self.addCleanup(BackgroundServer(server, "test-loopback").start().stop)
        return port

    @staticmethod
    def controller_facts(body: dict) -> dict:
        return next(row for row in body["data"]["rows"] if row["area"] == "controller")["facts"]

    def test_x2_a_signed_in_reader_gets_the_fact(self) -> None:
        for device in ("alex-phone", "alex-reader", "team-phone"):      # an administrator, a read-only device, an operator
            status, _headers, body = self.get("/api/v1/health-summary", self.people[device])
            self.assertEqual(200, status, device)
            self.assertEqual(self.AT, self.controller_facts(body)["input_reader_ceiling_reached_at"], device)

    def test_x2_a_caller_without_sign_in_never_gets_it(self) -> None:
        status, _headers, _body = self.get("/api/v1/health-summary", "")
        self.assertEqual(401, status, "the signed-in listener answers nothing without a credential")
        for emergency in (False, True):
            port = self.plain_loopback(emergency=emergency)
            status, _headers, body = self.lo(port, "GET", "/api/v1/health-summary")
            self.assertEqual(200, status)
            self.assertEqual({"version", "schema", "integrity", "rollout_mode", "paused", "workers_drain", "emergency_stop", "guide"}, set(self.controller_facts(body)))
            for route in ("/api/v1/health-summary", "/api/v1/status", "/api/v1/overview", "/api/v1/dashboard", "/api/v1/host", "/api/v1/readiness", "/api/v1/health"):
                status, _headers, body = self.lo(port, "GET", route)
                self.assertNotIn("input_reader_ceiling", json.dumps(body), route)
                self.assertNotIn(self.AT, json.dumps(body), route)


if __name__ == "__main__":
    unittest.main()
