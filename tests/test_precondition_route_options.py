"""R12-PRECONDITION-ROUTE: the precondition read the Admin 'Qualify this copy' sheet makes (agent_tool_machine=...) goes through the real listener.

test_fc48f6_candidate_cause tests the params function directly and the page tests read page text; nothing sent the sheet's real query through the HTTP route, so the
route table refused the option with a 400 before the service read it.  Here an administrator (the local socket's own user) sends the query over a real Unix-socket listener."""
from __future__ import annotations

import http.client
import shutil
import socket
import tempfile
import unittest
from pathlib import Path

from forgecommand import fleet_requalify as fr
from forgecommand.intents import IntentService
from forgecommand.service import BackgroundServer, build_control_socket_server

from tests.test_fc48f6_candidate_cause import CANDIDATES_PARAMS, CurrentFleetWorld, setUpModule  # noqa: F401
from tests.test_fleet_requalify import FLEET

PRECONDITION = "/api/v1/intents/precondition?type=fleet.requalify&target=" + FLEET


class _Unix(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("localhost", timeout=10)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(self._path)


class PreconditionRouteOptionTests(CurrentFleetWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, clock=lambda: self.now, transport_provider=lambda: "acp")
        self.service._requalifier_cache = self.requalifier()
        directory = tempfile.mkdtemp(prefix="pr-")  # short: a Unix socket path has a length limit
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        self.socket_path = f"{directory}/c.sock"
        server = build_control_socket_server(self.socket_path, database_path=str(self.controller.db.path), safe_settings=None, intents=self.service, state_dir=Path(self.controller.settings.database).parent)
        self.addCleanup(BackgroundServer(server, "test-precondition-route").start().stop)

    def get(self, path: str) -> tuple[int, dict]:
        import json
        connection = _Unix(self.socket_path)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            return response.status, json.loads(response.read() or b"{}")
        finally:
            connection.close()

    def post(self, envelope: dict) -> tuple[int, dict]:
        import json
        connection = _Unix(self.socket_path)
        try:
            connection.request("POST", "/api/v1/intents", body=json.dumps(envelope).encode(), headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            return response.status, json.loads(response.read() or b"{}")
        finally:
            connection.close()

    def test_the_copy_sheet_read_is_answered_and_bound_to_the_candidate(self) -> None:
        status, plain = self.get(PRECONDITION)
        self.assertEqual(200, status, plain)
        status, read = self.get(PRECONDITION + "&agent_tool_machine=controller")
        self.assertEqual(200, status, read)   # the route refused the option with a 400 before this fix
        self.assertNotEqual(plain["precondition_digest"], read["precondition_digest"])

    def test_the_digest_the_sheet_read_is_accepted_by_the_submit(self) -> None:
        _status, read = self.get(PRECONDITION + "&agent_tool_machine=controller")
        envelope = self.service.new_envelope("fleet.requalify", FLEET, CANDIDATES_PARAMS, precondition_digest=read["precondition_digest"])
        status, done = self.post(envelope)
        self.assertEqual((200, "SUCCEEDED"), (status, done.get("outcome")), done)
        self.assertEqual(fr.AGENT_TOOL_CANDIDATE, self.controller.db.query("SELECT cause FROM fleet_requalify_jobs")[0]["cause"])

    def test_the_option_on_another_intent_or_a_bad_machine_is_still_refused(self) -> None:
        for path in ("/api/v1/intents/precondition?type=task.cancel&target=T1&agent_tool_machine=controller",
                     "/api/v1/intents/precondition?type=fleet.requalify_cancel&target=" + FLEET + "&agent_tool_machine=controller",
                     PRECONDITION + "&agent_tool_machine=bad%20machine%21"):
            with self.subTest(path=path):
                status, body = self.get(path)
                self.assertEqual(400, status, body)
        self.assertEqual(0, self.jobs())


if __name__ == "__main__":
    unittest.main()
