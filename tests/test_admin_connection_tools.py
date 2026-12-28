"""PX-8a1: GET /api/v1/admin/connections/<id>/tools, the full accepted-tool list of one connection (the overview row shows at most 20)."""
from __future__ import annotations

import dataclasses
import json
import unittest

from forgecommand.intents import IntentForbidden
from forgecommand.settings_store import MCP_CONNECTIONS
from tests.admin_world import AdminWorld

NAMES = [f"tool_{number:03d}" for number in range(500)]
MARKED = ["tool_007", "tool_250", "tool_499"]


class ConnectionToolsTests(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        settings = self.service.admin.settings
        record = settings.current()
        base = {"owner": "someone", "scope": "deployment", "kind": "external-http", "url": "https://tools.example.test/private/route", "auth_key": None, "command": None,
                "health": None, "status": "registered"}
        settings.change({MCP_CONNECTIONS: [*record.mcp_connections, {**base, "id": "big-one", "name": "Big", "declared_tools": list(reversed(NAMES)), "read_only_tools": MARKED},
                                           {**base, "id": "empty-one", "name": "Empty", "declared_tools": [], "read_only_tools": []}]},
                        based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)

    def tools(self, device: str, connection: str = "big-one", suffix: str = "") -> tuple[int, dict]:
        status, _headers, body = self.get(f"/api/v1/admin/connections/{connection}/tools{suffix}", self.people[device])
        return status, body

    def test_an_administrator_with_a_session_sees_all_500_names_and_the_marks(self) -> None:
        self.start_session("alex-phone")
        status, body = self.tools("alex-phone")
        self.assertEqual(200, status, body)
        self.assertEqual((NAMES, MARKED, "big-one"), (body["declared"], body["read_only"], body["id"]))
        self.assertEqual(self.service.admin.settings.current().version, body["version"])
        self.assertIsInstance(body["probe_state"], str)
        text = json.dumps(body)
        for secret in ("tools.example.test", "private/route"):
            self.assertNotIn(secret, text)

    def test_a_connection_with_nothing_accepted_answers_empty_lists(self) -> None:
        self.start_session("alex-phone")
        status, body = self.tools("alex-phone", "empty-one")
        self.assertEqual((200, [], []), (status, body["declared"], body["read_only"]))

    def test_without_a_live_session_the_administrator_is_refused(self) -> None:
        status, body = self.tools("alex-phone")
        self.assertEqual(403, status)
        self.assertIn("Start an admin session first", body["message"])

    def test_an_operator_a_read_only_device_and_an_automation_token_are_refused_in_plain_words(self) -> None:
        self.start_session("team-phone")
        status, body = self.tools("team-phone")
        self.assertEqual(403, status)
        self.assertIn("Only an administrator", body["message"])
        status, body = self.tools("alex-reader")
        self.assertEqual(403, status)
        self.assertIn("read-only", body["message"])
        robot, _ = self.token_principal("robot-admin", "automation", "read")
        status, _h, body = self.get("/api/v1/admin/connections/big-one/tools", robot)
        self.assertEqual(403, status)
        self.assertIn("automation token", body["message"])

    def test_the_workstation_may_list_without_a_session_and_the_emergency_administrator_is_refused(self) -> None:
        self.assertEqual(NAMES, self.service.admin_connection_tools(self.local, "big-one")["declared"])
        emergency = dataclasses.replace(self.local, auth_method="emergency", token_id="emergency-token")
        with self.assertRaisesRegex(IntentForbidden, "emergency administrator cannot list"):
            self.service.admin_connection_tools(emergency, "big-one")

    def test_an_unknown_or_badly_shaped_id_answers_the_same_not_found(self) -> None:
        self.start_session("alex-phone")
        answers = [self.tools("alex-phone", name) for name in ("nope", "big-one%2Fx", "..", "x" * 200, "BIG%20ONE", "big-one%00")]
        for status, body in answers:
            self.assertEqual((404, "not_found"), (status, body.get("error")), body)
        self.assertEqual(1, len({json.dumps(body, sort_keys=True) for _s, body in answers}))
        self.assertEqual(404, self.get("/api/v1/admin/connections/big-one", self.people["alex-phone"])[0])

    def test_a_query_string_is_refused(self) -> None:
        self.start_session("alex-phone")
        status, body = self.tools("alex-phone", suffix="?limit=5")
        self.assertEqual(400, status, body)

    def test_the_emergency_listener_does_not_serve_it(self) -> None:
        port = self.loopback()
        status, _h, _b = self.lo(port, "GET", "/api/v1/admin/connections/big-one/tools")
        self.assertIn(status, (401, 404))


if __name__ == "__main__":
    unittest.main()
