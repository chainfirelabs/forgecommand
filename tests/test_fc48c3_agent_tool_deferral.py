"""FC-48c3: a dispatch refused by an agent-tool store error leaves one structured DISPATCH_DEFERRED row (with the store's code), also through the serve loop."""
from __future__ import annotations

import json

from forgecommand.operator_state import operator_view  # noqa: F401  (operator_item in the base uses it)

from tests import fast_fixtures
from tests.test_fc48c_dispatch_agent_tool import PROGRAM_V1, AcpDispatchWorld
from tests.test_qualified_dispatch import setUpModule as _setup_module  # noqa: F401


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class AgentToolDeferralTests(AcpDispatchWorld):
    def serve_once(self) -> list[dict]:
        self.controller.add_task(task_id="D", repository_id="example/forgecommand", objective="edit", risk_class="LOW")
        self.controller.refresh_ready()
        return self.controller.dispatch_ready()

    def rows(self) -> list[dict]:
        return self.controller.db.query("SELECT event_type,details_json FROM audit_events WHERE task_id='D' AND event_type IN ('DISPATCH_DEFERRED','DISPATCH_REFUSED_CAPACITY') ORDER BY audit_id")

    def assert_one_structured_row(self, code: str) -> dict:
        receipts = self.serve_once()
        self.assertEqual("DISPATCH_FAILED", receipts[0]["state"])
        rows = self.rows()
        self.assertEqual(["DISPATCH_DEFERRED"], [row["event_type"] for row in rows])
        details = json.loads(rows[0]["details_json"])
        self.assertEqual(code, details["agent_tool"]["code"])
        self.assertEqual("dispatch_refused", details["code"])
        self.assertLessEqual(len(details["reason"]), 300)
        self.assert_nothing_owned()
        return details

    def assert_operator_shows(self, details: dict) -> None:
        item = self.operator_item("task:D")
        self.assertIn(details["reason"][:60], item["reason"])
        self.assertIn("Nothing was claimed or started", item["reason"])

    def test_unqualified_through_the_serve_loop_is_one_row_and_operator_state_shows_why(self) -> None:
        details = self.assert_one_structured_row("AGENT_TOOL_UNQUALIFIED")
        self.serve_once_again()
        self.assertEqual(1, len(self.rows()))
        self.assert_operator_shows(details)

    def test_a_changed_copy_through_the_serve_loop_is_one_row_and_operator_state_shows_why(self) -> None:
        stored = self.qualify()
        stored.program.chmod(0o700)
        stored.program.write_bytes(PROGRAM_V1 + b"# tampered\n")
        details = self.assert_one_structured_row("AGENT_TOOL_COPY_CHANGED")
        self.serve_once_again()
        self.assertEqual(1, len(self.rows()))
        self.assert_operator_shows(details)

    def serve_once_again(self) -> None:
        self.controller.dispatch_ready()
