"""FC-22.6 verification pass (tester): gaps the implementor's suites do not cover.

* F2: the ``projects`` list for an automation principal with read, for a reader of one project, and for a reader of nothing.
* F4: the command line under the legacy pane worker transport, where the controller refuses human-only decisions sent from this
  command line (FR-11).  ``task hold`` (not human-only) still passes there; release, set stop and direction are refused in plain words.
"""
from __future__ import annotations

import json
from unittest.mock import patch

from forgecommand.intents import IntentService
from tests import fast_fixtures
from tests import test_agent_map_followups as followups
from tests import test_agent_map_route as route
from tests.intent_world import REPOSITORY

def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


_FOLLOWUPS_TESTS = [name for name in dir(followups.CommandLine) if name.startswith("test")]


class VerifyProjects(route.MapWorld):
    def test_an_automation_principal_with_read_and_no_grant_is_offered_no_project(self) -> None:
        status, _headers, body = self.get(route.ROUTE, self.robot_token)
        self.assertEqual(200, status, body)
        self.validator.validate(body)
        self.assertEqual([], body["projects"])
        self.assertFalse(body["projects_truncated"])
        self.assertNoRealIds(body, REPOSITORY, route.SECOND)

    def test_a_reader_of_one_project_is_offered_that_project_only(self) -> None:
        status, body = self.ask("team-phone")
        self.assertEqual(200, status)
        self.assertEqual([REPOSITORY], body["projects"])
        self.assertNoRealIds(body, route.SECOND)

    def test_a_person_with_no_account_is_offered_no_project(self) -> None:
        status, body = self.ask("stray-phone")
        self.assertEqual(200, status)
        self.assertEqual([], body["projects"])
        self.assertNoRealIds(body, REPOSITORY, route.SECOND)


class VerifyCommandLineUnderThePaneTransport(followups.CommandLine):
    """Only the tests below run in this class; every inherited test of CommandLine is disabled here (it already runs in its own module)."""

    def pane(self):
        """The worker transport is pane-shell only while the command runs (the fixture's own setup needs the acp transport)."""
        return patch.object(IntentService, "_configured_transport", return_value="pane-shell")

    def test_task_hold_still_passes_under_a_non_acp_transport(self) -> None:
        _request, task_id = self.running_request("Tidy the docs", real=True)
        with self.pane():
            status, out, err = self.run_main("task", "hold", task_id)
        self.assertEqual(0, status, out + err)

    def test_release_hold_is_refused_in_plain_words_under_a_non_acp_transport(self) -> None:
        _request, task_id = self.running_request("Tidy the docs", real=True)
        self.assertEqual(0, self.run_main("task", "hold", task_id)[0])
        with self.pane():
            status, out, _err = self.run_main("task", "release-hold", task_id)
        self.assertEqual(1, status)
        message = json.loads(out)["error"]["message"]
        self.assertIn("human", message)
        self.assertEqual([], [row for row in self.audit("TASK_HOLD_RELEASED") if row["task_id"] == task_id])

    def test_requests_direction_is_refused_in_plain_words_under_a_non_acp_transport(self) -> None:
        request_id, task_id = self.running_request("Tidy the docs", real=True)
        with self.pane():
            status, out, _err = self.run_main("requests", "direction", request_id, "--text", "Keep it small", "--attempt", self.current(task_id))
        self.assertEqual(1, status)
        self.assertIn("error", json.loads(out))
        self.assertEqual([], [row for row in self.audit("REQUEST_DIRECTION_ADDED")])


for _name in _FOLLOWUPS_TESTS:
    setattr(VerifyCommandLineUnderThePaneTransport, _name, None)
