"""Stage 17b.1 (D-027, D-028): the operator's job intents, ``jobs.assign`` and ``jobs.qualify``, and the Jobs view the Status page shows.

An operator (or a device holding the new scope ``jobs:assign``, part of the dashboard-actions preset) chooses which connections each job uses and in what order, and qualifies an
agent command-line tool for a job.  Both go through the one write door: bound to the settings version shown, previewed in words, refused plainly, audited.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import job_intents, timeline
from forgecommand.intents import DASHBOARD_ACTIONS, IntentForbidden, IntentPreconditionFailed, IntentService, TOKEN_PRESETS, SCOPES
from forgecommand.job_qualification import CaseResult
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures, job_world
from tests.intent_world import IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class JobIntentWorld(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        fast_fixtures.real_job_status(self)
        self.tool_path = job_world.fake_tool(self.temp.name)
        self.routes = job_world.tool_routes(self.controller, self.tool_path)
        self.controller._job_routes = self.routes
        self.tool = job_world.tool_connection("tool-one", self.tool_path)
        self.second = job_world.tool_connection("tool-two", self.tool_path, model="second-model")
        job_world.assign(self.db, [self.tool, self.second], {})
        self.threads: list = []
        self.service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, start_thread=lambda work: work())
        self.phone, self.phone_principal = self.token_principal("phone", "human", *TOKEN_PRESETS["dashboard-actions"])

    def based_on(self) -> int:
        return SettingsStore(self.db).current().version

    def qualify_both(self, job: str = "reviewer") -> None:
        job_world.qualify(self.routes, self.tool, job)
        job_world.qualify(self.routes, self.second, job)

    def assign(self, principal, job: str, entries: list[str], *, digest: bool = True):
        params = {"entries": entries, "based_on": self.based_on()}
        kwargs = {"precondition_digest": self.service.precondition_digest("jobs.assign", job, params, principal)} if digest else {}
        return self.service.submit(principal, self.service.new_envelope("jobs.assign", job, params, **kwargs))

    def lists(self) -> dict:
        return SettingsStore(self.db).current().assignments


class ScopeTests(JobIntentWorld):
    def test_the_scope_exists_and_only_the_actions_preset_carries_it(self) -> None:
        self.assertIn("jobs:assign", SCOPES)
        self.assertIn("jobs:assign", TOKEN_PRESETS["dashboard-actions"])
        self.assertNotIn("jobs:assign", TOKEN_PRESETS["dashboard-read"])
        self.assertTrue({"jobs.assign", "jobs.qualify"} <= DASHBOARD_ACTIONS)

    def test_a_full_device_is_offered_the_actions_and_a_read_only_one_is_not(self) -> None:
        self.assertTrue({"jobs.assign", "jobs.qualify"} <= set(self.service.session(self.phone_principal)["actions"]))
        _secret, reader = self.token_principal("reader", "human", "read")
        self.assertFalse([name for name in self.service.session(reader)["actions"] if name.startswith("jobs.")])

    def test_automation_and_a_human_without_the_scope_are_refused(self) -> None:
        self.qualify_both()
        _secret, robot = self.token_principal("robot", "automation", "read", "jobs:assign")
        with self.assertRaisesRegex(IntentForbidden, "human"):
            self.assign(robot, "reviewer", ["tool-one"], digest=False)
        _secret, plain = self.token_principal("plain", "human", "read", "work:submit")
        with self.assertRaisesRegex(IntentForbidden, "jobs:assign"):
            self.assign(plain, "reviewer", ["tool-one"], digest=False)
        self.assertEqual({}, self.lists())


class AssignTests(JobIntentWorld):
    def test_the_preview_says_what_changes_and_carries_the_digest(self) -> None:
        self.qualify_both()
        shown = self.service.preview(self.phone_principal, "jobs.assign", "reviewer", {"entries": ["tool-one", "tool-two"], "based_on": self.based_on()})
        self.assertRegex(shown["precondition_digest"], r"^[0-9a-f]{64}$")
        preview = shown["preview"]
        self.assertIsNone(preview["blocked"])
        self.assertIn("Reviewer", " ".join(preview["changes"]))
        self.assertIn("tool-one", " ".join(preview["changes"]))
        self.assertEqual("Change the list", preview["confirm_label"])

    def test_an_unqualified_or_unknown_entry_is_blocked_with_the_command_that_fixes_it(self) -> None:
        shown = self.service.preview(self.phone_principal, "jobs.assign", "reviewer", {"entries": ["tool-one"], "based_on": self.based_on()})
        self.assertIn("forgecommand jobs qualify tool-one reviewer", shown["preview"]["blocked"])
        ghost = self.service.preview(self.phone_principal, "jobs.assign", "reviewer", {"entries": ["ghost"], "based_on": self.based_on()})
        self.assertIn("not a model connection", ghost["preview"]["blocked"])

    def test_a_stale_version_is_blocked_in_the_preview_and_refused_when_sent(self) -> None:
        self.qualify_both()
        version = self.based_on()
        self.assign(self.phone_principal, "reviewer", ["tool-one"])
        stale = self.service.preview(self.phone_principal, "jobs.assign", "reviewer", {"entries": ["tool-two"], "based_on": version})
        self.assertIn("changed since you looked", stale["preview"]["blocked"])
        params = {"entries": ["tool-two"], "based_on": version}
        digest = self.service.precondition_digest("jobs.assign", "reviewer", params, self.phone_principal)
        sent = self.service.submit(self.phone_principal, self.service.new_envelope("jobs.assign", "reviewer", params, precondition_digest=digest))
        self.assertEqual("FAILED", sent["outcome"])
        self.assertIn("changed since you looked", sent["error"]["message"])
        self.assertEqual({"reviewer": ["tool-one"]}, self.lists())

    def test_assigning_records_a_settings_version_and_an_audit_row(self) -> None:
        self.qualify_both()
        before = self.based_on()
        result = self.assign(self.phone_principal, "reviewer", ["tool-two", "tool-one"])
        self.assertEqual(before + 1, result["result"]["settings_version"])
        self.assertEqual({"reviewer": ["tool-two", "tool-one"]}, self.lists())
        record = SettingsStore(self.db).current()
        self.assertEqual("changed on the Status page", record.reason)
        self.assertEqual("phone", record.changed_by)
        row = dict(list(self.audit("CLOUD_SETTINGS_CHANGED"))[-1])
        self.assertEqual("The job lists were changed.", timeline.describe(row)["sentence"])

    def test_a_digest_from_before_a_change_is_refused(self) -> None:
        self.qualify_both()
        params = {"entries": ["tool-one"], "based_on": self.based_on()}
        digest = self.service.precondition_digest("jobs.assign", "reviewer", params, self.phone_principal)
        self.assign(self.phone_principal, "reviewer", ["tool-two"])
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.phone_principal, self.service.new_envelope("jobs.assign", "reviewer", {**params, "based_on": self.based_on()}, precondition_digest=digest))

    def test_an_unqualified_entry_is_refused_when_sent_and_nothing_is_stored(self) -> None:
        sent = self.assign(self.phone_principal, "reviewer", ["tool-one"])
        self.assertEqual("FAILED", sent["outcome"])
        self.assertIn("forgecommand jobs qualify tool-one reviewer", sent["error"]["message"])
        self.assertEqual({}, self.lists())

    def test_the_list_can_be_emptied_and_has_at_most_five_entries(self) -> None:
        self.qualify_both()
        self.assign(self.phone_principal, "reviewer", ["tool-one"])
        self.assign(self.phone_principal, "reviewer", [])
        self.assertEqual({}, self.lists())
        from forgecommand.intents import IntentInvalid
        with self.assertRaises(IntentInvalid):
            self.service.preview(self.phone_principal, "jobs.assign", "reviewer", {"entries": ["a"] * 6, "based_on": self.based_on()})
        with self.assertRaises(IntentInvalid):
            self.service.preview(self.phone_principal, "jobs.assign", "reviewer", {"entries": ["tool-one", "tool-one"], "based_on": self.based_on()})
        with self.assertRaises(IntentInvalid):
            self.service.preview(self.phone_principal, "jobs.assign", "gardener", {"entries": [], "based_on": self.based_on()})


class QualifyTests(JobIntentWorld):
    def run_qualify(self, principal, connection: str = "tool-one", job: str = "reviewer", results=None):
        passed = results if results is not None else [CaseResult("synthetic", True, None)]
        with patch.object(job_intents.jq, "run_job_cases", lambda *a, **k: passed), patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            params = {"job": job}
            return self.service.submit(principal, self.service.new_envelope("jobs.qualify", connection, params,
                                                                           precondition_digest=self.service.precondition_digest("jobs.qualify", connection, params, principal)))

    def test_qualifying_a_tool_runs_in_the_background_and_the_pass_is_recorded(self) -> None:
        result = self.run_qualify(self.phone_principal)
        self.assertTrue(result["result"]["started"])
        self.assertIn('the result appears under "Jobs and their model lists" on the Status page.', result["result"]["words"])      # the card's own heading
        rows = self.db.query("SELECT connection_id,job,result,actor FROM job_qualifications")
        self.assertEqual([("tool-one", "reviewer", "PASS", "phone")], [tuple(row) for row in rows])
        view = self.service.job_intents.view_data()
        self.assertIn("Qualified", view["last"][0]["words"])
        self.assertIs(True, view["last"][0]["qualified"])          # AK2b: the durable answer, so a page need not read the words
        self.assertTrue(self.service.preview(self.phone_principal, "jobs.assign", "reviewer", {"entries": ["tool-one"], "based_on": self.based_on()})["preview"]["blocked"] is None)

    def test_a_failing_case_records_a_failure_and_the_entry_stays_unusable(self) -> None:
        self.run_qualify(self.phone_principal, results=[CaseResult("seeded-defect", False, "the review said PASS")])
        self.assertEqual("FAIL", self.db.query("SELECT result FROM job_qualifications")[0]["result"])
        self.assertIs(False, self.service.job_intents.view_data()["last"][0]["qualified"])
        blocked = self.service.preview(self.phone_principal, "jobs.assign", "reviewer", {"entries": ["tool-one"], "based_on": self.based_on()})["preview"]["blocked"]
        self.assertIsNotNone(blocked)

    def test_a_kind_that_cannot_be_isolated_cannot_be_qualified_from_the_page(self) -> None:
        job_world.assign(self.db, [job_world.tool_connection("tool-g", self.tool_path, kind="gemini-cli", effort=None)], {})
        shown = self.service.preview(self.phone_principal, "jobs.qualify", "tool-g", {"job": "reviewer"})["preview"]
        self.assertIn("read-only model call", shown["blocked"])
        sent = self.run_qualify(self.phone_principal, connection="tool-g")
        self.assertEqual("FAILED", sent["outcome"])
        self.assertEqual([], self.db.query("SELECT 1 FROM job_qualifications"))

    def test_a_run_stops_when_cloud_is_turned_off_while_it_runs(self) -> None:
        """F-074 N2 through the page's background run: the cloud settings are read again before each case."""
        from forgecommand.settings_store import SettingsStore as Store
        seen = []

        def turn_off_after_first(job, adapter, created_at, before_case=None):
            before_case()
            seen.append("first case asked")
            store = Store(self.db)
            store.change({"cloud.connections": "off"}, based_on=store.current().version, actor="test", reason="off", may_remove_lock=True)
            before_case()                                          # the second case: must stop here
            seen.append("second case asked")
            return [CaseResult("x", True, None)]
        with patch.object(job_intents.jq, "run_job_cases", turn_off_after_first), patch("forgecommand.job_routes.JobRoutes._adapter", lambda self, *a, **k: (object(), "example-model", {})):
            params = {"job": "reviewer"}
            self.service.submit(self.phone_principal, self.service.new_envelope("jobs.qualify", "tool-one", params,
                                                                                precondition_digest=self.service.precondition_digest("jobs.qualify", "tool-one", params, self.phone_principal)))
        self.assertEqual(["first case asked"], seen)
        self.assertEqual([], self.db.query("SELECT 1 FROM job_qualifications"))
        self.assertIn("turned off", self.service.job_intents.view_data()["last"][0]["words"])

    def test_it_is_refused_while_cloud_is_off_or_locked_and_for_a_local_model(self) -> None:
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "off"}, based_on=store.current().version, actor="test", reason="off", may_remove_lock=True)
        shown = self.service.preview(self.phone_principal, "jobs.qualify", "tool-one", {"job": "reviewer"})["preview"]
        self.assertIn("cloud connections are off", shown["blocked"])
        sent = self.run_qualify(self.phone_principal)
        self.assertEqual("FAILED", sent["outcome"])
        self.assertIn("cloud connections are off", sent["error"]["message"])
        self.assertEqual([], self.db.query("SELECT 1 FROM job_qualifications"))
        store.change({"cloud.connections": "on"}, based_on=store.current().version, actor="test", reason="on", may_remove_lock=True)
        store.change({"cloud.air_gapped_lock": True, "cloud.connections": "off"}, based_on=store.current().version, actor="test", reason="lock", may_remove_lock=True)
        self.assertIn("air-gapped lock is on", self.service.preview(self.phone_principal, "jobs.qualify", "tool-one", {"job": "reviewer"})["preview"]["blocked"])
        job_world.assign(self.db, [job_world.local_connection("local-one", "local-large")], {})
        self.assertIn("Fleet", self.service.preview(self.phone_principal, "jobs.qualify", "local-one", {"job": "reviewer"})["preview"]["blocked"])


class ViewTests(JobIntentWorld):
    def test_the_jobs_view_is_for_operators_only_and_never_shows_a_program_path(self) -> None:
        self.qualify_both()
        self.assign(self.phone_principal, "reviewer", ["tool-one", "tool-two"])
        view = self.service.jobs_view(self.local)
        self.assertEqual(["planner", "reviewer", "approval_recommender", "answerer"], [item["job"] for item in view["jobs"]])
        reviewer = view["jobs"][1]
        self.assertEqual([0, True], [reviewer["in_use"], reviewer["entries"][0]["in_use"]])
        self.assertNotIn(self.tool_path, json.dumps(view))
        self.assertNotIn("executable", json.dumps(view))
        _secret, reader = self.token_principal("reader", "human", "read")
        self.assertIsNone(self.service.jobs_view(reader))
        _secret, robot = self.token_principal("robot", "automation", "read", "jobs:assign")
        self.assertIsNone(self.service.jobs_view(robot))
        self.assertNotIn("jobs", self.service.session(self.local))


if __name__ == "__main__":
    unittest.main()
