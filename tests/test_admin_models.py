"""Stage 17b.1 (D-027, D-028): an administrator owns the model connections, on the Admin page.

Adding, changing and removing a connection are admin changes: previewed in words, bound to the settings version and the state the preview was computed from, confirmed, audited, and
free of secrets.  The page can never choose the program a connection runs; that is set only at the workstation command line.  A connection a job list uses cannot be removed.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import timeline
from forgecommand.job_qualification import NOT_QUALIFIED, QUALIFIED, QualificationStatus
from forgecommand.job_routes import connection_jobs
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures
from tests.admin_world import AdminWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ModelsWorld(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session()[0])

    def store(self) -> SettingsStore:
        return SettingsStore(self.db)

    def version(self) -> int:
        return self.store().current().version

    def add_tool(self, connection_id: str = "tool-one", **extra) -> tuple[int, dict]:
        return self.change("alex-phone", "admin.models.add", connection_id, {"kind": "codex-cli", "model": "example-model", "label": "Tool one", "based_on": self.version(), **extra})


class OverviewTests(ModelsWorld):
    def test_a_fresh_install_lists_no_connection_and_the_kinds_a_new_one_may_have(self) -> None:
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        models = body["models"]
        self.assertEqual([], models["connections"])
        self.assertEqual("local-model", models["kinds"][0]["kind"])
        self.assertTrue(any(item["cloud_route"] for item in models["kinds"]))
        self.assertIn("workstation command line", models["executable_words"])

    def test_a_connection_is_listed_with_its_jobs_and_never_its_program_path(self) -> None:
        status, body = self.add_tool("tool-one")
        self.assertEqual(200, status, body)
        # a program path set at the workstation, as the command line does
        store = self.store()
        record = store.current()
        stored = [{**item, "executable": "/opt/example/bin/tool"} for item in record.connections]
        store.change({"models.connections": stored}, based_on=record.version, actor="workstation", reason="set at the command line", may_remove_lock=True)
        listed = self.overview("alex-phone")[1]["models"]
        self.assertEqual(["tool-one"], [item["id"] for item in listed["connections"]])
        self.assertTrue(listed["connections"][0]["program_set"])
        self.assertNotIn("/opt/example/bin/tool", json.dumps(listed))
        self.assertNotIn('"executable"', json.dumps(listed))


def made_overview(**lists: list[tuple[str, bool]]) -> dict:
    """A job overview with only what ``connection_jobs`` reads: each job's entries in order as ``(connection id, usable)``, the first usable one in use."""
    titles = {"planner": "Planner", "reviewer": "Reviewer", "approval_recommender": "Approval advice", "answerer": "Answerer"}
    jobs = []
    for job, entries in lists.items():
        chosen = next((position for position, (_name, usable) in enumerate(entries) if usable), None)
        jobs.append({"job": job, "title": titles[job], "in_use": chosen,
                     "entries": [{"connection_id": name, "label": name, "usable": usable, "position": position} for position, (name, usable) in enumerate(entries)]})
    return {"jobs": jobs}


class ConnectionJobTests(unittest.TestCase):
    """Issue row 91: a job is in use by the connection the controller uses for it, and every later place on a list is a fallback after the first entry."""

    def test_a_fallback_is_not_in_use_and_names_the_first_entry_of_each_list(self) -> None:
        use = connection_jobs(made_overview(planner=[("cloud-tool", True), ("local-one", True)], reviewer=[("cloud-tool", True), ("local-one", True)],
                                            approval_recommender=[("other", True), ("local-one", True)], answerer=[("local-one", True)]))
        self.assertEqual({"in_use": ["Answerer"], "fallback": [{"after": "cloud-tool", "jobs": ["Planner", "Reviewer"]}, {"after": "other", "jobs": ["Approval advice"]}],
                          "first_not_usable": []}, use["local-one"])
        self.assertEqual(["Planner", "Reviewer"], use["cloud-tool"]["in_use"])

    def test_a_first_entry_that_cannot_be_used_is_not_in_use_and_the_next_usable_one_is(self) -> None:
        use = connection_jobs(made_overview(planner=[("first", False), ("second", True)], reviewer=[("first", False)]))
        self.assertEqual({"in_use": [], "fallback": [], "first_not_usable": ["Planner", "Reviewer"]}, use["first"])
        self.assertEqual(["Planner"], use["second"]["in_use"])

class OverviewJobTests(ModelsWorld):
    def test_the_models_view_says_how_each_listed_connection_serves_its_jobs(self) -> None:
        self.add_tool("tool-one")
        self.add_tool("tool-two", label="Tool two")
        self.add_tool("tool-idle", label="Tool idle")
        record = self.store().current()
        self.store().change({"jobs.assignments": {"reviewer": ["tool-one", "tool-two"]}}, based_on=record.version, actor="workstation", reason="assigned", may_remove_lock=True)
        def shown(first_is_qualified: bool) -> dict:
            def status(_routes, connection, _job):
                ok = first_is_qualified or connection["id"] != "tool-one"
                return QualificationStatus(QUALIFIED if ok else NOT_QUALIFIED, "made for this test")
            with patch("forgecommand.job_routes.JobRoutes.status", status):
                return {item["id"]: item for item in self.overview("alex-phone")[1]["models"]["connections"]}
        listed = shown(True)
        self.assertEqual({"in_use": ["Reviewer"], "fallback": [], "first_not_usable": []}, listed["tool-one"]["job_use"])
        self.assertEqual({"in_use": [], "fallback": [{"after": "Tool one", "jobs": ["Reviewer"]}], "first_not_usable": []}, listed["tool-two"]["job_use"])
        self.assertEqual({"in_use": [], "fallback": [], "first_not_usable": []}, listed["tool-idle"]["job_use"])
        self.assertEqual(["Reviewer"], listed["tool-two"]["used_by"])
        # the first entry cannot be used: it is not reported as in use, the next one is
        listed = shown(False)
        self.assertEqual(["Reviewer"], listed["tool-one"]["job_use"]["first_not_usable"])
        self.assertEqual([], listed["tool-one"]["job_use"]["in_use"])
        self.assertEqual(["Reviewer"], listed["tool-two"]["job_use"]["in_use"])


class ChangeTests(ModelsWorld):
    def test_adding_previews_in_words_and_records_a_version_and_an_audit_row(self) -> None:
        status, shown = self.preview("alex-phone", "admin.models.add", "tool-one", {"kind": "codex-cli", "model": "example-model", "based_on": self.version()})
        self.assertEqual(200, status, shown)
        preview = shown["preview"]
        self.assertIsNone(preview["blocked"])
        self.assertIn("tool-one", " ".join(preview["changes"]))
        self.assertEqual("Add the connection", preview["confirm_label"])
        before = self.version()
        status, body = self.add_tool()
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(before + 1, self.version())
        record = self.store().current()
        self.assertEqual(["tool-one"], [item["id"] for item in record.connections])
        self.assertEqual("changed on the admin page", record.reason)
        self.assertNotIn("executable", record.connections[0])
        row = dict(list(self.audit("CLOUD_SETTINGS_CHANGED"))[-1])
        self.assertEqual("The model connections were changed.", timeline.describe(row)["sentence"])

    def test_changing_keeps_a_program_path_set_at_the_workstation(self) -> None:
        self.add_tool()
        store = self.store()
        record = store.current()
        store.change({"models.connections": [{**record.connections[0], "executable": "/opt/example/bin/tool"}]}, based_on=record.version, actor="workstation", reason="set", may_remove_lock=True)
        status, body = self.change("alex-phone", "admin.models.change", "tool-one", {"model": "another-model", "based_on": self.version()})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        stored = self.store().current().connections[0]
        self.assertEqual(("another-model", "/opt/example/bin/tool"), (stored["model"], stored["executable"]))

    def test_removing_a_connection_a_job_uses_is_refused_naming_the_job(self) -> None:
        self.add_tool()
        record = self.store().current()
        self.store().change({"jobs.assignments": {"reviewer": ["tool-one"]}}, based_on=record.version, actor="workstation", reason="assigned", may_remove_lock=True)
        status, shown = self.preview("alex-phone", "admin.models.remove", "tool-one", {"based_on": self.version()})
        self.assertEqual(200, status)
        self.assertIn("used by the reviewer list", shown["preview"]["blocked"])
        status, body = self.change("alex-phone", "admin.models.remove", "tool-one", {"based_on": self.version()})
        self.assertEqual("FAILED", body["outcome"])
        self.assertEqual(["tool-one"], [item["id"] for item in self.store().current().connections])

    def test_a_stale_version_is_refused(self) -> None:
        version = self.version()
        self.add_tool()
        status, shown = self.preview("alex-phone", "admin.models.add", "tool-two", {"kind": "codex-cli", "model": "m", "based_on": version})
        self.assertIn("changed since you looked", shown["preview"]["blocked"])

    def test_bad_values_are_refused_in_plain_words(self) -> None:
        for params, words in (({"kind": "mystery", "model": "m"}, "not one this controller knows"), ({"kind": "codex-cli"}, "model"), ({"kind": "local-model"}, "endpoint"),
                              ({"kind": "codex-cli", "model": "bad model!"}, "not allowed")):
            with self.subTest(params):
                status, body = self.preview("alex-phone", "admin.models.add", "tool-one", {**params, "based_on": self.version()})
                self.assertIn(status, (200, 422), body)
                text = json.dumps(body)
                self.assertIn(words, text)

    def test_a_model_name_that_looks_like_an_option_is_refused_in_the_preview_and_when_sent(self) -> None:
        """F-073 B2: a network administrator must not be able to make the controller pass an option to the tool through the model name."""
        for name in ("--dangerously-bypass-approvals-and-sandbox", "-y", "--yolo"):
            status, shown = self.preview("alex-phone", "admin.models.add", "tool-one", {"kind": "codex-cli", "model": name, "based_on": self.version()})
            self.assertIn(status, (200, 422), shown)
            self.assertIn("not allowed", json.dumps(shown))
        self.assertEqual([], self.store().current().connections)
        self.add_tool()
        status, shown = self.preview("alex-phone", "admin.models.change", "tool-one", {"model": "--yolo", "based_on": self.version()})
        self.assertIn("not allowed", json.dumps(shown))
        self.assertEqual("example-model", self.store().current().connections[0]["model"])

    def test_a_program_path_is_never_accepted_from_the_page(self) -> None:
        status, body = self.preview("alex-phone", "admin.models.add", "tool-one", {"kind": "codex-cli", "model": "m", "executable": "/usr/bin/anything", "based_on": self.version()})
        self.assertEqual(403, status, body)
        self.assertIn("workstation command line", json.dumps(body))
        envelope = self.service.new_envelope("admin.models.add", "tool-one", {"kind": "codex-cli", "model": "m", "executable": "/usr/bin/anything", "based_on": self.version()},
                                             precondition_digest="0" * 64)
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        self.assertIn(status, (403, 412), body)
        self.assertEqual([], self.store().current().connections)

    def test_only_an_administrator_with_a_live_session_may_change_a_connection(self) -> None:
        status, shown = self.preview("team-phone", "admin.models.add", "tool-one", {"kind": "codex-cli", "model": "m", "based_on": self.version()})
        self.assertEqual(403, status, shown)


if __name__ == "__main__":
    unittest.main()
