"""FC-20.6 (D-058): what the dashboard reads about skills and tool connections, and who may read it.

Three reads, all read-only and all answered from the controller's own records:

* the admin overview's ``capabilities`` part: the whole registry with each skill's latest check verdicts and each connection's latest probe health, and every assignment;
* ``GET /api/v1/capabilities/projects``: only the projects the reader may read, each marked editable when the reader may edit it;
* ``GET /api/v1/tasks/<id>/capabilities``: what the latest attempt of a step was given, projected from the frozen ``capabilities`` block and nothing else of the packet.

None of them sends a key, a command, a full address or a packet body to the browser; the two new routes are absent from the unauthenticated read-only listener; and the server
(not the page) refuses a forged registry action from a reader who may only read.  The matrices are written out in full, not recomputed from the code under test.
"""
from __future__ import annotations

import http.client
import json
import socket
import unittest
from http.server import ThreadingHTTPServer

from forgecommand import capability_views, mcp_probe, skill_lint, skill_loading
from forgecommand.runtime import acp
from forgecommand.service import BackgroundServer, make_handler
from forgecommand.settings_store import MCP_CONNECTIONS, SKILLS_REGISTRY, SettingsStore, unreadable_record
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_intent_transports import call
from tests.test_registry_rights import OWNER, RightsWorld
from tests.test_settings_cli import SECOND
from tests.test_skill_cli import SKILL_MD

URL = "https://tools.example.test/mcp"
LONG_DIGEST_MARKERS = ("a" * 64,)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ViewWorld(RightsWorld):
    """The rights fixture (a deployment skill and connection, a project skill, a project connection, a project connection that names a stored key, and a skill of a second project), plus a
    started program, kept checks and kept probes."""

    def setUp(self) -> None:
        super().setUp()
        record = self.settings.current()
        declares = {"proj-skill": ["tool-a"], "other-skill": ["tool-b"]}      # (a verdict is about the package with its declarations, so skills that share a package need different ones to be told apart)
        skills = [{**item, "declared_tools": declares.get(item["id"], item["declared_tools"])} for item in record.skills]
        managed = {"id": "started-tools", "name": "Started", "owner": OWNER, "scope": "deployment", "kind": "managed-stdio", "command": ["fixture-server-binary", "--serve-fixture"], "url": None,
                   "auth_key": None, "declared_tools": [], "health": None, "status": "registered"}
        self.settings.change({SKILLS_REGISTRY: skills, MCP_CONNECTIONS: [*record.mcp_connections, managed]}, based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)
        self.version_now = self.settings.current().version

    def entry(self, entry_id: str) -> dict:
        record = self.settings.current()
        return next(item for item in [*record.skills, *record.mcp_connections] if item["id"] == entry_id)

    def keep_verdict(self, entry_id: str, verdict: str, findings: tuple = (), kind: str = acp.RUNTIME_ADAPTER_ID, version: int | None = None) -> None:
        verdicts = skill_lint.SkillVerdicts(self.db)
        subject = skill_lint.entry_subject(self.entry(entry_id), acp.RUNTIME_ADAPTER_ID, self.skills)       # (a verdict is about what the agent tool receives from the skill's format adapter)
        if version is None:
            verdicts.record(subject, kind, "ab" * 32, skill_lint.LintResult(verdict, findings), actor="test")
        else:       # (a version of the checks other than the current one: the row is written as that version made it)
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO skill_lint_verdicts(skill_digest,adapter_kind,adapter_identity,linter_version,verdict,findings_json,created_at,created_by) VALUES(?,?,?,?,?,?,?,?)",
                                   (subject, kind, "ab" * 32, version, verdict, json.dumps(list(findings)), "2026-10-01T00:00:00+00:00", "test"))

    def keep_probe(self, entry_id: str, ok: bool, names: tuple[str, ...] = ()) -> None:
        digest = mcp_probe.url_digest(URL)
        if ok:
            result = mcp_probe.ProbeResult(mcp_probe.OK, "it listed its tools", digest, tool_count=len(names), tool_names=names, tools_digest=mcp_probe.tools_digest(names))
        else:
            result = mcp_probe.ProbeResult(mcp_probe.UNREACHABLE, mcp_probe.WORDS[mcp_probe.UNREACHABLE], digest)
        mcp_probe.ProbeResults(self.db).record(entry_id, result, actor="test-prober")

    def capabilities(self) -> dict:
        status, body = self.overview("alex-phone")
        if status == 403:                                       # (no admin session yet: start one, as the page does, and ask again)
            self.assertEqual(200, self.start_session("alex-phone")[0])
            status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        return body["capabilities"]

    def projects(self, device: str) -> tuple[int, dict]:
        status, _headers, body = self.get("/api/v1/capabilities/projects", self.people[device])
        return status, body

    def step(self, device: str, task_id: str) -> tuple[int, dict]:
        status, _headers, body = self.get(f"/api/v1/tasks/{task_id}/capabilities", self.people[device])
        return status, body

    def attempt(self, task_id: str, number: int, packet: object) -> None:
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_commit_sha,verification_json,"
                "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f"attempt-{task_id}-{number}", task_id, number, f"dispatch-{task_id}-{number}", "0" * 40, "/nowhere", packet if isinstance(packet, str) else json.dumps(packet), None, "{}",
                 "v", "p", "1", "CREATED"))


def frozen(*, skills: list | None = None, connections: list | None = None, **more: object) -> dict:
    """A packet the way dispatch freezes one: the frozen ``capabilities`` block beside fields the page must never be sent."""
    block: dict = {"version": 1, "context": {"project": REPOSITORY, "role": "implementation", "account": "ac-0123456789abcdef", "agent": None},
                   "skills": skills if skills is not None else [], "connections": connections if connections is not None else [],
                   "skills_notice": "PACKET-NOTICE", "connections_note": "PACKET-NOTE", **more}
    return {"task_id": "T1", "operator_directions": "PACKET-DIRECTIONS", "read_scope": ["PACKET-SCOPE/**"], "write_scope": ["docs/**"], "checks": ["PACKET-CHECK"],
            "result_template": {"worker": "PACKET-WORKER"}, "capabilities": block}


GIVEN_SKILL = {"id": "proj-skill", "name": "Proj", "digest": "a" * 64, "reason": "allowed for the project example/forgecommand", "path": ".forgecommand/skills/proj-skill",
               "adapter": {"id": "identity", "version": 1, "kind": acp.RUNTIME_ADAPTER_ID, "output_digest": "c" * 64},
               "files": [{"path": "SKILL.md", "size_bytes": 7, "digest": "b" * 64}], "declared_tools": ["PACKET-TOOL"], "declared_executables": ["PACKET-PROGRAM"]}
GIVEN_CONNECTION = {"id": "proj-tools", "name": "Proj tools", "reason": "allowed for the whole deployment", "loaded": False, "status": skill_loading.NOT_LOADED}
PACKET_MARKERS = ("PACKET-", "operator_directions", "read_scope", "write_scope", "result_template", "skills_notice", "connections_note", ".forgecommand", "size_bytes", "declared_executables",
                  "context", "digest")


# ======================================================================================================= the admin overview
class OverviewTests(ViewWorld):
    def test_the_registry_is_listed_with_its_checks_its_health_and_its_assignments(self) -> None:
        self.keep_verdict("dep-skill", "PASS")
        self.keep_verdict("proj-skill", "FAIL", ({"rule": "format", "severity": "failure", "message": "SKILL.md has no name line."},
                                                 {"rule": "tools", "severity": "failure", "message": "It declares a tool this agent tool lacks."}, {"rule": "platform", "severity": "warning", "message": "w"}))
        self.keep_verdict("other-skill", "PASS", version=skill_lint.LINTER_VERSION - 1)       # (made by a version of the checks other than the current one)
        self.keep_probe("dep-tools", True, ("alpha", "beta", "gamma"))
        self.keep_probe("proj-tools", False)
        self.assertEqual(200, self.start_session("alex-phone")[0])
        self.must("alex-phone", "skills.assign", "dep-skill", {"based_on": self.version_now, "to": "role:reviewer", "effect": "allow"})
        caps = self.capabilities()
        self.assertEqual({"schema_version", "version", "readable", "problem", "skills", "connections", "assignments", "assessment_connections", "plan_templates", "max_items", "max_assignments", "workstation"}, set(caps))
        self.assertTrue(caps["readable"])
        skills = {item["id"]: item for item in caps["skills"]}
        self.assertEqual(["dep-skill", "other-skill", "proj-skill"], sorted(skills))
        self.assertEqual(("passed", "passed for 1 kind of agent tool"), (skills["dep-skill"]["check"]["state"], skills["dep-skill"]["check"]["words"]))
        failed = skills["proj-skill"]["check"]
        self.assertEqual("failed", failed["state"])
        self.assertIn("failed for 1 of 1 kind of agent tool: SKILL.md has no name line.", failed["words"])
        (verdict,) = failed["verdicts"]
        self.assertEqual((2, 1, ["SKILL.md has no name line.", "It declares a tool this agent tool lacks."]), (verdict["failure_count"], verdict["warning_count"], verdict["failures"]))
        self.assertEqual("stale", skills["other-skill"]["check"]["state"])
        self.assertIn("older version of the checks", skills["other-skill"]["check"]["words"])
        self.assertEqual("project:" + REPOSITORY, skills["proj-skill"]["scope"])
        self.assertEqual("the project " + REPOSITORY, skills["proj-skill"]["scope_words"])
        connections = {item["id"]: item for item in caps["connections"]}
        self.assertEqual(["dep-tools", "proj-keyed", "proj-tools", "started-tools"], sorted(connections))
        ok = connections["dep-tools"]["health"]
        self.assertEqual(("ok", 3, "reachable: it lists 3 tools; none are declared yet"), (ok["state"], ok["tool_count"], ok["words"]))
        self.assertEqual("failed", connections["proj-tools"]["health"]["state"])
        self.assertIn("could not reach", connections["proj-tools"]["health"]["words"])
        self.assertEqual("not_checked", connections["proj-keyed"]["health"]["state"])
        self.assertEqual("not checked yet", connections["proj-keyed"]["health"]["words"])
        started = connections["started-tools"]
        self.assertEqual(("managed-stdio", None, "started by the controller", "not_checked"), (started["kind"], started["host"], started["kind_words"], started["health"]["state"]))
        self.assertTrue(started["health"]["words"].startswith("not checked"))
        self.assertEqual("tools.example.test", connections["dep-tools"]["host"])
        self.assertEqual([True, False], [connections["proj-keyed"]["has_key"], connections["dep-tools"]["has_key"]])
        (mine,) = [item for item in caps["assignments"] if item["subject"] == "skill:dep-skill"]
        self.assertEqual({"subject": "skill:dep-skill", "kind": "skill", "id": "dep-skill", "target": "role:reviewer", "effect": "allow", "words": "Allowed for the role reviewer"}, mine)
        self.assertEqual([mine], skills["dep-skill"]["assignments"])

    def test_nothing_secret_is_sent_a_connection_is_shown_by_its_host_only(self) -> None:
        self.keep_probe("dep-tools", True, ("alpha",))
        self.keep_verdict("proj-skill", "FAIL", ({"rule": "format", "severity": "failure", "message": "Do not fetch https://elsewhere.example.test/path?x=1 now."},))
        caps = self.capabilities()
        shown = json.dumps(caps)
        for secret in ("https://", "http://", URL, "/mcp", "tools-key", "fixture-server-binary", "--serve-fixture", "elsewhere.example.test", "auth_key", '"command"', '"url"', "probed_by", "test-prober",
                       "tool_names", "alpha", SKILL_MD.strip().splitlines()[0], self.digest, *LONG_DIGEST_MARKERS, "fct1."):
            self.assertNotIn(secret, shown, secret)
        self.assertEqual("(an address)", next(item for item in caps["skills"] if item["id"] == "proj-skill")["check"]["verdicts"][0]["failures"][0][len("Do not fetch "):len("Do not fetch ") + len("(an address)")])
        for skill in caps["skills"]:
            self.assertEqual(self.digest[:12], skill["package"])
            self.assertEqual({"id", "name", "status", "scope", "scope_words", "version", "package", "adapter_kinds", "declared_tools", "declared_executables", "origin", "check", "assignments"}, set(skill))
        for connection in caps["connections"]:
            self.assertEqual({"id", "name", "status", "scope", "scope_words", "kind", "kind_words", "host", "has_key", "declared_count", "declared_tools", "read_only_tools", "marked_count", "health", "assignments", "loaded", "callable_tools", "calls"}, set(connection))
            self.assertEqual({"state", "words", "checked_at", "tool_count", "declared_count", "changed_since_declared"}, set(connection["health"]))

    def test_the_workstation_guidance_names_the_command_for_what_stays_at_the_workstation(self) -> None:
        caps = self.capabilities()
        station = caps["workstation"]
        self.assertEqual({"skill_words", "skill_command", "program_words", "program_command"}, set(station))
        self.assertIn("workstation command line", station["skill_words"])
        self.assertTrue(station["skill_command"].startswith("forgecommand skill add "))
        self.assertIn("--plan", station["skill_command"])
        self.assertIn("workstation command line", station["program_words"])
        self.assertTrue(station["program_command"].startswith("forgecommand mcp add "))
        self.assertIn(" -- ", station["program_command"])

    def test_a_reader_who_is_not_an_administrator_with_a_session_is_not_sent_the_overview(self) -> None:
        for device in ("team-phone", "alex-reader", "stray-phone"):
            status, body = self.overview(device)
            self.assertEqual(403, status, device)
            self.assertNotIn("capabilities", body)
        status, body = self.overview("alex-phone")             # (an administrator who has not started the session yet)
        self.assertEqual(403, status)
        self.assertNotIn("capabilities", body)

    def test_settings_that_cannot_be_read_show_why_and_nothing_else(self) -> None:
        view = capability_views.overview(self.db, unreadable_record("the stored settings are damaged"))
        self.assertFalse(view["readable"])
        self.assertEqual("the stored settings are damaged", view["problem"])
        self.assertEqual(([], [], []), (view["skills"], view["connections"], view["assignments"]))
        self.assertIn("workstation", view["workstation"]["skill_words"])
        self.assertEqual({"schema_version", "version", "readable", "problem", "projects"}, set(capability_views.projects(self.db, unreadable_record("x"), [REPOSITORY], can_read=lambda p: True, can_edit=lambda p: True)))
        self.assertEqual([], capability_views.projects(self.db, unreadable_record("x"), [REPOSITORY], can_read=lambda p: True, can_edit=lambda p: True)["projects"])

    def test_stored_and_reported_text_is_cleaned_and_bounded(self) -> None:
        dirty = "line one\x00\x1b[31m\nsee https://tools.example.test/mcp?x=1 and ftp://h/p " + "x" * 600
        cleaned = capability_views.clean(dirty, 120)
        self.assertLessEqual(len(cleaned), 120)
        self.assertTrue(cleaned.endswith("..."))
        self.assertNotRegex(cleaned, r"[\x00-\x1f\x7f]")
        self.assertNotIn("://", cleaned)
        self.assertIn("(an address)", capability_views.clean(dirty, 400))
        self.assertEqual("", capability_views.clean(None))
        redacted = capability_views.clean("the value is token=" + "A" * 40)
        self.assertNotIn("A" * 40, redacted)
        self.assertEqual(["tools.example.test", "tools.example.test:8443", "[::1]:9", None, None],
                         [capability_views.host_of(item) for item in (URL, "https://tools.example.test:8443/x", "https://[::1]:9/a", "not a url", None)])


# ======================================================================================================= the Work page's projects
class ProjectsTests(ViewWorld):
    # (the level the operator holds on the project, whether the project is named to them, whether they may edit it): written out
    MATRIX = ((None, False, False), ("read", True, False), ("edit", True, True), ("review", True, True), ("approve", True, True))

    def test_each_level_sees_and_may_edit_exactly_what_it_should(self) -> None:
        for level, named, editable in self.MATRIX:
            with self.subTest(level=level):
                self.operator_level(level)
                status, body = self.projects("team-phone")
                self.assertEqual(200, status, body)
                names = [item["project"] for item in body["projects"]]
                self.assertEqual([REPOSITORY] if named else [], names)
                if named:
                    self.assertEqual(editable, body["projects"][0]["editable"])
                else:
                    self.assertNotIn(REPOSITORY, json.dumps(body))             # a reader with no access learns nothing about the project
                    self.assertNotIn("proj-skill", json.dumps(body))
        self.operator_level(None)

    def test_only_the_items_limited_to_that_project_are_listed_and_a_key_is_only_a_yes_or_no(self) -> None:
        self.operator_level("read")
        body = self.projects("team-phone")[1]
        (project,) = body["projects"]
        self.assertEqual(["proj-skill"], [item["id"] for item in project["skills"]])
        self.assertEqual(["proj-keyed", "proj-tools"], [item["id"] for item in project["connections"]])
        shown = json.dumps(body)
        for left_out in ("dep-skill", "dep-tools", "other-skill", SECOND, "started-tools", "tools-key", "https://", URL, "auth_key", '"command"', self.digest, "fct1."):
            self.assertNotIn(left_out, shown, left_out)
        self.assertEqual({"schema_version", "version", "readable", "problem", "projects"}, set(body))
        self.assertEqual({"project", "editable", "own_edit", "skills", "connections"}, set(project))          # (own_edit: ECO-D-215, the reader's own rights give edit)
        self.assertEqual([True, False], [next(c for c in project["connections"] if c["id"] == "proj-keyed")["has_key"], next(c for c in project["connections"] if c["id"] == "proj-tools")["has_key"]])
        self.assertEqual(self.version_now, body["version"])

    def test_an_administrator_sees_every_project_that_has_items_and_may_edit_each(self) -> None:
        body = self.projects("alex-phone")[1]
        self.assertEqual([(SECOND, True), (REPOSITORY, True)], [(item["project"], item["editable"]) for item in body["projects"]])

    def test_a_read_only_device_sees_the_items_but_is_never_offered_the_actions(self) -> None:
        status, body = self.projects("alex-reader")                  # (an administrator's device whose token can only read)
        self.assertEqual(200, status)
        self.assertEqual([(SECOND, False), (REPOSITORY, False)], [(item["project"], item["editable"]) for item in body["projects"]])

    def test_an_automation_token_and_a_stranger_are_never_offered_the_actions(self) -> None:
        status, _headers, body = self.get("/api/v1/capabilities/projects", self.robot_token)
        self.assertEqual(200, status)
        self.assertEqual([], body["projects"])                           # (an automation token belongs to no account, so no project is shared with it)
        self.assertEqual([], self.projects("stray-phone")[1]["projects"])

    def test_the_route_needs_a_signed_in_reader_and_takes_no_query(self) -> None:
        self.assertEqual(401, self.get("/api/v1/capabilities/projects", "")[0])
        self.assertEqual(400, self.get("/api/v1/capabilities/projects?project=x", self.people["alex-phone"])[0])


class ForgedActionTests(ViewWorld):
    """The page hides buttons as a courtesy; the server is the control.  A reader who may only read is refused through HTTP, with a real digest, and nothing is written."""

    def planned(self, intent: str, target: str, params: dict) -> str:
        self.assertEqual(200, self.start_session("alex-phone")[0])
        status, shown = self.preview("alex-phone", intent, target, params)
        self.assertEqual(200, status, shown)
        return shown["precondition_digest"]

    def forged(self, device: str, intent: str, target: str, params: dict, digest: str) -> tuple[int, dict]:
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="forged-" + intent + target, precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def stored(self, entry_id: str) -> str:
        return self.entry(entry_id)["status"]

    def intents_of(self, prefix: str) -> list:
        return [row for row in self.intent_rows() if str(row["intent_type"]).startswith(prefix)]

    def test_a_reader_with_read_access_is_refused_a_forged_action_on_a_project_item(self) -> None:
        self.operator_level("read")
        base = {"based_on": self.version_now}
        cases = (("skills.change", "proj-skill", {**base, "status": "enabled"}), ("skills.remove", "proj-skill", base), ("skills.validate", "proj-skill", base),
                 ("skills.assign", "proj-skill", {**base, "to": "role:reviewer", "effect": "allow"}), ("mcp.change", "proj-tools", {**base, "status": "enabled"}),
                 ("mcp.probe", "proj-tools", base), ("mcp.remove", "proj-tools", base), ("mcp.assign", "proj-tools", {**base, "to": "role:reviewer", "effect": "deny"}))
        for intent, target, params in cases:
            with self.subTest(intent=intent):
                status, _shown = self.preview("team-phone", intent, target, params)
                self.assertEqual(403, status)
                digest = self.planned(intent, target, params)                  # a genuine digest, as an administrator's preview made it
                status, body = self.forged("team-phone", intent, target, params, digest)
                self.assertEqual(403, status, body)
                self.assertIn("edit level", body["message"])
        self.assertEqual(("registered", "registered"), (self.stored("proj-skill"), self.stored("proj-tools")))
        self.assertEqual([], self.intents_of("skills.") + self.intents_of("mcp."))

    def test_an_operator_with_edit_access_may_change_a_project_item_a_deployment_item_and_a_keyed_item_of_that_project_but_never_another_projects_item(self) -> None:
        """FC-25.2 (D-086): an operator account may change an installation-wide item, and an item that names a stored key when it also holds edit on that project; another project's item stays 403,
        and a device that belongs to no account is refused for the installation-wide item."""
        self.operator_level("edit")
        allowed = (("skills.change", "proj-skill", {"status": "enabled"}), ("skills.change", "dep-skill", {"status": "enabled"}), ("mcp.change", "dep-tools", {"status": "enabled"}),
                   ("mcp.change", "proj-keyed", {"status": "enabled"}))
        for intent, target, params in allowed:
            with self.subTest(intent=intent, target=target):
                params = {"based_on": self.settings.current().version, **params}
                status, shown = self.preview("team-phone", intent, target, params)
                self.assertEqual(200, status, shown)
                status, body = self.forged("team-phone", intent, target, params, shown["precondition_digest"])
                self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
                self.assertEqual("enabled", self.stored(target))
        status, shown = self.preview("team-phone", "mcp.probe", "proj-keyed", {"based_on": self.settings.current().version})          # (a probe is judged by the very same rights)
        self.assertEqual(200, status, shown)
        for intent, target, params in (("skills.change", "other-skill", {"status": "enabled"}), ):          # (a project it cannot edit)
            with self.subTest(intent=intent, target=target):
                params = {"based_on": self.settings.current().version, **params}
                self.assertEqual(403, self.preview("team-phone", intent, target, params)[0])
                digest = self.planned(intent, target, params)
                self.assertEqual(403, self.forged("team-phone", intent, target, params, digest)[0])
        self.assertEqual("registered", self.stored("other-skill"))
        for intent, target, params in (("skills.change", "dep-skill", {"status": "disabled"}), ("mcp.change", "dep-tools", {"status": "disabled"})):
            with self.subTest(device="stray-phone", target=target):
                params = {"based_on": self.settings.current().version, **params}
                self.assertEqual(403, self.preview("stray-phone", intent, target, params)[0])
                digest = self.planned(intent, target, params)
                self.assertEqual(403, self.forged("stray-phone", intent, target, params, digest)[0])
                self.assertEqual("enabled", self.stored(target))


# ======================================================================================================= one step
class StepTests(ViewWorld):
    def test_the_route_returns_exactly_the_frozen_skills_and_connections_and_no_other_packet_field(self) -> None:
        self.attempt("T1", 1, frozen(skills=[GIVEN_SKILL], connections=[GIVEN_CONNECTION]))
        status, body = self.step("alex-phone", "T1")
        self.assertEqual(200, status, body)
        self.assertEqual({"schema_version", "task_id", "attempt_number", "status", "skills", "connections", "unresolved", "directory_grants"}, set(body))
        self.assertEqual(("1.0", "T1", 1, "given", None), (body["schema_version"], body["task_id"], body["attempt_number"], body["status"], body["unresolved"]))
        (skill,) = body["skills"]
        self.assertEqual({"id", "name", "reason", "adapter"}, set(skill))
        self.assertEqual({"id": "proj-skill", "name": "Proj", "reason": "allowed for the project example/forgecommand", "adapter": "identity@1"}, skill)
        (connection,) = body["connections"]
        self.assertEqual({"id", "name", "reason", "loaded", "status", "tools", "calls"}, set(connection))
        self.assertEqual({"id": "proj-tools", "name": "Proj tools", "reason": "allowed for the whole deployment", "loaded": False, "status": "not loaded", "tools": [], "calls": {}}, connection)
        shown = json.dumps(body)
        for marker in PACKET_MARKERS:
            self.assertNotIn(marker, shown, marker)
        self.assertNotIn("a" * 64, shown)

    def test_a_frozen_directory_grant_is_returned_with_its_path_and_a_step_given_only_that_is_given(self) -> None:
        grant = {"grant_id": "grant-example", "path": "/srv/example-folder", "mount": "/grants/1", "device": 7, "inode": 99}
        self.attempt("T1", 1, {**frozen(), "directory_grants": [grant]})
        body = self.step("alex-phone", "T1")[1]
        self.assertEqual(("given", [{"grant_id": "grant-example", "path": "/srv/example-folder", "mount": "/grants/1"}]), (body["status"], body["directory_grants"]))
        self.assertNotIn("inode", json.dumps(body))

    def test_the_latest_attempt_is_the_one_shown(self) -> None:
        self.attempt("T1", 1, frozen(skills=[GIVEN_SKILL]))
        self.attempt("T1", 2, frozen(connections=[GIVEN_CONNECTION]))
        body = self.step("alex-phone", "T1")[1]
        self.assertEqual((2, "given", [], ["proj-tools"]), (body["attempt_number"], body["status"], body["skills"], [item["id"] for item in body["connections"]]))
        self.attempt("T1", 3, {"task_id": "T1", "operator_directions": "PACKET-DIRECTIONS"})            # (nothing was assigned to the newest attempt: its packet has no block)
        body = self.step("alex-phone", "T1")[1]
        self.assertEqual((3, "nothing", [], []), (body["attempt_number"], body["status"], body["skills"], body["connections"]))
        self.assertNotIn("PACKET-", json.dumps(body))

    def test_a_step_with_no_attempt_yet_says_so(self) -> None:
        body = self.step("alex-phone", "T2")[1]
        self.assertEqual({"schema_version": "1.0", "task_id": "T2", "attempt_number": None, "status": "none_yet", "skills": [], "connections": [], "unresolved": None, "directory_grants": []}, body)

    def test_the_note_that_skills_were_not_resolved_is_shown(self) -> None:
        self.attempt("T1", 1, {"capabilities": {"version": 1, "skills": [], "connections": [], "skills_unresolved": "skills not resolved: the stored settings could not be read"}, "operator_directions": "PACKET-DIRECTIONS"})
        body = self.step("alex-phone", "T1")[1]
        self.assertEqual(("unresolved", "skills not resolved: the stored settings could not be read"), (body["status"], body["unresolved"]))
        self.assertNotIn("PACKET-", json.dumps(body))

    def test_a_packet_that_cannot_be_read_is_reported_as_such_and_nothing_of_it_is_sent(self) -> None:
        for number, packet in enumerate(("{not json PACKET-RAW", json.dumps({"capabilities": "PACKET-STRING"}), json.dumps({"capabilities": {"skills": "PACKET-X", "connections": []}})), start=1):
            with self.subTest(packet=packet[:20]):
                self.attempt("T3", number, packet)
                body = self.step("alex-phone", "T3")[1]
                self.assertEqual(("unreadable", number, [], []), (body["status"], body["attempt_number"], body["skills"], body["connections"]))
                self.assertNotIn("PACKET-", json.dumps(body))

    def test_names_and_reasons_from_the_packet_are_cleaned_and_bounded(self) -> None:
        hostile = {**GIVEN_SKILL, "name": "Name\x00 see https://tools.example.test/x " + "n" * 300, "reason": "r" * 600}
        self.attempt("T1", 1, frozen(skills=[hostile, *[{**GIVEN_SKILL, "id": f"s{index}"} for index in range(100)]]))
        body = self.step("alex-phone", "T1")[1]
        first = body["skills"][0]
        self.assertLessEqual(len(first["name"]), 80)
        self.assertLessEqual(len(first["reason"]), 200)
        self.assertNotIn("://", first["name"])
        self.assertNotRegex(first["name"], r"[\x00-\x1f]")
        self.assertEqual(64, len(body["skills"]))

    def test_a_task_the_reader_may_not_read_is_not_known_exactly_like_one_that_does_not_exist(self) -> None:
        self.attempt("T1", 1, frozen(skills=[GIVEN_SKILL]))
        self.operator_level(None)
        status, hidden = self.step("team-phone", "T1")
        self.assertEqual(404, status)
        self.assertEqual("not_found", hidden["error"])
        self.assertEqual("Task T1 is not known.", hidden["message"])
        self.assertNotIn("proj-skill", json.dumps(hidden))
        status, missing = self.step("team-phone", "T-nope")
        self.assertEqual(404, status)
        self.assertEqual({**missing, "message": "Task T-nope is not known."}, {**hidden, "message": "Task T-nope is not known."})
        self.assertEqual(404, self.step("alex-phone", "T-nope")[0])                      # (even an administrator is told a task that does not exist is not known)
        self.assertEqual(404, self.step("stray-phone", "T1")[0])
        self.operator_level("read")
        status, shown = self.step("team-phone", "T1")
        self.assertEqual((200, "given"), (status, shown["status"]))                       # (reading the project is enough to see what a step in it was given)

    def test_the_route_needs_a_signed_in_reader_a_plain_task_id_and_takes_no_query(self) -> None:
        self.assertEqual(401, self.get("/api/v1/tasks/T1/capabilities", "")[0])
        self.assertEqual(400, self.get("/api/v1/tasks/T1/capabilities?x=1", self.people["alex-phone"])[0])
        self.assertEqual(400, self.get("/api/v1/tasks/a%20b/capabilities", self.people["alex-phone"])[0])


# ======================================================================================================= the read-only listener
class ReadOnlyListenerTests(ViewWorld):
    def listener(self) -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port))
        self.addCleanup(BackgroundServer(server, "read-only").start().stop)
        return port

    def test_the_two_new_routes_are_absent_and_nothing_can_be_posted(self) -> None:
        self.attempt("T1", 1, frozen(skills=[GIVEN_SKILL]))
        port = self.listener()
        before = len(self.intent_rows())
        for path in ("/api/v1/capabilities/projects", "/api/v1/tasks/T1/capabilities", "/api/v1/tasks/T-nope/capabilities", "/api/v1/admin/overview"):
            with self.subTest(path=path):
                status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path)
                self.assertEqual(404, status)
                self.assertNotIn("proj-skill", json.dumps(body))
                self.assertNotIn("PACKET-", json.dumps(body))
        for path in ("/api/v1/capabilities/projects", "/api/v1/tasks/T1/capabilities", "/api/v1/intents"):
            status, headers, _body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", path, body={})
            self.assertEqual((405, "GET, HEAD"), (status, headers["allow"]), path)
        envelope = self.service.new_envelope("skills.change", "proj-skill", {"based_on": self.version_now, "status": "enabled"}, precondition_digest="0" * 64)
        self.assertEqual(405, call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", "/api/v1/intents", body=envelope)[0])
        self.assertEqual(before, len(self.intent_rows()))
        self.assertEqual("registered", self.entry("proj-skill")["status"])

    def test_the_workstation_loopback_listener_with_the_emergency_door_does_not_serve_them_either(self) -> None:
        self.attempt("T1", 1, frozen(skills=[GIVEN_SKILL]))
        port = self.loopback()
        for path in ("/api/v1/capabilities/projects", "/api/v1/tasks/T1/capabilities"):
            for headers in ({}, {"X-ForgeCommand-Emergency-Session": "k" * 64}):
                with self.subTest(path=path, headers=bool(headers)):
                    status, _headers, body = self.lo(port, "GET", path, headers=headers)
                    self.assertEqual(404, status)
                    self.assertNotIn("proj-skill", json.dumps(body))
        status, headers, _body = self.lo(port, "POST", "/api/v1/capabilities/projects", {"x": 1})
        self.assertEqual((405, "GET, HEAD"), (status, headers["allow"]))


if __name__ == "__main__":
    unittest.main()
