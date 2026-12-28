"""FC-20.3 (D-052, ECO-D-006): who may change the skill and tool-server registry and its assignments.

The right is judged from the STORED item, before and after the change:

* FC-25.2 (D-086): an item that is deployment-wide, or a connection that names a stored key, is any operator's (an active account of role operator or admin, or the workstation); a project's own item
  (or key-naming connection) also needs the edit level on that project;
* an item limited to one project, with no key, is managed by whoever holds the edit level on that project (an administrator account passes with no session when its own rights give edit on every project the change touches, ECO-D-215, and otherwise through the admin session);
* assigning or unassigning needs the right on the item;
* the emergency administrator, an automation token, a device that belongs to no account, a read-only device and a disabled account may do none of it.
* checking a skill (``skills.validate``, FC-20.5a) has exactly the rights of changing it (``ValidateRightsTests``).
* probing a tool-server connection (``mcp.probe``, FC-20.5b) has exactly the rights of changing it, so a connection that names a stored key is any operator's, and one limited to a project also needs the edit level on that project (``ProbeRightsTests``); its
  network work happens only after the request is authorized (``ProbeThroughTheNetworkTests``).

The matrices below are tables written out in full (the rule is not recomputed from the code under test).
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand import mcp_probe, request_authority, skill_lint
from forgecommand.intents import SCOPES, IntentForbidden, Principal, local_principal
from forgecommand.registry_intents import needed
from forgecommand.settings_store import MCP_CONNECTIONS, SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.fake_mcp_server import FakeMcpServer, tool
from tests.intent_world import REPOSITORY
from tests.test_settings_cli import SECOND
from tests.test_skill_cli import SKILL_MD

OWNER = "ac-0123456789abcdef"
LEVELS = (None, "read", "edit", "review", "approve")
EDITORS = {"edit", "review", "approve"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RightsWorld(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.skills = SkillStore(self.controller.settings.runtime_dir)
        self.digest = self.skills.add_package({"SKILL.md": SKILL_MD})
        self.add_key("tools-key")
        skill = {"format": "instruction-package", "version": "", "digest": self.digest, "adapter_kinds": [], "declared_tools": [], "declared_executables": [], "owner": OWNER,
                 "provenance": {"kind": "imported-file", "ref": "example"}, "status": "registered"}
        tools = {"owner": OWNER, "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp", "declared_tools": [], "health": None, "status": "registered"}
        self.settings = SettingsStore(self.db, skills=self.skills)
        self.settings.change({
            SKILLS_REGISTRY: [{**skill, "id": "dep-skill", "name": "Dep", "scope": "deployment"}, {**skill, "id": "proj-skill", "name": "Proj", "scope": f"project:{REPOSITORY}"},
                              {**skill, "id": "other-skill", "name": "Other", "scope": f"project:{SECOND}"}],
            MCP_CONNECTIONS: [{**tools, "id": "dep-tools", "name": "Dep", "scope": "deployment", "auth_key": None},
                              {**tools, "id": "proj-tools", "name": "Proj", "scope": f"project:{REPOSITORY}", "auth_key": None},
                              {**tools, "id": "proj-keyed", "name": "Keyed", "scope": f"project:{REPOSITORY}", "auth_key": "tools-key"}]},
            based_on=self.settings.current().version, actor="test", reason="fixture", may_remove_lock=False)
        self.emergency = Principal("emergency-admin", "human", frozenset(SCOPES), "emergency")
        self.socket = local_principal(self.state_dir, auth_method="socket")
        self.workstation = local_principal(self.state_dir)
        self.version = lambda: SettingsStore(self.db).current().version

    def add_key(self, name: str) -> None:
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES(?,'encrypted','{}','[\"tools.example.test\"]','e1','t','admin','t','admin','api')", (name,))
            connection.commit()

    def refusal(self, who, intent: str, target: str, params: dict) -> str | None:
        """The refusal ``_registry_refusal`` gives, and the same through the pipeline's ``_authorize``; the two must agree."""
        principal = who if isinstance(who, Principal) else self.principal(who)
        message = self.service._registry_refusal(principal, intent, target, params)
        try:
            self.service._authorize(principal, self.service.new_envelope(intent, target, params), self.service.specs[intent])
            piped = None
        except IntentForbidden as exc:
            piped = str(exc)
        self.assertEqual(message is None, piped is None, (who, intent, target, params, message, piped))
        return message

    def operator_level(self, level: str | None, project: str = REPOSITORY) -> None:
        """Give the operator ``team-reviewer`` this level on the project (``None`` takes any grant away)."""
        if level is None:
            if acc.grants_of(self.db, self.account_id("team-reviewer")).get(project):
                self.accounts.revoke(project, "team-reviewer", actor="test")
        else:
            self.accounts.grant(project, "team-reviewer", level, actor="test")


# (item kind, group, id) and what each action sends.  ``add`` makes a new item of the same kind.
ITEMS = {
    "deployment skill": ("skills", "dep-skill", {"scope": "deployment"}),
    "project skill": ("skills", "proj-skill", {"scope": f"project:{REPOSITORY}"}),
    "deployment connection": ("mcp", "dep-tools", {"scope": "deployment"}),
    "project connection": ("mcp", "proj-tools", {"scope": f"project:{REPOSITORY}"}),
    "project connection with a key": ("mcp", "proj-keyed", {"scope": f"project:{REPOSITORY}", "auth_key": "tools-key"}),
}
ACTIONS = ("add", "change", "remove", "assign", "unassign")
# What each (item kind, action) needs, written out (FC-25.2): "project" (edit on the item's project), "operator" (any operator account) or "operator+project" (a project's connection that names a key:
# an operator who also holds the edit level on that project).
NEEDS = {(kind, action): ("project" if kind in {"project skill", "project connection"} else "operator+project" if kind == "project connection with a key" else "operator") for kind in ITEMS for action in ACTIONS}


def operator_may(need: str, level: str | None) -> bool:
    """Whether an operator account holding ``level`` on the project may do what ``need`` says."""
    return need == "operator" or level in EDITORS


def request(kind: str, action: str, version: int = 0) -> tuple[str, str, dict]:
    group, item, scope = ITEMS[kind]
    base = {"based_on": version}
    if action == "add":
        extra = {"name": "New item", "digest": "a" * 64, "provenance": {"kind": "imported-file", "ref": "x"}} if group == "skills" else {"name": "New item", "kind": "external-http", "url": "https://tools.example.test/mcp"}
        return f"{group}.add", "new-item", {**base, **extra, **scope}
    if action == "change":
        return f"{group}.change", item, {**base, "name": "Renamed"}
    if action == "remove":
        return f"{group}.remove", item, base
    return f"{group}.{action}", item, {**base, "to": "role:reviewer", **({"effect": "allow"} if action == "assign" else {})}


class HttpMatrixTests(RightsWorld):
    """FC-20.6 (D-058): the same table, reached the way the dashboard reaches it: a preview request and a posted intent over HTTP.  The page hides a button for a reader who may not use it;
    this is the proof that the server (not the page) refuses the request when it is forged anyway, with nothing written."""

    def test_an_operator_by_project_level_item_kind_and_action_over_http(self) -> None:
        for level in LEVELS:
            self.operator_level(level)
            for kind in ITEMS:
                for action in ACTIONS:
                    intent, target, params = request(kind, action, self.version())
                    allowed = operator_may(NEEDS[(kind, action)], level)
                    with self.subTest(level=level, kind=kind, action=action):
                        self.mono.now += 61                                    # (the per-token limit on actions is a minute wide; this table is not about it)
                        before = (self.version(), len(self.intent_rows()))
                        status, shown = self.preview("team-phone", intent, target, params)
                        if not allowed:
                            self.assertEqual(403, status, shown)
                        elif action == "unassign":
                            self.assertEqual(400, status, shown)                     # (allowed, then judged on its merits: nothing is assigned to take away)
                        else:
                            self.assertEqual(200, status, shown)
                        envelope = self.service.new_envelope(intent, target, params, idempotency_key=f"forged-{level}-{kind}-{action}".replace(" ", "-"), precondition_digest="0" * 64)
                        posted, _headers, body = self.post(envelope, self.people["team-phone"])
                        if allowed:
                            self.assertNotEqual(403, posted, body)                  # (it reaches the digest check and is stopped there: the digest is not the preview's)
                        else:
                            self.assertEqual(403, posted, body)
                            self.assertEqual(before, (self.version(), len(self.intent_rows())))      # a refused request wrote neither a setting nor an intent
        self.operator_level(None)


class PermissionMatrixTests(RightsWorld):
    def test_an_operator_by_project_level_item_kind_and_action(self) -> None:
        for level in LEVELS:
            self.operator_level(level)
            for kind in ITEMS:
                for action in ACTIONS:
                    intent, target, params = request(kind, action)
                    with self.subTest(level=level, kind=kind, action=action):
                        message = self.refusal("team-phone", intent, target, params)
                        allowed = operator_may(NEEDS[(kind, action)], level)
                        self.assertEqual(allowed, message is None, message)
                        if message is not None and level is None:
                            self.assertIn("is not shared with you", message)                 # (nothing says whether the project or the item exists)
                        elif message is not None:
                            self.assertIn("needs the edit level on that project", message)
                            self.assertIn("Ask the project's owner or an administrator", message)

    def test_an_administrator_with_a_session_may_do_everything_and_without_one_only_what_any_operator_may(self) -> None:
        self.operator_level(None)
        for with_session in (False, True):
            if with_session:
                self.assertEqual(200, self.start_session()[0])
            for kind in ITEMS:
                for action in ACTIONS:
                    intent, target, params = request(kind, action)
                    with self.subTest(session=with_session, kind=kind, action=action):
                        message = self.refusal("alex-phone", intent, target, params)
                        needs_session = NEEDS[(kind, action)] == "project"          # (FC-25.2: an installation-wide item is any operator's, an administrator included; a project's own item still goes through the session)
                        self.assertEqual(with_session or not needs_session, message is None, message)
                        if not with_session and needs_session:
                            self.assertIn("Start an admin session first", message)

    def test_the_workstation_and_the_socket_need_no_session_and_no_level(self) -> None:
        self.operator_level(None)
        for who in (self.workstation, self.socket):
            for kind in ITEMS:
                for action in ACTIONS:
                    intent, target, params = request(kind, action)
                    with self.subTest(who=who.auth_method, kind=kind, action=action):
                        self.assertIsNone(self.refusal(who, intent, target, params))

    def test_nobody_else_may_do_anything(self) -> None:
        self.operator_level("approve")
        _token, robot = self.token_principal("robot-two", "automation", *SCOPES)
        for label, who, words in (("the emergency administrator", self.emergency, "emergency administrator can make admin changes only"),
                                  ("an automation token holding every scope", robot, "this is an automation token"),
                                  ("a device that belongs to no account", "stray-phone", None),
                                  ("a read-only device of an administrator", "alex-reader", "read-only")):
            for kind in ITEMS:
                for action in ACTIONS:
                    intent, target, params = request(kind, action)
                    with self.subTest(who=label, kind=kind, action=action):
                        message = self.refusal(who, intent, target, params)
                        self.assertIsNotNone(message)
                        if words:
                            self.assertIn(words, message)

    def test_a_disabled_account_may_do_nothing_even_with_the_edit_level(self) -> None:
        self.operator_level("approve")
        signed_in = self.principal("team-phone")                    # (a disabled account's token is refused when it is presented; this is a request already in flight)
        self.assertIsNone(self.refusal(signed_in, *request("project skill", "change")))
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        for action in ACTIONS:
            with self.subTest(action=action):
                self.assertIn("account is disabled", self.refusal(signed_in, *request("project skill", action)) or "")

    def test_the_level_on_one_project_gives_nothing_on_another(self) -> None:
        self.operator_level("approve")
        for action in ACTIONS:
            with self.subTest(action=action):
                self.assertIsNone(self.refusal("team-phone", *request("project skill", action)))
        other = {"change": ("skills.change", "other-skill", {"based_on": 0, "name": "Renamed"}), "remove": ("skills.remove", "other-skill", {"based_on": 0}),
                 "assign": ("skills.assign", "other-skill", {"based_on": 0, "to": "role:reviewer"}), "unassign": ("skills.unassign", "other-skill", {"based_on": 0, "to": "role:reviewer"}),
                 "add": ("skills.add", "another", {"based_on": 0, "name": "N", "digest": "a" * 64, "provenance": {"kind": "imported-file", "ref": "x"}, "scope": f"project:{SECOND}"})}
        for action, (intent, target, params) in other.items():
            with self.subTest(project=SECOND, action=action):
                self.assertIn("is not shared with you", self.refusal("team-phone", intent, target, params) or "")
        self.operator_level("read", SECOND)
        for action, (intent, target, params) in other.items():
            with self.subTest(project=SECOND, level="read", action=action):
                self.assertIn(f"needs the edit level on that project, or an administrator, and you do not have that on {SECOND}", self.refusal("team-phone", intent, target, params) or "")
        self.operator_level("edit", SECOND)
        for action, (intent, target, params) in other.items():
            with self.subTest(project=SECOND, level="edit", action=action):
                self.assertIsNone(self.refusal("team-phone", intent, target, params))


class EscalationTests(RightsWorld):
    """The right is judged from the item before AND after the change, so a change cannot escape the project level by what it leaves behind."""

    def test_putting_an_item_at_the_deployment_or_giving_a_connection_a_key_is_judged_by_both_ends_and_unreadable_requests_stay_with_administrators(self) -> None:
        self.operator_level("approve")
        skill = {"based_on": 0, "name": "N", "digest": "a" * 64, "provenance": {"kind": "imported-file", "ref": "x"}}
        cases = (
            ("a new skill for the deployment", "skills.add", "n1", {**skill, "scope": "deployment"}, "ok"),
            ("a new skill with no scope (the default is the deployment)", "skills.add", "n1", skill, "ok"),
            ("a new skill for the project", "skills.add", "n1", {**skill, "scope": f"project:{REPOSITORY}"}, "ok"),
            ("a new connection for the project with a key", "mcp.add", "n1", {"based_on": 0, "name": "N", "kind": "external-http", "url": "https://tools.example.test/mcp",
                                                                               "scope": f"project:{REPOSITORY}", "auth_key": "tools-key"}, "ok"),
            ("a new connection for the project with no key", "mcp.add", "n1", {"based_on": 0, "name": "N", "kind": "external-http", "url": "https://tools.example.test/mcp",
                                                                                "scope": f"project:{REPOSITORY}"}, "ok"),
            ("a new connection for the project with an empty key name", "mcp.add", "n1", {"based_on": 0, "name": "N", "kind": "external-http", "url": "https://tools.example.test/mcp",
                                                                                           "scope": f"project:{REPOSITORY}", "auth_key": ""}, "ok"),
            ("a key put on a project connection", "mcp.change", "proj-tools", {"based_on": 0, "auth_key": "tools-key"}, "ok"),
            ("a key taken off a project connection", "mcp.change", "proj-keyed", {"based_on": 0, "auth_key": None}, "ok"),
            ("a keyed connection renamed", "mcp.change", "proj-keyed", {"based_on": 0, "name": "Renamed"}, "ok"),
            ("a keyed connection removed", "mcp.remove", "proj-keyed", {"based_on": 0}, "ok"),
            ("a project connection renamed", "mcp.change", "proj-tools", {"based_on": 0, "name": "Renamed"}, "ok"),
            ("a project connection enabled", "mcp.change", "proj-tools", {"based_on": 0, "status": "enabled"}, "ok"),
            ("a deployment skill enabled", "skills.change", "dep-skill", {"based_on": 0, "status": "enabled"}, "ok"),
            ("a project skill given another scope (not offered, but judged by both ends)", "skills.change", "proj-skill", {"based_on": 0, "scope": "deployment"}, "ok"),
            ("a deployment skill given a project scope (not offered, but judged by both ends)", "skills.change", "dep-skill", {"based_on": 0, "scope": f"project:{REPOSITORY}"}, "ok"),
            ("a project skill moved to another project the person cannot edit", "skills.change", "proj-skill", {"based_on": 0, "scope": f"project:{SECOND}"}, "not shared"),
            ("a scope that is not text", "skills.add", "n1", {**skill, "scope": ["deployment"]}, "admin"),
            ("a key that is not a name", "mcp.add", "n1", {"based_on": 0, "name": "N", "kind": "external-http", "scope": f"project:{REPOSITORY}", "auth_key": 7}, "admin"),
            ("an item that does not exist is judged as an administrator's", "skills.remove", "ghost", {"based_on": 0}, "admin"),
            ("an item that does not exist, changed", "mcp.change", "ghost", {"based_on": 0, "name": "N"}, "admin"),
            ("an item that does not exist, assigned", "skills.assign", "ghost", {"based_on": 0, "to": "role:reviewer"}, "admin"),
        )
        for label, intent, target, params, expected in cases:
            with self.subTest(label):
                message = self.refusal("team-phone", intent, target, params)
                if expected == "ok":
                    self.assertIsNone(message)
                elif expected == "admin":
                    self.assertIn("only an administrator can change it", message or "")
                else:
                    self.assertIn(expected, message or "")

    def test_the_same_requests_pass_for_an_administrator_with_a_session(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        self.assertIsNone(self.refusal("alex-phone", "mcp.change", "proj-tools", {"based_on": 0, "auth_key": "tools-key"}))
        self.assertIsNone(self.refusal("alex-phone", "skills.remove", "ghost", {"based_on": 0}))          # (then refused as a request: there is no such skill)

    def test_a_program_a_tool_server_would_start_is_never_accepted_from_a_token(self) -> None:
        self.operator_level("approve")
        add = {"based_on": 0, "name": "N", "kind": "managed-stdio", "command": ["server-program", "--stdio"], "scope": f"project:{REPOSITORY}"}
        self.assertIn("can be set only at the workstation command line", self.refusal("team-phone", "mcp.add", "n1", add) or "")
        self.assertIn("can be set only at the workstation command line", self.refusal("team-phone", "mcp.change", "proj-tools", {"based_on": 0, "command": ["server-program"]}) or "")
        self.assertIsNone(self.refusal(self.workstation, "mcp.add", "n1", add))
        self.assertIsNone(self.refusal(self.socket, "mcp.change", "proj-tools", {"based_on": 0, "command": ["server-program"]}))
        self.assertEqual(200, self.start_session()[0])
        self.assertIn("can be set only at the workstation command line", self.refusal("alex-phone", "mcp.add", "n1", add) or "")


class NeededTableTests(unittest.TestCase):
    """The pure rule: what a change needs, from the item before and after."""

    PROJECT = {"scope": "project:acme/app", "auth_key": None}
    OTHER = {"scope": "project:acme/other", "auth_key": None}
    DEPLOYMENT = {"scope": "deployment", "auth_key": None}
    KEYED = {"scope": "project:acme/app", "auth_key": "tools-key"}

    def test_the_table(self) -> None:
        table = (
            ("an addition inside a project", None, self.PROJECT, ("project", ("acme/app",))),
            ("an addition at the deployment", None, self.DEPLOYMENT, ("operator", ())),
            ("an addition with a key", None, self.KEYED, ("operator", ("acme/app",))),
            ("a removal inside a project", self.PROJECT, None, ("project", ("acme/app",))),
            ("a removal at the deployment", self.DEPLOYMENT, None, ("operator", ())),
            ("a removal of a keyed item", self.KEYED, None, ("operator", ("acme/app",))),
            ("a change inside a project", self.PROJECT, self.PROJECT, ("project", ("acme/app",))),
            ("project to deployment", self.PROJECT, self.DEPLOYMENT, ("operator", ("acme/app",))),
            ("deployment to project", self.DEPLOYMENT, self.PROJECT, ("operator", ("acme/app",))),
            ("adding a key", self.PROJECT, self.KEYED, ("operator", ("acme/app",))),
            ("removing a key", self.KEYED, self.PROJECT, ("operator", ("acme/app",))),
            ("a deployment item that also names a key", self.DEPLOYMENT, {"scope": "deployment", "auth_key": "tools-key"}, ("operator", ())),
            ("a key that is not a name", None, {"scope": "project:acme/app", "auth_key": 7}, ("admin", ())),
            ("a scope that is neither the deployment nor a project", None, {"scope": "everywhere", "auth_key": None}, ("admin", ())),
            ("one project to another needs both", self.PROJECT, self.OTHER, ("project", ("acme/app", "acme/other"))),
            ("an empty key name is no key", self.PROJECT, {**self.PROJECT, "auth_key": ""}, ("project", ("acme/app",))),
            ("nothing at all", None, None, ("admin", ())),
            ("a scope that is not text", None, {"scope": 3, "auth_key": None}, ("admin", ())),
            ("a scope with no name", None, {"scope": "project:", "auth_key": None}, ("admin", ())),
            ("a scope that climbs", None, {"scope": "project:../x", "auth_key": None}, ("admin", ())),
            ("a missing scope", None, {"auth_key": None}, ("admin", ())),
            ("a skill (no key field)", {"scope": "project:acme/app"}, {"scope": "project:acme/app"}, ("project", ("acme/app",))),
        )
        for label, before, after, expected in table:
            with self.subTest(label):
                self.assertEqual(expected, needed(before, after))


class ThroughTheNetworkTests(RightsWorld):
    """The page's two steps (preview, then send) for a person who manages a project's items."""

    def params(self, **over) -> dict:
        return {"based_on": self.version(), "name": "Team skill", "digest": self.digest, "provenance": {"kind": "imported-file", "ref": "bundle"}, "scope": f"project:{REPOSITORY}", **over}

    def test_an_operator_with_edit_manages_a_project_skill_from_registering_to_removing_it(self) -> None:
        self.operator_level("edit")
        added = self.must("team-phone", "skills.add", "team-skill", self.params())
        self.assertEqual("team-skill", added["result"]["id"])
        entry = [item for item in SettingsStore(self.db).current().skills if item["id"] == "team-skill"][0]
        self.assertEqual(("registered", "team-phone"), (entry["status"], entry["owner"]))
        self.must("team-phone", "skills.change", "team-skill", {"based_on": self.version(), "status": "enabled"})
        assigned = self.must("team-phone", "skills.assign", "team-skill", {"based_on": self.version(), "to": "role:reviewer"})
        self.assertEqual({"subject": "skill:team-skill", "target": "role:reviewer", "effect": "allow"}, assigned["result"]["assignment"])
        self.assertEqual([{"subject": "skill:team-skill", "target": "role:reviewer", "effect": "allow"}], SettingsStore(self.db).current().skill_assignments)
        self.must("team-phone", "skills.assign", "team-skill", {"based_on": self.version(), "to": f"project:{REPOSITORY}", "effect": "deny"})
        self.must("team-phone", "skills.unassign", "team-skill", {"based_on": self.version(), "to": "role:reviewer"})
        self.must("team-phone", "skills.unassign", "team-skill", {"based_on": self.version(), "to": f"project:{REPOSITORY}"})
        self.must("team-phone", "skills.remove", "team-skill", {"based_on": self.version()})
        self.assertEqual(["dep-skill", "other-skill", "proj-skill"], [item["id"] for item in SettingsStore(self.db).current().skills])
        completed = [json.loads(row["details_json"])["intent_type"] for row in self.audit("INTENT_COMPLETED")]
        self.assertEqual(["skills.add", "skills.change", "skills.assign", "skills.assign", "skills.unassign", "skills.unassign", "skills.remove"], completed[-7:])

    def test_without_the_edit_level_the_preview_and_the_send_are_both_refused_and_nothing_changes(self) -> None:
        for level in (None, "read"):
            self.operator_level(level)
            before = (self.version(), len(self.intent_rows()))
            for intent, target, params in (("skills.add", "team-skill", self.params()), ("skills.change", "proj-skill", {"based_on": self.version(), "name": "Renamed"}),
                                           ("skills.assign", "proj-skill", {"based_on": self.version(), "to": "role:reviewer"}), ("skills.remove", "proj-skill", {"based_on": self.version()})):
                with self.subTest(level=level, intent=intent):
                    status, body = self.preview("team-phone", intent, target, params)
                    self.assertEqual(403, status, body)
                    status, _headers, refused = self.post(self.service.new_envelope(intent, target, params, precondition_digest="0" * 64), self.people["team-phone"])
                    self.assertEqual(403, status, refused)
            self.assertEqual(before, (self.version(), len(self.intent_rows())))

    def test_a_deployment_wide_item_needs_an_operator_account_in_both_steps(self) -> None:
        self.operator_level("approve")
        before = self.version()
        for intent, target, params in (("skills.add", "team-skill", self.params(scope="deployment")), ("skills.change", "dep-skill", {"based_on": before, "status": "enabled"}),
                                       ("mcp.assign", "dep-tools", {"based_on": before, "to": "deployment"}), ("mcp.remove", "proj-keyed", {"based_on": before})):
            with self.subTest(intent=intent, who="a device that belongs to no account"):
                status, body = self.preview("stray-phone", intent, target, params)
                self.assertEqual(403, status, body)
                self.assertIn("needs a signed-in operator account", json.dumps(body))
                status, _headers, refused = self.post(self.service.new_envelope(intent, target, params, precondition_digest="0" * 64), self.people["stray-phone"])
                self.assertEqual(403, status, refused)
            with self.subTest(intent=intent, who="an operator account"):
                status, body = self.preview("team-phone", intent, target, params)
                self.assertEqual(200, status, body)
        self.assertEqual(before, self.version())

    def test_an_item_that_names_a_key_in_a_project_needs_the_edit_level_on_that_project_as_well_as_an_operator_account(self) -> None:
        for level, expected in ((None, "is not shared with you"), ("read", "needs the edit level on that project")):
            self.operator_level(level)
            for intent, target, params in (("mcp.change", "proj-keyed", {"based_on": 0, "name": "Renamed"}), ("mcp.remove", "proj-keyed", {"based_on": 0}),
                                           ("mcp.change", "proj-tools", {"based_on": 0, "auth_key": "tools-key"})):
                with self.subTest(level=level, intent=intent, target=target):
                    self.assertIn(expected, self.refusal("team-phone", intent, target, params) or "")

    def test_an_operator_cannot_widen_a_project_skill_to_the_deployment_by_assigning_it(self) -> None:
        self.operator_level("edit")
        for target in ("deployment", f"project:{SECOND}"):
            with self.subTest(target=target):
                params = {"based_on": self.version(), "to": target}
                status, shown = self.preview("team-phone", "skills.assign", "proj-skill", params)
                self.assertEqual(200, status, shown)
                self.assertIn("is limited to the repository", shown["preview"]["blocked"])
                envelope = self.service.new_envelope("skills.assign", "proj-skill", params, precondition_digest=shown["precondition_digest"])
                status, _headers, body = self.post(envelope, self.people["team-phone"])
                self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
                self.assertEqual([], SettingsStore(self.db).current().skill_assignments)

    def test_an_administrator_with_a_session_manages_the_deployment_and_projects_alike(self) -> None:
        self.operator_level(None)
        status, shown = self.preview("alex-phone", "skills.change", "proj-skill", {"based_on": self.version(), "name": "Renamed"})
        self.assertEqual(403, status, shown)                                                # (an administrator acts through the admin session, as for cloud access)
        self.assertIn("Start an admin session first", json.dumps(shown))
        self.assertEqual(200, self.start_session()[0])
        self.must("alex-phone", "skills.change", "proj-skill", {"based_on": self.version(), "name": "Renamed"})
        self.must("alex-phone", "skills.assign", "dep-skill", {"based_on": self.version(), "to": "deployment"})
        self.must("alex-phone", "mcp.assign", "proj-keyed", {"based_on": self.version(), "to": "role:reviewer", "effect": "deny"})

    def test_a_device_without_the_work_scope_is_refused_before_anything_else(self) -> None:
        token, _principal = self.token_principal("scope-less", "human", "read", "jobs:assign")
        status, _headers, body = self.get("/api/v1/admin/preview?type=skills.remove&target=proj-skill&params=%7B%22based_on%22%3A0%7D", token)
        self.assertEqual(403, status, body)
        self.assertIn("cannot change the skill and tool-server registry", json.dumps(body))
        envelope = self.service.new_envelope("skills.remove", "proj-skill", {"based_on": 0}, precondition_digest="0" * 64)
        status, _headers, body = self.post(envelope, token)
        self.assertEqual(403, status, body)
        self.assertIn("work:submit", json.dumps(body))
        self.assertEqual(3, len(SettingsStore(self.db).current().skills))

    def test_the_state_of_a_registry_item_is_given_only_to_a_person_who_may_change_it(self) -> None:
        self.operator_level(None)
        for device, intent, target, expected in (("team-phone", "skills.change", "dep-skill", 200), ("team-phone", "skills.remove", "proj-skill", 403),          # (FC-25.2: an installation-wide item is any operator's; a project's is its editors')
                                                 ("stray-phone", "skills.change", "dep-skill", 403), ("stray-phone", "skills.remove", "proj-skill", 403)):
            with self.subTest(device=device, intent=intent):
                status, _headers, body = self.get(f"/api/v1/intents/precondition?type={intent}&target={target}", self.people[device])
                self.assertEqual(expected, status, body)
        self.operator_level("edit")
        status, _headers, body = self.get("/api/v1/intents/precondition?type=skills.remove&target=proj-skill", self.people["team-phone"])
        self.assertEqual(200, status, body)
        self.assertEqual("proj-skill", body["facts"]["entry"])
        status, _headers, body = self.get("/api/v1/intents/precondition?type=skills.remove&target=dep-skill", self.people["team-phone"])
        self.assertEqual(200, status, body)
        status, _headers, body = self.get("/api/v1/intents/precondition?type=skills.remove&target=dep-skill", self.people["stray-phone"])
        self.assertEqual(403, status, body)

    def test_a_removed_item_cannot_be_removed_while_assigned_even_by_its_project_editor(self) -> None:
        self.operator_level("edit")
        self.must("team-phone", "skills.assign", "proj-skill", {"based_on": self.version(), "to": "role:reviewer"})
        status, shown = self.preview("team-phone", "skills.remove", "proj-skill", {"based_on": self.version()})
        self.assertEqual(200, status, shown)
        self.assertIn("named by 1 assignment", shown["preview"]["blocked"])
        self.assertIn("forgecommand skill unassign proj-skill --to role:reviewer", shown["preview"]["blocked"])


# ===================================================================================================== skills.validate (FC-20.5a)
VALIDATE_ITEMS = {"deployment skill": ("dep-skill", "operator"), "project skill": ("proj-skill", "project")}


def validate_request(item: str, version: int = 0) -> tuple[str, str, dict]:
    return "skills.validate", item, {"based_on": version}


class ValidateRightsTests(RightsWorld):
    """Checking a skill keeps a verdict, which is operational evidence, so it needs what changing the skill needs: judged from the STORED item, with the same refusals in the same words."""

    def test_an_operator_by_project_level_and_item_kind_has_the_rights_of_a_change(self) -> None:
        for level in LEVELS:
            self.operator_level(level)
            for kind, (item, needs) in VALIDATE_ITEMS.items():
                with self.subTest(level=level, kind=kind):
                    message = self.refusal("team-phone", *validate_request(item))
                    self.assertEqual(operator_may(needs, level), message is None, message)
                    self.assertEqual(self.refusal("team-phone", "skills.change", item, {"based_on": 0, "name": "Renamed"}), message)      # (the very words a change gets)

    def test_an_item_that_does_not_exist_is_judged_as_an_administrators_and_says_nothing_of_what_exists(self) -> None:
        self.operator_level("approve")
        self.assertIn("only an administrator can change it", self.refusal("team-phone", *validate_request("ghost")) or "")
        self.assertEqual(200, self.start_session()[0])
        self.assertIsNone(self.refusal("alex-phone", *validate_request("ghost")))          # (then refused as a request: there is no such skill)

    def test_an_administrator_needs_a_session_only_for_a_projects_own_item_and_the_workstation_and_the_socket_need_none(self) -> None:
        self.operator_level(None)
        for item, needs in VALIDATE_ITEMS.values():
            if needs == "project":          # (FC-25.2: an installation-wide skill is any operator's, so an administrator needs no session for it; a project's own skill still goes through the session)
                self.assertIn("Start an admin session first", self.refusal("alex-phone", *validate_request(item)) or "")
            else:
                self.assertIsNone(self.refusal("alex-phone", *validate_request(item)))
            for who in (self.workstation, self.socket):
                self.assertIsNone(self.refusal(who, *validate_request(item)))
        self.assertEqual(200, self.start_session()[0])
        for item, _needs in VALIDATE_ITEMS.values():
            self.assertIsNone(self.refusal("alex-phone", *validate_request(item)))

    def test_nobody_else_may_check_a_skill(self) -> None:
        self.operator_level("approve")
        _token, robot = self.token_principal("robot-three", "automation", *SCOPES)
        for label, who, words in (("the emergency administrator", self.emergency, "emergency administrator can make admin changes only"),
                                  ("an automation token holding every scope", robot, "this is an automation token"),
                                  ("a device that belongs to no account", "stray-phone", None), ("a read-only device of an administrator", "alex-reader", "read-only")):
            for item, _needs in VALIDATE_ITEMS.values():
                with self.subTest(who=label, item=item):
                    message = self.refusal(who, *validate_request(item))
                    self.assertIsNotNone(message)
                    if words:
                        self.assertIn(words, message)

    def test_a_disabled_account_and_another_project_get_nothing(self) -> None:
        self.operator_level("approve")
        signed_in = self.principal("team-phone")
        self.assertIsNone(self.refusal(signed_in, *validate_request("proj-skill")))
        self.assertIn("is not shared with you", self.refusal("team-phone", *validate_request("other-skill")) or "")
        self.operator_level("read", SECOND)
        self.assertIn(f"needs the edit level on that project, or an administrator, and you do not have that on {SECOND}", self.refusal("team-phone", *validate_request("other-skill")) or "")
        self.operator_level("edit", SECOND)
        self.assertIsNone(self.refusal("team-phone", *validate_request("other-skill")))
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        self.assertIn("account is disabled", self.refusal(signed_in, *validate_request("proj-skill")) or "")

    def test_the_connection_intents_have_no_such_verb(self) -> None:
        self.assertNotIn("mcp.validate", self.service.specs)


class ValidateThroughTheNetworkTests(RightsWorld):
    """The page's two steps (preview, then send) for a person who manages a project's skills."""

    def setUp(self) -> None:
        super().setUp()
        self.identity = "ab" * 32
        patcher = patch.object(skill_lint, "adapter_identity", lambda settings, kind, **_: self.identity)
        patcher.start()
        self.addCleanup(patcher.stop)

    def verdicts(self) -> list:
        return self.db.query("SELECT verdict,created_by FROM skill_lint_verdicts ORDER BY sequence_id")

    def test_an_operator_with_edit_checks_a_project_skill_and_the_registry_does_not_move(self) -> None:
        self.operator_level("edit")
        before = (self.version(), json.dumps(SettingsStore(self.db).current().skills))
        status, shown = self.preview("team-phone", "skills.validate", "proj-skill", {"based_on": self.version()})
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertIn("Check the skill `proj-skill`", " ".join(shown["preview"]["changes"]))
        self.assertEqual([], list(self.verdicts()))                                         # (a preview keeps nothing)
        done = self.must("team-phone", "skills.validate", "proj-skill", {"based_on": self.version()})
        self.assertEqual(("validate", "proj-skill"), (done["result"]["action"], done["result"]["id"]))
        self.assertEqual([("omp-acp", "PASS"), ("pane-omp", "PASS")], sorted((verdict["adapter_kind"], verdict["verdict"]) for verdict in done["result"]["verdicts"]))     # (FC-23.2: one result for each of the two kinds)
        self.assertEqual([("omp-acp", "PASS", "team-phone"), ("pane-omp", "PASS", "team-phone")],
                         sorted(tuple(row) for row in self.db.query("SELECT adapter_kind,verdict,created_by FROM skill_lint_verdicts")))
        self.assertEqual(before, (self.version(), json.dumps(SettingsStore(self.db).current().skills)))
        completed = [json.loads(row["details_json"])["intent_type"] for row in self.audit("INTENT_COMPLETED")]
        self.assertEqual("skills.validate", completed[-1])

    def test_without_the_edit_level_both_steps_are_refused_and_nothing_is_kept(self) -> None:
        for level in (None, "read"):
            self.operator_level(level)
            with self.subTest(level=level):
                status, body = self.preview("team-phone", "skills.validate", "proj-skill", {"based_on": self.version()})
                self.assertEqual(403, status, body)
                status, _headers, refused = self.post(self.service.new_envelope("skills.validate", "proj-skill", {"based_on": self.version()}, precondition_digest="0" * 64), self.people["team-phone"])
                self.assertEqual(403, status, refused)
        self.assertEqual([], list(self.verdicts()))

    def test_a_deployment_wide_skill_is_any_operators_to_check_in_both_steps_and_a_device_with_no_account_gets_nothing(self) -> None:
        self.operator_level(None)
        status, body = self.preview("stray-phone", "skills.validate", "dep-skill", {"based_on": self.version()})
        self.assertEqual(403, status, body)
        self.assertIn("needs a signed-in operator account", json.dumps(body))
        self.assertEqual([], list(self.verdicts()))
        self.must("team-phone", "skills.validate", "dep-skill", {"based_on": self.version()})
        self.assertEqual(["omp-acp", "pane-omp"], sorted(row[0] for row in self.db.query("SELECT adapter_kind FROM skill_lint_verdicts")))          # (FC-23.2: one for each of the two kinds)

    def test_an_agent_program_that_cannot_be_identified_blocks_the_preview_and_the_send_in_words(self) -> None:
        self.operator_level("edit")
        self.identity = None
        status, shown = self.preview("team-phone", "skills.validate", "proj-skill", {"based_on": self.version()})
        self.assertEqual(200, status, shown)
        self.assertIn("Nothing can be checked yet", shown["preview"]["blocked"])
        status, body = self.change("team-phone", "skills.validate", "proj-skill", {"based_on": self.version()})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual([], list(self.verdicts()))

    def test_an_outdated_check_is_blocked_and_the_state_is_given_only_to_a_person_who_may_check(self) -> None:
        self.operator_level("edit")
        status, shown = self.preview("team-phone", "skills.validate", "proj-skill", {"based_on": self.version() - 1})
        self.assertEqual(200, status, shown)
        self.assertEqual("These settings changed since you looked; review them again.", shown["preview"]["blocked"])
        status, _headers, body = self.get("/api/v1/intents/precondition?type=skills.validate&target=proj-skill", self.people["team-phone"])
        self.assertEqual(200, status, body)
        self.assertEqual("proj-skill", body["facts"]["entry"])
        status, _headers, body = self.get("/api/v1/intents/precondition?type=skills.validate&target=dep-skill", self.people["team-phone"])
        self.assertEqual(200, status, body)          # (FC-25.2: an installation-wide skill is any operator's)
        status, _headers, body = self.get("/api/v1/intents/precondition?type=skills.validate&target=dep-skill", self.people["stray-phone"])
        self.assertEqual(403, status, body)


# ===================================================================================================== mcp.probe (FC-20.5b)
PROBE_ITEMS = {"deployment connection": ("dep-tools", "operator"), "project connection": ("proj-tools", "project"), "project connection with a key": ("proj-keyed", "operator+project")}


def probe_request(item: str, version: int = 0) -> tuple[str, str, dict]:
    return "mcp.probe", item, {"based_on": version}


class ProbeRightsTests(RightsWorld):
    """Probing a connection contacts an address and keeps a health row, so it needs what changing the connection needs: judged from the STORED item, with the same refusals in the same words."""

    def test_it_is_in_the_matrix_with_the_registry_access_kind(self) -> None:
        self.assertEqual(("registry", None), request_authority.INTENT_ACCESS["mcp.probe"])
        self.assertIn("mcp.probe", self.service.specs)
        self.assertNotIn("skills.probe", self.service.specs)
        self.assertIsNotNone(self.service.specs["mcp.probe"].prepare)                       # (the network work is done before the execution lock)
        self.assertTrue(all(spec.prepare is None for name, spec in self.service.specs.items() if name != "mcp.probe" and name.split(".")[0] in {"skills", "mcp"}))

    def test_an_operator_by_project_level_and_item_kind_has_the_rights_of_a_change(self) -> None:
        for level in LEVELS:
            self.operator_level(level)
            for kind, (item, needs) in PROBE_ITEMS.items():
                with self.subTest(level=level, kind=kind):
                    message = self.refusal("team-phone", *probe_request(item))
                    self.assertEqual(operator_may(needs, level), message is None, message)
                    self.assertEqual(self.refusal("team-phone", "mcp.change", item, {"based_on": 0, "name": "Renamed"}), message)      # (the very words a change gets)

    def test_a_connection_that_names_a_stored_key_needs_an_operator_who_also_holds_the_edit_level_on_its_project(self) -> None:
        self.operator_level("approve")
        self.assertIsNone(self.refusal("team-phone", *probe_request("proj-keyed")))
        self.assertIsNone(self.refusal("team-phone", *probe_request("proj-tools")))
        self.operator_level("read")
        self.assertIn("needs the edit level on that project", self.refusal("team-phone", *probe_request("proj-keyed")) or "")
        self.operator_level(None)
        self.assertIn("is not shared with you", self.refusal("team-phone", *probe_request("proj-keyed")) or "")
        self.assertIn("needs a signed-in operator account", self.refusal("stray-phone", *probe_request("proj-keyed")) or "")

    def test_an_item_that_does_not_exist_is_judged_as_an_administrators_and_says_nothing_of_what_exists(self) -> None:
        self.operator_level("approve")
        self.assertIn("only an administrator can change it", self.refusal("team-phone", *probe_request("ghost")) or "")
        self.assertEqual(200, self.start_session()[0])
        self.assertIsNone(self.refusal("alex-phone", *probe_request("ghost")))          # (then refused as a request: there is no such connection)

    def test_an_administrator_needs_a_session_only_for_a_projects_own_item_and_the_workstation_and_the_socket_need_none(self) -> None:
        self.operator_level(None)
        for item, needs in PROBE_ITEMS.values():
            if needs == "project":          # (FC-25.2: see the validate test)
                self.assertIn("Start an admin session first", self.refusal("alex-phone", *probe_request(item)) or "")
            else:
                self.assertIsNone(self.refusal("alex-phone", *probe_request(item)))
            for who in (self.workstation, self.socket):
                self.assertIsNone(self.refusal(who, *probe_request(item)))
        self.assertEqual(200, self.start_session()[0])
        for item, _needs in PROBE_ITEMS.values():
            self.assertIsNone(self.refusal("alex-phone", *probe_request(item)))

    def test_nobody_else_may_probe(self) -> None:
        self.operator_level("approve")
        _token, robot = self.token_principal("robot-three", "automation", *SCOPES)
        for label, who, words in (("the emergency administrator", self.emergency, "emergency administrator can make admin changes only"),
                                  ("an automation token holding every scope", robot, "this is an automation token"),
                                  ("a device that belongs to no account", "stray-phone", None), ("a read-only device of an administrator", "alex-reader", "read-only")):
            for item, _needs in PROBE_ITEMS.values():
                with self.subTest(who=label, item=item):
                    message = self.refusal(who, *probe_request(item))
                    self.assertIsNotNone(message)
                    if words:
                        self.assertIn(words, message)

    def test_a_disabled_account_and_another_project_get_nothing(self) -> None:
        self.operator_level("approve")
        signed_in = self.principal("team-phone")
        self.assertIsNone(self.refusal(signed_in, *probe_request("proj-tools")))
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        self.assertIn("account is disabled", self.refusal(signed_in, *probe_request("proj-tools")) or "")


class ProbeThroughTheNetworkTests(RightsWorld):
    """The page's two steps (preview, then send): the controller reaches the address only for a request that was authorized, and the registry does not move."""

    def setUp(self) -> None:
        super().setUp()
        self.server = FakeMcpServer(tools=[tool("read_file"), tool("search-text")])
        self.addCleanup(self.server.stop)
        self.service.registry_intents.probe_seams = {"resolver": lambda host, port, timeout: ["127.0.0.1"]}
        self.point_at(self.server)

    def point_at(self, server: FakeMcpServer, *ids: str) -> None:
        items = SettingsStore(self.db).current().mcp_connections
        updated = [{**item, "url": server.url(), "declared_tools": []} if item["id"] in (ids or ("dep-tools", "proj-tools", "proj-keyed")) else item for item in items]
        self.settings.change({MCP_CONNECTIONS: updated}, based_on=self.version(), actor="test", reason="fixture", may_remove_lock=False)

    def rows(self) -> list:
        return self.db.query("SELECT connection_id,outcome,tool_count,probed_by,tool_names_json FROM mcp_probe_results ORDER BY sequence_id")

    def test_an_operator_with_edit_probes_a_project_connection_and_the_registry_does_not_move(self) -> None:
        self.operator_level("edit")
        before = (self.version(), json.dumps(SettingsStore(self.db).current().mcp_connections))
        status, shown = self.preview("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version()})
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertIn("never calls a tool", " ".join(shown["preview"]["changes"]))
        self.assertEqual(([], []), (self.server.requests, list(self.rows())))                  # (a preview contacts nothing and keeps nothing)
        done = self.must("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version()})
        result = done["result"]
        self.assertEqual(("probe", "proj-tools", "ok", 2, ["read_file", "search-text"]), (result["action"], result["id"], result["probe"]["outcome"], result["probe"]["tool_count"], result["probe"]["tools"]))
        self.assertTrue(result["probe"]["local"])
        self.assertEqual("ok", result["health"]["state"])
        self.assertEqual(["initialize", "notifications/initialized", "tools/list"], self.server.methods())
        self.assertEqual([("proj-tools", "ok", 2, "team-phone")], [tuple(row)[:4] for row in self.rows()])
        self.assertEqual(before, (self.version(), json.dumps(SettingsStore(self.db).current().mcp_connections)))        # (probing never changes a setting)
        completed = [json.loads(row["details_json"])["intent_type"] for row in self.audit("INTENT_COMPLETED")]
        self.assertEqual("mcp.probe", completed[-1])

    def test_without_the_edit_level_both_steps_are_refused_and_the_address_is_never_contacted(self) -> None:
        for level in (None, "read"):
            self.operator_level(level)
            with self.subTest(level=level):
                status, body = self.preview("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version()})
                self.assertEqual(403, status, body)
                status, _headers, refused = self.post(self.service.new_envelope("mcp.probe", "proj-tools", {"based_on": self.version()}, precondition_digest="0" * 64), self.people["team-phone"])
                self.assertEqual(403, status, refused)
        self.assertEqual(([], []), (self.server.requests, list(self.rows())))                  # (authorization comes before any network work)

    def test_a_connection_with_a_key_or_a_deployment_wide_one_is_probed_only_for_an_operator_who_holds_the_right_in_both_steps(self) -> None:
        self.operator_level(None)
        for item in ("proj-keyed", "dep-tools"):
            status, body = self.preview("stray-phone", "mcp.probe", item, {"based_on": self.version()})
            self.assertEqual(403, status, body)
            self.assertIn("needs a signed-in operator account", json.dumps(body))
        status, body = self.preview("team-phone", "mcp.probe", "proj-keyed", {"based_on": self.version()})          # (a project's keyed connection also needs the edit level on that project)
        self.assertEqual(403, status, body)
        self.assertEqual([], self.server.requests)
        self.must("team-phone", "mcp.probe", "dep-tools", {"based_on": self.version()})
        self.assertEqual(["dep-tools"], [row["connection_id"] for row in self.rows()])

    def test_an_administrator_probing_a_keyed_connection_whose_key_is_bound_elsewhere_gets_a_plain_outcome_and_nothing_is_sent(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        done = self.must("alex-phone", "mcp.probe", "proj-keyed", {"based_on": self.version()})
        self.assertEqual("key_unusable", done["result"]["probe"]["outcome"])
        self.assertIn("could not be used for this address", done["result"]["probe"]["words"])
        self.assertEqual([], self.server.requests)
        self.assertEqual([("proj-keyed", "key_unusable", 0)], [tuple(row)[:3] for row in self.rows()])

    def test_a_failed_probe_is_still_a_completed_request_with_its_words_kept(self) -> None:
        self.operator_level("edit")
        self.server.fault = "html"
        done = self.must("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version()})
        self.assertEqual(("not_a_tool_server", False), (done["result"]["probe"]["outcome"], done["result"]["probe"]["ok"]))
        self.assertEqual("failed", done["result"]["health"]["state"])
        self.assertEqual(1, len(self.rows()))

    def test_a_request_that_is_out_of_date_contacts_nothing(self) -> None:
        self.operator_level("edit")
        status, shown = self.preview("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version() - 1})
        self.assertEqual(200, status, shown)
        self.assertEqual("These settings changed since you looked; review them again.", shown["preview"]["blocked"])
        status, body = self.change("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version() - 1})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(([], []), (self.server.requests, list(self.rows())))

    def test_a_started_server_that_names_a_key_is_blocked_in_the_preview_and_refused_in_the_send_with_nothing_started(self) -> None:
        self.operator_level("approve")
        stdio = {"owner": OWNER, "id": "stdio-tools", "name": "Local", "scope": f"project:{REPOSITORY}", "kind": "managed-stdio", "command": ["/opt/example/server-program", "--stdio"], "url": None,
                 "auth_key": "tools-key", "declared_tools": [], "health": None, "status": "registered"}
        self.settings.change({MCP_CONNECTIONS: [*SettingsStore(self.db).current().mcp_connections, stdio]}, based_on=self.version(), actor="test", reason="fixture", may_remove_lock=False)
        status, shown = self.preview("team-phone", "mcp.probe", "stdio-tools", {"based_on": self.version()})
        self.assertEqual(200, status, shown)
        self.assertEqual("Refused: keys for started tool programs are not delivered yet; remove the key or use an address-reached server. Nothing was started.", shown["preview"]["blocked"])
        status, body = self.change("team-phone", "mcp.probe", "stdio-tools", {"based_on": self.version()})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(([], []), (self.server.requests, list(self.rows())))

    def test_a_cloud_address_is_refused_with_the_cloud_words_and_nothing_is_sent_through_the_intent_too(self) -> None:
        self.operator_level("edit")
        self.service.registry_intents.probe_seams = {"resolver": lambda host, port, timeout: ["127.0.0.1", "203.0.113.9"]}
        items = SettingsStore(self.db).current().mcp_connections
        moved = [{**item, "url": f"http://cloud.example.test:{self.server.port}/mcp"} if item["id"] == "proj-tools" else item for item in items]
        self.settings.change({MCP_CONNECTIONS: moved}, based_on=self.version(), actor="test", reason="fixture", may_remove_lock=False)
        done = self.must("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version()})
        self.assertEqual(("cloud_refused", False), (done["result"]["probe"]["outcome"], done["result"]["probe"]["local"]))
        self.assertIn("refused by the cloud policy", done["result"]["probe"]["words"])
        self.assertEqual([], self.server.requests)

    def test_a_probe_replayed_with_the_same_idempotency_key_is_not_run_again(self) -> None:
        self.operator_level("edit")
        status, shown = self.preview("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version()})
        envelope = self.service.new_envelope("mcp.probe", "proj-tools", {"based_on": self.version()}, idempotency_key="probe-once-0001", precondition_digest=shown["precondition_digest"])
        first = self.post(envelope, self.people["team-phone"])
        again = self.post(envelope, self.people["team-phone"])
        self.assertEqual((200, 200), (first[0], again[0]))
        self.assertTrue(again[2]["idempotent_replay"])
        self.assertEqual((1, 3), (len(self.rows()), len(self.server.requests)))          # (the replay reached the address no second time)

    def test_accepting_the_tools_declares_the_latest_successful_probe_and_a_newer_probe_makes_the_plan_stale(self) -> None:
        self.operator_level("edit")
        status, shown = self.preview("team-phone", "mcp.change", "proj-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertNotEqual(200, status, shown)
        self.assertIn("No successful check of the address of 'proj-tools' is kept", json.dumps(shown))      # (nothing to accept before a probe)
        self.assertIn("forgecommand mcp probe proj-tools", json.dumps(shown))
        self.must("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version()})
        status, shown = self.preview("team-phone", "mcp.change", "proj-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertEqual(200, status, shown)
        self.assertIn("Declared tools (2; names only, they grant nothing): read_file, search-text", " ".join(shown["preview"]["changes"]))
        self.server.tools = [tool("read_file"), tool("another_tool")]
        self.must("team-phone", "mcp.probe", "proj-tools", {"based_on": self.version()})                 # (a newer probe: the plan above described the older one)
        envelope = self.service.new_envelope("mcp.change", "proj-tools", {"based_on": self.version(), "accept_tools": True}, precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["team-phone"])
        self.assertNotEqual(200, status, body)
        self.assertEqual([], next(item for item in SettingsStore(self.db).current().mcp_connections if item["id"] == "proj-tools")["declared_tools"])
        done = self.must("team-phone", "mcp.change", "proj-tools", {"based_on": self.version(), "accept_tools": True})
        self.assertEqual(["another_tool", "read_file"], done["result"]["entry"]["declared_tools"])
        self.assertEqual(["another_tool", "read_file"], next(item for item in SettingsStore(self.db).current().mcp_connections if item["id"] == "proj-tools")["declared_tools"])

    def test_accepting_the_tools_of_a_keyed_connection_needs_an_operator_with_the_edit_level_on_its_project(self) -> None:
        self.operator_level("read")
        status, body = self.preview("team-phone", "mcp.change", "proj-keyed", {"based_on": self.version(), "accept_tools": True})
        self.assertEqual(403, status, body)
        status, body = self.preview("stray-phone", "mcp.change", "proj-keyed", {"based_on": self.version(), "accept_tools": True})
        self.assertEqual(403, status, body)
        self.operator_level("approve")
        status, body = self.preview("team-phone", "mcp.change", "proj-keyed", {"based_on": self.version(), "accept_tools": True})
        self.assertNotEqual(403, status, body)          # (then judged on its merits: no probe has listed any tools yet)


SESSION_WORDS = "Start an admin session first"
PROJECT_KINDS = ("project skill", "project connection")          # a project's own item that names no key: the rows ECO-D-215 changes


class AdministratorOwnRightsTests(RightsWorld):
    """ECO-D-215 (narrows D-052): an administrator account whose OWN rights (owner of the project, or a grant of edit or more) cover every project a change touches changes that project's
    unkeyed skills and tool connections without an admin session, judged like any editor.  Otherwise the administrator needs the session, as before.  The table is written out here, not
    recomputed from the code under test."""

    def own(self, level: str | None, project: str = REPOSITORY) -> None:
        """Give Alex (an administrator) this much of the project by its own rights: "owner", a grant level, or nothing."""
        if level == "owner":
            self.accounts.set_owner(project, "Alex", actor="test")
        elif level is not None:
            self.accounts.grant(project, "Alex", level, actor="test")

    def no_session_was_used(self) -> None:
        self.assertIsNone(self.service.admin_sessions.get(self.token_id("alex-phone")))

    def test_a_owned_and_b_granted_edit_or_more_are_allowed_without_a_session(self) -> None:
        for level in ("edit", "review", "approve", "owner"):
            if level == "owner":
                self.accounts.revoke(REPOSITORY, "Alex", actor="test")          # (ownership alone, with no grant left)
            self.own(level)
            for kind in PROJECT_KINDS:
                for action in ACTIONS:
                    with self.subTest(level=level, kind=kind, action=action):
                        self.assertIsNone(self.refusal("alex-phone", *request(kind, action)))
        self.no_session_was_used()

    def test_c_granted_read_only_and_d_another_persons_project_still_need_the_session(self) -> None:
        self.accounts.set_owner(REPOSITORY, "team-reviewer", actor="test")
        for level in ("read", None):
            if level:
                self.own(level)
            for kind in PROJECT_KINDS:
                for action in ACTIONS:
                    with self.subTest(level=level, kind=kind, action=action):
                        self.assertIn(SESSION_WORDS, self.refusal("alex-phone", *request(kind, action)) or "")

    def test_e_a_change_that_touches_two_projects_needs_own_edit_on_both(self) -> None:
        self.own("owner")
        move = ("skills.change", "proj-skill", {"based_on": 0, "scope": f"project:{SECOND}"})
        self.assertEqual(("project", (REPOSITORY, SECOND)), self.service.registry_intents.needed_for(*move))
        self.assertIn(SESSION_WORDS, self.refusal("alex-phone", *move) or "")
        self.own("read", SECOND)
        self.assertIn(SESSION_WORDS, self.refusal("alex-phone", *move) or "")
        self.own("edit", SECOND)
        self.assertIsNone(self.refusal("alex-phone", *move))

    def test_f_with_a_live_session_every_case_is_allowed_as_before(self) -> None:
        self.accounts.set_owner(REPOSITORY, "team-reviewer", actor="test")
        self.assertEqual(200, self.start_session()[0])
        move = ("skills.change", "proj-skill", {"based_on": 0, "scope": f"project:{SECOND}"})
        for level in (None, "read", "edit"):
            if level:
                self.own(level)
            for kind in PROJECT_KINDS:
                for action in ACTIONS:
                    with self.subTest(level=level, kind=kind, action=action):
                        self.assertIsNone(self.refusal("alex-phone", *request(kind, action)))
            with self.subTest(level=level, change="two projects"):
                self.assertIsNone(self.refusal("alex-phone", *move))

    def test_g_keyed_and_installation_wide_rows_are_unchanged(self) -> None:
        for level in (None, "read", "owner"):
            if level:
                self.own(level)
            for kind in ITEMS:
                if kind in PROJECT_KINDS:
                    continue
                for action in ACTIONS:
                    with self.subTest(level=level, kind=kind, action=action):
                        self.assertIsNone(self.refusal("alex-phone", *request(kind, action)))      # (any operator's, an administrator included, with no session: D-086 as before)
        self.no_session_was_used()

    def test_an_empty_list_of_projects_never_passes_without_a_session(self) -> None:
        self.own("owner")
        with patch.object(self.service.registry_intents, "needed_for", return_value=("project", ())):
            self.assertIn(SESSION_WORDS, self.refusal("alex-phone", "skills.change", "proj-skill", {"based_on": 0, "name": "Renamed"}) or "")

    def test_adopting_without_a_session_also_needs_own_approve_on_the_tasks_project(self) -> None:
        self.own("edit")
        self.own("edit", SECOND)
        query = self.service.db.query

        def task_in(project: str):
            return lambda sql, args=(): [(project,)] if sql.startswith("SELECT repository_id FROM tasks") else query(sql, args)
        params = {"based_on": 0, "task_id": "T1"}
        with patch.object(self.service.db, "query", side_effect=task_in(SECOND)):
            self.assertEqual(("project", (SECOND,)), self.service.registry_intents.needed_for("skills.adopt_candidate", "new-skill", params))
            self.assertIn(SESSION_WORDS, self.refusal("alex-phone", "skills.adopt_candidate", "new-skill", params) or "")
            self.own("approve", SECOND)
            self.assertNotIn(SESSION_WORDS, self.refusal("alex-phone", "skills.adopt_candidate", "new-skill", params) or "")

    def test_h_the_new_path_still_refuses_a_read_only_device_a_restricted_device_and_a_disabled_account(self) -> None:
        self.own("owner")
        for kind in PROJECT_KINDS:
            with self.subTest(device="alex-reader", kind=kind):
                self.assertIn("read-only", self.refusal("alex-reader", *request(kind, "change")) or "")
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES('alex-laptop','t','test')")
            connection.commit()
        for kind in PROJECT_KINDS:
            with self.subTest(device="restricted alex-laptop", kind=kind):
                self.assertIn("read-only", self.refusal("alex-laptop", *request(kind, "change")) or "")
        signed_in = self.principal("alex-phone")                    # (a request already in flight when the account is disabled)
        self.assertIsNone(self.refusal(signed_in, *request("project skill", "change")))
        self.accounts.set_state("Alex", "disabled", actor="test")
        for kind in PROJECT_KINDS:
            with self.subTest(disabled=True, kind=kind):
                self.assertIn("account is disabled", self.refusal(signed_in, *request(kind, "change")) or "")

    def test_h_everyone_else_is_unchanged(self) -> None:
        self.own("owner")
        self.operator_level("edit")
        _token, robot = self.token_principal("robot-two", "automation", *SCOPES)
        for kind in PROJECT_KINDS:
            for action in ACTIONS:
                with self.subTest(kind=kind, action=action):
                    self.assertIsNone(self.refusal("team-phone", *request(kind, action)))           # a non-administrator editor, as before
                    self.assertIn("emergency administrator can make admin changes only", self.refusal(self.emergency, *request(kind, action)) or "")
                    self.assertIn("this is an automation token", self.refusal(robot, *request(kind, action)) or "")
                    self.assertIsNotNone(self.refusal("stray-phone", *request(kind, action)))
        self.operator_level("read")
        self.assertIn("needs the edit level on that project", self.refusal("team-phone", *request("project skill", "change")) or "")

    def test_over_http_the_preview_and_the_send_reach_the_same_verdict(self) -> None:
        intent, target, params = request("project skill", "change", self.version())
        status, body = self.preview("alex-phone", intent, target, params)
        self.assertEqual(403, status, body)
        self.assertIn(SESSION_WORDS, json.dumps(body))
        self.own("owner")
        self.mono.now += 61
        status, body = self.preview("alex-phone", intent, target, params)
        self.assertEqual(200, status, body)
        self.assertEqual(200, self.change("alex-phone", intent, target, params)[0])
        self.assertEqual("Renamed", next(item for item in SettingsStore(self.db).current().skills if item["id"] == "proj-skill")["name"])
        self.no_session_was_used()


if __name__ == "__main__":
    unittest.main()
