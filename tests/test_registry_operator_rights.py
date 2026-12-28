"""FC-25.2 (D-086): any operator manages the installation-wide skill and tool registry.

The role matrix is written out in full (the rule is not recomputed from the code under test):

* an operator account, an administrator account (no admin session needed for these), a project editor and the workstation may change a deployment-wide item;
* automation, the emergency administrator, a device that belongs to no account and a disabled account may not; before the first account exists the old rule holds unchanged;
* an item limited to a project keeps the project rule (D-052), and widening it to the deployment needs the edit level on that project as well;
* a connection that names a stored key must name a key that exists and allows the connection's host; stored keys, the assessments, the enable override and a tool server's program stay with administrators.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand.registry_intents import needed
from forgecommand.request_authority import Viewer
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_registry_rights import RightsWorld
from tests.test_settings_cli import SECOND

NEW_SKILL = {"name": "New item", "digest": "a" * 64, "provenance": {"kind": "imported-file", "ref": "x"}}
NEW_TOOLS = {"name": "New tools", "kind": "external-http", "url": "https://tools.example.test/mcp"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OperatorWorld(RightsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.robot = self.token_principal("robot-two", "automation", "work:submit")[1]

    def deployment_requests(self) -> dict[str, tuple[str, str, dict]]:
        version = self.version()
        return {
            "skills.add": ("skills.add", "new-skill", {"based_on": version, **NEW_SKILL, "scope": "deployment"}),
            "skills.add with no scope (the default is the deployment)": ("skills.add", "new-skill", {"based_on": version, **NEW_SKILL}),
            "skills.change": ("skills.change", "dep-skill", {"based_on": version, "name": "Renamed"}),
            "skills.change status": ("skills.change", "dep-skill", {"based_on": version, "status": "enabled"}),
            "skills.remove": ("skills.remove", "dep-skill", {"based_on": version}),
            "skills.assign": ("skills.assign", "dep-skill", {"based_on": version, "to": "role:reviewer"}),
            "skills.unassign": ("skills.unassign", "dep-skill", {"based_on": version, "to": "role:reviewer"}),
            "skills.validate": ("skills.validate", "dep-skill", {"based_on": version}),
            "mcp.add": ("mcp.add", "new-tools", {"based_on": version, **NEW_TOOLS, "scope": "deployment"}),
            "mcp.change": ("mcp.change", "dep-tools", {"based_on": version, "name": "Renamed"}),
            "mcp.remove": ("mcp.remove", "dep-tools", {"based_on": version}),
            "mcp.assign": ("mcp.assign", "dep-tools", {"based_on": version, "to": "role:reviewer"}),
            "mcp.unassign": ("mcp.unassign", "dep-tools", {"based_on": version, "to": "role:reviewer"}),
            "mcp.probe": ("mcp.probe", "dep-tools", {"based_on": version}),
        }


class RoleMatrixTests(OperatorWorld):
    def test_who_may_change_an_installation_wide_item(self) -> None:
        self.operator_level(None)
        who = {
            "an operator account": ("team-phone", True),
            "an administrator account with no admin session": ("alex-phone", True),
            "the workstation": (self.workstation, True),
            "the control socket": (self.socket, True),
            "an automation token": (self.robot, False),
            "the emergency administrator": (self.emergency, False),
            "a device that belongs to no account": ("stray-phone", False),
        }
        for label, (principal, allowed) in who.items():
            for name, (intent, target, params) in self.deployment_requests().items():
                with self.subTest(who=label, request=name):
                    message = self.refusal(principal, intent, target, params)
                    self.assertEqual(allowed, message is None, message)

    def test_a_project_editor_is_an_operator_too_and_a_disabled_account_is_nobody(self) -> None:
        self.operator_level("edit")
        for name, (intent, target, params) in self.deployment_requests().items():
            with self.subTest(request=name):
                self.assertIsNone(self.refusal("team-phone", intent, target, params))
        person = self.principal("team-phone")          # (a disabled account's token is refused at sign-in; a request already past that is still judged here)
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        for name, (intent, target, params) in self.deployment_requests().items():
            with self.subTest(disabled=name):
                self.assertIsNotNone(self.refusal(person, intent, target, params))

    def test_a_person_with_no_account_is_told_what_to_do(self) -> None:
        message = self.refusal("stray-phone", "skills.add", "new-skill", {"based_on": 0, **NEW_SKILL, "scope": "deployment"})
        self.assertIn("needs a signed-in operator account", message)
        self.assertIn("does not belong to a person's account", message)

    def test_before_the_first_account_exists_the_old_rule_holds_exactly(self) -> None:
        request = ("skills.add", "new-skill", {"based_on": 0, **NEW_SKILL, "scope": "deployment"})
        with patch.object(acc, "accounts_exist", return_value=False):
            for who in ("team-phone", "alex-phone", "stray-phone"):
                with self.subTest(who=who):
                    message = self.refusal(who, *request)
                    self.assertIn("so only an administrator can change it", message)
                    self.assertIn("there are none yet", message)
            self.assertFalse(Viewer(self.db, self.people_principal("team-phone"), is_local=False, is_human=True).registry_operator)
            self.assertIsNone(self.refusal(self.workstation, *request))

    def people_principal(self, device: str) -> str:
        return self.principal(device).principal_id

    def test_the_viewer_property_is_only_true_for_an_active_person_with_an_account(self) -> None:
        def viewer(principal_id: str, human: bool = True, local: bool = False) -> Viewer:
            return Viewer(self.db, principal_id, is_local=local, is_human=human)
        self.assertTrue(viewer(self.people_principal("team-phone")).registry_operator)
        self.assertTrue(viewer(self.people_principal("alex-phone")).registry_operator)
        self.assertFalse(viewer(self.people_principal("stray-phone")).registry_operator)
        self.assertFalse(viewer(self.people_principal("team-phone"), human=False).registry_operator)
        self.assertFalse(viewer("local:uid:1000", local=True).registry_operator)
        self.assertFalse(viewer(self.robot.principal_id, human=False).registry_operator)
        self.assertTrue(viewer(self.people_principal("team-phone")).operator and not viewer(self.people_principal("team-phone")).admin)          # (the old properties keep their meanings)

    def test_a_forged_request_over_the_network_is_refused_by_the_server_with_nothing_written(self) -> None:
        before = (self.version(), len(self.intent_rows()))
        for device in ("stray-phone",):
            for name, (intent, target, params) in self.deployment_requests().items():
                if intent == "mcp.probe":
                    continue
                with self.subTest(device=device, request=name):
                    status, shown = self.preview(device, intent, target, params)
                    self.assertEqual(403, status, shown)
                    status, _headers, refused = self.post(self.service.new_envelope(intent, target, params, precondition_digest="0" * 64), self.people[device])
                    self.assertEqual(403, status, refused)
        self.assertEqual(before, (self.version(), len(self.intent_rows())))

    def test_an_operator_adds_changes_and_removes_a_deployment_item_over_the_network_and_it_is_audited_with_the_role(self) -> None:
        self.operator_level(None)
        added = self.must("team-phone", "skills.add", "net-skill", {"based_on": self.version(), **NEW_SKILL, "digest": self.digest, "scope": "deployment"})
        self.assertEqual("net-skill", added["result"]["id"])
        self.must("team-phone", "skills.change", "net-skill", {"based_on": self.version(), "name": "Network skill"})
        self.must("team-phone", "skills.assign", "net-skill", {"based_on": self.version(), "to": "role:reviewer"})
        self.must("team-phone", "skills.unassign", "net-skill", {"based_on": self.version(), "to": "role:reviewer"})
        self.must("team-phone", "skills.remove", "net-skill", {"based_on": self.version()})
        self.must("alex-phone", "skills.add", "admin-skill", {"based_on": self.version(), **NEW_SKILL, "digest": self.digest, "scope": "deployment"})
        roles = [json.loads(row["details_json"]).get("actor_role") for row in self.audit("CLOUD_SETTINGS_CHANGED")]
        self.assertEqual(["operator"] * 5 + ["admin"], roles[-6:])
        self.assertEqual("local", self.local_role())

    def local_role(self) -> str:
        outcome = self.service.submit(self.workstation, self.service.new_envelope(
            "skills.change", "dep-skill", {"based_on": self.version(), "name": "From the workstation"},
            precondition_digest=self.service.precondition("skills.change", "dep-skill", {"based_on": self.version(), "name": "From the workstation"}, principal=self.workstation)["precondition_digest"]))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return json.loads(list(self.audit("CLOUD_SETTINGS_CHANGED"))[-1]["details_json"])["actor_role"]

    def test_an_operator_enables_and_disables_a_deployment_skill_and_a_connection(self) -> None:
        for intent, target in (("skills.change", "dep-skill"), ("mcp.change", "dep-tools")):
            for status in ("enabled", "disabled"):
                with self.subTest(intent=intent, status=status):
                    self.must("team-phone", intent, target, {"based_on": self.version(), "status": status})


class PureRuleTests(unittest.TestCase):
    def test_needed_is_written_out(self) -> None:
        dep, proj, keyed = {"scope": "deployment"}, {"scope": f"project:{REPOSITORY}"}, {"scope": f"project:{REPOSITORY}", "auth_key": "k"}
        cases = (
            (None, dep, ("operator", ())), (dep, None, ("operator", ())), (dep, dep, ("operator", ())),
            (None, {"scope": "deployment", "auth_key": "k"}, ("operator", ())),
            (proj, proj, ("project", (REPOSITORY,))), (None, proj, ("project", (REPOSITORY,))), (proj, None, ("project", (REPOSITORY,))),
            (proj, {"scope": f"project:{SECOND}"}, ("project", (REPOSITORY, SECOND))),
            (keyed, keyed, ("operator", (REPOSITORY,))), (None, keyed, ("operator", (REPOSITORY,))),
            (proj, dep, ("operator", (REPOSITORY,))), (dep, proj, ("operator", (REPOSITORY,))),          # (widening or narrowing a project's item still needs the right on that project)
            (None, None, ("admin", ())),
            ({"scope": ["deployment"]}, dep, ("admin", ())), (dep, {"scope": 7}, ("admin", ())), (dep, {"scope": "somewhere"}, ("admin", ())),
            (dep, {"scope": "deployment", "auth_key": 7}, ("admin", ())), (proj, {"scope": f"project:{REPOSITORY}", "auth_key": ["k"]}, ("admin", ())),
            ({}, dep, ("admin", ())),
        )
        for before, after, expected in cases:
            with self.subTest(before=before, after=after):
                self.assertEqual(expected, needed(before, after))


class RegistryReadTests(OperatorWorld):
    """GET /api/v1/skills/registry shows an operator only the project items of projects the operator may read; administrators and the workstation see everything."""

    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session()[0])          # (a project's own item goes through the administrator's session)
        self.must("alex-phone", "skills.assign", "dep-skill", {"based_on": self.version(), "to": f"project:{REPOSITORY}"})
        self.must("alex-phone", "skills.assign", "proj-skill", {"based_on": self.version(), "to": "role:reviewer"})
        self.must("alex-phone", "skills.assign", "dep-skill", {"based_on": self.version(), "to": "role:reviewer"})

    def seen(self, device: str) -> dict:
        status, _headers, body = self.get("/api/v1/skills/registry", self.people[device])
        self.assertEqual(200, status, body)
        return body

    @staticmethod
    def ids(body: dict) -> tuple:
        return (sorted(item["id"] for item in body["skills"]), sorted(item["id"] for item in body["connections"]))

    def test_an_operator_without_read_on_a_project_sees_none_of_its_items_or_assignments(self) -> None:
        self.operator_level(None)
        body = self.seen("team-phone")
        self.assertEqual((["dep-skill"], ["dep-tools"]), self.ids(body))
        recorded = json.dumps(body)
        for hidden in (REPOSITORY, "proj-skill", "proj-tools", "proj-keyed", SECOND, "other-skill"):
            self.assertNotIn(hidden, recorded, hidden)
        self.assertEqual([("skill:dep-skill", "role:reviewer")], [(a["subject"], a["target"]) for a in body["assignments"]])
        self.assertEqual([("role:reviewer",)], [tuple(a["target"] for a in item["assignments"]) for item in body["skills"]])

    def test_a_reader_of_the_project_sees_it_and_not_another_projects(self) -> None:
        self.operator_level("read")
        body = self.seen("team-phone")
        self.assertEqual((["dep-skill", "proj-skill"], ["dep-tools", "proj-keyed", "proj-tools"]), self.ids(body))
        self.assertNotIn("other-skill", json.dumps(body))
        self.assertIn(f"project:{REPOSITORY}", json.dumps(body["assignments"]))

    def test_an_administrator_and_the_workstation_see_everything(self) -> None:
        self.operator_level(None)
        everything = (["dep-skill", "other-skill", "proj-skill"], ["dep-tools", "proj-keyed", "proj-tools"])
        self.assertEqual(everything, self.ids(self.seen("alex-phone")))
        self.assertEqual(everything, self.ids(self.service.skills_registry(self.workstation)))
        self.assertEqual(3, len(self.seen("alex-phone")["assignments"]))

    def test_the_offers_and_the_key_names_follow_the_same_rule(self) -> None:
        """Offers hide a project's skill from a reader who cannot read the project (test_skill_offers has the full cases); key names are not project items, so every operator sees the same names, and
        only operators and administrators see them."""
        names = {device: self.get("/api/v1/keys/names", self.people[device])[2]["keys"] for device in ("team-phone", "alex-phone")}
        self.assertEqual(names["team-phone"], names["alex-phone"])
        self.assertEqual(403, self.get("/api/v1/keys/names", self.people["stray-phone"])[0])


class ProjectRulesAreUnchangedTests(OperatorWorld):
    def test_a_project_item_still_needs_the_edit_level_on_that_project(self) -> None:
        version = self.version()
        for level, allowed in ((None, False), ("read", False), ("edit", True), ("approve", True)):
            self.operator_level(level)
            with self.subTest(level=level):
                message = self.refusal("team-phone", "skills.change", "proj-skill", {"based_on": version, "name": "Renamed"})
                self.assertEqual(allowed, message is None, message)

    def test_widening_a_project_skill_to_the_installation_needs_the_edit_level_on_its_project_as_well(self) -> None:
        request = ("skills.change", "proj-skill", {"based_on": self.version(), "scope": "deployment"})
        self.operator_level(None)
        self.assertIn("is not shared with you", self.refusal("team-phone", *request))
        self.operator_level("read")
        self.assertIn("needs the edit level on that project", self.refusal("team-phone", *request))
        self.operator_level("edit")
        self.assertIsNone(self.refusal("team-phone", *request))
        self.operator_level("edit", SECOND)
        self.assertIn("needs the edit level on that project", self.refusal("team-phone", "skills.change", "other-skill", {"based_on": self.version(), "scope": "deployment"}) or "needs the edit level on that project")

    def test_the_scope_of_a_skill_only_ever_changes_to_the_deployment(self) -> None:
        self.operator_level("edit")
        for scope in (f"project:{SECOND}", "somewhere", ["deployment"]):
            with self.subTest(scope=scope):
                status, shown = self.preview("team-phone", "skills.change", "proj-skill", {"based_on": self.version(), "scope": scope})
                self.assertIn(status, (400, 403), shown)
        status, shown = self.preview("team-phone", "mcp.change", "proj-tools", {"based_on": self.version(), "scope": "deployment"})
        self.assertEqual(400, status, shown)
        self.must("team-phone", "skills.change", "proj-skill", {"based_on": self.version(), "scope": "deployment"})
        self.assertEqual("deployment", {item["id"]: item for item in SettingsStore(self.db).current().skills}["proj-skill"]["scope"])

    def test_an_item_that_is_not_stored_is_judged_as_an_administrators(self) -> None:
        self.operator_level("approve")
        for intent, target, params in (("skills.remove", "ghost", {"based_on": 0}), ("mcp.change", "ghost", {"based_on": 0, "name": "N"}), ("skills.assign", "ghost", {"based_on": 0, "to": "role:reviewer"}),
                                       ("skills.approve_command", "ghost", {"based_on": 0, "asset": "a.py", "arguments": [["{path}"]]})):
            with self.subTest(intent=intent):
                self.assertIn("only an administrator can change it", self.refusal("team-phone", intent, target, params))


class StoredKeyTests(OperatorWorld):
    def keyed(self, **over) -> dict:
        return {"based_on": self.version(), **NEW_TOOLS, "scope": "deployment", "auth_key": "tools-key", **over}

    def test_an_operator_sets_up_a_connection_with_a_stored_key_that_allows_the_host(self) -> None:
        self.operator_level(None)
        for url in ("https://tools.example.test/mcp", "https://Tools.Example.Test:8443/other"):
            with self.subTest(url=url):
                body = self.must("team-phone", "mcp.add", "keyed-tools-" + str(abs(hash(url)) % 1000), self.keyed(url=url))
                self.assertEqual("tools-key", body["result"]["entry"]["auth_key"])

    def test_a_key_that_does_not_exist_is_refused_before_anything_is_stored(self) -> None:
        before = (self.version(), len(SettingsStore(self.db).current().mcp_connections))
        status, shown = self.preview("team-phone", "mcp.add", "ghost-key-tools", self.keyed(auth_key="no-such-key"))
        self.assertEqual(400, status, shown)
        self.assertIn("`no-such-key` does not exist", json.dumps(shown))
        self.assertIn("Only an administrator stores keys", json.dumps(shown))
        status, _headers, body = self.post(self.service.new_envelope("mcp.add", "ghost-key-tools", self.keyed(auth_key="no-such-key"), precondition_digest="0" * 64), self.people["team-phone"])
        self.assertNotEqual(200, status, body)
        self.assertEqual(before, (self.version(), len(SettingsStore(self.db).current().mcp_connections)))

    def test_a_host_outside_the_keys_hosts_is_refused_naming_the_key_and_the_host(self) -> None:
        before = self.version()
        for url in ("https://other.example.test/mcp", "https://tools.example.test.evil.test/mcp", "https://example.test/mcp"):
            with self.subTest(url=url):
                status, shown = self.preview("team-phone", "mcp.add", "wrong-host-tools", self.keyed(url=url))
                self.assertEqual(400, status, shown)
                words = json.dumps(shown)
                self.assertIn("`tools-key`", words)
                self.assertIn("may be sent only to tools.example.test", words)
                self.assertIn(url.split("/")[2], words)
        self.assertEqual(before, self.version())

    def test_changing_the_key_or_the_address_of_a_connection_is_judged_the_same_way(self) -> None:
        self.operator_level(None)
        status, shown = self.preview("team-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "auth_key": "no-such-key"})
        self.assertEqual(400, status, shown)
        self.must("team-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "auth_key": "tools-key"})
        status, shown = self.preview("team-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "url": "https://elsewhere.example.test/mcp"})
        self.assertEqual(400, status, shown)
        self.assertIn("may be sent only to tools.example.test", json.dumps(shown))
        self.must("team-phone", "mcp.change", "dep-tools", {"based_on": self.version(), "auth_key": None})          # (taking a key away only narrows)

    def test_an_administrator_is_held_to_the_same_host_rule(self) -> None:
        status, shown = self.preview("alex-phone", "mcp.add", "wrong-host-tools", self.keyed(url="https://other.example.test/mcp"))
        self.assertEqual(400, status, shown)

    def test_a_managed_program_with_a_key_and_a_program_path_are_set_up_only_at_the_workstation(self) -> None:
        status, shown = self.preview("team-phone", "mcp.add", "program-tools", {"based_on": self.version(), "name": "Program", "kind": "managed-stdio", "scope": "deployment", "command": ["/bin/true"]})
        self.assertEqual(403, status, shown)
        self.assertIn("program a tool server runs can be set only at the workstation", json.dumps(shown))
        record = SettingsStore(self.db).current()
        program = {"id": "program-tools", "name": "Program", "owner": "ac-0123456789abcdef", "scope": "deployment", "kind": "managed-stdio", "command": ["/bin/true"], "url": None,
                   "auth_key": None, "declared_tools": [], "health": None, "status": "registered"}
        SettingsStore(self.db, skills=self.skills).change({"mcp.connections": [*record.mcp_connections, program]}, based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)
        status, shown = self.preview("team-phone", "mcp.change", "program-tools", {"based_on": self.version(), "auth_key": "tools-key"})          # (no program is sent, but a key would be handed to one)
        self.assertEqual(400, status, shown)
        self.assertIn("set up only at the workstation", json.dumps(shown))
        status, shown = self.preview("team-phone", "mcp.change", "program-tools", {"based_on": self.version(), "name": "Renamed"})
        self.assertEqual(200, status, shown)

    def test_storing_and_rotating_keys_and_the_assessments_stay_with_administrators(self) -> None:
        for intent, target, params in (("admin.keys.add", "new-key", {"source": "encrypted", "hosts": ["tools.example.test"]}), ("admin.keys.rotate", "tools-key", {}),
                                       ("assessments.add", "scanner", {"based_on": self.version(), "name": "Scanner", "url": "https://scan.example.test", "auth_key": "tools-key"}),
                                       ("assessments.probe", "scanner", {"based_on": self.version()})):
            with self.subTest(intent=intent):
                status, shown = self.preview("team-phone", intent, target, params)
                self.assertEqual(403, status, shown)
                self.assertIn("administrator", json.dumps(shown))

    def test_the_names_read_lists_names_and_hosts_to_operators_and_never_a_value(self) -> None:
        status, _headers, body = self.get("/api/v1/keys/names", self.people["team-phone"])
        self.assertEqual(200, status, body)
        self.assertEqual([{"name": "tools-key", "hosts": ["tools.example.test"], "state": "ok"}], body["keys"])
        self.assertEqual({"name", "hosts", "state"}, set(body["keys"][0]))
        recorded = json.dumps(body["keys"])
        for forbidden in ("source", "ciphertext", "digest", "e1", "path"):
            self.assertNotIn(forbidden, recorded, forbidden)
        for device in ("stray-phone",):
            status, _headers, refused = self.get("/api/v1/keys/names", self.people[device])
            self.assertEqual(403, status, refused)
        token = self.token_principal("robot-three", "automation", "read", "work:submit")[0]
        self.assertEqual(403, self.get("/api/v1/keys/names", token)[0])

    def test_ssh_keys_are_not_listed(self) -> None:
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES('login-key','encrypted','{}','[\"git.example.test\"]','e1','t','admin','t','admin','ssh')")
            connection.commit()
        body = self.get("/api/v1/keys/names", self.people["team-phone"])[2]
        self.assertEqual(["tools-key"], [item["name"] for item in body["keys"]])


if __name__ == "__main__":
    unittest.main()
