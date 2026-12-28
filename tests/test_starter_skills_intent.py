"""FC-45b2: starter skills appear as offers, and ``skills.add_starter`` (an administrator's) turns one on (D4, D5; acceptance 1, 2, 3, 3a, 4, 5a, 6).

* a fresh install registers nothing and offers the three starters (``kind`` ``starter``); only an administrator can turn one on;
* turning one on is one settings write (the entry and one allow assignment to the chosen target), bound to ``(id, version, manifest digest)``, after the package checks passed for every kind of agent tool;
* a failing check, a tampered installed file, a missing target or a stale plan refuses it and stores nothing;
* a populated database from before this release is unchanged by it: only derived offers appear;
* after it is turned on a starter is an ordinary skill (disable, enable, unassign, remove); removing it brings the offer back.
"""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import skill_assignments as assignments
from forgecommand import skill_lint
from forgecommand import starter_skills as starters
from forgecommand.intents import IntentError, IntentForbidden, IntentInvalid, IntentPreconditionFailed, local_principal
from forgecommand.settings_store import SKILL_ASSIGNMENTS, SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore, by_id
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.intent_world import REPOSITORY
from tests.test_registry_rights import RightsWorld
from tests.test_settings_cli import SECOND
from tests.test_skill_cli import SkillWorld

OFFERS = "/api/v1/skills/offers"
INTENT = "skills.add_starter"
FIRST, SECOND_STARTER, THIRD = (row[0] for row in starters.CURRENT)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StarterHelpers:
    """Mixed into a world: the offers, the plan and the turn-on as a given principal, and proof that a refusal stored nothing."""

    def start_identity(self) -> None:
        patcher = patch.object(skill_lint, "adapter_identity", lambda settings, kind, **_: "ab" * 32)
        patcher.start()
        self.addCleanup(patcher.stop)

    def settings_now(self):
        return SettingsStore(self.db).current()

    def offers(self, device: str = "alex-phone") -> list[dict]:
        status, _headers, body = self.get(OFFERS, self.people[device])
        self.assertEqual(200, status, body)
        return body["offers"]

    def starter_offers(self, device: str = "alex-phone") -> dict[str, dict]:
        return {item["id"]: item for item in self.offers(device) if item.get("kind") == "starter"}

    def params(self, target: str | None = "deployment", **over) -> dict:
        given = {"based_on": self.settings_now().version, **({} if target is None else {"target": target})}
        return {**given, **over}

    def plan(self, who, skill: str, **over) -> dict:
        return self.service.preview(who, INTENT, skill, self.params(**over))

    def turn_on(self, who, skill: str, target: str | None = "deployment", **over) -> dict:
        params = self.params(target, **over)
        digest = self.service.precondition_digest(INTENT, skill, params)
        return self.service.submit(who, self.service.new_envelope(INTENT, skill, params, precondition_digest=digest))

    def store_objects(self) -> list[str]:
        directory = Path(self.controller.settings.runtime_dir) / "skills"
        return sorted(item.name for item in directory.iterdir()) if directory.is_dir() else []

    def kept(self):
        record = self.settings_now()
        return (record.version, record.skills, record.skill_assignments, self.store_objects(), [tuple(row) for row in self.db.query("SELECT * FROM skill_lint_verdicts")])

    def refused(self, who, skill: str, target: str | None = "deployment", **over) -> str:
        """The plain refusal (at the preview, or when it is carried out) and proof that nothing was stored."""
        before = self.kept()
        try:
            outcome = self.turn_on(who, skill, target, **over)
        except IntentError as exc:
            message = str(exc)
        else:
            self.assertEqual("FAILED", outcome["outcome"], outcome)
            message = outcome["error"]["message"]
        self.assertEqual(before, self.kept())
        return message

    def effective(self, project: str) -> dict[str, bool]:
        record = self.settings_now()
        rows = assignments.resolve(record.skills, record.mcp_connections, record.skill_assignments, {"project": project, "role": None, "account": None, "agent": None})
        return {assignments.split_subject(subject)[1]: allowed for subject, allowed, _reason in rows if subject.startswith("skill:")}


class FreshInstallTests(StarterHelpers, AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.start_identity()
        self.workstation_principal = local_principal(self.state_dir)

    def test_a_fresh_install_registers_nothing_and_offers_the_three_starters(self) -> None:
        self.assertEqual(([], []), (self.settings_now().skills, self.settings_now().skill_assignments))
        before = self.settings_now().version
        offered = self.starter_offers()
        self.assertEqual({FIRST, SECOND_STARTER, THIRD}, set(offered))
        item = offered[FIRST]
        self.assertEqual(("starter", "Careful change", "1", True), (item["kind"], item["name"], item["version"], item["can_enable"]))
        self.assertTrue(item["description"])
        self.assertIn("Written by the ForgeCommand team. Off until an administrator turns it on.", item["words"])
        self.assertIn("it grants no permission", item["words"])
        self.assertEqual({}, {skill: allowed for skill, allowed in self.effective(REPOSITORY).items() if allowed})
        self.assertEqual(before, self.settings_now().version)

    def test_only_an_administrator_sees_it_as_something_they_can_turn_on(self) -> None:
        operator = self.starter_offers("team-phone")
        self.assertEqual({FIRST, SECOND_STARTER, THIRD}, set(operator))
        self.assertEqual({False}, {item["can_enable"] for item in operator.values()})
        self.assertEqual({True}, {item["can_enable"] for item in self.starter_offers("alex-phone").values()})

    def test_an_operator_is_refused_in_plain_words_naming_an_administrator_and_nothing_changes(self) -> None:
        before = self.kept()
        with self.assertRaises(IntentForbidden) as caught:
            self.plan(self.principal("team-phone"), FIRST)
        self.assertIn("only an administrator can do it", str(caught.exception))
        with self.assertRaises(IntentForbidden):
            self.turn_on(self.principal("team-phone"), FIRST)
        self.assertEqual(before, self.kept())

    def test_an_administrator_signed_in_with_a_session_turns_one_on_and_is_its_owner(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        outcome = self.turn_on(self.principal("alex-phone"), FIRST)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual("alex-phone", by_id(self.settings_now().skills)[FIRST]["owner"])
        self.assertEqual({SECOND_STARTER, THIRD}, set(self.starter_offers()))

    def test_the_target_is_required_and_must_be_the_deployment_or_a_registered_project(self) -> None:
        for target in (None, "", "role:reviewer", "account:x", "project:", "everyone", 3):
            with self.subTest(target=target), self.assertRaises(IntentInvalid) as caught:
                self.plan(self.workstation_principal, FIRST, target=target)
            self.assertIn("There is no default", str(caught.exception))
        self.assertIn("is not registered", self.refused(self.workstation_principal, FIRST, "project:nowhere/else"))

    def test_an_unknown_starter_is_refused(self) -> None:
        with self.assertRaises(IntentInvalid) as caught:
            self.plan(self.workstation_principal, "not-a-starter")
        self.assertIn("not a starter skill this release ships", str(caught.exception))

    def test_a_stale_settings_version_is_refused(self) -> None:
        shown = self.plan(self.workstation_principal, FIRST, based_on=self.settings_now().version + 5)
        self.assertTrue(shown["preview"]["blocked"])
        self.assertIn("changed", shown["preview"]["blocked"].lower())
        self.assertTrue(self.refused(self.workstation_principal, FIRST, based_on=self.settings_now().version + 5))


class TurnOnTests(StarterHelpers, RightsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.start_identity()

    def test_the_plan_says_what_is_stored_who_gets_it_that_nothing_else_changes_and_how_to_turn_it_off(self) -> None:
        shown = self.plan(self.workstation, FIRST)["preview"]
        text = "\n".join(shown["changes"])
        self.assertIsNone(shown["blocked"])
        self.assertIn("Stored: the starter skill Careful change", text)
        self.assertIn("every agent task in this installation", text)
        self.assertIn("Permissions, the sandbox and tool policy do not change", text)
        self.assertIn(f"forgecommand skill disable {FIRST}", text)
        self.assertIn("(allow)", text)          # (the assignment is its own line of the settings plan)
        project = "\n".join(self.plan(self.workstation, SECOND_STARTER, target=f"project:{REPOSITORY}")["preview"]["changes"])
        self.assertIn(f"agent tasks in the project {REPOSITORY} only", project)

    # ---- P12-01: a skill that is allowed stops steps on another machine, so the plan says so when one is approved
    def approve_machine(self, machine_id: str = "example-machine") -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json) VALUES(?,'SSH','APPROVED','PASSED','2026-10-01T00:00:00+00:00','2026-10-01T00:00:00+00:00','{}')", (machine_id,))

    def warnings_of(self, intent: str, skill: str, **params) -> str:
        given = {"based_on": self.settings_now().version, **params}
        return "\n".join(self.service.preview(self.workstation, intent, skill, given)["preview"]["warnings"])

    def test_the_plan_warns_about_other_machines_only_when_one_is_approved_and_names_both_commands(self) -> None:
        self.assertNotIn("another machine", "\n".join(self.plan(self.workstation, FIRST)["preview"]["warnings"]))
        self.approve_machine()
        text = "\n".join(self.plan(self.workstation, FIRST)["preview"]["warnings"])
        self.assertIn("Steps that run on another machine will not start while this skill is allowed", text)
        self.assertIn(f"forgecommand skill unassign {FIRST} --to TARGET", text)
        self.assertIn(f"forgecommand skill assign {FIRST} --to project:REPOSITORY --deny", text)

    def test_assign_and_enable_warn_with_an_approved_machine_and_a_deny_assignment_does_not(self) -> None:
        self.assertEqual("SUCCEEDED", self.turn_on(self.workstation, FIRST)["outcome"])
        where = f"project:{REPOSITORY}"
        self.assertNotIn("another machine", self.warnings_of("skills.assign", FIRST, to=where))
        self.approve_machine()
        self.assertIn("another machine", self.warnings_of("skills.assign", FIRST, to=where))
        self.assertNotIn("another machine", self.warnings_of("skills.assign", FIRST, to=where, effect="deny"))
        self.assertNotIn("another machine", self.warnings_of("skills.change", FIRST, status="disabled"))
        self.assertIn("another machine", self.warnings_of("skills.change", FIRST, status="enabled"))

    def test_turning_one_on_for_the_deployment_is_one_write_an_entry_and_one_allow(self) -> None:
        before_version = self.settings_now().version
        outcome = self.turn_on(self.workstation, FIRST)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        record = self.settings_now()
        self.assertEqual(before_version + 1, record.version)          # (one settings write)
        row = starters.pinned(FIRST)
        entry = by_id(record.skills)[FIRST]
        self.assertEqual({"id": FIRST, "name": row[1], "version": row[2], "digest": row[3], "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [],
                          "owner": entry["owner"], "scope": "deployment", "provenance": {"kind": "shipped", "ref": starters.ref(FIRST, row[2])}, "status": "enabled"}, entry)
        self.assertTrue(entry["owner"].startswith("local:uid:"))
        self.assertEqual([{"subject": f"skill:{FIRST}", "target": "deployment", "effect": "allow"}], [item for item in record.skill_assignments if item["subject"] == f"skill:{FIRST}"])
        self.assertTrue(SkillStore(self.controller.settings.runtime_dir).has(row[3]))
        self.assertEqual({"PASS"}, {item["verdict"] for item in outcome["result"]["lint"]})          # (the check verdicts are recorded)
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM skill_lint_verdicts")))
        self.assertTrue(self.effective(REPOSITORY)[FIRST])
        self.assertTrue(self.effective(SECOND)[FIRST])
        self.assertNotIn(FIRST, self.starter_offers())
        self.assertEqual({SECOND_STARTER, THIRD}, set(self.starter_offers()))

    def test_turning_one_on_for_one_project_gives_it_to_that_project_only(self) -> None:
        self.assertEqual("SUCCEEDED", self.turn_on(self.workstation, SECOND_STARTER, f"project:{REPOSITORY}")["outcome"])
        self.assertEqual([{"subject": f"skill:{SECOND_STARTER}", "target": f"project:{REPOSITORY}", "effect": "allow"}],
                         [item for item in self.settings_now().skill_assignments if item["subject"] == f"skill:{SECOND_STARTER}"])
        self.assertEqual("deployment", by_id(self.settings_now().skills)[SECOND_STARTER]["scope"])
        self.assertTrue(self.effective(REPOSITORY)[SECOND_STARTER])
        self.assertFalse(self.effective(SECOND)[SECOND_STARTER])

    def test_a_catalog_tuple_swapped_between_the_plan_and_the_confirmation_is_stale(self) -> None:
        params = self.params()
        digest = self.service.precondition_digest(INTENT, FIRST, params)
        row = starters.pinned(FIRST)
        swapped = tuple((item[0], item[1], "2", item[3]) if item[0] == FIRST else item for item in starters.CURRENT)
        before = self.kept()
        with patch.object(starters, "CURRENT", swapped), self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.workstation, self.service.new_envelope(INTENT, FIRST, params, precondition_digest=digest))
        self.assertEqual(before, self.kept())
        self.assertEqual("1", row[2])

    def test_a_failing_check_for_any_kind_of_agent_tool_refuses_it_and_stores_nothing(self) -> None:
        kinds = skill_lint.reachable_kinds({})
        self.assertGreaterEqual(len(kinds), 2)
        real = skill_lint.lint_package
        for failing in kinds:
            def lint(files, **kwargs):
                if kwargs["adapter_kind"] == failing:
                    return skill_lint.LintResult(skill_lint.VERDICT_FAIL, ({"rule": "format", "severity": skill_lint.FAILURE, "message": "A finding for the test."},))
                return real(files, **kwargs)
            with self.subTest(kind=failing), patch.object(skill_lint, "lint_package", lint):
                message = self.refused(self.workstation, FIRST)
                self.assertIn(failing, message)
                self.assertIn("did not pass its checks", message)
                self.assertIn("Nothing was changed", message)

    def test_a_tampered_installed_file_refuses_it_and_stores_nothing(self) -> None:
        wrong = tuple((item[0], item[1], item[2], "0" * 64) if item[0] == FIRST else item for item in starters.CURRENT)
        with patch.object(starters, "CURRENT", wrong):
            message = self.refused(self.workstation, FIRST)
            self.assertIn("are not the ones this release was built with", message)
            offer = self.starter_offers()[FIRST]
            self.assertFalse(offer["can_enable"])
            self.assertIn("Reinstall ForgeCommand", offer["words"])

    def test_a_second_turn_on_is_refused_and_an_id_another_skill_uses_is_a_clash(self) -> None:
        self.assertEqual("SUCCEEDED", self.turn_on(self.workstation, FIRST)["outcome"])
        self.assertIn("already turned on", self.refused(self.workstation, FIRST))
        registry = SettingsStore(self.db, skills=SkillStore(self.controller.settings.runtime_dir))
        other = {**by_id(self.settings_now().skills)["dep-skill"], "id": SECOND_STARTER, "name": "Mine"}
        registry.change({SKILLS_REGISTRY: [*self.settings_now().skills, other]}, based_on=self.settings_now().version, actor="test", reason="fixture", may_remove_lock=False)
        offer = self.starter_offers()[SECOND_STARTER]
        self.assertFalse(offer["can_enable"])
        self.assertEqual("The id is already used by another skill; remove that one to use the starter.", offer["words"])
        self.assertIn("The id is already used by another skill", self.refused(self.workstation, SECOND_STARTER))

    def test_disable_enable_unassign_and_remove_work_as_for_any_skill_and_remove_brings_the_offer_back(self) -> None:
        self.assertEqual("SUCCEEDED", self.turn_on(self.workstation, FIRST)["outcome"])

        def run(intent: str, params: dict) -> dict:
            body = {"based_on": self.settings_now().version, **params}
            digest = self.service.precondition_digest(intent, FIRST, body)
            outcome = self.service.submit(self.workstation, self.service.new_envelope(intent, FIRST, body, precondition_digest=digest))
            self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
            return outcome

        run("skills.change", {"status": "disabled"})
        self.assertEqual("disabled", by_id(self.settings_now().skills)[FIRST]["status"])
        self.assertFalse(self.effective(REPOSITORY)[FIRST])
        self.assertNotIn(FIRST, self.starter_offers())          # (a disabled starter is an ordinary entry, not an offer)
        run("skills.change", {"status": "enabled"})
        self.assertTrue(self.effective(REPOSITORY)[FIRST])
        run("skills.unassign", {"to": "deployment"})
        self.assertFalse(self.effective(REPOSITORY)[FIRST])
        self.assertNotIn(FIRST, self.starter_offers())
        run("skills.remove", {})
        self.assertNotIn(FIRST, by_id(self.settings_now().skills))
        self.assertIn(FIRST, self.starter_offers())
        self.assertEqual("SUCCEEDED", self.turn_on(self.workstation, FIRST)["outcome"])          # (it can be turned on again)


class UpgradeTests(StarterHelpers, RightsWorld):
    def test_a_populated_database_from_before_this_release_is_unchanged_and_only_offers_appear(self) -> None:
        self.start_identity()
        registry = SettingsStore(self.db, skills=SkillStore(self.controller.settings.runtime_dir))
        registry.change({SKILLS_REGISTRY: [{**item, "status": "enabled"} for item in self.settings_now().skills],
                         SKILL_ASSIGNMENTS: [{"subject": "skill:dep-skill", "target": "deployment", "effect": "allow"}, {"subject": "skill:proj-skill", "target": f"project:{REPOSITORY}", "effect": "allow"}]},
                        based_on=self.settings_now().version, actor="test", reason="a populated database from before FC-45", may_remove_lock=False)
        snapshot = (self.kept(), self.effective(REPOSITORY), self.effective(SECOND), len(self.db.query("SELECT 1 FROM controller_settings_versions")))
        offers = self.offers()
        self.assertEqual({FIRST, SECOND_STARTER, THIRD}, {item["id"] for item in offers if item["kind"] == "starter"})
        self.assertEqual([], [item for item in offers if item["kind"] != "starter"])          # (the existing skills are not agent-created, so nothing else is offered)
        self.assertEqual(snapshot, (self.kept(), self.effective(REPOSITORY), self.effective(SECOND), len(self.db.query("SELECT 1 FROM controller_settings_versions"))))
        self.assertEqual({"dep-skill": True, "proj-skill": True, "other-skill": False}, self.effective(REPOSITORY) | {"other-skill": False})
        self.assertEqual({"dep-skill", "proj-skill", "other-skill"}, set(by_id(self.settings_now().skills)))


class CommandLineTests(SkillWorld):
    def test_add_starter_plans_and_confirms_like_the_other_skill_commands(self) -> None:
        with self.assertRaises(SystemExit):          # (the target has no default)
            self.cli("skill", "add-starter", FIRST, "--plan")
        self.assertEqual(0, self.version())
        digest = self.plan("skill", "add-starter", FIRST, "--target", "deployment")
        self.assertEqual(0, self.version())
        code, out, err = self.cli("skill", "add-starter", FIRST, "--target", "deployment", "--confirm", digest)
        self.assertEqual(0, code, out + err)
        entry = by_id(self.record().skills)[FIRST]
        self.assertEqual(("shipped", "enabled"), (entry["provenance"]["kind"], entry["status"]))
        self.assertEqual([{"subject": f"skill:{FIRST}", "target": "deployment", "effect": "allow"}], self.record().skill_assignments)


if __name__ == "__main__":
    unittest.main()
