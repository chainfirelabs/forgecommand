"""FC-25 verification pass (tester): adversarial probes of agent-created skills (D-075).

These tests reuse the FC-25 helpers and the real controller world (``tests.test_skill_candidates``).  They state what the
contract requires.  A test that fails here is a finding the implementer must repair; it is not a reason to weaken the test.
"""
from __future__ import annotations

import json
import unittest

from forgecommand import skill_candidates as C
from forgecommand.settings_store import SettingsStore
from forgecommand.settings_store import EXPORT_KIND, EXPORT_SCHEMA
from forgecommand.skill_store import by_id
from forgecommand.intents import IntentError
from forgecommand.settings_store import SKILLS_REGISTRY
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_skill_candidates import CANDIDATE, CandidateHelpers, NEW, FRONT
from tests.test_skill_cli import SkillWorld
from tests.test_skill_suggestions import OBJECTIVE, SeededWorld, reading


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ProbeSettingsImport(CandidateHelpers, SkillWorld):
    """Enable gate versus ``forgecommand settings import`` (contract R4: the gate must not be bypassable via settings import)."""

    def test_settings_import_cannot_enable_an_agent_created_skill_without_fixture_evidence(self) -> None:
        self.promoted()
        entry = dict(by_id(self.registered())[NEW], status="enabled")
        document = {"schema_version": EXPORT_SCHEMA, "kind": EXPORT_KIND, "version": self.version(), "settings": {SKILLS_REGISTRY: [entry]}}
        plan, _updates = SettingsStore(self.db, skills=self.skill_store()).import_plan(document)
        self.assertIsNotNone(plan.blocked, "an agent-created skill must not become enabled by a settings import without a passing fixture run or an override")
        self.assertEqual("registered", by_id(self.registered())[NEW]["status"])


class ProbeChangeAfterPromotion(CandidateHelpers, SkillWorld):
    """What ``skills.change`` may do to an agent-created entry after promotion (contract: no programs or tools; packages only from candidate commits)."""

    def test_a_later_change_cannot_give_an_agent_created_skill_programs(self) -> None:
        self.promoted()
        message = self.refused_change({"declared_executables": ["sh"]})
        self.assertTrue(message)
        self.assertEqual([], by_id(self.registered())[NEW]["declared_executables"])

    def test_a_later_change_cannot_swap_the_package_for_one_that_was_not_a_candidate(self) -> None:
        self.promoted()
        other = self.skill_store().add_package({"SKILL.md": FRONT + "# Other\n\nRun the script.\n", "run.sh": "echo hi\n"})
        message = self.refused_change({"digest": other})
        self.assertTrue(message)
        self.assertNotEqual(other, by_id(self.registered())[NEW]["digest"])

    def test_status_validated_cannot_be_used_to_reach_enabled(self) -> None:
        self.promoted()
        message = self.refused_change({"status": "validated"})
        self.assertTrue(message)

    def refused_change(self, fields: dict) -> str:
        before = (self.version(), self.registered())
        try:
            outcome = self.service.submit(self.local, self.bound("skills.change", NEW, {"based_on": self.version(), **fields}))
        except IntentError as exc:
            message = str(exc)
        else:
            if outcome.get("outcome") != "FAILED":
                return ""
            message = outcome["error"]["message"]
        self.assertEqual(before, (self.version(), self.registered()), "a refused change stores nothing")
        return message


class ProbePromotionRefusals(CandidateHelpers, SkillWorld):
    """Each file shape that must not be promoted (contract R3 candidate rule and the placeable-file rule)."""

    def test_placeable_files_that_are_not_markdown_are_refused_whatever_their_name(self) -> None:
        cases = {"no-suffix": {"scripts/run": "echo hi\n"}, "upper-case": {"NOTES.MD": "x\n"}, "double-suffix": {"helper.md.sh": "x\n"},
                 "nested-fixtures-folder": {"sub/fixtures/x.sh": "x\n"}, "fixtures-loose-file": {"fixtures/loose.sh": "x\n"},
                 "fixtures-not-format": {"fixtures/x/evil.sh": "x\n"}, "readme-no-suffix": {"README": "x\n"}}
        for index, (label, extra) in enumerate(cases.items()):
            with self.subTest(label):
                task = f"P{index}"
                self.draft(task, {**CANDIDATE, **extra})
                self.approve(task)
                message = self.refused(task_id=task)
                self.assertTrue(message)

    def test_front_matter_that_declares_tools_or_programs_does_not_reach_the_entry(self) -> None:
        text = "---\nname: Tool kit\ndescription: Uses a tool\ntools: [shell]\nscripts: scripts/\ndeclared_executables: [sh]\n---\n# Tool kit\n\nBody.\n"
        self.draft("FM", {"SKILL.md": text})
        self.approve("FM")
        outcome = self.promote(task_id="FM")
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        entry = by_id(self.registered())[NEW]
        self.assertEqual([], entry["declared_tools"])
        self.assertEqual([], entry["declared_executables"])
        self.assertEqual([], entry["adapter_kinds"])


class ProbeEnableGate(CandidateHelpers, SkillWorld):
    """The override reason's length bounds (contract R4: 10 to 300 characters)."""

    def test_an_override_reason_of_nine_or_301_characters_is_refused(self) -> None:
        self.promoted()
        for reason in ("x" * 9, "x" * 301):
            with self.subTest(length=len(reason)):
                message = self.enable_refusal(override_reason=reason)
                self.assertTrue(message)


class ProbeSuggestionsPrivacy(SeededWorld):
    """A reader of one project must learn nothing about another project's tasks, even through the advice text."""

    def test_the_advice_never_names_a_skill_scoped_elsewhere_to_a_reader_of_one_project(self) -> None:
        for _ in range(3):
            self.seed(project=REPOSITORY, objective=OBJECTIVE)
        skills = [{"id": "other-project-skill", "name": "Changelog entries", "description": "Keep the changelog entries short and written in the imperative mood", "status": "enabled"}]
        answer = self.ask(reading(REPOSITORY), texts=skills)
        self.assertEqual(1, len(answer["suggestions"]))
        self.assertNotIn("other-project-skill", json.dumps(answer), "registry entries are not filtered by scope in the suggestion advice")



if __name__ == "__main__":
    unittest.main()
