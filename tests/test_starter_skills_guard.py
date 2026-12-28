"""FC-45b1: the settings store guards the ``shipped`` provenance kind on every write path (D6; acceptance 5 and 5b).

A skill marked ``shipped`` must carry a ``(ref, digest)`` pair the product's catalog knows; the mark never moves to or from another skill; the package is never replaced; it declares no program, tool or
agent tool kind; a status-only change is not judged against the catalog again; and no variant is adopted for it (by intent or by an imported ``skills.variants``).  The same rules hold for a settings
import, because the guard lives in ``SettingsStore`` and not in an intent.
"""
from __future__ import annotations

import unittest
from typing import Any
from unittest.mock import patch

from forgecommand import settings_store as settings_module
from forgecommand import skill_adapters
from forgecommand import skill_store as store
from forgecommand import skill_variants as V
from forgecommand import starter_skills as starters
from forgecommand.intents import IntentError
from forgecommand.runtime import acp as acp_runtime
from forgecommand.settings_store import SKILLS_REGISTRY, SettingsError, SettingsStore
from tests import fast_fixtures
from tests.test_skill_cli import SkillWorld

OWNER = "ac-0123456789abcdef"
STARTER = starters.CURRENT[0]
SKILL = STARTER[0]
REF = starters.ref(STARTER[0], STARTER[2])
DIGEST = STARTER[3]
KIND = acp_runtime.RUNTIME_ADAPTER_ID
NOTHING = "Nothing was changed."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class GuardWorld(SkillWorld):
    def skill_store(self) -> store.SkillStore:
        return store.SkillStore(self.controller.settings.runtime_dir)

    def skills(self) -> SettingsStore:
        return SettingsStore(self.db, skills=self.skill_store())

    def add(self, files: Any) -> str:
        return self.skill_store().add_package(files)

    def starter_package(self, skill_id: str = SKILL) -> str:
        return self.add(starters.load(skill_id))

    def entry(self, **over: Any) -> dict[str, Any]:
        return {"id": SKILL, "name": "Careful change", "version": "1", "digest": DIGEST, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [],
                "owner": OWNER, "scope": "deployment", "provenance": {"kind": "shipped", "ref": REF}, "status": "registered", **over}

    def write(self, updates: dict[str, Any]) -> dict[str, Any]:
        registry = self.skills()
        return registry.change(updates, based_on=registry.current().version, actor="test", reason="fixture", may_remove_lock=False)

    def turn_on(self, **over: Any) -> dict[str, Any]:
        self.starter_package()
        item = self.entry(**over)
        self.write({SKILLS_REGISTRY: [*self.skills().current().skills, item]})
        return item

    def registered(self) -> list[dict[str, Any]]:
        return self.skills().current().skills

    def refused_write(self, updates: dict[str, Any]) -> str:
        """The plain refusal of a direct write, and proof that nothing was stored."""
        before = self.skills().current()
        with self.assertRaises(SettingsError) as caught:
            self.write(updates)
        after = self.skills().current()
        self.assertEqual((before.version, before.skills, before.variants), (after.version, after.skills, after.variants))
        message = str(caught.exception)
        self.assertTrue(message.endswith(NOTHING), message)
        return message

    def replacing(self, **over: Any) -> dict[str, Any]:
        return {SKILLS_REGISTRY: [{**item, **over} if item["id"] == SKILL else item for item in self.registered()]}

    def document(self, **over: Any) -> dict[str, Any]:
        document = self.skills().export()
        document["settings"][SKILLS_REGISTRY] = [{**item, **over} if item["id"] == SKILL else item for item in document["settings"][SKILLS_REGISTRY]]
        return document

    def import_refusal(self, document: dict[str, Any]) -> str:
        before = self.skills().current()
        plan, _updates = self.skills().import_plan(document)
        self.assertIsNotNone(plan.blocked)
        with self.assertRaises(SettingsError):
            self.skills().import_document(document, actor="test", reason="import")
        after = self.skills().current()
        self.assertEqual((before.version, before.skills), (after.version, after.skills))
        return str(plan.blocked)


class ShippedProvenanceTests(GuardWorld):
    def test_the_kind_is_known_and_its_reference_must_match_the_starter_pattern(self) -> None:
        self.assertIn("shipped", store.PROVENANCE_KINDS)
        self.assertIs(starters.REF_PATTERN, store.SHIPPED_REF)
        self.assertEqual("starter:a-b@1.2", store.canonical_skill(self.entry(provenance={"kind": "shipped", "ref": "starter:a-b@1.2"}))["provenance"]["ref"])
        for bad in ("careful-change", "starter:Careful@1", "starter:x", "starter:x@", "starter:x@1 2", "starter:" + "a" * 49 + "@1", "a" * 40, ""):
            with self.subTest(bad), self.assertRaises(store.SkillEntryInvalid) as caught:
                store.canonical_skill(self.entry(provenance={"kind": "shipped", "ref": bad}))
            self.assertTrue(str(caught.exception).endswith(NOTHING))
        with self.assertRaises(store.SkillEntryInvalid):
            store.canonical_skill(self.entry(provenance={"kind": "shipped"}))

    def test_a_starter_entry_the_catalog_knows_is_accepted_and_a_status_change_works(self) -> None:
        self.turn_on()
        self.assertEqual(("shipped", REF), tuple(self.registered()[0]["provenance"].values()))
        for status in ("enabled", "disabled", "enabled"):
            self.write(self.replacing(status=status))
            self.assertEqual(status, self.registered()[0]["status"])

    def test_a_digest_the_catalog_does_not_know_is_refused_for_a_shipped_entry(self) -> None:
        other = self.add({"SKILL.md": "---\nname: Mine\ndescription: Mine.\n---\n# Mine\n"})
        message = self.refused_write({SKILLS_REGISTRY: [self.entry(digest=other)]})
        self.assertIn("starter skill the product ships", message)
        self.assertIn("not one this release knows", message)
        self.starter_package()
        self.assertIn("not one this release knows", self.refused_write({SKILLS_REGISTRY: [self.entry(provenance={"kind": "shipped", "ref": "starter:careful-change@9"})]}))
        self.assertIn("not one this release knows", self.refused_write({SKILLS_REGISTRY: [self.entry(id="write-tests", provenance={"kind": "shipped", "ref": starters.ref("write-tests", "1")})]}))   # (a real ref with another starter's digest)

    def test_a_name_that_matches_a_starter_does_not_make_a_package_shipped(self) -> None:
        other = self.add({"SKILL.md": "---\nname: Mine\ndescription: Mine.\n---\n# Mine\n"})
        item = self.entry(digest=other, provenance={"kind": "imported-file", "ref": "mine.md"})
        self.write({SKILLS_REGISTRY: [item]})          # (an ordinary skill may carry a starter's id; only the mark is guarded)
        self.assertEqual("imported-file", self.registered()[0]["provenance"]["kind"])

    def test_provenance_never_changes_to_or_from_shipped(self) -> None:
        self.turn_on()
        for provenance in ({"kind": "imported-file", "ref": "mine.md"}, {"kind": "url-recorded", "ref": "https://example.test/x"}, {"kind": "shipped", "ref": "starter:write-tests@1"}):
            with self.subTest(provenance):
                self.assertIn("cannot change where it came from", self.refused_write(self.replacing(provenance=provenance)))
        other = self.add({"SKILL.md": "---\nname: Mine\ndescription: Mine.\n---\n# Mine\n"})
        self.write({SKILLS_REGISTRY: [*self.registered(), self.entry(id="mine", digest=other, provenance={"kind": "imported-file", "ref": "mine.md"})]})
        into = {SKILLS_REGISTRY: [{**item, "provenance": {"kind": "shipped", "ref": REF}, "digest": DIGEST} if item["id"] == "mine" else item for item in self.registered()]}
        self.assertIn("cannot change where it came from", self.refused_write(into))

    def test_the_package_of_a_shipped_skill_is_never_replaced(self) -> None:
        self.turn_on()
        other = self.add({"SKILL.md": "---\nname: Mine\ndescription: Mine.\n---\n# Mine\n"})
        message = self.refused_write(self.replacing(digest=other))
        self.assertIn("cannot be replaced", message)
        self.assertIn("Remove the skill and turn it on again", message)
        self.assertEqual(DIGEST, self.registered()[0]["digest"])
        self.write({SKILLS_REGISTRY: []})          # (remove, then turn on again)
        self.turn_on()
        self.assertEqual(DIGEST, self.registered()[0]["digest"])

    def test_a_shipped_entry_declares_no_tools_programs_or_agent_tool_kinds_new_or_changed(self) -> None:
        for field, value in (("declared_tools", ["shell"]), ("declared_executables", ["sh"]), ("adapter_kinds", [KIND])):
            with self.subTest(field, new=True):
                self.starter_package()
                message = self.refused_write({SKILLS_REGISTRY: [self.entry(**{field: value})]})
                self.assertIn(f"`{field}` must stay empty", message)
        self.turn_on()
        for field, value in (("declared_tools", ["shell"]), ("declared_executables", ["sh"]), ("adapter_kinds", [KIND])):
            with self.subTest(field, new=False):
                self.assertIn("must stay empty", self.refused_write(self.replacing(**{field: value})))

    def test_the_same_rules_hold_for_a_settings_import(self) -> None:
        self.turn_on()
        other = self.add({"SKILL.md": "---\nname: Mine\ndescription: Mine.\n---\n# Mine\n"})
        self.assertIn("cannot change where it came from", self.import_refusal(self.document(provenance={"kind": "imported-file", "ref": "mine.md"})))
        self.assertIn("cannot be replaced", self.import_refusal(self.document(digest=other)))
        self.assertIn("must stay empty", self.import_refusal(self.document(declared_tools=["shell"])))
        self.assertIsNone(self.skills().import_plan(self.document(status="disabled"))[0].blocked)          # (a status change by import is still fine)
        self.write({SKILLS_REGISTRY: []})
        self.assertIn("not one this release knows", self.import_refusal(self._with_entry(self.entry(digest=other))))          # (a non-starter digest, marked shipped, in an imported document)
        self.assertIsNone(self.skills().import_plan(self._with_entry(self.entry()))[0].blocked)          # (a real starter is accepted: the package is already stored)

    def _with_entry(self, item: dict[str, Any]) -> dict[str, Any]:
        self.starter_package()
        document = self.skills().export()
        document["settings"][SKILLS_REGISTRY] = [item]
        return document


class ShippedVariantTests(GuardWorld):
    def variant_entry(self) -> dict[str, Any]:
        files = {name: data for name, data in starters.load(SKILL).items()}
        files["SKILL.md"] = files["SKILL.md"] + b"\nOne more line.\n"
        adapter = skill_adapters.for_kind(KIND)
        return V.build_entry(skill=SKILL, source_digest=DIGEST, adapter_kind=KIND, adapter_id=adapter.id, adapter_version=adapter.version, variant_digest=self.add(files),
                             request_id="wp-0123456789abcdef", task_id="task-one", candidate_sha="c" * 40, adopted_by="local:uid:1000", adopted_at="2026-01-01T00:00:00+00:00")

    def test_an_imported_variant_of_a_shipped_skill_is_refused_and_one_of_an_ordinary_skill_is_not(self) -> None:
        self.turn_on()
        document = self.skills().export()
        document["settings"][settings_module.VARIANTS] = [self.variant_entry()]
        message = self.import_refusal(document)
        self.assertIn("starter skill the product ships", message)
        self.assertIn("no variant of it can be adopted", message)
        self.assertTrue(message.endswith(NOTHING))
        self.assertEqual([], self.skills().current().variants)
        # a direct write is refused the same way
        self.assertIn("no variant of it can be adopted", self.refused_write({settings_module.VARIANTS: [self.variant_entry()]}))

    def test_adopting_a_variant_of_a_shipped_skill_by_intent_is_refused_before_anything_is_inspected(self) -> None:
        self.turn_on()
        version = self.skills().current().version
        params = {"based_on": version, "kind": KIND, "task_id": "V1"}
        for call in (lambda: self.service.preview(self.local, "skills.adopt_variant", SKILL, params),
                     lambda: self.service.submit(self.local, self.bound("skills.adopt_variant", SKILL, params))):
            try:
                outcome = call()
            except IntentError as exc:
                message = str(exc)
            else:
                self.assertEqual("FAILED", outcome["outcome"], outcome)
                message = outcome["error"]["message"]
            self.assertIn("starter skill the product ships", message)
            self.assertTrue(message.endswith(NOTHING), message)
        self.assertEqual((version, []), (self.skills().current().version, self.skills().current().variants))


class EarlierCatalogTests(GuardWorld):
    """Acceptance 5b: an entry made at version 1 still turns on and off after the catalog moves to version 2 with version 1 kept as earlier."""

    def moved_catalog(self):
        newer = (STARTER[0], STARTER[1], "2", "f" * 64)
        return (patch.object(starters, "CURRENT", (newer, *starters.CURRENT[1:])), patch.object(starters, "EARLIER", [*starters.EARLIER, (REF, DIGEST)]))

    def test_a_version_one_entry_disables_and_enables_after_the_catalog_moves_on(self) -> None:
        self.turn_on(status="enabled")
        current, earlier = self.moved_catalog()
        with current, earlier:
            self.assertTrue(starters.known_pair(REF, DIGEST))
            self.assertFalse(starters.known_pair(starters.ref(SKILL, "2"), DIGEST))
            self.write(self.replacing(status="disabled"))
            self.assertEqual("disabled", self.registered()[0]["status"])
            self.write(self.replacing(status="enabled"))
            self.assertEqual("enabled", self.registered()[0]["status"])

    def test_a_status_change_is_not_judged_against_the_catalog_at_all(self) -> None:
        self.turn_on(status="enabled")
        with patch.object(starters, "CURRENT", ()), patch.object(starters, "EARLIER", []):          # (even a catalog that no longer names the pair does not stop turning an existing entry off)
            self.assertFalse(starters.known_pair(REF, DIGEST))
            self.write(self.replacing(status="disabled"))
            self.assertEqual("disabled", self.registered()[0]["status"])

    def test_a_new_entry_of_an_unknown_pair_is_still_refused_after_the_move(self) -> None:
        other = self.add({"SKILL.md": "---\nname: Mine\ndescription: Mine.\n---\n# Mine\n"})
        self.starter_package()
        current, earlier = self.moved_catalog()
        with current, earlier:
            self.assertIn("not one this release knows", self.refused_write({SKILLS_REGISTRY: [self.entry(digest=other)]}))
            self.assertIn("not one this release knows", self.refused_write({SKILLS_REGISTRY: [self.entry(provenance={"kind": "shipped", "ref": starters.ref(SKILL, "2")})]}))          # (the new ref with the old digest)


if __name__ == "__main__":
    unittest.main()
