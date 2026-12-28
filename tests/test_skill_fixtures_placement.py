"""FC-23.3 repair cycle 1 (planner decision 5): files under ``fixtures/`` are kept in a skill package for the fixture checks and are never placed in a working copy, for any step.

* ``skill_adapters.placeable`` drops them before the adapter runs, so the frozen listing, the placement, the verification and the checks never see them.
* A skill with no fixtures is prepared and placed exactly as before (the output digest is the package digest).
* A script under ``fixtures/`` cannot be approved.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from forgecommand import skill_adapters, skill_lint
from forgecommand.admin_errors import AdminInvalid
from forgecommand.documents import SKILL_PATH
from forgecommand.registry_intents import RegistryIntents
from forgecommand.skill_store import SkillStore, is_fixture_path
from tests import fast_fixtures
from tests.skill_fixture_world import package_files
from tests.test_skill_loading import LoadingWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FilterTests(unittest.TestCase):
    FILES = {path: text.encode() for path, text in package_files().items()}

    def test_a_path_is_a_fixture_path_only_under_the_fixtures_folder(self) -> None:
        self.assertEqual([True, True, False, False, False], [is_fixture_path(path) for path in ("fixtures/a/fixture.json", "fixtures/x", "fixtures", "notes/fixtures/a", "fixtures.md")])

    def test_the_filter_drops_fixtures_and_nothing_else_and_is_deterministic(self) -> None:
        kept = skill_adapters.placeable(self.FILES)
        self.assertEqual(["SKILL.md"], sorted(kept))
        self.assertEqual(kept, skill_adapters.placeable(dict(reversed(list(self.FILES.items())))))
        plain = {"SKILL.md": b"# s\n", "notes/usage.md": b"x\n", "scripts/a.py": b"print(1)\n"}
        self.assertEqual(plain, skill_adapters.placeable(plain))

    def test_every_kind_is_prepared_without_fixtures_and_a_skill_without_fixtures_is_unchanged(self) -> None:
        plain = {"SKILL.md": b"# s\n", "notes/usage.md": b"x\n"}
        for kind in sorted(skill_lint.ADAPTER_TOOLS):
            with self.subTest(kind):
                prepared = skill_adapters.prepare(self.FILES, kind)
                self.assertEqual(["SKILL.md"], sorted(prepared.files))
                same = skill_adapters.prepare(plain, kind)
                self.assertEqual(plain, same.files)
                self.assertEqual(skill_adapters.output_digest(plain), same.output_digest)

    def test_a_script_under_fixtures_cannot_be_approved(self) -> None:
        with self.assertRaisesRegex(AdminInvalid, "is a fixture file.*never placed.*cannot be approved.*Nothing was changed"):
            RegistryIntents._validate_command("approve_command", {"asset": "fixtures/add-notes-line/seed/tool.py", "arguments": [["{path}"]]})
        RegistryIntents._validate_command("approve_command", {"asset": "scripts/tool.py", "arguments": [["{path}"]]})


class OrdinaryRunTests(LoadingWorld):
    def test_a_skill_with_fixtures_places_no_fixture_path_and_passes_verification(self) -> None:
        files = {**package_files(), "notes/usage.md": "Use it.\n"}
        entry = self.register("with-fixtures", files)
        self.assign("skill:with-fixtures", "deployment")
        _plan_id, task_id = self.plan()
        receipt = self.dispatch(task_id)
        packet = self.packet_of(receipt["attempt_id"])
        (skill,) = packet["capabilities"]["skills"]
        self.assertEqual(entry["digest"], skill["digest"])
        self.assertEqual(["SKILL.md", "notes/usage.md"], [item["path"] for item in skill["files"]])      # (the frozen listing)
        tree = self.skill_tree(Path(receipt["worktree_path"]))
        self.assertEqual({"with-fixtures/SKILL.md", "with-fixtures/notes/usage.md"}, set(tree))        # (the placement)
        self.assertFalse((Path(receipt["worktree_path"]) / SKILL_PATH / "with-fixtures" / "fixtures").exists())
        from forgecommand import skill_loading
        from forgecommand.documents import Documents
        listing = skill_loading.verification_listing(packet["capabilities"])
        self.assertFalse([item for item in listing if "/fixtures/" in item["path"]])
        self.assertIsNone(Documents.verify_reference_files(Path(receipt["worktree_path"]), [], listing))       # (verification finds exactly the listed files)

    def test_a_skill_without_fixtures_is_placed_byte_for_byte_as_stored(self) -> None:
        self.register("plain-skill")
        self.assign("skill:plain-skill", "deployment")
        _plan_id, task_id = self.plan()
        receipt = self.dispatch(task_id)
        stored = SkillStore(self.runtime).read_package(self.packet_of(receipt["attempt_id"])["capabilities"]["skills"][0]["digest"])
        placed = {path.split("/", 1)[1]: text.encode() for path, text in self.skill_tree(Path(receipt["worktree_path"])).items()}
        self.assertEqual(stored, placed)


if __name__ == "__main__":
    unittest.main()
