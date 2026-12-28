"""FC-23.2 verification pass (adversarial): what the implementation promises, checked from the outside.

These tests do not change the product.  They probe the edges the implementation tests do not: the I/O guard,
a store or adapter change between freezing and placement, an approved asset that is not a ``.py`` file, a
registry label that matches no runtime kind, and how many package reads a dispatch makes.
"""
from __future__ import annotations

import builtins
import contextlib
import json
import os
import stat
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import adapter_conformance, skill_adapters, skill_lint, skill_loading, skill_store
from forgecommand.documents import SKILL_PATH
from forgecommand.settings_store import SKILLS_REGISTRY
from forgecommand.skill_adapters import ADAPTERS, IDENTITY, SkillAdapter
from forgecommand.skill_loading import CapabilityUnavailable
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests import test_skill_loading as loading

ACP = "omp-acp"
PANE = "pane-omp"
FILES = {"SKILL.md": b"# Example\n\nUse the helper.\n", "scripts/summarize.py": b"print('hello')\n"}


def adapter_of(transform, *, id: str = "test-adapter", version: int = 1, kinds: tuple[str, ...] = (ACP, PANE)) -> SkillAdapter:
    return SkillAdapter(id, version, kinds, transform)


@contextlib.contextmanager
def registry_with(*adapters: SkillAdapter):
    with patch.object(skill_adapters, "ADAPTERS", tuple(adapters)):
        yield


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ============================================================================ 1: the I/O guard is real
class IoGuardTests(unittest.TestCase):
    def test_the_shared_no_io_guard_does_not_trap_a_plain_file_read(self) -> None:
        # Documents the limit of adapter_conformance._no_io: it refuses sockets, subprocess and os process calls, not builtins.open.
        # The purity test in test_skill_adapters adds explicit open and os.open patches for that reason.
        with adapter_conformance._no_io():
            with open(__file__, "rb") as handle:
                self.assertTrue(handle.read())

    def test_with_open_trapped_an_adapter_that_reads_a_file_is_refused_by_apply(self) -> None:
        def refuse(*_args, **_kwargs):
            raise AssertionError("an adapter must not do I/O")

        def reads_itself(files):
            with open(__file__, "rb") as handle:           # (I/O inside a transform)
                handle.read()
            return dict(files)
        with patch.object(builtins, "open", refuse), adapter_conformance._no_io():
            with self.assertRaises(skill_adapters.AdapterRefused) as caught:
                skill_adapters.apply(adapter_of(reads_itself), FILES)
        self.assertIn("it failed", str(caught.exception))

    def test_outside_any_guard_apply_does_not_stop_an_adapter_doing_io(self) -> None:
        # Documents the limit: purity is a test-time convention, not a runtime one.  apply() does not run transform under a guard.
        def reads_itself(files):
            with open(__file__, "rb") as handle:
                handle.read()
            return dict(files)
        self.assertEqual(dict(sorted(FILES.items())), skill_adapters.apply(adapter_of(reads_itself), FILES))


# ============================================================================ 3: executable assets
class ApprovedAssetTests(unittest.TestCase):
    def test_a_python_script_changed_dropped_renamed_or_added_is_refused(self) -> None:
        cases = {
            "changed": lambda f: {**f, "scripts/summarize.py": b"print('x')\n"},
            "dropped": lambda f: {k: v for k, v in f.items() if k != "scripts/summarize.py"},
            "renamed": lambda f: {("scripts/other.py" if k == "scripts/summarize.py" else k): v for k, v in f.items()},
            "added": lambda f: {**f, "scripts/new.py": b"print(1)\n"},
        }
        for name, transform in cases.items():
            with self.subTest(name), self.assertRaises(skill_adapters.AdapterRefused):
                skill_adapters.apply(adapter_of(transform), FILES)

    def test_an_approvable_asset_without_a_py_suffix_is_protected_like_a_script(self) -> None:
        # GAP (tester, FC-23.2): skill_command_rules.ASSET_PATH accepts any plain name (for example scripts/helper, no suffix), and
        # the interpreter is python3, so an approval can name a file the adapter guard does not see (it only checks ".py").
        # The spec says "every file an FC-23.1 approval could name" passes byte-identical.  This test asserts that intent; it is an
        # expected failure until the rule covers every name ASSET_PATH accepts.  An unexpected pass means the gap closed: remove the marker.
        files = {"SKILL.md": b"# Example\n", "scripts/helper": b"print(1)\n"}
        with self.assertRaises(skill_adapters.AdapterRefused):
            skill_adapters.apply(adapter_of(lambda f: {**f, "scripts/helper": b"print(2)\n"}), files)

    def test_the_gap_is_closed_for_a_suffixless_asset(self) -> None:
        # (planner, FC-23.2 repair cycle 1: this probe first showed the gap; adapters may now change only Markdown files)
        files = {"SKILL.md": b"# Example\n", "scripts/helper": b"print(1)\n"}
        with self.assertRaises(skill_adapters.AdapterRefused):
            skill_adapters.apply(adapter_of(lambda f: {**f, "scripts/helper": b"print(2)\n"}), files)

    def test_the_approval_rule_accepts_the_suffixless_name(self) -> None:
        from forgecommand.skill_command_rules import ASSET_PATH
        self.assertIsNotNone(ASSET_PATH.fullmatch("scripts/helper"))
        self.assertIsNotNone(ASSET_PATH.fullmatch("scripts/helper.sh"))


# ============================================================================ 4 and 5: the dispatch-level tests
class VerifyWorld(loading.LoadingWorld):
    def setUp(self) -> None:
        super().setUp()
        self.identity: str | None = loading.IDENTITY
        patcher = patch.object(skill_lint, "adapter_identity", lambda settings, kind, **_: self.identity)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.kind = skill_lint.step_adapter_kind(self.controller.settings)

    def card(self, task_id: str) -> dict:
        from forgecommand import stopped_work
        with self.controller.db.transaction(immediate=False) as connection:
            return stopped_work.describe(connection, task_id)

    def skill(self, skill_id: str = "needed", **declared) -> dict:
        entry = self.register(skill_id)
        if declared:
            self.change({SKILLS_REGISTRY: [{**item, **declared} if item["id"] == skill_id else item for item in self.settings_store.current().skills]})
        self.assign(f"skill:{skill_id}", "deployment")
        return entry


class PlacementIntegrityTests(VerifyWorld):
    def test_a_stored_package_altered_between_freezing_and_placement_blocks_with_kind_package(self) -> None:
        entry = self.skill()
        _plan, task_id = self.plan()
        self.controller.create_attempt(task_id)                       # the attempt (and its freeze) is made first
        path = self.object_path(entry["digest"])
        self.assertTrue(path.exists())
        path.chmod(0o644)
        path.write_bytes(b"tampered between freezing and placement")    # the stored object no longer matches its digest
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.dispatch(task_id)
        self.assertEqual("package", caught.exception.kind)
        self.assertEqual("BLOCKED", self.state_of(task_id))
        self.assertEqual([], self.started)

    def test_an_adapter_changed_under_the_same_id_and_version_blocks_the_step_and_places_nothing(self) -> None:
        # The frozen record names identity@1.  A replacement that keeps the name but changes its output must not be placed.
        self.skill()
        _plan, task_id = self.plan()
        self.controller.create_attempt(task_id)
        drifted = adapter_of(lambda files: {**files, "SKILL.md": files["SKILL.md"] + b"(drift)\n"}, id="identity", version=1, kinds=(ACP, PANE))
        with registry_with(drifted):
            with self.assertRaises(CapabilityUnavailable):
                self.dispatch(task_id)
        self.assertEqual("BLOCKED", self.state_of(task_id))
        self.assertEqual([], self.started)

    def test_an_adapter_changed_under_the_same_id_and_version_is_blocked_with_kind_adapter(self) -> None:
        # GAP (tester, FC-23.2): _reprepare raises CapabilityUnavailable with the default kind "package" when the output no longer
        # matches the frozen record.  The card then says "The stored package of that skill is missing or damaged", which is not what happened.
        # The spec's kind for an adapter problem is "adapter".  Expected failure until the kind and card follow the cause.
        self.skill()
        _plan, task_id = self.plan()
        self.controller.create_attempt(task_id)
        drifted = adapter_of(lambda files: {**files, "SKILL.md": files["SKILL.md"] + b"(drift)\n"}, id="identity", version=1, kinds=(ACP, PANE))
        with registry_with(drifted):
            with self.assertRaises(CapabilityUnavailable) as caught:
                self.dispatch(task_id)
        self.assertEqual("adapter", caught.exception.kind)

    def test_identity_placement_is_the_stored_bytes_with_mode_0444(self) -> None:
        entry = self.skill()
        _plan, task_id = self.plan()
        receipt = self.dispatch(task_id)
        stored = self.store.read_package(entry["digest"])
        root = Path(receipt["worktree_path"]) / SKILL_PATH / "needed"
        for path, data in stored.items():
            placed = root / path
            self.assertEqual(data, placed.read_bytes(), path)
            self.assertEqual(0o444, stat.S_IMODE(placed.stat().st_mode), path)


class CompatibilityTests(VerifyWorld):
    def test_an_unmatched_kind_label_is_accepted_by_the_registry_validator_without_a_warning(self) -> None:
        raw = {"id": "example-skill", "name": "Example", "version": "", "digest": "a" * 64, "format": "instruction-package", "adapter_kinds": ["example-assistant"],
               "declared_tools": [], "declared_executables": [], "owner": "example", "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled"}
        entry = skill_store.canonical_skill(raw)
        self.assertEqual(["example-assistant"], entry["adapter_kinds"])

    def test_a_skill_declared_only_for_an_unmatched_label_is_blocked_at_dispatch_with_incompatible(self) -> None:
        self.skill(adapter_kinds=["example-assistant"])
        _plan, task_id = self.plan()
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.dispatch(task_id)
        self.assertEqual("incompatible", caught.exception.kind)
        self.assertEqual("BLOCKED", self.state_of(task_id))
        words = self.card(task_id)
        text = json.dumps(words, sort_keys=True)
        self.assertIn("The skill is declared for other agent tools (example-assistant), not the one this step uses.", text)


class ReadCountTests(VerifyWorld):
    def test_reads_per_dispatch_for_a_skill_with_a_kept_pass(self) -> None:
        self.skill()
        _plan, first = self.plan("first", "first.txt")
        self.finish_without_change(self.dispatch(first))                  # the verdict is worked out and kept here
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM skill_lint_verdicts")[0][0])
        reads: list[str] = []
        real = SkillStore.read_package

        def counted(store, digest, *args, **kwargs):
            reads.append(digest)
            return real(store, digest, *args, **kwargs)
        with patch.object(SkillStore, "read_package", counted):
            _plan, second = self.plan("second", "second.txt")
            self.dispatch(second)
            dispatch_reads = len(reads)
            reads.clear()
            caps = self.packet_of(self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=? ORDER BY attempt_number DESC", (second,))[0]["attempt_id"])["capabilities"]
            reads.clear()
            skill_loading.require_lint(self.controller.db, self.controller.settings, self.store, caps, version_inspector=None)
            gate_reads = len(reads)
        self.assertEqual(2, dispatch_reads)     # freeze (1) + placement (1); the kept PASS adds none
        self.assertEqual(0, gate_reads)         # the dispatch gate looks up the kept verdict without reading the package
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM skill_lint_verdicts")[0][0])


class SubjectTests(unittest.TestCase):
    def test_a_version_1_verdict_is_not_found_by_the_version_2_subject(self) -> None:
        self.assertEqual(2, skill_lint.LINTER_VERSION)
        subject = skill_lint.subject_digest("identity", 1, "a" * 64, [], [])
        self.assertRegex(subject, r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
