"""FC-23.2 (D-071, ECO-D-006): deterministic skill format adapters.

* The adapter interface is pure and deterministic, has one adapter per kind of agent tool, and its output is judged (a skill package, scripts byte for byte, no added script): a refused output names
  the adapter and its version.
* Freezing records the adapter beside the skill and lists the output files; a skill declared only for other agent tools is never placed (``incompatible``), and neither is one with no adapter or whose
  adapter refuses (``adapter``); placement applies the adapter again and compares it with what was frozen.
* The checks judge what the agent tool receives: the subject names the adapter and its output digest, a version-1 verdict is never reused, and a changed adapter version is checked again.
* ``skill inspect`` shows the adapter and compatibility for each kind of agent tool; the identity adapter places exactly what was stored.

Real Git, real working copies and the real skill store (as ``tests.test_skill_loading``); the pure tests need no controller.
"""
from __future__ import annotations

import ast
import builtins
import contextlib
import dataclasses
import hashlib
import io
import json
import os
import pathlib
import random
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import adapter_conformance, skill_adapters, skill_lint, skill_loading, stopped_work
from forgecommand.documents import SKILL_PATH
from forgecommand.runtime import acp, omp
from forgecommand.settings_store import SKILLS_REGISTRY
from forgecommand.skill_adapters import ADAPTERS, IDENTITY, AdapterRefused, NoAdapter, SkillAdapter
from forgecommand.skill_loading import CapabilityUnavailable
from forgecommand.skill_store import MAX_FILE_BYTES, SkillStore
from tests import fast_fixtures
from tests import test_skill_lint as lint_tests
from tests import test_skill_loading as loading
from tests.test_skill_cli import SKILL_MD, TOKEN

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
ACP, PANE = acp.RUNTIME_ADAPTER_ID, omp.RUNTIME_ADAPTER_ID
FILES = {"SKILL.md": b"# Example\n\nUse the helper.\n", "notes/usage.md": b"Use it politely.\n", "scripts/summarize.py": b"print('hello')\n"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def adapter(transform, *, id: str = "test-adapter", version: int = 1, kinds: tuple[str, ...] = (ACP, PANE)) -> SkillAdapter:
    return SkillAdapter(id, version, kinds, transform)


@contextlib.contextmanager
def no_io():
    """A guard for the purity tests: file, socket, process, clock and randomness access fails while an adapter runs (the conformance guard for sockets and processes, plus the file and clock
    calls it does not cover).  Test-time only: production code is never patched (that would not be thread-safe)."""
    def refuse(*_args, **_kwargs):
        raise AssertionError("an adapter must not do I/O")
    with contextlib.ExitStack() as stack:
        stack.enter_context(adapter_conformance._no_io())
        for owner, name in ((builtins, "open"), (io, "open"), (os, "open"), (pathlib.Path, "open"), (pathlib.Path, "read_bytes"), (pathlib.Path, "read_text"), (socket, "socket"),
                            (subprocess, "Popen"), (time, "time"), (time, "monotonic"), (random, "random"), (os, "urandom")):
            stack.enter_context(patch.object(owner, name, refuse))
        yield


def registry_of(*adapters: SkillAdapter):
    return patch.object(skill_adapters, "ADAPTERS", tuple(adapters))


# ============================================================================================== the interface
class InterfaceTests(unittest.TestCase):
    def test_the_identity_adapter_places_exactly_what_it_is_given(self) -> None:
        self.assertEqual(("identity", 1, (ACP, PANE)), (IDENTITY.id, IDENTITY.version, IDENTITY.kinds))
        self.assertEqual("identity@1", IDENTITY.name)
        self.assertEqual(dict(sorted(FILES.items())), skill_adapters.apply(IDENTITY, FILES))

    def test_the_output_digest_of_the_identity_adapter_is_the_stores_package_digest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            digest = SkillStore(Path(temp)).add_package({path: data for path, data in FILES.items()})
        self.assertEqual(digest, skill_adapters.output_digest(FILES))
        self.assertEqual(digest, skill_adapters.prepare(FILES, ACP).output_digest)

    def test_the_result_does_not_depend_on_the_order_the_files_were_assembled_in(self) -> None:
        shuffled = dict(reversed(list(FILES.items())))
        first, second = skill_adapters.prepare(FILES, ACP), skill_adapters.prepare(shuffled, ACP)
        self.assertEqual(first, second)
        self.assertEqual(list(first.files), sorted(first.files))
        self.assertEqual(skill_adapters.output_digest(FILES), skill_adapters.output_digest(shuffled))

    def test_an_adapter_is_called_with_the_files_in_path_order_and_a_copy(self) -> None:
        seen: list[list[str]] = []

        def transform(files):
            seen.append(list(files))
            files["notes/usage.md"] = b"changed in the copy"
            return dict(files)
        original = dict(reversed(list(FILES.items())))
        skill_adapters.apply(adapter(transform), original)
        self.assertEqual([sorted(FILES)], seen)
        self.assertEqual(FILES["notes/usage.md"], original["notes/usage.md"])      # (what the adapter did to its copy never reaches the caller's files)

    def test_every_registered_adapter_does_no_io_and_reads_no_clock_or_randomness(self) -> None:
        for registered in ADAPTERS:
            for kind in registered.kinds:
                with self.subTest(adapter=registered.name, kind=kind), no_io():
                    self.assertEqual(dict(sorted(FILES.items())), registered.transform(dict(FILES)))
                    self.assertEqual(skill_adapters.output_digest(FILES), skill_adapters.prepare(FILES, kind).output_digest)

    def test_the_guard_really_traps_each_kind_of_io(self) -> None:
        import io
        import socket
        import subprocess
        probes = {"builtins.open": lambda: open(__file__, "rb"), "io.open": lambda: io.open(__file__, "rb"), "os.open": lambda: os.open(__file__, os.O_RDONLY),
                  "Path.read_bytes": lambda: Path(__file__).read_bytes(), "Path.read_text": lambda: Path(__file__).read_text(), "Path.open": lambda: Path(__file__).open(),
                  "socket": lambda: socket.socket(), "subprocess": lambda: subprocess.run(["true"]), "time": lambda: time.time(), "random": lambda: random.random(),
                  "urandom": lambda: os.urandom(1)}
        for name, probe in probes.items():
            with self.subTest(name), no_io(), self.assertRaises(Exception):
                probe()

    def test_the_module_reads_and_writes_nothing_and_names_no_model_vendor_or_workstation(self) -> None:
        text = (SOURCE / "skill_adapters.py").read_text(encoding="utf-8")
        for word in ("codex", "claude", "opus", "sonnet", "haiku", "gemini", "qwen", "openai", "anthropic", "workstation", "example-family"):
            self.assertNotIn(word, text.lower())
        tree = ast.parse(text)
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imported |= {str(node.module).split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.level == 0}
        self.assertFalse(imported & {"os", "socket", "subprocess", "time", "random", "urllib", "http", "pathlib", "shutil", "tempfile"}, imported)
        self.assertNotIn("open(", text)


class RegistryTests(unittest.TestCase):
    def test_every_known_kind_has_exactly_one_adapter_and_none_is_claimed_twice(self) -> None:
        self.assertEqual([], skill_adapters.duplicate_kinds())
        for kind in (ACP, PANE):
            self.assertIs(IDENTITY, skill_adapters.for_kind(kind))
        self.assertEqual({ACP, PANE}, set(skill_lint.ADAPTER_TOOLS))                 # (a new kind of agent tool needs an adapter in the same change)
        self.assertEqual(set(skill_lint.ADAPTER_TOOLS), {kind for item in ADAPTERS for kind in item.kinds})

    def test_a_duplicate_kind_is_detected_and_is_never_guessed_at(self) -> None:
        other = adapter(lambda files: dict(files), id="other")
        self.assertEqual(sorted([ACP, PANE]), skill_adapters.duplicate_kinds((IDENTITY, other)))
        with registry_of(IDENTITY, other):
            with self.assertRaisesRegex(NoAdapter, "more than one"):
                skill_adapters.for_kind(ACP)

    def test_an_unknown_kind_has_no_adapter(self) -> None:
        with self.assertRaisesRegex(NoAdapter, "no format adapter"):
            skill_adapters.for_kind("example-adapter")
        with self.assertRaises(NoAdapter):
            skill_adapters.prepare(FILES, "example-adapter")


class OutputRuleTests(unittest.TestCase):
    def refused(self, transform, files=None) -> AdapterRefused:
        with self.assertRaises(AdapterRefused) as caught:
            skill_adapters.apply(adapter(transform), files or FILES)
        self.assertIn("test-adapter@1", caught.exception.reason)                          # (the reason names the adapter and its version)
        return caught.exception

    def test_a_changed_script_is_refused(self) -> None:
        reason = self.refused(lambda files: {**files, "scripts/summarize.py": b"print('changed')\n"}).reason
        self.assertIn("Markdown (*.md) files only", reason)
        self.assertIn("scripts/summarize.py", reason)

    def test_a_dropped_script_is_refused(self) -> None:
        self.assertIn("changed or dropped the file", self.refused(lambda files: {path: data for path, data in files.items() if not path.endswith(".py")}).reason)

    def test_a_moved_script_is_refused(self) -> None:
        self.refused(lambda files: {("tools/run.py" if path.endswith(".py") else path): data for path, data in files.items()})

    def test_an_added_script_is_refused(self) -> None:
        self.assertIn("add Markdown (*.md) files only", self.refused(lambda files: {**files, "scripts/extra.py": b"x = 1\n"}).reason)
        self.refused(lambda files: {**files, "scripts/extra": b"x = 1\n"})          # (nor a file with no suffix, nor any other non-Markdown file)
        self.refused(lambda files: {**files, "notes/extra.txt": b"x\n"})

    def test_an_approvable_file_without_a_py_suffix_is_protected_like_a_script(self) -> None:
        files = {**FILES, "scripts/helper": b"print(1)\n", "scripts/helper.sh": b"echo 1\n", "notes/data.txt": b"data\n"}
        for path in ("scripts/helper", "scripts/helper.sh", "notes/data.txt"):
            with self.subTest(changed=path):
                self.refused(lambda f, path=path: {**f, path: b"changed\n"}, files)
            with self.subTest(dropped=path):
                self.refused(lambda f, path=path: {k: v for k, v in f.items() if k != path}, files)

    def test_markdown_files_may_be_changed_added_and_dropped(self) -> None:
        out = skill_adapters.apply(adapter(lambda f: {**{k: v for k, v in f.items() if k != "notes/usage.md"}, "SKILL.md": f["SKILL.md"] + b"x\n", "notes/new.md": b"new\n"}), FILES)
        self.assertEqual({"SKILL.md", "notes/new.md", "scripts/summarize.py"}, set(out))

    def test_a_package_without_instructions_is_refused(self) -> None:
        self.assertIn("SKILL.md", self.refused(lambda files: {path: data for path, data in files.items() if path != "SKILL.md"}).reason)

    def test_an_output_over_a_limit_is_refused(self) -> None:
        self.assertIn("KiB", self.refused(lambda files: {**files, "notes/big.md": b"x" * (MAX_FILE_BYTES + 1)}).reason)
        self.assertIn("at most", self.refused(lambda files: {**files, **{f"notes/n{index}.md": b"x" for index in range(70)}}).reason)

    def test_an_output_with_a_secret_is_refused_without_repeating_it(self) -> None:
        reason = self.refused(lambda files: {**files, "SKILL.md": files["SKILL.md"] + f"key = {TOKEN}\n".encode()}).reason
        self.assertIn("secret", reason)
        self.assertNotIn(TOKEN, reason)

    def test_a_bad_path_is_refused(self) -> None:
        for bad in ("../outside.md", "/absolute.md", "notes\\back.md", "notes//double.md", ""):
            with self.subTest(path=bad):
                self.refused(lambda files, bad=bad: {**files, bad: b"x"})

    def test_text_that_is_not_utf8_or_holds_nul_is_refused(self) -> None:
        self.refused(lambda files: {**files, "notes/bin.md": b"\xff\xfe"})
        self.refused(lambda files: {**files, "notes/nul.md": b"a\x00b"})

    def test_an_output_that_is_not_files_is_refused(self) -> None:
        for bad in (lambda files: None, lambda files: ["SKILL.md"], lambda files: {"SKILL.md": "text, not bytes"}, lambda files: {1: b"x"}):
            self.refused(bad)

    def test_an_adapter_that_fails_is_a_refusal_not_a_crash(self) -> None:
        def broken(files):
            raise RuntimeError("secret detail that must not be repeated")
        reason = self.refused(broken).reason
        self.assertIn("RuntimeError", reason)
        self.assertNotIn("secret detail", reason)

    def test_a_harmless_change_to_instruction_text_is_allowed_and_changes_the_digest(self) -> None:
        converter = adapter(lambda files: {**files, "SKILL.md": files["SKILL.md"] + b"\n(prepared)\n"}, id="example-converter", version=3)
        with registry_of(converter):
            prepared = skill_adapters.prepare(FILES, ACP)
        self.assertEqual(("example-converter", 3), (prepared.adapter.id, prepared.adapter.version))
        self.assertEqual(FILES["scripts/summarize.py"], prepared.files["scripts/summarize.py"])
        self.assertNotEqual(skill_adapters.output_digest(FILES), prepared.output_digest)


# ============================================================================================== freezing, placement and the gate
class AdapterWorld(loading.LoadingWorld):
    def setUp(self) -> None:
        super().setUp()
        self.identity: str | None = loading.IDENTITY
        patcher = patch.object(skill_lint, "adapter_identity", lambda settings, kind, **_: self.identity)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.kind = skill_lint.step_adapter_kind(self.controller.settings)

    def verdict_rows(self) -> list[dict]:
        return [dict(row) for row in self.controller.db.query("SELECT * FROM skill_lint_verdicts ORDER BY sequence_id")]

    def blocked(self, task_id: str) -> dict:
        (row,) = [dict(item) for item in self.controller.db.query("SELECT * FROM audit_events WHERE task_id=? AND event_type='CAPABILITY_UNAVAILABLE'", (task_id,))]
        return json.loads(row["details_json"])

    def card(self, task_id: str) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            return stopped_work.describe(connection, task_id)

    def assert_nothing_started(self, task_id: str) -> None:
        self.assertEqual("BLOCKED", self.state_of(task_id))
        self.assertEqual([], self.started)
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) FROM worktrees")[0][0])

    def skill(self, skill_id: str = "needed", *, files: dict[str, str] | None = None, **declared) -> dict:
        entry = self.register(skill_id, files)
        if declared:
            self.change({SKILLS_REGISTRY: [{**item, **declared} if item["id"] == skill_id else item for item in self.settings_store.current().skills]})
        self.assign(f"skill:{skill_id}", "deployment")
        return entry


class FreezingAndPlacementTests(AdapterWorld):
    def test_the_packet_records_the_adapter_and_lists_the_output_files(self) -> None:
        entry = self.skill()
        _plan, task_id = self.plan()
        receipt = self.dispatch(task_id)
        (frozen,) = self.packet_of(receipt["attempt_id"])["capabilities"]["skills"]
        self.assertEqual(entry["digest"], frozen["digest"])                                  # (the source digest stays the package's)
        self.assertEqual({"id": "identity", "version": 1, "kind": self.kind, "output_digest": entry["digest"]}, frozen["adapter"])
        files = self.store.read_package(entry["digest"])
        self.assertEqual([{"path": path, "size_bytes": len(files[path]), "digest": hashlib.sha256(files[path]).hexdigest()} for path in sorted(files)], frozen["files"])
        placed = self.skill_tree(Path(receipt["worktree_path"]))
        self.assertEqual({f"needed/{path}": data.decode() for path, data in files.items()}, placed)       # (the identity adapter places the package as stored)

    def test_a_task_with_no_skills_is_unchanged(self) -> None:
        _plan, task_id = self.plan()
        receipt = self.dispatch(task_id)
        packet = self.packet_of(receipt["attempt_id"])
        self.assertIsNone(packet.get("capabilities"))
        self.assertNotIn("output_digest", json.dumps(packet))
        self.assertEqual([], self.verdict_rows())

    def test_a_converter_output_is_what_is_frozen_placed_and_checked(self) -> None:
        converter = adapter(lambda files: {**files, "SKILL.md": files["SKILL.md"] + b"\n(prepared)\n"}, id="example-converter", version=2)
        entry = self.skill()
        with registry_of(converter):
            _plan, task_id = self.plan()
            receipt = self.dispatch(task_id)
        (frozen,) = self.packet_of(receipt["attempt_id"])["capabilities"]["skills"]
        self.assertEqual(entry["digest"], frozen["digest"])
        self.assertEqual(("example-converter", 2), (frozen["adapter"]["id"], frozen["adapter"]["version"]))
        self.assertNotEqual(entry["digest"], frozen["adapter"]["output_digest"])
        self.assertTrue(self.skill_tree(Path(receipt["worktree_path"]))["needed/SKILL.md"].endswith("(prepared)\n"))
        (row,) = self.verdict_rows()
        self.assertEqual(skill_lint.subject_digest("example-converter", 2, frozen["adapter"]["output_digest"], [], []), row["skill_digest"])

    def test_an_adapter_that_refuses_blocks_the_step_with_kind_adapter_and_places_nothing(self) -> None:
        self.skill()
        converter = adapter(lambda files: {path: data for path, data in files.items() if path != "SKILL.md"}, id="example-converter", version=4)
        with registry_of(converter):
            _plan, task_id = self.plan()
            with self.assertRaises(CapabilityUnavailable) as caught:
                self.dispatch(task_id)
        self.assertEqual("adapter", caught.exception.kind)
        self.assertIn("No format adapter can prepare this skill for the agent tool this step uses.", str(caught.exception))
        self.assertIn("example-converter@4", str(caught.exception))
        self.assert_nothing_started(task_id)
        self.assertEqual("adapter", self.blocked(task_id)["kind"])
        card = self.card(task_id)
        self.assertIn("The step was not started: assigned capability unavailable: needed. No format adapter can prepare this skill for the agent tool this step uses.", card["what"])
        self.assertIn("example-converter@4", card["what"])
        self.assertEqual({"kind": "skill", "id": "needed"}, stopped_work.unavailable_subject(self.evidence(task_id)))
        self.assertEqual([], self.verdict_rows())

    def evidence(self, task_id: str) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            return stopped_work.cause_facts(connection, task_id)[1]

    def test_no_adapter_for_the_kind_blocks_the_step_with_kind_adapter(self) -> None:
        self.skill()
        with registry_of():
            _plan, task_id = self.plan()
            with self.assertRaises(CapabilityUnavailable) as caught:
                self.dispatch(task_id)
        self.assertEqual("adapter", caught.exception.kind)
        self.assertTrue(str(caught.exception).endswith("No format adapter can prepare this skill for the agent tool this step uses."), str(caught.exception))
        self.assert_nothing_started(task_id)
        card = self.card(task_id)
        self.assertTrue(card["what"].endswith("No format adapter can prepare this skill for the agent tool this step uses."), card["what"])
        self.assertTrue(any("forgecommand skill inspect needed" in line for line in card["help"]))

    def test_a_script_changed_by_an_adapter_blocks_the_step_and_places_nothing(self) -> None:
        self.skill(files={**loading.SKILL_FILES, "scripts/run.py": "print('x')\n"})
        converter = adapter(lambda files: {**files, "scripts/run.py": b"print('y')\n"})
        with registry_of(converter):
            _plan, task_id = self.plan()
            with self.assertRaises(CapabilityUnavailable) as caught:
                self.dispatch(task_id)
        self.assertEqual("adapter", caught.exception.kind)
        self.assertIn("changed or dropped the file", str(caught.exception))
        self.assert_nothing_started(task_id)

    def test_an_adapter_changed_between_freezing_and_placement_blocks_the_step(self) -> None:
        self.skill()
        _plan, task_id = self.plan()
        self.controller.create_attempt(task_id)                                           # frozen under identity@1
        newer = dataclasses.replace(IDENTITY, version=2)
        with registry_of(newer):
            with self.assertRaises(CapabilityUnavailable) as caught:
                self.dispatch(task_id)
        self.assertIn("not the one this step was prepared with", str(caught.exception))
        self.assertEqual("adapter", caught.exception.kind)                                 # (a drifting adapter is an adapter problem, not a damaged package)
        self.assert_nothing_started(task_id)
        self.assertIn("No format adapter can prepare this skill for the agent tool this step uses.", self.card(task_id)["what"])

    def test_an_adapter_whose_output_changed_between_freezing_and_placement_blocks_the_step(self) -> None:
        self.skill()
        _plan, task_id = self.plan()
        self.controller.create_attempt(task_id)
        same_name = adapter(lambda files: {**files, "SKILL.md": files["SKILL.md"] + b"\nchanged\n"}, id="identity", version=1)
        with registry_of(same_name):
            with self.assertRaises(CapabilityUnavailable) as caught:
                self.dispatch(task_id)
        self.assertIn("not the one this step was prepared with", str(caught.exception))
        self.assertEqual("adapter", caught.exception.kind)
        self.assert_nothing_started(task_id)

    def test_the_store_changed_between_freezing_and_placement_blocks_the_step(self) -> None:
        entry = self.skill()
        _plan, task_id = self.plan()
        self.controller.create_attempt(task_id)
        self.object_path(entry["digest"]).unlink()
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.dispatch(task_id)
        self.assertEqual("package", caught.exception.kind)
        self.assert_nothing_started(task_id)

    def test_a_packet_prepared_without_an_adapter_record_is_not_placed(self) -> None:
        self.skill()
        _plan, task_id = self.plan()
        packet = self.controller.create_attempt(task_id)
        stored = json.loads(json.dumps(packet))
        for skill in stored["capabilities"]["skills"]:
            del skill["adapter"]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (json.dumps(stored, sort_keys=True), packet["attempt_id"]))
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.dispatch(task_id)
        self.assertEqual("adapter", caught.exception.kind)
        self.assert_nothing_started(task_id)
        self.assertEqual([], self.verdict_rows())

    def test_an_agent_tool_changed_after_the_step_was_prepared_blocks_the_step(self) -> None:
        self.skill()
        _plan, task_id = self.plan()
        packet = self.controller.create_attempt(task_id)
        other = PANE if self.kind == ACP else ACP
        stored = json.loads(json.dumps(packet))
        stored["capabilities"]["skills"][0]["adapter"]["kind"] = other
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (json.dumps(stored, sort_keys=True), packet["attempt_id"]))
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.dispatch(task_id)
        self.assertEqual("adapter", caught.exception.kind)
        self.assert_nothing_started(task_id)


class CompatibilityTests(AdapterWorld):
    SENTENCE = "The step was not started: assigned capability unavailable: needed. The skill is declared for other agent tools ({kinds}), not the one this step uses."

    def other_kind(self) -> str:
        return PANE if self.kind == ACP else ACP

    def test_a_skill_declared_for_other_agent_tools_blocks_the_step_with_the_exact_card_sentence(self) -> None:
        self.skill(adapter_kinds=[self.other_kind(), "example-adapter"])
        _plan, task_id = self.plan()
        with self.assertRaises(CapabilityUnavailable) as caught:
            self.dispatch(task_id)
        self.assertEqual("incompatible", caught.exception.kind)
        kinds = ", ".join(sorted([self.other_kind(), "example-adapter"]))
        self.assertEqual(f"assigned capability unavailable: needed. The skill is declared for other agent tools ({kinds}), not the one this step uses.", str(caught.exception))
        self.assert_nothing_started(task_id)
        self.assertEqual("incompatible", self.blocked(task_id)["kind"])
        card = self.card(task_id)
        self.assertEqual(self.SENTENCE.format(kinds=kinds), card["what"])
        self.assertTrue(any("--adapter-kind" in line for line in card["help"]))
        self.assertEqual({"kind": "skill", "id": "needed"}, stopped_work.unavailable_subject(self.evidence(task_id)))       # (the Agent Map names the skill from this evidence)
        self.assertEqual([], self.verdict_rows())
        self.retry(task_id)                                                               # (a retry resolves again: declaring the skill for this tool fixes it)
        self.change({SKILLS_REGISTRY: [{**item, "adapter_kinds": [self.kind]} for item in self.settings_store.current().skills]})
        self.assertEqual("RUNNING", self.dispatch(task_id)["state"])

    def evidence(self, task_id: str) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            return stopped_work.cause_facts(connection, task_id)[1]

    def test_no_declared_kinds_means_any_and_a_list_with_the_kind_places_the_skill(self) -> None:
        for skill_id, kinds in (("any-tool", []), ("this-tool", [self.kind]), ("both-tools", [ACP, PANE])):
            with self.subTest(skill=skill_id):
                self.skill(skill_id, adapter_kinds=kinds)
                _plan, task_id = self.plan(skill_id, f"{skill_id}.txt")
                receipt = self.dispatch(task_id)
                self.assertEqual("RUNNING", receipt["state"])
                self.assertTrue((Path(receipt["worktree_path"]) / SKILL_PATH / skill_id / "SKILL.md").is_file())
                self.controller.release_worker(receipt["attempt_id"]) if hasattr(self.controller, "release_worker") else None
                self.unassign(f"skill:{skill_id}", "deployment")
                self.finish_without_change(receipt)


class LintSubjectTests(AdapterWorld):
    def test_the_gate_keeps_a_verdict_for_what_the_agent_tool_receives(self) -> None:
        entry = self.skill()
        _plan, task_id = self.plan()
        self.dispatch(task_id)
        (row,) = self.verdict_rows()
        self.assertEqual(2, skill_lint.LINTER_VERSION)
        self.assertEqual((skill_lint.subject_digest("identity", 1, entry["digest"], [], []), self.kind, skill_lint.LINTER_VERSION),
                         (row["skill_digest"], row["adapter_kind"], row["linter_version"]))
        self.assertEqual(row["skill_digest"], skill_lint.entry_subject(self.settings_store.current().skills[0], self.kind, self.store))

    def test_a_version_1_verdict_is_not_reused_and_a_new_one_is_kept_at_the_next_dispatch(self) -> None:
        entry = self.skill()
        old_subject = skill_lint.subject_digest("identity", 1, entry["digest"], [], [])
        with self.controller.db.transaction() as connection:                                   # (a PASS the way version 1 kept it, even for the same key)
            connection.execute("INSERT INTO skill_lint_verdicts(skill_digest,adapter_kind,adapter_identity,linter_version,verdict,findings_json,created_at,created_by) VALUES(?,?,?,?,?,?,?,?)",
                               (old_subject, self.kind, loading.IDENTITY, 1, "PASS", "[]", "2026-10-01T00:00:00+00:00", "test"))
        _plan, task_id = self.plan()
        self.dispatch(task_id)
        rows = self.verdict_rows()
        self.assertEqual([1, 2], [row["linter_version"] for row in rows])
        self.assertEqual(1, len([row for row in rows if row["linter_version"] == skill_lint.LINTER_VERSION]))

    def test_a_changed_adapter_version_checks_the_skill_again(self) -> None:
        self.skill()
        _plan, first = self.plan("change")
        self.finish_without_change(self.dispatch(first))
        self.assertEqual(1, len(self.verdict_rows()))
        newer = dataclasses.replace(IDENTITY, version=2)
        with registry_of(newer):
            _plan, second = self.plan("other", "other.txt")
            self.finish_without_change(self.dispatch(second))
        rows = self.verdict_rows()
        self.assertEqual(2, len(rows))
        self.assertNotEqual(rows[0]["skill_digest"], rows[1]["skill_digest"])

    def test_the_rules_run_on_the_output_files(self) -> None:
        secret_adding = adapter(lambda files: {**files, "SKILL.md": files["SKILL.md"] + b"\n---\nname: late\n---\n"}, id="example-converter", version=1)
        with registry_of(secret_adding):
            result = skill_adapters.prepare({"SKILL.md": b"# x\n"}, ACP)
            lint = skill_lint.lint_package(result.files, declared_tools=[], declared_executables=[], adapter_kind=ACP, host={"os": "linux", "arch": "x86_64"})
        self.assertTrue(any("not at the top of the file" in item["message"] for item in lint.findings))      # (a finding that exists only in the converted text)
        self.assertEqual(skill_lint.VERDICT_PASS, lint.verdict)

    def test_a_skill_checked_by_a_stored_verdict_is_not_read_again_to_place_nothing_else(self) -> None:
        self.skill()
        _plan, first = self.plan("change")
        self.finish_without_change(self.dispatch(first))
        reads: list[str] = []
        real = SkillStore.read_package
        with patch.object(SkillStore, "read_package", lambda store, digest: reads.append(digest) or real(store, digest)):
            _plan, second = self.plan("other", "other.txt")
            self.finish_without_change(self.dispatch(second))
        self.assertEqual(1, len(self.verdict_rows()))
        self.assertLessEqual(len(reads), 3)             # (freeze, placement; the kept verdict is used without reading the package again)


# ============================================================================================== the command line
class InspectTests(lint_tests.RegistrationWorld):
    def test_inspect_shows_the_adapter_compatibility_and_latest_verdict_for_each_kind(self) -> None:
        self.add_skill()
        checks = json.loads(self.cli("skill", "inspect", "example-skill")[1])["checks"]
        kinds = {item["adapter_kind"]: item for item in checks["kinds"]}
        self.assertEqual(sorted([ACP, PANE]), sorted(kinds))
        for kind, shown in kinds.items():
            self.assertEqual(("identity@1", True), (shown["adapter"], shown["compatible"]), kind)
        self.assertEqual(["PASS", None], sorted([item["latest"]["verdict"] if item["latest"] else None for item in kinds.values()], key=str, reverse=True))      # (only the configured kind was checked)
        self.assertEqual([], checks["declared_adapter_kinds"])
        plain = self.cli("skill", "inspect", "example-skill", json_output=False)[1]
        self.assertIn("Agent tools and their format adapters (a skill that names no agent tool works with any):", plain)
        self.assertIn(f"  {ACP}: adapter identity@1, compatible", plain)

    def test_a_skill_declared_for_one_kind_is_shown_incompatible_with_the_other(self) -> None:
        self.add_skill("example-skill", "Example", "--adapter-kind", ACP)
        kinds = {item["adapter_kind"]: item for item in json.loads(self.cli("skill", "inspect", "example-skill")[1])["checks"]["kinds"]}
        self.assertEqual((True, False), (kinds[ACP]["compatible"], kinds[PANE]["compatible"]))
        self.assertIsNone(kinds[PANE]["latest"])
        self.assertEqual("identity@1", kinds[PANE]["adapter"])
        plain = self.cli("skill", "inspect", "example-skill", json_output=False)[1]
        self.assertIn(f"(the skill is declared for: {ACP})", plain)
        self.assertIn(f"  {PANE}: adapter identity@1, not compatible: a step on this agent tool is not given the skill", plain)

    def test_a_kind_that_matches_no_agent_runtime_is_noted_on_registration_and_in_inspect_never_refused(self) -> None:
        result = self.add_skill("example-skill", "Example", "--adapter-kind", "example-assistant", "--adapter-kind", ACP)
        self.assertEqual("CHANGED", result["status"])
        note = "These agent tool kinds match no agent runtime this controller runs: 'example-assistant'. The skill will not be placed for them."
        self.assertIn(note, result["notes"])
        checks = json.loads(self.cli("skill", "inspect", "example-skill")[1])["checks"]
        self.assertEqual((["example-assistant"], note), (checks["unmatched_kinds"], checks["kinds_note"]))
        self.assertIn(note, self.cli("skill", "inspect", "example-skill", json_output=False)[1])
        changed = self.apply("skill", "edit", "example-skill", "--adapter-kind", "other-label")
        self.assertTrue(any("'other-label'" in item and "match no agent runtime" in item for item in changed["notes"]))

    def test_declared_kinds_that_all_match_give_no_note(self) -> None:
        result = self.add_skill("example-skill", "Example", "--adapter-kind", ACP, "--adapter-kind", PANE)
        self.assertFalse(any("match no agent runtime" in item for item in result["notes"]))
        checks = json.loads(self.cli("skill", "inspect", "example-skill")[1])["checks"]
        self.assertEqual(([], None), (checks["unmatched_kinds"], checks["kinds_note"]))

    def test_validate_checks_each_kind_the_skill_can_reach(self) -> None:
        self.add_skill("example-skill", "Example", "--adapter-kind", ACP)
        result = self.apply("skill", "validate", "example-skill")
        self.assertEqual([ACP], [item["adapter_kind"] for item in result["verdicts"]])
        self.assertEqual(1, len(self.rows()))


if __name__ == "__main__":
    unittest.main()
