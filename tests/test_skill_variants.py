"""FC-24 (D-073, ECO-D-006): a derived variant of a skill for one kind of agent tool.

A variant is an immutable package an agent wrote through the ordinary pipeline and a person adopted.  This module covers what does not need a task: the record (``skills.variants``, no SQL migration), the
variant rule (only Markdown differs), reading a folder from Git objects, and the placement of an active variant by ``skill_loading`` (the packet, the placed bytes, the lint subject, the approved commands of
FC-23.1, the step disclosure and the fixture subject), with every status word and the invariance of a skill that has no variant.  Adoption through the intents is ``tests.test_skill_variants_adopt``.
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import capability_views, job_files, skill_adapters, skill_fixtures, skill_lint, skill_loading
from forgecommand import settings_store as settings_module
from forgecommand import skill_variants as V
from forgecommand.database import Database
from forgecommand.documents import SKILL_PATH
from forgecommand.runtime import acp as acp_runtime
from forgecommand.runtime import omp as pane_runtime
from forgecommand.errors import ConductorError
from forgecommand.settings_store import DEFAULTS, SKILLS_REGISTRY, SettingsError, SettingsInvalid, SettingsStore, digest_of_values, parse_value
from forgecommand.skill_adapters import ADAPTERS, IDENTITY, AdapterRefused, NoAdapter, placeable, prepare_variant, variant_problems
from forgecommand.skill_loading import CapabilityUnavailable
from forgecommand.skill_store import SkillEntryInvalid, SkillStore, by_id
from tests import fast_fixtures
from tests import test_skill_commands as commands_tests
from tests import test_skill_loading as loading

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
OWNER = "ac-0123456789abcdef"
ADMIN = "local:uid:1000"
WHEN = "2026-01-31T09:30:00+00:00"
PANE, ACP = pane_runtime.RUNTIME_ADAPTER_ID, acp_runtime.RUNTIME_ADAPTER_ID
SOURCE_FILES = {"SKILL.md": b"# Example\n\nRun the script.\n", "notes/usage.md": b"Be polite.\nBe brief.\n", "scripts/run.py": b"print('hi')\n"}
VARIANT_FILES = {"SKILL.md": b"# Example, for another agent tool\n\nRun the script.\n", "notes/usage.md": b"Be polite.\nBe brief.\nAnswer in short sentences.\n", "notes/extra.md": b"Extra.\n",
                 "scripts/run.py": b"print('hi')\n"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def sha(data: bytes | str) -> str:
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def entry(**over) -> dict:
    """A valid variant record (every field given; the id derived)."""
    fields = {"skill": "example-skill", "source_digest": "a" * 64, "adapter_kind": PANE, "adapter_id": "identity", "adapter_version": 1, "variant_digest": "b" * 64, "request_id": "wp-0123456789abcdef",
              "task_id": "task-one", "candidate_sha": "c" * 40, "adopted_by": ADMIN, "adopted_at": WHEN, "note": "reviewed"}
    fields.update(over)
    return V.canonical_variant(fields)


# ====================================================================================================== the record
class RecordTests(unittest.TestCase):
    def test_the_id_is_the_first_sixteen_hex_characters_of_the_digest_of_the_entry_without_who_when_and_note(self) -> None:
        one = entry()
        body = {name: one[name] for name in ("skill", "source_digest", "adapter_kind", "adapter_id", "adapter_version", "variant_digest", "request_id", "task_id", "candidate_sha")}
        self.assertEqual(sha(json.dumps(body, sort_keys=True, separators=(",", ":")))[:16], one["id"])
        self.assertEqual(one["id"], entry(adopted_by="ac-1111111111111111", adopted_at="2027-02-02T00:00:00+00:00", note="another note")["id"])      # (who, when and why are not what was adopted)
        for change in ({"variant_digest": "d" * 64}, {"task_id": "task-two"}, {"candidate_sha": "e" * 40}, {"request_id": "wp-1111111111111111"}, {"adapter_version": 2}):
            self.assertNotEqual(one["id"], entry(**change)["id"], change)
        self.assertEqual(list(V.FIELDS), list(one))
        self.assertEqual(("id", "skill", "source_digest", "adapter_kind", "adapter_id", "adapter_version", "variant_digest", "request_id", "task_id", "candidate_sha", "adopted_by", "adopted_at", "note"), V.FIELDS)

    def test_a_stored_entry_is_its_own_canonical_form_and_a_wrong_id_is_refused(self) -> None:
        one = entry()
        self.assertEqual([one], V.canonical_variants([one]))
        with self.assertRaisesRegex(SkillEntryInvalid, "not the one derived"):
            V.canonical_variant({**one, "id": "0" * 16})

    def test_unknown_fields_wrong_types_and_a_secret_note_are_refused_without_echoing_the_secret(self) -> None:
        one = entry()
        with self.assertRaisesRegex(SkillEntryInvalid, "no field called"):
            V.canonical_variant({**one, "extra": 1})
        secret = "ghp_" + "a1B2c3D4" * 5
        with self.assertRaises(SkillEntryInvalid) as caught:
            V.canonical_variant({**one, "note": f"token {secret}"})
        self.assertIn("secret", str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))
        with self.assertRaisesRegex(SkillEntryInvalid, "at most 200"):
            V.canonical_variant({**one, "note": "x" * 201})
        for bad in ({"adapter_version": 0}, {"adapter_version": True}, {"adapter_version": "1"}, {"source_digest": "nope"}, {"variant_digest": "A" * 64}, {"candidate_sha": "abc"}, {"skill": "Not Valid"},
                    {"adapter_kind": "UPPER"}, {"adopted_at": "yesterday"}, {"task_id": ""}):
            with self.subTest(bad=bad), self.assertRaises(SkillEntryInvalid):
                entry(**bad)
        with self.assertRaisesRegex(SkillEntryInvalid, "set of named values"):
            V.canonical_variant("not an entry")

    def test_at_most_two_hundred_entries_and_one_per_key_each_refusal_in_plain_words(self) -> None:
        many = [entry(task_id=f"task-{index}", source_digest=sha(str(index))) for index in range(V.MAX_VARIANTS)]
        self.assertEqual(V.MAX_VARIANTS, len(V.canonical_variants(many)))
        with self.assertRaisesRegex(SkillEntryInvalid, "at most 200 variants"):
            V.canonical_variants([*many, entry(task_id="one-more", source_digest=sha("more"))])
        with self.assertRaisesRegex(SkillEntryInvalid, f"already has a variant for the agent tool .{PANE}.") as caught:
            V.canonical_variants([entry(task_id="task-one"), entry(task_id="task-two", variant_digest="d" * 64)])
        self.assertIn("Revoke it first (forgecommand skill revoke-variant)", str(caught.exception))
        self.assertEqual(2, len(V.canonical_variants([entry(), entry(adapter_kind=ACP)])))             # (another kind is another key)
        self.assertEqual(2, len(V.canonical_variants([entry(), entry(adapter_version=2)])))           # (so is another adapter version)
        self.assertEqual(2, len(V.canonical_variants([entry(), entry(source_digest="d" * 64)])))      # (and another package)
        with self.assertRaisesRegex(SkillEntryInvalid, "list of adopted skill variants"):
            V.canonical_variants("none")
        self.assertLess(len(json.dumps(V.canonical_variants(many), sort_keys=True, separators=(",", ":"))), 131_072)          # (the whole list stays inside the per-list byte guard)

    def test_every_status_word_appears_and_a_stale_entry_is_kept(self) -> None:
        one = entry()
        skill = {"id": "example-skill", "digest": "a" * 64}
        self.assertEqual("active", V.status_of(one, skill, ("identity", 1)))
        self.assertEqual("stale: the skill's package changed", V.status_of(one, {**skill, "digest": "f" * 64}, ("identity", 1)))
        self.assertEqual("stale: the format adapter changed", V.status_of(one, skill, ("identity", 2)))
        self.assertEqual("stale: the format adapter changed", V.status_of(one, skill, ("other", 1)))
        self.assertEqual("stale: the format adapter changed", V.status_of(one, skill, None))
        self.assertEqual("stale: the skill is not registered", V.status_of(one, None, ("identity", 1)))
        self.assertEqual({"active", "stale: the skill's package changed", "stale: the format adapter changed", "stale: the skill is not registered"}, {V.ACTIVE, V.STALE_PACKAGE, V.STALE_ADAPTER, V.STALE_SKILL})
        shown = V.view(one, skill, ("identity", 1))
        self.assertEqual(("active", "identity@1", "aaaaaaaaaaaa", "bbbbbbbbbbbb", "reviewed"), (shown["status"], shown["adapter"], shown["source_digest"], shown["variant_digest"], shown["note"]))
        self.assertNotIn("note", V.view(entry(note=""), skill, ("identity", 1)))

    def test_the_variant_a_step_is_given_is_the_one_whose_whole_key_matches(self) -> None:
        wanted, other_kind, other_digest = entry(), entry(adapter_kind=ACP), entry(source_digest="d" * 64)
        entries = [wanted, other_kind, other_digest]
        self.assertEqual(wanted, V.active_for(entries, skill_id="example-skill", digest="a" * 64, adapter_kind=PANE, adapter=("identity", 1)))
        self.assertEqual(other_kind, V.active_for(entries, skill_id="example-skill", digest="a" * 64, adapter_kind=ACP, adapter=("identity", 1)))
        for miss in ({"skill_id": "another"}, {"digest": "e" * 64}, {"adapter_kind": "unknown-kind"}, {"adapter": ("identity", 2)}, {"adapter": ("other", 1)}):
            args = {"skill_id": "example-skill", "digest": "a" * 64, "adapter_kind": PANE, "adapter": ("identity", 1), **miss}
            with self.subTest(miss=miss):
                self.assertIsNone(V.active_for(entries, **args))
        self.assertIsNone(V.active_for([], skill_id="example-skill", digest="a" * 64, adapter_kind=PANE, adapter=("identity", 1)))
        self.assertIsNone(V.active_for("garbage", skill_id="example-skill", digest="a" * 64, adapter_kind=PANE, adapter=("identity", 1)))

    def test_the_words_the_audit_and_the_change_lines_never_hold_a_note_or_a_file(self) -> None:
        one, two = entry(note="private reason"), entry(adapter_kind=ACP, note="another private reason")
        self.assertEqual("none", V.words_variants([]))
        self.assertIn("2 skill variants", V.words_variants([one, two]))
        summary = V.audit_summary([one, two])
        text = json.dumps(summary)
        self.assertNotIn("private", text)
        self.assertEqual((2, one["id"], "aaaaaaaaaaaa"), (summary["count"], summary["entries"][0]["id"], summary["entries"][0]["source_digest"]))
        self.assertEqual([f"Adopt a variant of the skill `example-skill` for the agent tool `{PANE}` (source package aaaaaaaaaaaa, variant package bbbbbbbbbbbb, variant {one['id']})"], V.change_lines([], [one])[:1])
        self.assertTrue(V.change_lines([one], [])[0].startswith(f"Revoke the variant {one['id']} of the skill"))
        self.assertEqual([], V.change_lines([one], [one]))

    def test_the_objective_names_one_folder_markdown_only_identical_other_files_and_the_read_only_source(self) -> None:
        text = V.objective("example-skill", PANE, "a" * 64)
        self.assertEqual(f"skill-variants/example-skill/{PANE}", V.folder("example-skill", PANE))
        self.assertEqual(f"skill-variants/example-skill/{PANE}/**", V.write_scope("example-skill", PANE))
        for needed in ("example-skill", "a" * 64, PANE, f"skill-variants/example-skill/{PANE}/", f"{SKILL_PATH}/example-skill/", "read-only", "only Markdown instruction files (*.md)",
                       "byte-identical", "never add a file that is not Markdown", "SKILL.md"):
            self.assertIn(needed, text)
        self.assertEqual(text, V.objective("example-skill", PANE, "a" * 64))                       # (deterministic: the same words every time)
        self.assertNotRegex(text.lower(), r"\b(claude|codex|gpt|openai|anthropic|opus|sonnet|haiku)\b")

    def test_a_scope_is_confined_only_when_every_pattern_lies_inside_the_folder(self) -> None:
        inside = V.write_scope("example-skill", PANE)
        self.assertTrue(V.scope_is_confined([inside], "example-skill", PANE))
        self.assertTrue(V.scope_is_confined([inside, f"skill-variants/example-skill/{PANE}/SKILL.md"], "example-skill", PANE))
        for bad in ([], ["**"], ["*"], [inside, "docs/**"], ["skill-variants/**"], ["skill-variants/example-skill/**"], [f"skill-variants/example-skill/{PANE}-other/**"],
                    ["skill-variants/example-skill/omp-acp/**"], [f"skill-variants/other/{PANE}/**"], f"skill-variants/example-skill/{PANE}/**", None, [1], [""]):
            with self.subTest(bad=bad):
                self.assertFalse(V.scope_is_confined(bad, "example-skill", PANE))


# ====================================================================================================== the variant rule
class VariantRuleTests(unittest.TestCase):
    def test_only_markdown_may_differ_be_added_or_be_left_out(self) -> None:
        self.assertEqual([], variant_problems(SOURCE_FILES, VARIANT_FILES))
        self.assertEqual([], variant_problems(SOURCE_FILES, SOURCE_FILES))
        without_notes = {name: data for name, data in SOURCE_FILES.items() if name != "notes/usage.md"}
        self.assertEqual([], variant_problems(SOURCE_FILES, without_notes))                          # (a Markdown file may be left out)

    def test_every_other_file_must_be_identical_at_the_same_path(self) -> None:
        changed = variant_problems(SOURCE_FILES, {**VARIANT_FILES, "scripts/run.py": b"print('changed')\n"})
        self.assertEqual(1, len(changed))
        self.assertIn("changes the file 'scripts/run.py'", changed[0])
        dropped = variant_problems(SOURCE_FILES, {name: data for name, data in VARIANT_FILES.items() if name != "scripts/run.py"})
        self.assertIn("leaves out the file 'scripts/run.py'", dropped[0])
        added = variant_problems(SOURCE_FILES, {**VARIANT_FILES, "scripts/other.py": b"x = 1\n"})
        self.assertIn("adds the file 'scripts/other.py'", added[0])
        moved = variant_problems(SOURCE_FILES, {**{name: data for name, data in VARIANT_FILES.items() if name != "scripts/run.py"}, "tools/run.py": b"print('hi')\n"})
        self.assertEqual(2, len(moved))                                                              # (a script moved to another path is both left out and added)
        text_added = variant_problems(SOURCE_FILES, {**VARIANT_FILES, "notes/more.txt": b"text\n"})
        self.assertIn("adds the file 'notes/more.txt'", text_added[0])                                # (only *.md: a plain text file is not Markdown)

    def test_skill_md_must_be_present(self) -> None:
        problems = variant_problems(SOURCE_FILES, {name: data for name, data in VARIANT_FILES.items() if name != "SKILL.md"})
        self.assertIn("no SKILL.md at its root", problems[0])

    def test_fixtures_are_never_placed_so_they_are_ignored_on_both_sides(self) -> None:
        with_fixtures = {**SOURCE_FILES, "fixtures/one/fixture.json": b"{}\n", "fixtures/one/seed/a.txt": b"seed\n"}
        self.assertEqual([], variant_problems(with_fixtures, VARIANT_FILES))                         # (the variant need not carry them)
        self.assertEqual([], variant_problems(SOURCE_FILES, {**VARIANT_FILES, "fixtures/two/fixture.json": b"{}\n"}))
        self.assertEqual(sorted(VARIANT_FILES), sorted(prepare_variant(with_fixtures, {**VARIANT_FILES, "fixtures/two/fixture.json": b"{}\n"}, PANE).files))

    def test_prepare_variant_places_the_variants_files_under_the_adapter_of_the_kind_with_its_own_digest(self) -> None:
        prepared = prepare_variant(SOURCE_FILES, VARIANT_FILES, PANE)
        self.assertEqual(("identity", 1), (prepared.adapter.id, prepared.adapter.version))
        self.assertEqual(dict(sorted(VARIANT_FILES.items())), prepared.files)
        self.assertEqual(skill_adapters.output_digest(VARIANT_FILES), prepared.output_digest)
        self.assertNotEqual(skill_adapters.prepare(SOURCE_FILES, PANE).output_digest, prepared.output_digest)
        self.assertEqual(prepared.output_digest, SkillStore(Path(tempfile.mkdtemp())).add_package(VARIANT_FILES))      # (the manifest form the store uses)

    def test_prepare_variant_refuses_in_plain_words_naming_the_adapter(self) -> None:
        with self.assertRaises(AdapterRefused) as caught:
            prepare_variant(SOURCE_FILES, {**VARIANT_FILES, "scripts/run.py": b"changed\n"}, PANE)
        self.assertIn("The format adapter identity@1 could not prepare this skill", caught.exception.reason)
        self.assertIn("variant rule", caught.exception.reason)
        with self.assertRaises(NoAdapter):
            prepare_variant(SOURCE_FILES, VARIANT_FILES, "unknown-kind")
        secret = "ghp_" + "a1B2c3D4" * 5
        with self.assertRaises(AdapterRefused) as caught:
            prepare_variant(SOURCE_FILES, {**VARIANT_FILES, "notes/extra.md": f"token {secret}\n".encode()}, PANE)
        self.assertNotIn(secret, caught.exception.reason)
        with self.assertRaises(AdapterRefused):
            prepare_variant(SOURCE_FILES, {**VARIANT_FILES, "notes/binary.md": b"a\x00b"}, PANE)



# ====================================================================================================== reading a folder from Git objects
class TreeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        from forgecommand.gitops import GitCoordinator
        self.reader = job_files.JobFiles(GitCoordinator())

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, files: dict[str, bytes | str]) -> str:
        for path, data in files.items():
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(data, str) and data.startswith("->"):
                target.symlink_to(data[2:])
            else:
                target.write_bytes(data if isinstance(data, bytes) else data.encode())
            self.git("add", path)
        self.git("commit", "-qm", "files")
        return self.git("rev-parse", "HEAD")

    def test_a_folder_is_listed_recursively_relative_to_itself_with_each_files_digest(self) -> None:
        commit = self.commit({"skill-variants/s/k/SKILL.md": b"# S\n", "skill-variants/s/k/notes/a.md": b"a\n", "skill-variants/s/other/x.md": b"x\n", "elsewhere.md": b"e\n"})
        found = self.reader.tree(self.repo, commit, "skill-variants/s/k", 64)
        self.assertEqual(["SKILL.md", "notes/a.md"], sorted(found, key={"SKILL.md": 0, "notes/a.md": 1}.get))
        self.assertEqual(sha(b"a\n"), found["notes/a.md"].sha256)
        self.assertEqual(b"# S\n", self.reader.read_blob(self.repo, found["SKILL.md"]))
        self.assertEqual({}, self.reader.tree(self.repo, commit, "skill-variants/missing", 64))

    def test_a_link_is_listed_as_one_and_is_never_a_file(self) -> None:
        commit = self.commit({"skill-variants/s/k/SKILL.md": b"# S\n", "skill-variants/s/k/link.md": "->SKILL.md"})
        found = self.reader.tree(self.repo, commit, "skill-variants/s/k", 64)
        self.assertEqual(("file", "symlink"), (found["SKILL.md"].kind, found["link.md"].kind))
        self.assertFalse(found["link.md"].fetchable)

    def test_the_listing_is_bounded_and_unsafe_names_never_reach_git(self) -> None:
        commit = self.commit({f"skill-variants/s/k/f{index}.md": b"x\n" for index in range(6)})
        self.assertEqual(4, len(self.reader.tree(self.repo, commit, "skill-variants/s/k", 3)))           # (limit + 1: the caller can tell there are too many)
        for bad_commit, bad_folder in (("--all", "skill-variants/s/k"), ("HEAD", "skill-variants/s/k"), (commit, "../etc"), (commit, "/abs"), (commit, "a/./b"), (commit, "")):
            with self.subTest(commit=bad_commit, folder=bad_folder), self.assertRaises(ValueError):
                self.reader.tree(self.repo, bad_commit, bad_folder, 64)

    def test_what_is_read_is_the_commit_never_the_working_tree(self) -> None:
        commit = self.commit({"skill-variants/s/k/SKILL.md": b"# From the commit\n"})
        (self.repo / "skill-variants/s/k/SKILL.md").write_bytes(b"# Edited afterwards in the working tree\n")
        (self.repo / "skill-variants/s/k/untracked.md").write_bytes(b"never committed\n")
        found = self.reader.tree(self.repo, commit, "skill-variants/s/k", 64)
        self.assertEqual(["SKILL.md"], sorted(found))
        self.assertEqual(b"# From the commit\n", self.reader.read_blob(self.repo, found["SKILL.md"]))


# ====================================================================================================== the setting
class SettingsWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.skills = SkillStore(Path(self.temp.name) / "runtime")
        self.store = SettingsStore(self.db, skills=self.skills)
        self.source = self.skills.add_package(SOURCE_FILES)
        self.variant = self.skills.add_package(VARIANT_FILES)

    def change(self, updates: dict, *, store: SettingsStore | None = None) -> dict:
        store = store or self.store
        return store.change(updates, based_on=store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def register(self, **over) -> dict:
        skill = {"id": "example-skill", "name": "Example skill", "version": "", "digest": self.source, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [],
                 "declared_executables": [], "owner": OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled", **over}
        self.change({SKILLS_REGISTRY: [skill]})
        return skill

    def mine(self, **over) -> dict:
        return entry(source_digest=self.source, variant_digest=self.variant, **over)

    def insert_version(self, document: dict) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','x')", (json.dumps(document, sort_keys=True, separators=(",", ":")), digest_of_values(document)))
            connection.commit()


class SettingTests(SettingsWorld):
    def test_the_default_is_an_empty_list_that_is_never_shared_and_has_words(self) -> None:
        record = self.store.current()
        self.assertEqual("skills.variants", settings_module.VARIANTS)
        self.assertEqual([], DEFAULTS[settings_module.VARIANTS])
        self.assertEqual([], record.variants)
        self.assertIn(settings_module.VARIANTS, settings_module.SETTING_WORDS)
        self.assertIn(settings_module.VARIANTS, settings_module.STRUCTURED_KEYS)
        self.assertEqual("none", settings_module.value_words(settings_module.VARIANTS, []))
        record.values[settings_module.VARIANTS].append("changed")
        self.assertEqual([], self.store.current().values[settings_module.VARIANTS])
        self.assertEqual([], DEFAULTS[settings_module.VARIANTS])

    def test_a_variant_round_trips_and_is_one_audited_version_with_no_note_or_file_in_the_audit(self) -> None:
        self.register()
        one = self.mine(note="private reason")
        done = self.change({settings_module.VARIANTS: [one]})
        self.assertEqual([settings_module.VARIANTS], done["changed"])
        self.assertEqual([one], self.store.current().variants)
        audit = json.dumps(self.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY rowid DESC LIMIT 1")[0][0])
        self.assertIn(one["id"], audit)
        self.assertNotIn("private reason", audit)
        self.assertNotIn("short sentences", audit)
        plan = self.store.plan({settings_module.VARIANTS: []})
        self.assertTrue(any(line.startswith("Revoke the variant") for line in plan.lines))
        self.assertTrue(any("grants nothing" in note for note in plan.notes))

    def test_settings_set_refuses_the_key_with_the_generic_message(self) -> None:
        with self.assertRaisesRegex(SettingsInvalid, "list of adopted skill variants"):
            parse_value("skills.variants", "on")
        source = (SOURCE / "cli.py").read_text()
        block = source[source.index('elif verb == "set":'):source.index("else:   # import")]
        self.assertNotIn("VARIANTS", block)                       # (no special-case: the generic "not a setting this controller has" message answers it)
        self.assertNotIn("skills.variants", block)
        self.assertIn("is not a setting this controller has", block)

    def test_export_import_and_an_import_of_an_earlier_version_remove_the_variant(self) -> None:
        self.register()
        before = self.store.export()
        self.assertEqual([], before["settings"][settings_module.VARIANTS])
        one = self.mine()
        self.change({settings_module.VARIANTS: [one]})
        exported = self.store.export()
        self.assertEqual([one], exported["settings"][settings_module.VARIANTS])
        earlier = copy.deepcopy(before)
        earlier["version"] = self.store.current().version                 # (an export made before the adoption, edited to be based on the current version, as the command line asks)
        done = self.store.import_document(earlier, actor="Alex", reason="rolled back")
        self.assertEqual([settings_module.VARIANTS], done["changed"])
        self.assertEqual([], self.store.current().variants)
        again = self.store.export()
        again["settings"][settings_module.VARIANTS] = [one]
        self.assertEqual([settings_module.VARIANTS], self.store.import_document(again, actor="Alex", reason="restored")["changed"])
        self.assertEqual([one], self.store.current().variants)

    def test_a_document_stored_by_the_previous_release_still_loads_with_no_variants(self) -> None:
        before = {key: value for key, value in DEFAULTS.items() if key not in (settings_module.VARIANTS, settings_module.ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP)}      # (FC-27.1 added the assessment connections key after this one)
        self.assertEqual(settings_module.PRE_VARIANTS_KEYS, frozenset(before))
        self.insert_version(before)
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual([], record.variants)
        self.assertEqual(digest_of_values(before), record.digest)
        self.register()
        self.assertIn(settings_module.VARIANTS, json.loads(self.db.query("SELECT document_json FROM controller_settings_versions WHERE version=2")[0][0]))

    def test_an_older_build_refuses_a_document_that_has_the_key(self) -> None:
        """The previous build accepted exactly the key sets below; the document stored now is none of them, so that build fails closed (export before upgrading, import after a rollback)."""
        earlier = [settings_module.PRE_VARIANTS_KEYS, settings_module.PRE_COMMAND_APPROVALS_KEYS, settings_module.PRE_STOP_KEYS, settings_module.PRE_ASSIGNMENTS_KEYS, settings_module.PRE_SKILLS_KEYS,
                   settings_module.PRE_RESTARTS_KEYS, settings_module.PRE_REMOTE_KEYS, settings_module.PRE_KEYS_KEYS, settings_module.PRE_JOBS_KEYS, settings_module.LEGACY_KEYS]
        self.register()
        stored = set(json.loads(self.db.query("SELECT document_json FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0][0]))
        self.assertEqual({settings_module.VARIANTS, settings_module.ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP}, stored - settings_module.PRE_VARIANTS_KEYS)      # (FC-27.1: the assessment connections key came after the variants key)
        self.assertNotIn(stored, [set(shape) for shape in earlier])
        self.assertEqual(settings_module.PRE_COMMAND_APPROVALS_KEYS | {settings_module.COMMAND_APPROVALS}, settings_module.PRE_VARIANTS_KEYS)

    def test_unknown_fields_a_secret_note_a_duplicate_key_and_the_cap_are_refused_through_the_store(self) -> None:
        self.register()
        one = self.mine()
        with self.assertRaisesRegex(SettingsInvalid, "no field called"):
            self.change({settings_module.VARIANTS: [{**one, "extra": "x"}]})
        secret = "ghp_" + "a1B2c3D4" * 5
        with self.assertRaises(SettingsInvalid) as caught:
            self.change({settings_module.VARIANTS: [{**one, "note": secret}]})
        self.assertNotIn(secret, str(caught.exception))
        with self.assertRaisesRegex(SettingsInvalid, "already has a variant"):
            self.change({settings_module.VARIANTS: [one, self.mine(task_id="task-two")]})
        with self.assertRaisesRegex(SettingsInvalid, "at most 200"):
            self.change({settings_module.VARIANTS: [self.mine(task_id=f"t-{index}", adapter_kind=f"kind-{index}") for index in range(201)]})
        self.assertEqual(1, self.store.current().version)           # (only the registration was stored)

    def test_a_variant_added_must_name_a_registered_skill_its_current_package_and_a_package_that_obeys_the_rule(self) -> None:
        one = self.mine()
        with self.assertRaisesRegex(SettingsError, "is not registered"):
            self.change({settings_module.VARIANTS: [one]})
        self.register()
        with self.assertRaisesRegex(SettingsError, "was made from the package aaaaaaaaaaaa|was made from the package"):
            self.change({settings_module.VARIANTS: [entry(source_digest="a" * 64, variant_digest=self.variant)]})
        broken = self.skills.add_package({**VARIANT_FILES, "scripts/run.py": b"print('changed')\n"})
        with self.assertRaisesRegex(SettingsError, "breaks the variant rule"):
            self.change({settings_module.VARIANTS: [entry(source_digest=self.source, variant_digest=broken)]})
        with self.assertRaisesRegex(SettingsError, "could not be checked"):
            self.change({settings_module.VARIANTS: [entry(source_digest=self.source, variant_digest="e" * 64)]})
        without_store = SettingsStore(self.db)
        with self.assertRaisesRegex(SettingsError, "skill store is not available"):
            self.change({settings_module.VARIANTS: [one]}, store=without_store)
        self.assertEqual([], self.store.current().variants)
        self.change({settings_module.VARIANTS: [one]})
        self.assertEqual([one], self.store.current().variants)

    def test_a_stale_variant_stays_and_never_makes_the_settings_unreadable(self) -> None:
        self.register()
        one = self.mine()
        self.change({settings_module.VARIANTS: [one]})
        other = self.skills.add_package({"SKILL.md": b"# A new package\n"})
        self.register(digest=other, status="disabled")          # (the source package was replaced: the variant is now stale, and is kept)
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual([one], record.variants)
        self.assertEqual("stale: the skill's package changed", V.status_of(one, by_id(record.skills).get("example-skill"), ("identity", 1)))
        self.change({SKILLS_REGISTRY: []})                       # (and removing the skill leaves it too: "not registered")
        self.assertEqual([one], self.store.current().variants)
        self.assertEqual("stale: the skill is not registered", V.status_of(one, by_id(self.store.current().skills).get("example-skill"), ("identity", 1)))


# ====================================================================================================== placement
class PlacementWorld(loading.LoadingWorld):
    FILES = {name: data.decode() for name, data in SOURCE_FILES.items()}

    def setUp(self) -> None:
        super().setUp()
        self.kind = skill_lint.step_adapter_kind(self.controller.settings)
        self.entry = self.register("example-skill", self.FILES)
        self.assign("skill:example-skill", "deployment")

    def variant_entry(self, files: dict | None = None, **over) -> dict:
        digest = self.store.add_package(files or VARIANT_FILES)
        adapter = skill_adapters.for_kind(self.kind)
        return V.build_entry(skill="example-skill", source_digest=self.entry["digest"], adapter_kind=self.kind, adapter_id=adapter.id, adapter_version=adapter.version, variant_digest=digest,
                             request_id="wp-0123456789abcdef", task_id="task-one", candidate_sha="c" * 40, adopted_by=ADMIN, adopted_at=WHEN, **over)

    def adopt(self, **over) -> dict:
        one = self.variant_entry(**over)
        self.change({settings_module.VARIANTS: [*self.settings_store.current().variants, one]})
        return one

    def dispatched(self) -> tuple[dict, dict, Path]:
        _plan, task_id = self.plan()
        receipt = self.dispatch(task_id)
        packet = self.packet_of(receipt["attempt_id"])
        return packet, packet["capabilities"]["skills"][0], Path(receipt["worktree_path"])

    def placed(self, worktree: Path) -> dict[str, bytes]:
        root = worktree / SKILL_PATH / "example-skill"
        return {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


class PlacementTests(PlacementWorld):
    def test_an_active_variant_is_placed_and_the_packet_records_it_with_the_variants_own_output_digest(self) -> None:
        one = self.adopt()
        skills_before = copy.deepcopy(self.settings_store.current().skills)
        _packet, skill, worktree = self.dispatched()
        self.assertEqual({"id": one["id"], "digest": one["variant_digest"]}, skill["adapter"]["variant"])
        self.assertEqual({"id", "version", "kind", "output_digest", "variant"}, set(skill["adapter"]))
        self.assertEqual(skill_adapters.output_digest(VARIANT_FILES), skill["adapter"]["output_digest"])
        self.assertEqual(self.entry["digest"], skill["digest"])                      # (``digest`` stays the source package's)
        self.assertEqual(dict(sorted(VARIANT_FILES.items())), self.placed(worktree))
        self.assertEqual(sorted(VARIANT_FILES), [item["path"] for item in skill["files"]])
        for item in skill["files"]:
            self.assertEqual(sha(VARIANT_FILES[item["path"]]), item["digest"])
        self.assertEqual(skills_before, self.settings_store.current().skills)         # (the source entry is never changed)

    def test_a_skill_with_no_variant_is_prepared_exactly_as_before(self) -> None:
        packet, skill, worktree = self.dispatched()
        self.assertEqual({"id", "version", "kind", "output_digest"}, set(skill["adapter"]))
        self.assertEqual(self.entry["digest"], skill["adapter"]["output_digest"])      # (identity: the output digest is the package digest)
        self.assertEqual(dict(sorted(SOURCE_FILES.items())), self.placed(worktree))
        self.assertNotIn("variant", json.dumps(packet["capabilities"]))

    def test_a_variant_for_another_kind_is_not_placed_for_this_step(self) -> None:
        other = ACP if self.kind != ACP else PANE
        digest = self.store.add_package(VARIANT_FILES)
        adapter = skill_adapters.for_kind(other)
        one = V.build_entry(skill="example-skill", source_digest=self.entry["digest"], adapter_kind=other, adapter_id=adapter.id, adapter_version=adapter.version, variant_digest=digest,
                            request_id="wp-0123456789abcdef", task_id="task-one", candidate_sha="c" * 40, adopted_by=ADMIN, adopted_at=WHEN)
        self.change({settings_module.VARIANTS: [one]})
        _packet, skill, worktree = self.dispatched()
        self.assertNotIn("variant", skill["adapter"])
        self.assertEqual(dict(sorted(SOURCE_FILES.items())), self.placed(worktree))

    def test_after_the_source_package_changes_the_variant_is_stale_not_placed_and_the_adapter_output_is(self) -> None:
        one = self.adopt()
        replacement = {**self.FILES, "notes/usage.md": "A newer version of the notes.\n"}
        digest = self.store.add_package(replacement)
        self.change({SKILLS_REGISTRY: [{**item, "status": "disabled"} for item in self.settings_store.current().skills]})
        self.change({SKILLS_REGISTRY: [{**item, "digest": digest} for item in self.settings_store.current().skills]})
        self.change({SKILLS_REGISTRY: [{**item, "status": "enabled"} for item in self.settings_store.current().skills]})
        record = self.settings_store.current()
        self.assertEqual([one], record.variants)                                       # (kept, and shown as stale)
        self.assertEqual("stale: the skill's package changed", V.status_of(one, by_id(record.skills)["example-skill"], (IDENTITY.id, IDENTITY.version)))
        _packet, skill, worktree = self.dispatched()
        self.assertNotIn("variant", skill["adapter"])
        self.assertEqual({name: data.encode() for name, data in sorted(replacement.items())}, self.placed(worktree))

    def test_after_a_format_adapter_version_bump_the_variant_is_stale_and_never_placed(self) -> None:
        one = self.adopt()
        bumped = dataclasses.replace(IDENTITY, version=2)
        with patch.object(skill_adapters, "ADAPTERS", (bumped,)):
            self.assertEqual("stale: the format adapter changed", V.status_of(one, by_id(self.settings_store.current().skills)["example-skill"], (bumped.id, bumped.version)))
            _packet, skill, worktree = self.dispatched()
        self.assertEqual(("identity", 2), (skill["adapter"]["id"], skill["adapter"]["version"]))
        self.assertNotIn("variant", skill["adapter"])
        self.assertEqual(dict(sorted(SOURCE_FILES.items())), self.placed(worktree))

    def test_a_revoked_variant_is_not_placed_and_a_rollback_by_import_removes_it(self) -> None:
        one = self.adopt()
        self.assertEqual({"id": one["id"], "digest": one["variant_digest"]}, self.dispatched()[1]["adapter"]["variant"])
        self.change({settings_module.VARIANTS: []})
        _plan, second = self.plan("another", "other.txt")
        block = self.controller.create_attempt(second)["capabilities"]          # (the next step's attempt: the first still holds the repository's one claim)
        self.assertNotIn("variant", block["skills"][0]["adapter"])
        self.assertEqual({f"{SKILL_PATH}/example-skill/{name}": data for name, data in SOURCE_FILES.items()}, dict(skill_loading.placement(self.store, block)))

    def test_the_variant_rule_is_checked_again_at_freezing_and_a_broken_variant_stops_the_step_with_the_adapter_cause(self) -> None:
        one = self.adopt()
        # (a damaged store: the variant's object now holds a different package that breaks the rule; it cannot come from the settings, which check it on the way in)
        broken = {**VARIANT_FILES, "scripts/run.py": b"print('changed')\n"}
        original = SkillStore.read_package
        with patch.object(SkillStore, "read_package", lambda store, digest: dict(broken) if digest == one["variant_digest"] else original(store, digest)):
            _plan, task_id = self.plan()
            with self.assertRaises(CapabilityUnavailable) as caught:
                self.dispatch(task_id)
        self.assertEqual("adapter", caught.exception.kind)
        self.assertIn("variant rule", str(caught.exception))
        self.assertIn(f"revoke-variant example-skill {one['id']}", str(caught.exception))
        self.assertEqual("BLOCKED", self.state_of(task_id))
        self.assertEqual([], self.started)

    def test_placement_reads_the_variant_by_its_frozen_digest_and_compares_it_with_what_was_frozen(self) -> None:
        one = self.adopt()
        _plan, task_id = self.plan()
        packet = self.controller.create_attempt(task_id)
        block = packet["capabilities"]
        skills = block["skills"]
        self.assertEqual(one["variant_digest"], skills[0]["adapter"]["variant"]["digest"])
        placed = skill_loading.placement(self.store, block)
        self.assertEqual({f"{SKILL_PATH}/example-skill/{name}": data for name, data in VARIANT_FILES.items()}, dict(placed))
        tampered = copy.deepcopy(block)
        tampered["skills"][0]["adapter"]["output_digest"] = "0" * 64
        with self.assertRaises(CapabilityUnavailable) as caught:
            skill_loading.placement(self.store, tampered)
        self.assertEqual("adapter", caught.exception.kind)
        other = self.store.add_package({**VARIANT_FILES, "notes/extra.md": b"A different extra file.\n"})
        swapped = copy.deepcopy(block)
        swapped["skills"][0]["adapter"]["variant"]["digest"] = other
        with self.assertRaises(CapabilityUnavailable) as caught:
            skill_loading.placement(self.store, swapped)
        self.assertEqual("adapter", caught.exception.kind)
        missing = copy.deepcopy(block)
        missing["skills"][0]["adapter"]["variant"]["digest"] = "e" * 64
        with self.assertRaises(CapabilityUnavailable) as caught:
            skill_loading.placement(self.store, missing)
        self.assertIn("derived variant's stored package is missing or damaged", str(caught.exception))
        for damaged in ({"id": 1, "digest": "x"}, {"id": "x"}, "x", {"id": "x", "digest": "y", "extra": 1}):
            broken = copy.deepcopy(block)
            broken["skills"][0]["adapter"]["variant"] = damaged
            with self.subTest(damaged=damaged), self.assertRaises(CapabilityUnavailable) as caught:
                skill_loading.placement(self.store, broken)
            self.assertEqual("adapter", caught.exception.kind)

    def test_the_lint_judges_the_variants_output_by_itself(self) -> None:
        self.adopt()
        _plan, task_id = self.plan()
        packet = self.controller.create_attempt(task_id)
        block = packet["capabilities"]
        adapter = block["skills"][0]["adapter"]
        variant_subject = skill_lint.subject_digest(adapter["id"], adapter["version"], adapter["output_digest"], [], [])
        source_subject = skill_lint.subject_digest(adapter["id"], adapter["version"], self.entry["digest"], [], [])
        self.assertNotEqual(source_subject, variant_subject)
        verdicts = skill_lint.SkillVerdicts(self.controller.db)
        identity = "ab" * 32
        self.assertIsNone(verdicts.find(variant_subject, self.kind, identity))      # (nothing is kept for the variant before it is checked)
        prepared = skill_loading._reprepare(self.store, block["skills"][0])
        subject = skill_lint.prepared_subject(prepared, [], [])
        self.assertEqual(variant_subject, subject)                                   # (the subject the step is checked by is the variant's output, not the source's)
        verdict, _worked_out = verdicts.lint_prepared(subject, prepared.files, {"digest": self.entry["digest"], "declared_tools": [], "declared_executables": []}, self.kind, identity, actor="controller")
        self.assertEqual(skill_lint.VERDICT_PASS, verdict["verdict"], verdict)
        self.assertIsNotNone(verdicts.find(variant_subject, self.kind, identity))
        self.assertIsNone(verdicts.find(source_subject, self.kind, identity))        # (and the source's own verdict is a different one, still not kept)

    def test_an_approved_command_still_runs_the_approved_script_for_a_skill_with_an_active_variant(self) -> None:
        script = commands_tests.SCRIPT
        files = {"SKILL.md": "# Example\n\nRun the script.\n", "notes/usage.md": "Be polite.\n", "scripts/summarize.py": script}
        entry_ = self.register("example-skill-two", files)
        self.assign("skill:example-skill-two", "deployment")
        approval = commands_tests.approval(entry_["digest"], skill="example-skill-two")
        self.change({settings_module.COMMAND_APPROVALS: [approval]})
        variant_files = {**{name: data.encode() for name, data in files.items()}, "notes/usage.md": b"Be polite and brief.\n", "notes/new.md": b"New.\n"}
        adapter = skill_adapters.for_kind(ACP)          # (the settings below run the agent runtime that enforces approved commands, so the step's kind is ACP)
        one = V.build_entry(skill="example-skill-two", source_digest=entry_["digest"], adapter_kind=ACP, adapter_id=adapter.id, adapter_version=adapter.version,
                            variant_digest=self.store.add_package(variant_files), request_id="wp-0123456789abcdef", task_id="task-one", candidate_sha="c" * 40, adopted_by=ADMIN, adopted_at=WHEN)
        self.change({settings_module.VARIANTS: [one]})
        _plan, task_id = self.plan()
        settings = dataclasses.replace(self.controller.settings, omp_execution_transport="acp")
        block = skill_loading.freeze(self.controller.db, settings, task_id=task_id, project=loading.PROJECT, role="implementation", endpoint_id=None)
        mine = next(item for item in block["skills"] if item["id"] == "example-skill-two")
        self.assertEqual({"id": one["id"], "digest": one["variant_digest"]}, mine["adapter"]["variant"])
        self.assertEqual([{"approval": approval["id"], "asset": "scripts/summarize.py", "asset_digest": sha(script), "interpreter": "python3", "arguments": commands_tests.TEMPLATES}], mine["commands"])
        by_path = {item["path"]: item["digest"] for item in mine["files"]}
        self.assertEqual(sha(script), by_path["scripts/summarize.py"])                # (the script's digest is the approved one: non-Markdown files are identical in a variant)

    def test_the_step_disclosure_names_the_variant_that_was_placed_and_nothing_otherwise(self) -> None:
        _plan, task_id = self.plan()
        self.dispatch(task_id)
        plain = capability_views.task_capabilities(self.controller.db, task_id)
        self.assertNotIn("variant", plain["skills"][0])
        one = self.adopt()
        _plan, second = self.plan("another", "other.txt")
        self.controller.create_attempt(second)
        shown = capability_views.task_capabilities(self.controller.db, second)
        self.assertEqual(one["id"], shown["skills"][0]["variant"])
        self.assertNotIn("Answer in short sentences", json.dumps(shown))
        self.assertNotIn(one["variant_digest"], json.dumps(shown))


# ====================================================================================================== fixture runs
class FixtureSubjectTests(PlacementWorld):
    def test_a_fixture_run_of_a_skill_whose_kind_has_an_active_variant_is_for_the_variant(self) -> None:
        record = self.settings_store.current()
        entry_ = by_id(record.skills)["example-skill"]
        plain = skill_fixtures.current_subjects(entry_, self.store, [])
        self.assertEqual({}, skill_fixtures.active_variants(entry_, []))
        one = self.adopt()
        variants = self.settings_store.current().variants
        chosen = skill_fixtures.active_variants(entry_, variants)
        self.assertEqual({self.kind: one}, {kind: found for kind, found in chosen.items() if kind == self.kind})
        subjects = skill_fixtures.current_subjects(entry_, self.store, variants)
        self.assertNotEqual(plain[self.kind], subjects[self.kind])                     # (so a run's evidence is distinguishable by its subject digest)
        expected = skill_lint.prepared_subject(prepare_variant(SOURCE_FILES, VARIANT_FILES, self.kind), [], [])
        self.assertEqual(expected, subjects[self.kind])

    def test_skill_fixtures_says_so_for_the_kinds_that_have_a_variant(self) -> None:
        record = self.settings_store.current()
        entry_ = by_id(record.skills)["example-skill"]
        plain = skill_fixtures.view(self.controller.db, self.controller.settings, entry_, self.store)
        self.assertNotIn("variants", plain)
        one = self.adopt()
        shown = skill_fixtures.view(self.controller.db, self.controller.settings, entry_, self.store)
        self.assertEqual({"id": one["id"], "variant_digest": one["variant_digest"][:12]}, shown["variants"][self.kind])
        self.assertIn("tests the variant", shown["variant_note"])

    def test_the_expected_adapter_record_of_a_check_carries_the_variant_and_the_throwaway_root_is_given_it(self) -> None:
        one = self.adopt()
        adapter = skill_adapters.for_kind(self.kind)
        prepared = prepare_variant(SOURCE_FILES, VARIANT_FILES, self.kind)
        files = self.store.read_package(self.entry["digest"])
        pre = SimpleNamespace(prepared=prepared, kind=self.kind, variant=one, variant_files=VARIANT_FILES, entry=self.entry, files=files)
        self.assertEqual({"id": adapter.id, "version": adapter.version, "kind": self.kind, "output_digest": prepared.output_digest, "variant": {"id": one["id"], "digest": one["variant_digest"]}},
                         skill_fixtures._expected_adapter(pre))
        plain = SimpleNamespace(prepared=skill_adapters.prepare(SOURCE_FILES, self.kind), kind=self.kind, variant=None, variant_files=None, entry=self.entry, files=files)
        self.assertNotIn("variant", skill_fixtures._expected_adapter(plain))
        with tempfile.TemporaryDirectory() as temp:                                   # the hook that builds the throwaway root adopts the variant there, so the step is given it as a real step is
            database = Database(Path(temp) / "controller.sqlite3")
            database.migrate()
            runtime = Path(temp) / "runtime"
            with patch.object(SettingsStore, "_missing_target", lambda *_args, **_kwargs: None):          # (the throwaway database has no registered repository to assign the skill to)
                skill_fixtures._inject(pre, None)(SimpleNamespace(db=database), SimpleNamespace(runtime_dir=runtime), "example/forgecommand")
            record = SettingsStore(database).current()
            self.assertEqual([one], record.variants)
            self.assertEqual(VARIANT_FILES, SkillStore(runtime).read_package(one["variant_digest"]))
            self.assertEqual(self.entry["digest"], by_id(record.skills)["example-skill"]["digest"])


if __name__ == "__main__":
    unittest.main()
