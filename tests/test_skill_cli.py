"""FC-20.2 (D-050, D-051, ECO-D-006): ``forgecommand skill ...`` at the workstation command line.

Every change is one intent through the one write door.  Each changing command asks y/N at a terminal, shows a plan with ``--plan``, applies a plan with ``--confirm DIGEST`` while it
still holds, and without a terminal and without a digest is refused with nothing changed.  A package folder is read here, checked and stored by digest, and the intent names it by that
digest; a folder with a link, a special file, an oversize file or a secret is refused before any intent is sent.  Nothing loads a skill or reads a key.
"""
from __future__ import annotations

import ast
import json
import os
import re
import unittest
from pathlib import Path

from forgecommand.settings_store import MCP_CONNECTIONS, SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import MAX_FILE_BYTES, SkillStore
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_settings_cli import SettingsCliWorld
from tests.intent_world import REPOSITORY

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
SKILL_MD = "# Example skill\n\nWhen asked to greet someone, say hello politely.\nKeep it short.\n"
TOKEN = "ghp_" + "a1B2c3D4" * 5      # (built at run time: not a real token, only a shape the secret check recognises)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SkillWorld(SettingsCliWorld):
    """A controller root with no skills, and helpers that run the commands as the workstation's own user."""

    def package(self, name: str = "example-skill", files: dict[str, str] | None = None) -> Path:
        folder = Path(self.temp.name) / "packages" / name
        for relative, content in (files or {"SKILL.md": SKILL_MD, "notes/usage.md": "Use it politely.\n"}).items():
            path = folder / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return folder

    def version(self) -> int:
        return SettingsStore(self.db).current().version

    def record(self):
        return SettingsStore(self.db).current()

    def intents(self) -> list:
        return self.db.query("SELECT * FROM controller_intents ORDER BY created_at,rowid")

    def plan(self, *args: str) -> str:
        """Run a changing command with ``--plan`` and return the precondition digest it printed."""
        code, out, err = self.cli(*self.before_program(args, "--plan"))
        self.assertEqual(4, code, out + err)          # (every plan, like `repo add --plan`, exits 4: shown, nothing changed)
        result = json.loads(out)
        self.assertEqual("PLAN", result["status"], out)
        return result["precondition_digest"]

    @staticmethod
    def before_program(args: tuple[str, ...], *flags: str) -> list[str]:
        """Options go before ``--``: after it every word belongs to the program a tool server would run."""
        if "--" not in args:
            return [*args, *flags]
        at = args.index("--")
        return [*args[:at], *flags, *args[at:]]

    def apply(self, *args: str) -> dict:
        """Plan, then apply exactly that plan with its digest (how a script does it)."""
        digest = self.plan(*args)
        code, out, err = self.cli(*self.before_program(args, "--confirm", digest))
        self.assertEqual(0, code, out + err)
        return json.loads(out)

    def add_skill(self, entry_id: str = "example-skill", name: str = "Example skill", *extra: str, files: dict[str, str] | None = None) -> dict:
        return self.apply("skill", "add", str(self.package(entry_id, files)), "--id", entry_id, "--name", name, *extra)

    def store_objects(self) -> list[str]:
        directory = Path(self.controller.settings.runtime_dir) / "skills"
        return sorted(item.name for item in directory.iterdir()) if directory.is_dir() else []


class ReadingTests(SkillWorld):
    def test_a_fresh_install_has_no_skills_and_says_how_to_add_one(self) -> None:
        code, out, err = self.cli("skill", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("No skills are registered yet", out)
        self.assertIn("What to do next:", out)
        self.assertIn("forgecommand skill add", out)
        self.assertEqual(0, self.version())

    def test_list_and_inspect_show_the_entry_the_package_files_and_the_start_of_skill_md_only(self) -> None:
        self.add_skill()
        code, out, _err = self.cli("skill", "list")
        self.assertEqual(0, code)
        (entry,) = json.loads(out)["skills"]
        self.assertEqual(("example-skill", "registered", "deployment"), (entry["id"], entry["status"], entry["scope"]))
        code, out, _err = self.cli("skill", "inspect", "example-skill")
        self.assertEqual(0, code)
        package = json.loads(out)["package"]
        self.assertTrue(package["ok"])
        self.assertEqual(["SKILL.md", "notes/usage.md"], [item["path"] for item in package["files"]])
        self.assertEqual(len(SKILL_MD.encode()) + len(b"Use it politely.\n"), package["total_bytes"])
        self.assertEqual(SKILL_MD.splitlines(), package["excerpt"])
        self.assertNotIn("Use it politely", out)                     # only the start of SKILL.md is read out, never another file
        plain = self.cli("skill", "inspect", "example-skill", json_output=False)[1]
        self.assertIn("The start of SKILL.md:", plain)
        self.assertIn("This is a record only", plain)
        self.assertIn("What to do next:", plain)

    def test_the_excerpt_is_bounded_in_lines_and_width(self) -> None:
        long = "x" * 400
        self.add_skill("long-one", "Long one", files={"SKILL.md": "\n".join([long] * 40) + "\n"})
        package = json.loads(self.cli("skill", "inspect", "long-one")[1])["package"]
        self.assertLessEqual(len(package["excerpt"]), 8)
        self.assertTrue(all(len(line) <= 120 for line in package["excerpt"]))
        self.assertLessEqual(sum(len(line) for line in package["excerpt"]), 600)

    def test_an_unknown_id_is_refused_with_the_command_that_lists_them(self) -> None:
        code, out, _err = self.cli("skill", "inspect", "nope", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("There is no skill called 'nope'", out)
        self.assertIn("forgecommand skill list", out)

    def test_a_missing_package_is_reported_in_words_and_does_not_fail_the_inspect(self) -> None:
        self.add_skill()
        for item in (Path(self.controller.settings.runtime_dir) / "skills").iterdir():
            item.unlink()
        code, out, _err = self.cli("skill", "inspect", "example-skill", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("Its package cannot be shown", out)
        self.assertIn("What to do next:", out)

    def test_reading_never_writes_the_registry_or_an_intent(self) -> None:
        self.add_skill()
        before = (self.version(), len(self.intents()))
        for args in (("skill", "list"), ("skill", "inspect", "example-skill")):
            self.assertEqual(0, self.cli(*args)[0])
        self.assertEqual(before, (self.version(), len(self.intents())))


class AddRoundTripTests(SkillWorld):
    def test_add_goes_folder_to_store_to_intent_to_inspect_to_export(self) -> None:
        result = self.add_skill("example-skill", "Example skill", "--version", "1.0", "--tool", "search", "--executable", "formatter", "--adapter-kind", "example-adapter")
        self.assertEqual(("CHANGED", "add", "example-skill"), (result["status"], result["action"], result["id"]))
        entry = self.record().skills[0]
        self.assertEqual(("registered", "deployment", "1.0"), (entry["status"], entry["scope"], entry["version"]))
        self.assertEqual((["search"], ["formatter"], ["example-adapter"]), (entry["declared_tools"], entry["declared_executables"], entry["adapter_kinds"]))
        self.assertEqual({"kind": "imported-file", "ref": "example-skill"}, entry["provenance"])
        self.assertRegex(entry["owner"], r"^local:uid:\d+$")                                           # the owner is the submitting principal
        store = SkillStore(self.controller.settings.runtime_dir)
        self.assertEqual({"SKILL.md", "notes/usage.md"}, set(store.read_package(entry["digest"])))     # content stored by digest, readable back only after every digest checks
        exported = json.loads(self.cli("settings", "export")[1])
        self.assertEqual([entry], exported["settings"][SKILLS_REGISTRY])
        self.assertEqual(1, self.version())

    def test_the_provenance_options_are_recorded_and_the_default_is_the_folder_name(self) -> None:
        self.add_skill("from-file", "From file", "--provenance-file", "bundle.zip")
        self.add_skill("from-web", "From web", "--provenance-url", "https://skills.example.test/example")
        self.add_skill("from-request", "From request", "--provenance-request", "request-1")
        kinds = {item["id"]: item["provenance"] for item in self.record().skills}
        self.assertEqual({"kind": "imported-file", "ref": "bundle.zip"}, kinds["from-file"])
        self.assertEqual({"kind": "url-recorded", "ref": "https://skills.example.test/example"}, kinds["from-web"])
        self.assertEqual({"kind": "agent-created", "ref": "request-1"}, kinds["from-request"])

    def test_the_registered_skill_is_only_a_record(self) -> None:
        code, out, err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example skill", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn("A registered skill is only a record", out)

    def test_adding_the_same_id_again_is_refused_and_changes_nothing(self) -> None:
        self.add_skill()
        before = (self.version(), len(self.intents()))
        code, out, _err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Again", "--plan")
        self.assertEqual(1, code)
        self.assertIn("There is already a skill called 'example-skill'", out)
        self.assertEqual(before, (self.version(), len(self.intents())))

    def test_a_bad_id_is_refused_without_repeating_a_secret_pasted_by_mistake(self) -> None:
        for bad in ("Not Allowed", TOKEN):
            with self.subTest(bad=bad[:8]):
                code, out, err = self.cli("skill", "add", str(self.package()), "--id", bad, "--name", "x", "--plan")
                self.assertEqual(1, code)
                self.assertNotIn(TOKEN, out + err)
                self.assertIn("is not allowed", out)
                self.assertEqual([], self.intents())

    def test_a_secret_in_the_name_or_version_is_refused_and_never_repeated(self) -> None:
        for name, version in ((f"token {TOKEN}", "1.0"), ("Example", TOKEN)):
            args = ["skill", "add", str(self.package()), "--id", "example-skill", "--name", name, "--version", version, "--plan"]
            with self.subTest(name=name[:8], version=version[:8]):
                code, out, err = self.cli(*args)
                self.assertEqual(1, code, out + err)
                self.assertNotIn(TOKEN, out + err)
                self.assertEqual([], self.intents())

    def test_the_plan_text_shows_the_change_a_digest_and_the_exact_apply_command(self) -> None:
        code, out, err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example skill", "--tool", "search", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn("Plan: Register the skill example-skill", out)
        self.assertIn("Add the skill `example-skill`", out)
        self.assertIn("Declared tools (names only, they grant nothing): search", out)
        self.assertIn("This is a plan only. Nothing was changed.", out)
        digest = re.search(r"Plan digest: ([0-9a-f]{64})", out).group(1)
        self.assertIn(f"--confirm {digest}", out)
        self.assertIn("What to do next:", out)


class PlanWordsTests(SkillWorld):
    """Row 11e P4c: every skill plan verb prints the full digest and the exact command that applies it, and exits 4 (the code `repo add --plan` uses)."""

    def test_every_plan_verb_names_the_exact_confirm_command_and_exits_4(self) -> None:
        from tests.test_starter_skills_intent import FIRST
        self.add_skill()
        for args in (("skill", "add-starter", FIRST, "--target", "deployment"), ("skill", "disable", "example-skill"), ("skill", "enable", "example-skill"),
                     ("skill", "assign", "example-skill", "--to", "project:" + REPOSITORY), ("skill", "edit", "example-skill", "--name", "Renamed")):
            with self.subTest(args=args):
                code, out, err = self.cli(*args, "--plan", json_output=False)
                self.assertEqual(4, code, out + err)
                digest = re.search(r"Plan digest: ([0-9a-f]{64})|Precondition digest: ([0-9a-f]{64})", out)
                self.assertIsNotNone(digest, out)
                full = next(group for group in digest.groups() if group)
                self.assertRegex(out, "forgecommand (--root \\S+ )?" + re.escape(" ".join(args)) + " --confirm " + full)
        self.apply("skill", "assign", "example-skill", "--to", "project:" + REPOSITORY)
        code, out, err = self.cli("skill", "unassign", "example-skill", "--to", "project:" + REPOSITORY, "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.apply("skill", "unassign", "example-skill", "--to", "project:" + REPOSITORY)
        code, out, err = self.cli("skill", "remove", "example-skill", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertRegex(out, "forgecommand (--root \\S+ )?skill remove example-skill --confirm [0-9a-f]{64}")

    def test_the_json_plan_keeps_its_shape(self) -> None:
        self.add_skill()
        code, out, err = self.cli("skill", "disable", "example-skill", "--plan")
        self.assertEqual(4, code, out + err)
        self.assertEqual({"status", "group", "action", "id", "title", "lines", "notes", "precondition_digest", "settings_version"}, set(json.loads(out)))

    def test_a_wrong_digest_hint_names_the_command_that_was_run(self) -> None:
        self.add_skill()
        code, out, err = self.cli("skill", "disable", "example-skill", "--confirm", "abc123", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("forgecommand skill disable --help", out)
        self.assertNotIn("skill edit --help", out)

    def test_offers_lists_the_starters_and_whether_each_is_on(self) -> None:
        from tests.test_starter_skills_intent import FIRST, SECOND_STARTER, THIRD
        code, out, err = self.cli("skill", "offers")
        self.assertEqual(0, code, out + err)
        listed = {item["id"]: item for item in json.loads(out)["offers"]}
        self.assertEqual({FIRST, SECOND_STARTER, THIRD}, set(listed))
        self.assertEqual({"off"}, {item["state"] for item in listed.values()})
        self.apply("skill", "add-starter", FIRST, "--target", "deployment")
        code, out, err = self.cli("skill", "offers", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertRegex(out, FIRST + r": .*already turned on \(enabled\)")
        self.assertRegex(out, SECOND_STARTER + r": .*not turned on")
        self.assertIn("skill add-starter " + SECOND_STARTER, out)
        self.assertEqual(self.version(), json.loads(self.cli("skill", "offers")[1])["version"])

    def test_a_skill_given_to_one_project_is_not_described_as_everywhere(self) -> None:
        self.add_skill()
        self.apply("skill", "assign", "example-skill", "--to", "project:" + REPOSITORY)
        for args in (("skill", "list"), ("skill", "inspect", "example-skill")):
            with self.subTest(args=args):
                code, out, err = self.cli(*args, json_output=False)
                self.assertEqual(0, code, out + err)
                self.assertNotIn("everywhere in this deployment", out)
                self.assertIn(f"given to the project {REPOSITORY}", out)


class RefusedFolderTests(SkillWorld):
    """Each of these is refused before any intent is sent: no intent row, the settings version unchanged, and no package object added."""

    def assert_refused_before_any_intent(self, folder: Path, words: str) -> None:
        objects = self.store_objects()
        for flag in (["--plan"], []):
            with self.subTest(flag=flag):
                code, out, err = self.cli("skill", "add", str(folder), "--id", "example-skill", "--name", "Example", *flag, answers=["y"], terminal=True)
                self.assertEqual(1, code, out + err)
                self.assertRegex(out, words)
                self.assertIn("Nothing was stored", out)
                self.assertEqual(([], 0, objects), (self.intents(), self.version(), self.store_objects()))

    def test_a_link_is_refused(self) -> None:
        folder = self.package()
        (folder / "link.md").symlink_to(folder / "SKILL.md")
        self.assert_refused_before_any_intent(folder, "is a link")

    def test_a_link_as_the_folder_itself_is_refused(self) -> None:
        folder = self.package()
        link = Path(self.temp.name) / "packages" / "link-to-folder"
        link.symlink_to(folder)
        self.assert_refused_before_any_intent(link, "not a plain folder")

    def test_a_special_file_is_refused(self) -> None:
        folder = self.package()
        os.mkfifo(folder / "pipe.md")
        self.assert_refused_before_any_intent(folder, "not a plain file")

    def test_an_oversize_file_is_refused(self) -> None:
        folder = self.package(files={"SKILL.md": SKILL_MD, "big.md": "x" * (MAX_FILE_BYTES + 1)})
        self.assert_refused_before_any_intent(folder, "KiB a skill file may be")

    def test_a_folder_with_a_secret_is_refused_without_repeating_it(self) -> None:
        folder = self.package(files={"SKILL.md": SKILL_MD, "notes.md": f"Use this token: {TOKEN}\n"})
        self.assert_refused_before_any_intent(folder, "looks like it holds a secret")
        code, out, err = self.cli("skill", "add", str(folder), "--id", "example-skill", "--name", "Example", "--plan", json_output=False)
        self.assertNotIn(TOKEN, out + err)

    def test_a_folder_without_skill_md_and_a_missing_folder_are_refused(self) -> None:
        self.assert_refused_before_any_intent(self.package(files={"other.md": "text\n"}), "SKILL.md")
        code, out, _err = self.cli("skill", "add", str(Path(self.temp.name) / "missing"), "--id", "example-skill", "--name", "Example", "--plan")
        self.assertEqual((1, [], 0), (code, self.intents(), self.version()))
        self.assertIn("could not be read", out)

    def test_a_folder_nested_too_deep_is_refused(self) -> None:
        deep = "/".join(["d"] * 10) + "/file.md"
        self.assert_refused_before_any_intent(self.package(files={"SKILL.md": SKILL_MD, deep: "text\n"}), "nested more than")


class EditEnableDisableRemoveTests(SkillWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_skill()

    def test_edit_changes_only_what_is_named_and_keeps_the_owner(self) -> None:
        before = self.record().skills[0]
        result = self.apply("skill", "edit", "example-skill", "--name", "Renamed", "--version", "2.0", "--tool", "search", "--tool", "lookup")
        self.assertEqual("CHANGED", result["status"])
        after = self.record().skills[0]
        self.assertEqual(("Renamed", "2.0", ["search", "lookup"]), (after["name"], after["version"], after["declared_tools"]))
        self.assertEqual((before["owner"], before["digest"], before["status"], before["scope"], before["provenance"]), (after["owner"], after["digest"], after["status"], after["scope"], after["provenance"]))
        self.apply("skill", "edit", "example-skill", "--tool", "none", "--version", "none")
        after = self.record().skills[0]
        self.assertEqual(([], ""), (after["declared_tools"], after["version"]))

    def test_edit_with_nothing_named_is_refused(self) -> None:
        code, out, _err = self.cli("skill", "edit", "example-skill", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Name something to change", out)

    def test_edit_package_stores_the_new_content_and_changes_the_digest(self) -> None:
        old = self.record().skills[0]["digest"]
        newer = self.package("newer", {"SKILL.md": "# Newer\n\nDo the new thing.\n"})
        self.apply("skill", "edit", "example-skill", "--package", str(newer))
        entry = self.record().skills[0]
        self.assertNotEqual(old, entry["digest"])
        store = SkillStore(self.controller.settings.runtime_dir)
        self.assertEqual({"SKILL.md"}, set(store.read_package(entry["digest"])))
        self.assertTrue(store.has(old))                                   # the earlier package stays in the store (nothing is deleted)

    def test_enable_and_disable_set_the_status_and_nothing_else(self) -> None:
        before = self.record().skills[0]
        self.assertEqual("enabled", self.record_after("skill", "enable", "example-skill")["status"])
        self.assertEqual("disabled", self.record_after("skill", "disable", "example-skill")["status"])
        self.assertEqual("enabled", self.record_after("skill", "enable", "example-skill")["status"])
        after = self.record().skills[0]
        self.assertEqual({key: value for key, value in before.items() if key != "status"}, {key: value for key, value in after.items() if key != "status"})

    def record_after(self, *args: str) -> dict:
        self.apply(*args)
        return self.record().skills[0]

    def test_enabling_an_enabled_skill_is_reported_as_unchanged_and_sends_no_intent(self) -> None:
        self.apply("skill", "enable", "example-skill")
        before = (self.version(), len(self.intents()))
        code, out, err = self.cli("skill", "enable", "example-skill", "--plan", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Nothing would change; nothing was done.", out)
        self.assertIn("What to do next:", out)
        self.assertEqual(before, (self.version(), len(self.intents())))
        self.assertEqual("UNCHANGED", json.loads(self.cli("skill", "enable", "example-skill", "--confirm", "0" * 64)[1])["status"])

    def test_the_package_of_an_enabled_skill_is_not_replaced_under_that_decision(self) -> None:
        self.apply("skill", "enable", "example-skill")
        newer = self.package("newer", {"SKILL.md": "# Newer\n"})
        before = self.record().skills[0]
        code, out, _err = self.cli("skill", "edit", "example-skill", "--package", str(newer), "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Disable it first (forgecommand skill disable example-skill)", out)
        self.assertEqual(before, self.record().skills[0])
        self.apply("skill", "disable", "example-skill")
        self.apply("skill", "edit", "example-skill", "--package", str(newer))
        self.assertNotEqual(before["digest"], self.record().skills[0]["digest"])

    def test_remove_deletes_the_entry_and_keeps_the_package_objects(self) -> None:
        digest = self.record().skills[0]["digest"]
        objects = self.store_objects()
        result = self.apply("skill", "remove", "example-skill")
        self.assertEqual("remove", result["action"])
        self.assertEqual([], self.record().skills)
        self.assertEqual(objects, self.store_objects())
        self.assertTrue(SkillStore(self.controller.settings.runtime_dir).has(digest))

    def test_unknown_ids_are_refused_for_every_command(self) -> None:
        for args in (("edit", "nope", "--name", "x"), ("enable", "nope"), ("disable", "nope"), ("remove", "nope")):
            with self.subTest(args=args):
                before = (self.version(), len(self.intents()))
                code, out, _err = self.cli("skill", *args, "--plan", json_output=False)
                self.assertEqual(1, code, out)
                self.assertIn("There is no skill called 'nope'", out)
                self.assertEqual(before, (self.version(), len(self.intents())))

    def test_the_status_validated_cannot_be_set_through_the_intent(self) -> None:
        from forgecommand.intents import IntentInvalid, local_principal
        for status in ("validated", "registered", "bogus"):
            with self.subTest(status=status), self.assertRaisesRegex(IntentInvalid, "set only by enabling or disabling"):
                self.service.preview(local_principal(self.state_dir), "skills.change", "example-skill", {"based_on": self.version(), "status": status})


class ScopeTests(SkillWorld):
    def test_a_project_scope_is_accepted_for_a_registered_repository(self) -> None:
        self.add_skill("project-skill", "Project skill", "--scope", f"project:{REPOSITORY}")
        self.assertEqual(f"project:{REPOSITORY}", self.record().skills[0]["scope"])

    def test_a_project_scope_for_an_unregistered_repository_is_refused(self) -> None:
        for flag in ("--plan", None):
            with self.subTest(flag=flag):
                args = ["skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example", "--scope", "project:acme/unknown"]
                code, out, err = self.cli(*args, *([flag] if flag else []), answers=["y"], terminal=True, json_output=False)
                self.assertEqual(1, code, out + err)
                self.assertIn("The repository 'acme/unknown' is not registered", out)
                self.assertIn("forgecommand repo list", out)
                self.assertEqual(([], 0), (self.intents(), self.version()))

    def test_a_malformed_scope_is_refused(self) -> None:
        code, out, _err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example", "--scope", "everywhere", "--plan")
        self.assertEqual((1, 0), (code, self.version()))
        self.assertIn("Use `deployment` or `project:<repository id>`", out)


class ConfirmationTests(SkillWorld):
    COMMANDS = (("skill", "add", "FOLDER", "--id", "example-skill", "--name", "Example"), ("skill", "edit", "example-skill", "--name", "New name"), ("skill", "enable", "example-skill"),
                ("skill", "disable", "example-skill"), ("skill", "remove", "example-skill"))

    def command(self, parts: tuple[str, ...]) -> list[str]:
        return [str(self.package()) if part == "FOLDER" else part for part in parts]

    def test_without_a_terminal_and_without_a_digest_every_changing_command_is_refused_and_nothing_changes(self) -> None:
        self.add_skill()
        before = (self.version(), len(self.intents()), self.store_objects(), self.record().skills)
        for parts in self.COMMANDS:
            with self.subTest(command=parts[:2]):
                code, out, err = self.cli(*self.command(parts))
                self.assertEqual(1, code, out + err)
                error = json.loads(out)["error"]
                self.assertEqual("SKILL_NEEDS_TERMINAL", error["code"])
                self.assertIn("Nothing was changed", error["message"])
                self.assertIn("--plan", error["message"])
                self.assertEqual(before, (self.version(), len(self.intents()), self.store_objects(), self.record().skills))

    def test_the_refusal_in_plain_english_says_what_to_do_next(self) -> None:
        code, out, _err = self.cli("skill", "remove", "example-skill", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Refused: Changing the skill registry is a decision for a person at a terminal", out)
        self.assertIn("What to do next:", out)
        self.assertIn("--confirm", out)

    def test_at_a_terminal_it_shows_the_change_asks_and_submits_with_the_previews_digest(self) -> None:
        code, out, err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual("CHANGED", json.loads(out)["status"])
        self.assertIn("Register the skill example-skill", err)
        self.assertIn("Add the skill `example-skill`", err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        self.assertEqual(1, len(self.intents()))

    def test_answering_no_changes_nothing(self) -> None:
        code, out, _err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example", answers=["n"], terminal=True)
        self.assertEqual(0, code)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual(([], 0), (self.intents(), self.version()))
        plain = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example", answers=["n"], terminal=True, json_output=False)[1]
        self.assertIn("Nothing was changed: you did not answer yes.", plain)
        self.assertIn("What to do next:", plain)

    def test_plan_changes_nothing_and_prints_the_digest(self) -> None:
        for parts in self.COMMANDS:
            if parts[1] != "add":
                self.add_skill() if not self.record().skills else None
            with self.subTest(command=parts[:2]):
                before = (self.version(), len(self.intents()), self.record().skills)
                code, out, err = self.cli(*self.command(parts), "--plan")
                self.assertEqual(4 if parts[0] == "skill" else 0, code, out + err)
                result = json.loads(out)
                self.assertEqual("PLAN", result["status"])
                self.assertRegex(result["precondition_digest"], r"^[0-9a-f]{64}$")
                self.assertEqual(before, (self.version(), len(self.intents()), self.record().skills))

    def test_plan_works_even_at_a_terminal_without_asking(self) -> None:
        code, out, _err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example", "--plan", terminal=True)
        self.assertEqual((4, []), (code, self.asked))
        self.assertEqual("PLAN", json.loads(out)["status"])

    def test_confirm_applies_the_plan_while_it_still_holds(self) -> None:
        result = self.add_skill()
        self.assertEqual("CHANGED", result["status"])
        self.assertEqual(1, len(self.intents()))

    def test_a_stale_digest_is_refused_after_the_registry_moved(self) -> None:
        args = ("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example")
        digest = self.plan(*args)
        self.add_skill("other-skill", "Other")                      # the registry changes between the plan and the apply
        before = (self.version(), len(self.intents()), self.record().skills)
        code, out, _err = self.cli(*args, "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("not what that plan described", out)
        self.assertIn("What to do next:", out)
        self.assertIn("--plan", out)
        self.assertEqual(before, (self.version(), len(self.intents()), self.record().skills))
        refused = self.db.query("SELECT details_json FROM audit_events WHERE event_type='INTENT_REFUSED' ORDER BY audit_id DESC LIMIT 1")
        self.assertEqual("precondition_failed", json.loads(refused[0][0])["refusal"])

    def test_a_digest_from_one_command_cannot_confirm_another(self) -> None:
        self.add_skill()
        digest = self.plan("skill", "disable", "example-skill")
        before = (self.version(), len(self.intents()))
        code, out, _err = self.cli("skill", "remove", "example-skill", "--confirm", digest)
        self.assertEqual(1, code)
        self.assertEqual("SKILL_PLAN_STALE", json.loads(out)["error"]["code"])
        self.assertEqual(before, (self.version(), len(self.intents())))
        code, out, _err = self.cli("skill", "edit", "example-skill", "--name", "Changed", "--confirm", self.plan("skill", "edit", "example-skill", "--name", "Planned"))
        self.assertEqual("SKILL_PLAN_STALE", json.loads(out)["error"]["code"])      # the same digest binds the exact parameters

    def test_a_transport_that_cannot_prove_a_person_is_present_refuses_the_change_in_words(self) -> None:
        """The pipeline's existing rule for every human-only decision from the workstation: while the worker transport can run a shell as this user, the command line cannot stand for a person."""
        from unittest.mock import patch
        digest = self.plan("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example")
        with patch("forgecommand.intents.IntentService._configured_transport", lambda self: "herdr-tui"):
            code, out, _err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example", "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("cannot prove a person is present", out)
        self.assertIn("What to do next:", out)
        self.assertEqual(([], 0), (self.intents(), self.version()))

    def test_a_malformed_digest_is_refused(self) -> None:
        for bad in ("abc", "g" * 64, ""):
            with self.subTest(bad=bad):
                code, out, _err = self.cli("skill", "remove", "example-skill", "--confirm", bad)
                self.assertEqual(1, code)
                self.assertEqual("SKILL_BAD_DIGEST", json.loads(out)["error"]["code"])

    def test_plan_and_confirm_cannot_be_combined(self) -> None:
        with self.assertRaises(SystemExit):
            import io
            from contextlib import redirect_stderr
            with redirect_stderr(io.StringIO()):
                self.cli("skill", "remove", "example-skill", "--plan", "--confirm", "0" * 64)

    def test_there_is_no_yes_flag(self) -> None:
        with self.assertRaises(SystemExit):
            import io
            from contextlib import redirect_stderr
            with redirect_stderr(io.StringIO()):
                self.cli("skill", "remove", "example-skill", "--yes")


class OneIntentTests(SkillWorld):
    def assert_one_accepted_intent(self, before: int, intent_type: str, target: str) -> None:
        rows = self.intents()
        self.assertEqual(before + 1, len(rows))
        row = rows[-1]
        self.assertEqual((intent_type, target, "SUCCEEDED"), (row["intent_type"], row["target"], row["outcome"]))
        events = {event["event_type"] for event in self.db.query("SELECT event_type FROM audit_events WHERE intent_id=?", (row["intent_id"],))}
        self.assertLessEqual({"INTENT_ACCEPTED", "INTENT_COMPLETED", "CLOUD_SETTINGS_CHANGED"}, events)

    def test_each_changing_command_is_exactly_one_intent_with_its_audit_rows(self) -> None:
        sequence = (("skills.add", ("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example")),
                    ("skills.change", ("skill", "edit", "example-skill", "--name", "Renamed")),
                    ("skills.change", ("skill", "enable", "example-skill")),
                    ("skills.change", ("skill", "disable", "example-skill")),
                    ("skills.remove", ("skill", "remove", "example-skill")))
        for intent_type, args in sequence:
            with self.subTest(command=args[:2]):
                before = len(self.intents())
                self.apply(*args)
                self.assert_one_accepted_intent(before, intent_type, "example-skill")

    def test_the_audit_trail_keeps_ids_and_digests_never_the_package_path(self) -> None:
        self.add_skill()
        trail = json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events")], default=str)
        self.assertNotIn(self.temp.name, trail)

    def test_the_skill_command_line_never_calls_the_settings_change_directly(self) -> None:
        for name in ("skill_cli.py",):
            tree = ast.parse((SOURCE / name).read_text())
            called = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)}
            self.assertEqual(set(), called & {"change", "import_document", "append_version", "set_settings"}, name)
            imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module == "settings_store" for alias in node.names}
            self.assertEqual({"SettingsStore"}, imported)                  # (to read the current registry only)
        text = (SOURCE / "skill_cli.py").read_text()
        self.assertNotIn("skills=", text)                                   # it never builds a store that could write

    def test_the_registry_intents_are_registry_level_human_only_and_in_the_one_access_table(self) -> None:
        """FC-20.3: the six FC-20.2 admin changes became non-admin intents (with assign and unassign); the old names are gone."""
        from forgecommand import request_authority
        names = [f"{group}.{verb}" for group in ("skills", "mcp") for verb in ("add", "change", "remove", "assign", "unassign")]
        for name in names:
            self.assertEqual(("registry", None), request_authority.INTENT_ACCESS[name], name)
            spec = self.service.specs[name]
            self.assertTrue(spec.human_only and not spec.admin, name)
            self.assertEqual("work:submit", spec.scope, name)
        for group in ("skills", "mcp"):
            for verb in ("add", "change", "remove"):
                self.assertNotIn(f"admin.{group}.{verb}", request_authority.INTENT_ACCESS)
                self.assertNotIn(f"admin.{group}.{verb}", self.service.specs)


class SettingsSetRefusalTests(SkillWorld):
    def test_settings_set_points_to_the_dedicated_commands_and_changes_nothing(self) -> None:
        for key, command in ((SKILLS_REGISTRY, "forgecommand skill add|edit|enable|disable|remove"), (MCP_CONNECTIONS, "forgecommand mcp add|edit|enable|disable|remove")):
            with self.subTest(key=key):
                code, out, _err = self.cli("settings", "set", key, "[]", "--yes", json_output=False)
                self.assertEqual(1, code)
                self.assertIn("so this setting has its own command", out)
                self.assertIn(command, out)
                self.assertNotIn("is not a setting", out)
                self.assertEqual(0, self.version())


class LoggingTests(SkillWorld):
    def log_lines(self) -> list[dict]:
        directory = Path(self.controller.settings.runtime_dir) / "logs" / "cli"
        return [json.loads(line) for path in sorted(directory.glob("cli-*.jsonl")) for line in path.read_text().splitlines()]

    def test_the_json_result_is_logged_and_plain_output_is_not_json(self) -> None:
        code, out, err = self.cli("skill", "add", str(self.package()), "--id", "example-skill", "--name", "Example", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertNotIn('"precondition_digest"', out)
        logged = [entry for entry in self.log_lines() if entry["command"] == ["skill", "add"]]
        self.assertEqual("PLAN", logged[-1]["results"][0]["result"]["status"])
        self.assertEqual(4, logged[-1]["exit_code"])

    def test_json_mode_prints_the_structured_result(self) -> None:
        code, out, _err = self.cli("skill", "list")
        self.assertEqual(0, code)
        self.assertEqual({"version", "readable", "problem", "skills", "assignments"}, set(json.loads(out)))


class AdminGateTests(AdminWorld):
    """Deployment-wide items (the default scope) are any operator's (FC-25.2, D-086): a device that belongs to no account is refused with the existing words; the workstation (the CLI tests
    above) is allowed.  (FC-20.3 judges items limited to a project by the project's edit level: see tests.test_registry_rights.)"""

    def setUp(self) -> None:
        super().setUp()
        self.digest = SkillStore(self.controller.settings.runtime_dir).add_package({"SKILL.md": SKILL_MD})
        self.registry_version = lambda: SettingsStore(self.db).current().version
        self.add_params = lambda: {"based_on": self.registry_version(), "name": "Network skill", "digest": self.digest, "provenance": {"kind": "imported-file", "ref": "bundle"}}

    def test_a_device_with_no_account_is_refused_with_the_existing_words_and_nothing_changes(self) -> None:
        before = (self.registry_version(), len(self.intent_rows()))
        for intent, target, params in (("skills.add", "net-skill", self.add_params()), ("skills.remove", "net-skill", {"based_on": 0}),
                                       ("mcp.add", "net-tools", {"based_on": 0, "name": "Net tools", "kind": "external-http", "url": "https://tools.example.test/mcp"}),
                                       ("mcp.remove", "net-tools", {"based_on": 0})):
            with self.subTest(intent=intent):
                status, body = self.preview("stray-phone", intent, target, params)
                self.assertEqual(403, status, body)
                self.assertIn("does not belong to a person's account", json.dumps(body))
                if intent.endswith(".add"):          # (an item that is not stored is judged as an administrator's, so a removal gets the administrator words)
                    self.assertIn("needs a signed-in operator account", json.dumps(body))
                status, _headers, refused = self.post(self.service.new_envelope(intent, target, params, precondition_digest="0" * 64), self.people["stray-phone"])
                self.assertEqual(403, status, refused)
                self.assertIn("does not belong to a person's account", json.dumps(refused))
        self.assertEqual(before, (self.registry_version(), len(self.intent_rows())))

    def test_an_operator_and_an_administrator_with_no_session_may_register_a_deployment_wide_item_but_an_item_that_is_not_stored_stays_an_administrators(self) -> None:
        """FC-25.2 (D-086): the default scope is the deployment and any operator manages it; a request about an item that is not stored is still judged as an administrator's."""
        for device in ("team-phone", "alex-phone"):
            for intent, target, params in (("skills.add", "net-skill", self.add_params()), ("mcp.add", "net-tools", {"based_on": self.registry_version(), "name": "Net tools", "kind": "external-http", "url": "https://tools.example.test/mcp"})):
                with self.subTest(device=device, intent=intent):
                    status, body = self.preview(device, intent, target, params)
                    self.assertEqual(200, status, body)
        for device, words in (("team-phone", "only an administrator can change it"), ("alex-phone", "Start an admin session first")):
            with self.subTest(device=device, request="an item that is not stored"):
                status, body = self.preview(device, "skills.remove", "net-skill", {"based_on": 0})
                self.assertEqual(403, status, body)
                self.assertIn(words, json.dumps(body))
        self.assertEqual([], [item["id"] for item in SettingsStore(self.db).current().skills if item["id"] == "net-skill"])

    def test_an_automation_token_is_refused(self) -> None:
        token, _principal = self.token_principal("robot-two", "automation", "read")
        status, _headers, body = self.get("/api/v1/admin/preview?type=skills.remove&target=net-skill&params=%7B%22based_on%22%3A0%7D", token)
        self.assertEqual(403, status, body)
        self.assertIn("this is an automation token", json.dumps(body))

    def test_an_administrator_with_a_live_session_can_register_change_and_remove_over_the_network(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        added = self.must("alex-phone", "skills.add", "net-skill", self.add_params())
        self.assertEqual("net-skill", added["result"]["id"])
        entry = SettingsStore(self.db).current().skills[0]
        self.assertEqual(("registered", "alex-phone"), (entry["status"], entry["owner"]))                      # the owner is the submitting principal
        self.must("alex-phone", "skills.change", "net-skill", {"based_on": self.registry_version(), "status": "enabled"})
        self.assertEqual("enabled", SettingsStore(self.db).current().skills[0]["status"])
        self.must("alex-phone", "skills.remove", "net-skill", {"based_on": self.registry_version()})
        self.assertEqual([], SettingsStore(self.db).current().skills)

    def test_the_network_cannot_name_a_package_that_is_not_in_the_store_or_set_validated(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        status, shown = self.preview("alex-phone", "skills.add", "net-skill", {**self.add_params(), "digest": "a" * 64})
        self.assertEqual(200, status, shown)
        self.assertIn("not in the skill store", shown["preview"]["blocked"])
        status, shown = self.preview("alex-phone", "skills.change", "net-skill", {"based_on": self.registry_version(), "status": "validated"})
        self.assertEqual(400, status, shown)

    def test_the_program_of_a_tool_server_can_be_set_only_at_the_workstation(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        status, shown = self.preview("alex-phone", "mcp.add", "net-tools", {"based_on": self.registry_version(), "name": "Net tools", "kind": "managed-stdio", "command": ["server-program", "--stdio"]})
        self.assertEqual(403, status, shown)
        self.assertIn("can be set only at the workstation command line", json.dumps(shown))
        address = {"based_on": self.registry_version(), "name": "Net tools", "kind": "external-http", "url": "https://tools.example.test/mcp"}
        self.assertEqual(200, self.preview("alex-phone", "mcp.add", "net-tools", address)[0])
        added = self.must("alex-phone", "mcp.add", "net-tools", address)
        self.assertEqual("net-tools", added["result"]["id"])
        status, shown = self.preview("alex-phone", "mcp.change", "net-tools", {"based_on": self.registry_version(), "command": ["server-program"]})
        self.assertEqual(403, status, shown)

    def test_the_local_principal_passes_the_same_gate_without_a_session(self) -> None:
        from forgecommand.intents import local_principal
        shown = self.service.preview(local_principal(self.state_dir), "skills.add", "local-skill", self.add_params())
        self.assertIsNone(shown["preview"]["blocked"])
        shown = self.service.preview(local_principal(self.state_dir), "mcp.add", "local-tools", {"based_on": self.registry_version(), "name": "Local", "kind": "managed-stdio", "command": ["server-program"]})
        self.assertIsNone(shown["preview"]["blocked"])


if __name__ == "__main__":
    unittest.main()
