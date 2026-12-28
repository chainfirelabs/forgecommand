"""FC-23.1 (D-070, ECO-D-006): executable skill assets under operator-approved command entries.

A skill package may carry a script.  An agent may run it only when an administrator, at the controller's own command line, approved that exact script (by digest) of that exact package (by
digest) with the exact argument shapes allowed; the skill is allowed for the step; the step runs on the agent runtime whose command policy enforces it; and the command goes through the sandbox
command policy and the networkless command sandbox like any other worker command, running the controller's own verified copy.

This module covers the approval record (settings), the sandbox command policy and the sandbox arguments, the freezing of approvals into an attempt's packet, the prompt, the rights, the command
line and the whole path through the real supervisor against the fake agent program.  Where bubblewrap cannot start a sandbox on this machine the tests that need it are skipped with a plain message.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand import settings_store as settings_module
from forgecommand import skill_commands as C
from forgecommand import skill_loading
from forgecommand.database import Database
from forgecommand.intents import IntentForbidden, IntentInvalid, IntentPreconditionFailed
from forgecommand.errors import PolicyBlocked, ValidationFailure
from forgecommand.runtime import acp as acp_module
from forgecommand.runtime.acp import BubblewrapCommand, BubblewrapTerminalExecutor, CommandPolicy, CommandSpec, normalize_omp_terminal_command
from forgecommand.runtime.acp_supervisor import _agent_prompt
from forgecommand.skill_assets import SkillAssetSource
from forgecommand.settings_store import (
    COMMAND_APPROVALS, DEFAULTS, SETTING_WORDS, SKILLS_REGISTRY, SettingsError, SettingsInvalid, SettingsStore, digest_of_values, parse_value,
)
from forgecommand.skill_store import MAX_ENCODED_BYTES, SkillEntryInvalid, SkillStore
from tests import fast_fixtures
from tests import test_acp_supervisor_process as supervisor_tests
from tests import test_registry_rights as rights
from tests import test_skill_cli as cli_tests
from tests import test_skill_loading as loading

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
OWNER = "ac-0123456789abcdef"
ADMIN = "local:uid:1000"
WHEN = "2026-01-31T09:30:00+00:00"
SCRIPT = '"""Summarize one file."""\nimport sys\n\nprint("summary of", sys.argv[1] if len(sys.argv) > 1 else "nothing")\n'
FILES = {"SKILL.md": "# Example skill\n\nRun the summary script on a file.\n", "scripts/summarize.py": SCRIPT}
TEMPLATES = [["{path}"], ["--quick", "{path}"]]
WORKTREE_ROOT = "/workspace"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def sha(data: str | bytes) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def approval(package: str, **over) -> dict:
    """A valid approval for the example package (every field given; the id derived)."""
    fields = {"skill": "example-skill", "package_digest": package, "asset": "scripts/summarize.py", "asset_digest": sha(SCRIPT), "interpreter": "python3", "arguments": copy.deepcopy(TEMPLATES),
              "approved_by": ADMIN, "approved_at": WHEN, "note": "reviewed"}
    fields.update(over)
    return C.canonical_approval(fields)


def skill_entry(package: str, **over) -> dict:
    entry = {"id": "example-skill", "name": "Example skill", "version": "", "digest": package, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [],
             "owner": OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled"}
    entry.update(over)
    return entry


def frozen(package: str, approvals: list[dict], skill_id: str = "example-skill") -> dict:
    """The ``capabilities`` block of a packet for one skill and its approvals (what ``skill_loading.freeze`` writes)."""
    return {"version": 1, "skills": [{"id": skill_id, "name": "Example skill", "digest": package, "reason": "allowed", "path": f".forgecommand/skills/{skill_id}",
                                      "files": [{"path": "SKILL.md", "size_bytes": 1, "digest": "0" * 64}], "declared_tools": [], "declared_executables": [],
                                      "commands": C.frozen_for(approvals, skill_id, package)}], "connections": []}


# ====================================================================================================== the approval record
class ApprovalShapeTests(unittest.TestCase):
    PACKAGE = "a" * 64

    def test_the_id_is_the_first_sixteen_hex_characters_of_the_digest_of_the_entry_without_who_when_and_note(self) -> None:
        entry = approval(self.PACKAGE)
        body = {name: entry[name] for name in ("skill", "package_digest", "asset", "asset_digest", "interpreter", "arguments")}
        self.assertEqual(sha(json.dumps(body, sort_keys=True, separators=(",", ":")))[:16], entry["id"])
        again = approval(self.PACKAGE, approved_by="ac-1111111111111111", approved_at="2027-02-02T00:00:00+00:00", note="another note")
        self.assertEqual(entry["id"], again["id"])                                  # (who, when and why are not what is approved)
        self.assertNotEqual(entry["id"], approval(self.PACKAGE, arguments=[["{path}"]])["id"])
        self.assertNotEqual(entry["id"], approval(self.PACKAGE, asset_digest="c" * 64)["id"])
        self.assertNotEqual(entry["id"], approval("b" * 64)["id"])
        self.assertEqual(list(C.FIELDS), list(entry))

    def test_a_stored_entry_is_its_own_canonical_form_and_a_wrong_id_is_refused(self) -> None:
        entry = approval(self.PACKAGE)
        self.assertEqual([entry], C.canonical_approvals([entry]))
        with self.assertRaisesRegex(SkillEntryInvalid, "not the one derived"):
            C.canonical_approval({**entry, "id": "0" * 16})

    def test_unknown_fields_and_wrong_types_are_refused_without_echoing_a_secret(self) -> None:
        entry = approval(self.PACKAGE)
        with self.assertRaisesRegex(SkillEntryInvalid, "no field called"):
            C.canonical_approval({**entry, "extra": 1})
        secret = "ghp_" + "a1B2c3D4" * 5
        with self.assertRaises(SkillEntryInvalid) as caught:
            C.canonical_approval({**entry, "note": f"token {secret}"})
        self.assertIn("secret", str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))
        with self.assertRaises(SkillEntryInvalid) as caught:
            C.canonical_approval({**entry, "arguments": [[secret]]})
        self.assertNotIn(secret, str(caught.exception))
        for field, value in (("interpreter", "bash"), ("interpreter", "python"), ("skill", "Bad Id"), ("package_digest", "xyz"), ("asset_digest", "A" * 64), ("approved_at", "yesterday"),
                             ("approved_by", ""), ("note", "x" * 201)):
            with self.subTest(field=field, value=value), self.assertRaises(SkillEntryInvalid):
                C.canonical_approval({**entry, field: value})
        with self.assertRaises(SkillEntryInvalid):
            C.canonical_approval("not an entry")

    def test_the_asset_path_follows_the_package_path_rules_and_plain_names(self) -> None:
        for bad in ("/etc/passwd", "../x.py", "a/../b.py", "a//b.py", "", ".hidden.py", "scripts/.x.py", "sc ripts/a.py", "scripts\\a.py", "scripts/a;b.py", "scripts/a$b.py", "a" * 201):
            with self.subTest(asset=bad), self.assertRaises(SkillEntryInvalid):
                approval(self.PACKAGE, asset=bad)
        for good in ("run.py", "scripts/summarize.py", "tools/deep/dir/run-it_2.py"):
            self.assertEqual(good, approval(self.PACKAGE, asset=good)["asset"])

    def test_argument_templates_hold_one_to_eight_shapes_of_up_to_sixteen_elements(self) -> None:
        self.assertEqual([[]], approval(self.PACKAGE, arguments=[[]])["arguments"])               # (a run with no arguments is one shape)
        self.assertEqual(8, len(approval(self.PACKAGE, arguments=[[f"mode{index}"] for index in range(8)])["arguments"]))
        with self.assertRaisesRegex(SkillEntryInvalid, "1 to 8"):
            approval(self.PACKAGE, arguments=[])
        with self.assertRaisesRegex(SkillEntryInvalid, "1 to 8"):
            approval(self.PACKAGE, arguments=[[f"mode{index}"] for index in range(9)])
        with self.assertRaisesRegex(SkillEntryInvalid, "at most 16"):
            approval(self.PACKAGE, arguments=[["x"] * 17])
        self.assertEqual(16, len(approval(self.PACKAGE, arguments=[["x"] * 16])["arguments"][0]))
        with self.assertRaisesRegex(SkillEntryInvalid, "twice"):
            approval(self.PACKAGE, arguments=[["{path}"], ["{path}"]])
        with self.assertRaises(SkillEntryInvalid):
            approval(self.PACKAGE, arguments="{path}")
        with self.assertRaises(SkillEntryInvalid):
            approval(self.PACKAGE, arguments=[["{path}", 3]])

    def test_a_literal_may_not_hold_what_the_command_policy_refuses_or_look_like_an_unsafe_option(self) -> None:
        disallowed = acp_module._DISALLOWED_ARGUMENT_TEXT
        for char in sorted(disallowed):
            with self.subTest(char=repr(char)), self.assertRaises(SkillEntryInvalid):
                approval(self.PACKAGE, arguments=[[f"a{char}b"]])
        for bad in ("", "-x", "-", "--", "--Quick", "--a b", "--name=va;lue", "--name=$HOME", "---three", "-m", "{path", "path}", "{other}", "a{path}", "x" * 201, "--n=" + "y" * 200, "..", "../x", "a/../b", "/etc/passwd", "/", "--out=/etc/x", "--out=../x", "--out=a/../b", "--out=.."):
            with self.subTest(literal=bad), self.assertRaises(SkillEntryInvalid):
                approval(self.PACKAGE, arguments=[[bad]])
        for good in ("report", "--quick", "--depth=3", "--out=reports/a.txt", "{path}", "x" * 200, "a-b", "1", "a=b", "reports/a.txt", "--out=reports/a.txt", "a..b"):
            self.assertEqual([[good]], approval(self.PACKAGE, arguments=[[good]])["arguments"])

    def test_the_list_is_sorted_unique_per_skill_asset_and_package_and_capped_at_two_hundred(self) -> None:
        first, second = approval(self.PACKAGE), approval(self.PACKAGE, asset="scripts/other.py")
        listed = C.canonical_approvals([second, first])
        self.assertEqual([first, second][::-1] if first["asset"] > second["asset"] else [first, second], listed)
        self.assertEqual(sorted(listed, key=lambda item: (item["skill"], item["asset"], item["package_digest"])), listed)
        other_arguments = approval(self.PACKAGE, arguments=[["--other"]])
        with self.assertRaisesRegex(SkillEntryInvalid, "approved twice"):
            C.canonical_approvals([first, other_arguments])                                      # (the same script of the same package: one approval)
        self.assertEqual(2, len(C.canonical_approvals([first, approval("b" * 64)])))             # (another package is another approval)
        many = [approval(self.PACKAGE, asset=f"scripts/s{index:03d}.py") for index in range(200)]
        self.assertEqual(200, len(C.canonical_approvals(many)))
        with self.assertRaisesRegex(SkillEntryInvalid, "at most 200"):
            C.canonical_approvals([*many, approval(self.PACKAGE, asset="scripts/extra.py")])
        with self.assertRaises(SkillEntryInvalid):
            C.canonical_approvals({"not": "a list"})

    def test_the_per_list_byte_guard_is_respected(self) -> None:
        typical = [approval(self.PACKAGE, asset=f"scripts/s{index:03d}.py") for index in range(200)]
        self.assertLessEqual(len(json.dumps(C.canonical_approvals(typical), sort_keys=True, separators=(",", ":"))), MAX_ENCODED_BYTES)      # (two hundred ordinary approvals fit)
        wide = [approval(self.PACKAGE, asset=f"scripts/s{index:03d}.py", arguments=[[f"{shape}-{position}".ljust(190, "x") for position in range(16)] for shape in range(8)]) for index in range(200)]
        with self.assertRaisesRegex(SkillEntryInvalid, "too large"):
            C.canonical_approvals(wide)                      # (two hundred of the largest approvals the other caps allow pass the byte guard, and are refused in plain words)

    def test_status_is_active_only_for_the_package_the_skill_has_now(self) -> None:
        entry = approval(self.PACKAGE)
        self.assertEqual("active", C.status_of(entry, skill_entry(self.PACKAGE)))
        self.assertEqual("stale: the package changed", C.status_of(entry, skill_entry("b" * 64)))
        self.assertEqual("stale: the skill is not registered", C.status_of(entry, None))
        shown = C.view(entry, skill_entry(self.PACKAGE))
        self.assertEqual({"id", "skill", "status", "asset", "interpreter", "package_digest", "asset_digest", "arguments", "approved_by", "approved_at", "note"}, set(shown))
        self.assertEqual(("a" * 12, ["{path}", "--quick {path}"]), (shown["package_digest"], shown["arguments"]))

    def test_script_problem_compiles_but_never_runs_the_text(self) -> None:
        self.assertIsNone(C.script_problem(SCRIPT.encode(), "scripts/summarize.py"))
        self.assertIn("not UTF-8", C.script_problem(b"\xff\xfe\x00", "a.py"))
        self.assertIn("not valid Python", C.script_problem(b"def broken(:\n", "a.py"))
        marker = Path(tempfile.gettempdir()) / f"fc-23-1-ran-{os.getpid()}"
        marker.unlink(missing_ok=True)
        self.assertIsNone(C.script_problem(f"open({str(marker)!r}, 'w').write('ran')\n".encode(), "a.py"))
        self.assertFalse(marker.exists(), "a script is checked, never executed")
        self.assertIn("not valid Python", C.script_problem(b"x = 1\x00\n", "a.py"))

    def test_the_packet_carries_only_the_approvals_of_the_frozen_package(self) -> None:
        current, stale = approval(self.PACKAGE), approval("b" * 64)
        listed = C.frozen_for([current, stale], "example-skill", self.PACKAGE)
        self.assertEqual([{"approval": current["id"], "asset": "scripts/summarize.py", "asset_digest": sha(SCRIPT), "interpreter": "python3", "arguments": TEMPLATES}], listed)
        self.assertEqual([], C.frozen_for([current, stale], "example-skill", "c" * 64))
        self.assertEqual([], C.frozen_for([current], "another-skill", self.PACKAGE))
        flat = C.from_capabilities(frozen(self.PACKAGE, [current]))
        self.assertEqual(1, len(flat))
        self.assertEqual(("example-skill", self.PACKAGE, current["id"], "scripts/summarize.py"), (flat[0]["skill"], flat[0]["package_digest"], flat[0]["approval"], flat[0]["asset"]))
        self.assertEqual((), C.from_capabilities(None))
        self.assertEqual((), C.from_capabilities({"skills": [{"id": "a", "digest": "d"}]}))
        for damaged in ({"commands": "x"}, {"commands": [{"approval": "nope"}]}, {"commands": [{**listed[0], "interpreter": "bash"}]}, {"commands": [{**listed[0], "extra": 1}]},
                        {"commands": [{**listed[0], "arguments": [["a;b"]]}]}, {"commands": [{**listed[0], "asset": "../x.py"}]}):
            block = frozen(self.PACKAGE, [current])
            block["skills"][0].update(damaged)
            with self.subTest(damaged=damaged), self.assertRaises(ValidationFailure):
                C.from_capabilities(block)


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
        self.package = self.skills.add_package(FILES)

    def change(self, updates: dict, *, store: SettingsStore | None = None) -> dict:
        store = store or self.store
        return store.change(updates, based_on=store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def register(self, **over) -> None:
        self.change({SKILLS_REGISTRY: [skill_entry(self.package, **over)]})

    def insert_version(self, document: dict) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','x')",
                               (json.dumps(document, sort_keys=True, separators=(",", ":")), digest_of_values(document)))
            connection.commit()


def _read_scope_view(root, worktree, packet, *, name="view"):
    """The read-scope view a production mediator always has: an agent-started command runs there, never in the whole working copy."""
    from forgecommand.runtime.workspace_view import WorkspaceView
    views = Path(root) / "views"
    number = len(list(views.iterdir())) if views.is_dir() else 0
    return WorkspaceView.create(views / f"{name}-{number}", worktree=worktree, read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"]).root


class ApprovalSettingTests(SettingsWorld):
    def test_the_default_is_an_empty_list_that_is_never_shared_and_has_words(self) -> None:
        record = self.store.current()
        self.assertEqual([], DEFAULTS[COMMAND_APPROVALS])
        self.assertEqual("skills.command_approvals", COMMAND_APPROVALS)
        self.assertEqual([], record.command_approvals)
        self.assertIn(COMMAND_APPROVALS, SETTING_WORDS)
        self.assertIn(COMMAND_APPROVALS, settings_module.STRUCTURED_KEYS)
        self.assertEqual("none", settings_module.value_words(COMMAND_APPROVALS, []))
        record.values[COMMAND_APPROVALS].append("changed")
        self.assertEqual([], self.store.current().values[COMMAND_APPROVALS])
        self.assertEqual([], DEFAULTS[COMMAND_APPROVALS])

    def test_an_approval_round_trips_and_is_one_audited_version_with_no_arguments_or_script_in_the_audit(self) -> None:
        self.register()
        entry = approval(self.package)
        done = self.change({COMMAND_APPROVALS: [entry]})
        self.assertEqual([COMMAND_APPROVALS], done["changed"])
        self.assertEqual([entry], self.store.current().command_approvals)
        audit = json.dumps(self.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY rowid DESC LIMIT 1")[0][0])
        self.assertIn(entry["id"], audit)
        self.assertNotIn("--quick", audit)
        self.assertNotIn("summary of", audit)
        self.assertNotIn(entry["note"], audit)
        words = settings_module.value_words(COMMAND_APPROVALS, [entry])
        self.assertIn("scripts/summarize.py", words)

    def test_settings_set_refuses_the_key_with_the_generic_message(self) -> None:
        with self.assertRaisesRegex(SettingsInvalid, "not a setting|Nothing was changed"):
            parse_value("skills.command_approvals", "on")        # (a typed word is not a list of approvals)
        source = (SOURCE / "cli.py").read_text()
        block = source[source.index('elif verb == "set":'):source.index("else:   # import")]
        self.assertNotIn("COMMAND_APPROVALS", block)                   # (no special-case: the generic "not a setting this controller has" message answers it)
        self.assertIn("is not a setting this controller has", block)

    def test_export_and_import_carry_it(self) -> None:
        self.register()
        entry = approval(self.package)
        self.change({COMMAND_APPROVALS: [entry]})
        exported = self.store.export()
        self.assertEqual([entry], exported["settings"][COMMAND_APPROVALS])
        document = copy.deepcopy(exported)
        document["settings"][COMMAND_APPROVALS] = []
        done = self.store.import_document(document, actor="Alex", reason="imported")
        self.assertEqual([COMMAND_APPROVALS], done["changed"])
        self.assertEqual([], self.store.current().command_approvals)
        again = self.store.export()
        again["settings"][COMMAND_APPROVALS] = [entry]
        self.assertEqual([COMMAND_APPROVALS], self.store.import_document(again, actor="Alex", reason="imported")["changed"])
        self.assertEqual([entry], self.store.current().command_approvals)

    def test_a_document_stored_by_the_previous_release_still_loads_with_no_approvals(self) -> None:
        before = {key: value for key, value in DEFAULTS.items() if key not in (COMMAND_APPROVALS, settings_module.VARIANTS, settings_module.ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP)}      # (FC-24 and FC-27.1 added newer keys after this one)
        self.assertEqual(settings_module.PRE_COMMAND_APPROVALS_KEYS, frozenset(before))
        self.insert_version(before)
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual([], record.command_approvals)
        self.assertEqual(digest_of_values(before), record.digest)
        self.register()
        self.assertIn(COMMAND_APPROVALS, json.loads(self.db.query("SELECT document_json FROM controller_settings_versions WHERE version=2")[0][0]))

    def test_an_older_build_refuses_a_document_that_has_the_key(self) -> None:
        """The previous build accepted exactly the key sets below; the document stored now is none of them, so that build fails closed (export before upgrading, import after a rollback)."""
        earlier = [settings_module.PRE_COMMAND_APPROVALS_KEYS, settings_module.PRE_STOP_KEYS, settings_module.PRE_ASSIGNMENTS_KEYS, settings_module.PRE_SKILLS_KEYS,
                   settings_module.PRE_RESTARTS_KEYS, settings_module.PRE_REMOTE_KEYS, settings_module.PRE_KEYS_KEYS, settings_module.PRE_JOBS_KEYS, settings_module.LEGACY_KEYS]
        self.register()
        stored = set(json.loads(self.db.query("SELECT document_json FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0][0]))
        self.assertEqual({COMMAND_APPROVALS, settings_module.VARIANTS, settings_module.ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP}, stored - settings_module.PRE_COMMAND_APPROVALS_KEYS)      # (FC-24 and FC-27.1: the variants and assessment connections keys came after the approvals key)
        self.assertNotIn(stored, [set(shape) for shape in earlier])
        # (and the current build refuses a document with a key it does not know, so a rollback in either direction fails closed)
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "controller.sqlite3")
            database.migrate()
            future = settings_module.defaults()
            future["skills.future"] = []
            with closing(sqlite3.connect(Path(temp) / "controller.sqlite3")) as connection:
                connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','x')", (json.dumps(future, sort_keys=True, separators=(",", ":")), digest_of_values(future)))
                connection.commit()
            self.assertFalse(SettingsStore(database).current().readable)

    def test_unknown_fields_a_secret_note_and_a_duplicate_pair_are_refused_through_the_store(self) -> None:
        self.register()
        entry = approval(self.package)
        with self.assertRaisesRegex(SettingsInvalid, "no field called"):
            self.change({COMMAND_APPROVALS: [{**entry, "extra": "x"}]})
        secret = "ghp_" + "a1B2c3D4" * 5
        with self.assertRaises(SettingsInvalid) as caught:
            self.change({COMMAND_APPROVALS: [{**entry, "note": secret}]})
        self.assertNotIn(secret, str(caught.exception))
        with self.assertRaisesRegex(SettingsInvalid, "approved twice"):
            self.change({COMMAND_APPROVALS: [entry, approval(self.package, arguments=[["--other"]])]})
        self.assertEqual(1, self.store.current().version)           # (only the registration was stored)

    def test_an_approval_added_must_name_a_registered_skill_its_current_package_and_a_script_the_package_holds(self) -> None:
        entry = approval(self.package)
        with self.assertRaisesRegex(SettingsError, "is not registered"):
            self.change({COMMAND_APPROVALS: [entry]})
        self.register()
        with self.assertRaisesRegex(SettingsError, "package is now"):
            self.change({COMMAND_APPROVALS: [approval("b" * 64)]})
        with self.assertRaisesRegex(SettingsError, "holds no script"):
            self.change({COMMAND_APPROVALS: [approval(self.package, asset="scripts/missing.py")]})
        with self.assertRaisesRegex(SettingsError, "holds no script"):
            self.change({COMMAND_APPROVALS: [approval(self.package, asset_digest="c" * 64)]})
        with self.assertRaisesRegex(SettingsError, "skill store is not available"):
            self.change({COMMAND_APPROVALS: [entry]}, store=SettingsStore(self.db))
        self.assertEqual(1, self.store.current().version)
        self.change({COMMAND_APPROVALS: [entry]})

    def test_a_stale_approval_is_kept_and_never_blocks_other_changes(self) -> None:
        self.register()
        entry = approval(self.package)
        self.change({COMMAND_APPROVALS: [entry]})
        replacement = self.skills.add_package({**FILES, "SKILL.md": "# Example skill\n\nA new version.\n"})
        self.change({SKILLS_REGISTRY: [skill_entry(self.package, status="disabled")]})
        self.change({SKILLS_REGISTRY: [skill_entry(replacement, status="disabled")]})              # (the package is replaced: the approval is stale, not removed)
        record = self.store.current()
        self.assertEqual([entry], record.command_approvals)
        self.assertEqual("stale: the package changed", C.status_of(record.command_approvals[0], record.skills[0]))
        self.change({SKILLS_REGISTRY: [skill_entry(replacement, status="enabled")]})              # (and a later unrelated change is not refused because of it)
        self.change({COMMAND_APPROVALS: []})
        self.assertEqual([], self.store.current().command_approvals)

    def test_an_unreadable_record_approves_nothing(self) -> None:
        future = settings_module.defaults()
        future["skills.future"] = []
        self.insert_version(future)
        record = self.store.current()
        self.assertEqual(([], False), (record.command_approvals, record.readable))


# ====================================================================================================== the command policy
class PolicyWorld(unittest.TestCase):
    """A store holding the example package, an approval frozen into a packet block, and a policy built from it."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.worktree = self.root / "worktree"
        (self.worktree / "src").mkdir(parents=True)
        (self.worktree / "src" / "main.py").write_text("x = 1\n")
        self.skills = SkillStore(self.root / "runtime")
        self.package = self.skills.add_package(FILES)
        self.entry = approval(self.package)
        self.block = frozen(self.package, [self.entry])
        self.policy = self.build(self.block)

    def build(self, block: dict | None, checks: tuple[str, ...] = ()) -> CommandPolicy:
        return CommandPolicy(worktree=self.worktree, required_checks=checks, write_scope=("src/**",), agent_workspace_root=WORKTREE_ROOT, skill_commands=C.from_capabilities(block))

    def validate(self, *arguments: str, executable: str = "python3", policy: CommandPolicy | None = None) -> CommandSpec:
        return (policy or self.policy).validate(executable, arguments, WORKTREE_ROOT)

    def refused(self, *arguments: str, executable: str = "python3", policy: CommandPolicy | None = None) -> str:
        with self.assertRaises(PolicyBlocked) as caught:
            self.validate(*arguments, executable=executable, policy=policy)
        return str(caught.exception)

    SCRIPT_PATH = ".forgecommand/skills/example-skill/scripts/summarize.py"


class PolicyMatrixTests(PolicyWorld):
    def test_an_approved_script_with_a_matching_template_is_accepted_as_a_skill_command(self) -> None:
        spec = self.validate(self.SCRIPT_PATH, "src/main.py")
        self.assertEqual("skill-command", spec.kind)
        self.assertEqual("/usr/bin/python3", spec.executable)
        self.assertEqual(("-I", "-B", "/opt/skill-assets/example-skill/scripts/summarize.py", "src/main.py"), spec.arguments)       # (the executed argv)
        self.assertFalse(spec.writable_worktree)
        self.assertEqual((self.entry["id"], "example-skill", "scripts/summarize.py", sha(SCRIPT), self.package), (spec.approval, spec.skill, spec.asset, spec.asset_digest, spec.package_digest))
        self.assertEqual(("-I", "-B", "/opt/skill-assets/example-skill/scripts/summarize.py", "--quick", "src/main.py"), self.validate(self.SCRIPT_PATH, "--quick", "src/main.py").arguments)

    def test_the_other_accepted_spellings_name_the_same_script(self) -> None:
        reference = self.validate(self.SCRIPT_PATH, "src/main.py")
        self.assertEqual(reference, self.validate(self.SCRIPT_PATH, "src/main.py", executable="/usr/bin/python3"))
        self.assertEqual(reference, self.validate(f"{WORKTREE_ROOT}/{self.SCRIPT_PATH}", "src/main.py"))
        executable, arguments = normalize_omp_terminal_command("/usr/bin/bash", ["-l", "-c", f"python3 {self.SCRIPT_PATH} src/main.py"], arguments_present=True)
        self.assertEqual(reference, self.policy.validate(executable, arguments, WORKTREE_ROOT))
        executable, arguments = normalize_omp_terminal_command(f"python3 {self.SCRIPT_PATH} src/main.py", None, arguments_present=False)
        self.assertEqual(reference, self.policy.validate(executable, arguments, WORKTREE_ROOT))

    def test_each_refusal_is_plain_and_names_what_to_do_or_why(self) -> None:
        cases = {
            "an unapproved script of a frozen skill": ((".forgecommand/skills/example-skill/scripts/other.py", "src/main.py"), "not an approved skill command"),
            "a script of a skill that is not frozen": ((".forgecommand/skills/another-skill/scripts/summarize.py", "src/main.py"), "not an approved skill command"),
            "the skill's own instructions": ((".forgecommand/skills/example-skill/SKILL.md", "src/main.py"), "not an approved skill command"),
            "arguments outside every template (extra word)": ((self.SCRIPT_PATH, "src/main.py", "extra"), "match none of the argument shapes"),
            "arguments outside every template (none)": ((self.SCRIPT_PATH,), "match none of the argument shapes"),
            "an unlisted option": ((self.SCRIPT_PATH, "--verbose", "src/main.py"), "match none of the argument shapes"),
            "a path with ..": ((self.SCRIPT_PATH, "../secret.txt"), "match none of the argument shapes"),
            "a path with .. inside": ((self.SCRIPT_PATH, "src/../../secret.txt"), "match none of the argument shapes"),
            "an absolute path": ((self.SCRIPT_PATH, "/etc/passwd"), "match none of the argument shapes"),
            "an absolute path in the working copy": ((self.SCRIPT_PATH, "/workspace/src/main.py"), "match none of the argument shapes"),
            "a hidden path": ((self.SCRIPT_PATH, ".git/config"), "match none of the argument shapes"),
            "the placeholder typed literally": ((self.SCRIPT_PATH, "{path}"), "match none of the argument shapes"),
            "an option where a path belongs": ((self.SCRIPT_PATH, "-x"), "match none of the argument shapes"),
            "a different spelling of the script path": (("./.forgecommand/skills/example-skill/scripts/summarize.py", "src/main.py"), "not an immutable supported required check"),
            "the script path through ..": ((".forgecommand/skills/example-skill/../example-skill/scripts/summarize.py", "src/main.py"), "not an approved skill command"),
            "an interpreter option before the script": (("-c", "print(1)"), "not an immutable supported required check"),
            "the interpreter in isolated mode with the placed file": (("-I", self.SCRIPT_PATH, "src/main.py"), "not an immutable supported required check"),
        }
        for label, (arguments, words) in cases.items():
            with self.subTest(label):
                self.assertIn(words, self.refused(*arguments))

    def test_disallowed_characters_are_refused_before_any_template_is_looked_at(self) -> None:
        for text in ("src/main.py;ls", "src/main.py|cat", "$(id)", "`id`", "a&b", "a>b", "a<b", "a\\b", "src/a\nb", "src/a\x00b"):
            with self.subTest(text=text):
                self.assertIn("unsupported shell syntax", self.refused(self.SCRIPT_PATH, text))
        self.assertIn("unsupported shell syntax", self.refused(self.SCRIPT_PATH, "x" * 5000))

    def test_a_request_through_bash_with_extra_shell_text_is_refused(self) -> None:
        for command in (f"python3 {self.SCRIPT_PATH} src/main.py; cat /etc/passwd", f"python3 {self.SCRIPT_PATH} src/main.py && id", f"python3 {self.SCRIPT_PATH} src/main.py | head",
                        f"python3 {self.SCRIPT_PATH} src/main.py > out.txt", f"python3 {self.SCRIPT_PATH} $(id)", f"python3 {self.SCRIPT_PATH} src/main.py `id`",
                        f"python3 {self.SCRIPT_PATH} src/main.py\nid"):
            with self.subTest(command=command):
                executable, arguments = normalize_omp_terminal_command("/usr/bin/bash", ["-l", "-c", command], arguments_present=True)
                with self.assertRaises(PolicyBlocked):
                    self.policy.validate(executable, arguments, WORKTREE_ROOT)

    def test_no_other_program_is_ever_a_skill_command(self) -> None:
        for executable in ("/usr/bin/git", "/usr/bin/env", "/bin/sh", "/usr/bin/bash", "sh", "/opt/skill-assets/example-skill/scripts/summarize.py", self.SCRIPT_PATH):
            with self.subTest(executable=executable), self.assertRaises(PolicyBlocked):
                self.validate("src/main.py", executable=executable)
        with self.assertRaises(PolicyBlocked):                                    # (not through env: only the direct interpreter form)
            self.validate("PYTHONPATH=src", "python3", self.SCRIPT_PATH, "src/main.py", executable="/usr/bin/env")
        self.assertIn("not an immutable supported required check", self.refused("/opt/skill-assets/example-skill/scripts/summarize.py", "src/main.py"))

    def test_the_cwd_rule_is_unchanged(self) -> None:
        with self.assertRaisesRegex(PolicyBlocked, "cwd must equal"):
            self.policy.validate("python3", (self.SCRIPT_PATH, "src/main.py"), "/tmp")

    def test_a_stale_approval_is_not_in_the_frozen_block_so_the_new_attempt_refuses_it(self) -> None:
        replacement = self.skills.add_package({**FILES, "SKILL.md": "# Example skill\n\nA new version.\n"})
        later = frozen(replacement, [self.entry])               # (the skill now has the new package; the approval names the old one: left out)
        self.assertEqual([], later["skills"][0]["commands"])
        policy = self.build(later)
        self.assertIn("not an immutable supported required check", self.refused(self.SCRIPT_PATH, "src/main.py", policy=policy))       # (no command frozen: the policy is the one without any)
        other = frozen(replacement, [approval(replacement, asset="SKILL.md", asset_digest=sha(FILES["SKILL.md"]))])
        self.assertIn("not an approved skill command", self.refused(self.SCRIPT_PATH, "src/main.py", policy=self.build(other)))
        self.assertEqual("skill-command", self.validate(self.SCRIPT_PATH, "src/main.py").kind, "the attempt that froze the old block keeps what it froze")

    def test_a_policy_with_no_skill_commands_behaves_exactly_as_before(self) -> None:
        bare = {"worktree": self.worktree, "required_checks": (), "write_scope": (), "agent_workspace_root": WORKTREE_ROOT}
        for policy in (CommandPolicy(**bare), CommandPolicy(**bare, skill_commands=None), CommandPolicy(**bare, skill_commands=()), self.build(None), self.build(frozen(self.package, []))):
            self.assertEqual((), policy.skill_commands)
            self.assertIn("not an immutable supported required check", self.refused(self.SCRIPT_PATH, "src/main.py", policy=policy))
        check = "python3 -m unittest discover -s tests -q"
        both = self.build(self.block, (check,))
        self.assertEqual(self.validate("-m", "unittest", "discover", "-s", "tests", "-q", policy=both), CommandPolicy(
            worktree=self.worktree, required_checks=(check,), write_scope=(), agent_workspace_root=WORKTREE_ROOT).validate("python3", ("-m", "unittest", "discover", "-s", "tests", "-q"), WORKTREE_ROOT))
        self.assertEqual("beta-2.0-v1", CommandPolicy.version)
        self.assertEqual(frozenset({"/usr/bin/git", "/usr/bin/python3", "/usr/bin/env"}), acp_module.ALLOWED_EXECUTABLES)

    def test_a_skill_command_does_not_widen_python_for_anything_else(self) -> None:
        for arguments in (("-c", "print(1)"), ("-m", "http.server"), ("scripts/summarize.py", "src/main.py"), ("-m", "pip", "install", "x")):
            with self.subTest(arguments=arguments):
                self.assertIn("not an immutable supported required check", self.refused(*arguments))

    def test_the_operation_digest_binds_the_approval_and_the_script(self) -> None:
        spec = self.validate(self.SCRIPT_PATH, "src/main.py")
        other = replace(spec, asset_digest="c" * 64)
        self.assertNotEqual(spec.operation_digest, other.operation_digest)
        plain = CommandSpec("/usr/bin/python3", ("-m", "unittest"), "required-check", False)
        self.assertEqual(acp_module.sha256({"executable": "/usr/bin/python3", "arguments": ["-m", "unittest"], "kind": "required-check"}), plain.operation_digest)   # (unchanged for every other command)

    def test_the_two_approvals_of_one_skill_each_have_their_own_templates(self) -> None:
        second = approval(self.package, asset="scripts/summarize.py", arguments=[["report"]], package_digest=self.package)
        self.assertEqual(self.entry["id"] == second["id"], False)
        block = frozen(self.package, [self.entry])
        block["skills"][0]["commands"].append({"approval": "1" * 16, "asset": "scripts/second.py", "asset_digest": sha("x"), "interpreter": "python3", "arguments": [["report"]]})
        policy = self.build(block)
        self.assertEqual("skill-command", self.validate(".forgecommand/skills/example-skill/scripts/second.py", "report", policy=policy).kind)
        self.assertIn("match none of the argument shapes", self.refused(".forgecommand/skills/example-skill/scripts/second.py", "src/main.py", policy=policy))
        self.assertIn("match none of the argument shapes", self.refused(self.SCRIPT_PATH, "--report", policy=policy))


# ====================================================================================================== the controller's verified copy and the sandbox arguments
class SandboxArgumentTests(PolicyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.source = SkillAssetSource(self.root / "runtime", self.root / "run" / "skill-assets", frozen_only=True)
        self.spec = self.validate(self.SCRIPT_PATH, "src/main.py")

    def test_the_executed_argv_the_read_only_binds_and_the_unshared_network(self) -> None:
        asset = self.source.materialize(self.spec)
        command = BubblewrapCommand.for_command(spec=self.spec, worktree=self.worktree, skill_asset=asset)
        arguments = command.arguments
        separator = arguments.index("--")
        self.assertEqual(("/usr/bin/python3", "-I", "-B", "/opt/skill-assets/example-skill/scripts/summarize.py", "src/main.py"), arguments[separator + 1:])
        for flag in ("--unshare-net", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--new-session", "--die-with-parent"):
            self.assertIn(flag, arguments)
        triples = set(zip(arguments, arguments[1:], arguments[2:]))
        self.assertIn(("--ro-bind", str(self.worktree.resolve()), "/workspace"), triples)           # the worktree stays a read-only bind
        self.assertIn(("--ro-bind", str(asset), "/opt/skill-assets/example-skill/scripts/summarize.py"), triples)       # the controller's copy: read-only
        self.assertNotIn(("--bind", str(self.worktree.resolve()), "/workspace"), triples)
        self.assertFalse(any(item == "--bind" for item in arguments), "nothing is bound writable")
        self.assertIn("--tmpfs", arguments)
        self.assertEqual(("--chdir", "/workspace"), arguments[arguments.index("--chdir"):arguments.index("--chdir") + 2])
        self.assertNotIn("/bin/sh", arguments)
        self.assertNotIn("/bin/bash", arguments)
        self.assertNotIn(str(self.worktree / ".forgecommand"), " ".join(arguments), "the file in the working copy is never what runs")
        self.assertEqual((str(asset),), command.cleanup)
        self.assertEqual("skill-command", command.kind)
        # the environment is the same fixed one every worker command gets
        environment = {arguments[index + 1]: arguments[index + 2] for index, item in enumerate(arguments[:separator]) if item == "--setenv"}
        plain = BubblewrapCommand.for_command(spec=self.validate("-m", "py_compile", "a.py", policy=self.build(self.block, ("python3 -m py_compile a.py",))), worktree=self.worktree)
        plain_environment = {plain.arguments[index + 1]: plain.arguments[index + 2] for index, item in enumerate(plain.arguments) if item == "--setenv"}
        self.assertEqual(plain_environment, environment)

    def test_the_other_arguments_of_the_sandbox_are_exactly_those_of_any_worker_command(self) -> None:
        asset = self.source.materialize(self.spec)
        skill = BubblewrapCommand.for_command(spec=self.spec, worktree=self.worktree, skill_asset=asset).arguments
        plain = BubblewrapCommand.for_command(spec=self.validate("-m", "py_compile", "a.py", policy=self.build(self.block, ("python3 -m py_compile a.py",))), worktree=self.worktree).arguments
        extra = ("--ro-bind", str(asset), "/opt/skill-assets/example-skill/scripts/summarize.py")
        start = next(index for index in range(len(skill)) if skill[index:index + 3] == extra)
        self.assertEqual(skill[:start] + skill[start + 3:skill.index("--") + 1], plain[:plain.index("--") + 1])

    def test_a_skill_command_is_never_built_without_its_copy_and_nothing_else_is_given_one(self) -> None:
        with self.assertRaisesRegex(PolicyBlocked, "verified copy"):
            BubblewrapCommand.for_command(spec=self.spec, worktree=self.worktree)
        plain = self.validate("-m", "py_compile", "a.py", policy=self.build(self.block, ("python3 -m py_compile a.py",)))
        with self.assertRaisesRegex(PolicyBlocked, "verified copy"):
            BubblewrapCommand.for_command(spec=plain, worktree=self.worktree, skill_asset=self.root / "x.py")

    def test_the_controllers_copy_is_a_private_read_only_file_of_the_exact_stored_bytes(self) -> None:
        asset = self.source.materialize(self.spec)
        self.assertEqual(SCRIPT.encode(), asset.read_bytes())
        details = asset.lstat()
        self.assertEqual((0o400, os.geteuid()), (stat.S_IMODE(details.st_mode), details.st_uid))
        self.assertTrue(stat.S_ISREG(details.st_mode))
        scratch = asset.parent
        self.assertEqual(self.root / "run" / "skill-assets", scratch)
        self.assertEqual(0o700, stat.S_IMODE(scratch.lstat().st_mode))
        self.assertTrue(str(asset).startswith(str(self.root / "run")))
        self.assertNotEqual(asset, self.source.materialize(self.spec), "every run gets its own file")

    def test_a_scratch_folder_that_is_not_private_refuses_the_command(self) -> None:
        scratch = self.root / "run" / "skill-assets"
        scratch.mkdir(parents=True)
        scratch.chmod(0o755)
        with self.assertRaisesRegex(PolicyBlocked, "not a private folder"):
            self.source.materialize(self.spec)
        scratch.chmod(0o700)
        other = self.root / "elsewhere"
        other.mkdir()
        scratch.rmdir()
        scratch.symlink_to(other)
        with self.assertRaisesRegex(PolicyBlocked, "not a private folder"):
            self.source.materialize(self.spec)

    def test_a_copy_in_the_store_that_no_longer_matches_refuses_the_command_with_a_plain_reason(self) -> None:
        object_path = self.root / "runtime" / "skills" / sha(SCRIPT)
        object_path.chmod(0o600)
        object_path.write_bytes(b"print('tampered')\n")                       # (the stored object no longer has the digest it is named by)
        with self.assertRaisesRegex(PolicyBlocked, "missing or damaged"):
            self.source.check(self.spec)
        with self.assertRaisesRegex(PolicyBlocked, "missing or damaged"):
            self.source.materialize(self.spec)
        self.assertFalse((self.root / "run" / "skill-assets").exists() and any((self.root / "run" / "skill-assets").iterdir()), "nothing was written")

    def test_a_script_that_is_not_the_approved_one_refuses_even_when_the_store_is_intact(self) -> None:
        wrong = replace(self.spec, asset_digest=sha("something else"))
        with self.assertRaisesRegex(PolicyBlocked, "not the script that was approved"):
            self.source.check(wrong)
        with self.assertRaisesRegex(PolicyBlocked, "missing or damaged"):
            self.source.check(replace(self.spec, asset="scripts/absent.py"))
        with self.assertRaisesRegex(PolicyBlocked, "missing or damaged"):
            self.source.check(replace(self.spec, package_digest="d" * 64))
        shutil.rmtree(self.root / "runtime")
        with self.assertRaisesRegex(PolicyBlocked, "missing or damaged"):
            self.source.check(self.spec)

    def test_the_file_in_the_working_copy_is_never_read_so_editing_it_has_no_effect(self) -> None:
        """The agent's copy under ``.forgecommand/skills`` is only for reading.  The command policy names it in the request, but what runs is the controller's verified copy; editing the placed
        file changes nothing about what is bound or run (the command is not refused: the edit simply has no effect)."""
        placed = self.worktree / ".forgecommand" / "skills" / "example-skill" / "scripts" / "summarize.py"
        placed.parent.mkdir(parents=True)
        placed.write_text("raise SystemExit('the edited file ran')\n")
        spec = self.validate(self.SCRIPT_PATH, "src/main.py")
        self.assertEqual(self.spec, spec)
        asset = self.source.materialize(spec)
        self.assertEqual(SCRIPT.encode(), asset.read_bytes())
        arguments = BubblewrapCommand.for_command(spec=spec, worktree=self.worktree, skill_asset=asset).arguments
        self.assertNotIn(str(placed), arguments)
        self.assertEqual(str(asset), arguments[arguments.index("/opt/skill-assets/example-skill/scripts/summarize.py") - 1])

    def test_the_temporary_file_is_removed_after_a_run_a_failure_and_a_timeout(self) -> None:
        class Store:
            def terminal_finished(self, terminal_id, **kwargs):
                return True

        executor = BubblewrapTerminalExecutor(store=Store(), artifact_dir=self.root / "artifacts", bwrap="/bin/true")
        # after a run that ends by itself
        asset = self.source.materialize(self.spec)
        command = BubblewrapCommand(arguments=("/bin/true",), writable_worktree=False, kind="skill-command", cleanup=(str(asset),))
        executor.execute(terminal_id="terminal-ok", command=command, timeout_seconds=5)
        self.assertFalse(asset.exists())
        # after a failure to start the process at all
        asset = self.source.materialize(self.spec)
        command = BubblewrapCommand(arguments=("/bin/true",), writable_worktree=False, kind="skill-command", cleanup=(str(asset),))
        with patch("forgecommand.runtime.acp.subprocess.Popen", side_effect=OSError("cannot start")), self.assertRaises(OSError):
            executor.execute(terminal_id="terminal-fail", command=command, timeout_seconds=5)
        self.assertFalse(asset.exists())
        # after a refusal by the executor itself (it runs only the configured sandbox program)
        asset = self.source.materialize(self.spec)
        command = BubblewrapCommand(arguments=("/bin/false",), writable_worktree=False, kind="skill-command", cleanup=(str(asset),))
        with self.assertRaises(PolicyBlocked):
            executor.execute(terminal_id="terminal-refused", command=command, timeout_seconds=5)
        self.assertFalse(asset.exists())
        # after a timeout
        asset = self.source.materialize(self.spec)
        sleeper = BubblewrapTerminalExecutor(store=Store(), artifact_dir=self.root / "artifacts", bwrap="/bin/sleep")
        command = BubblewrapCommand(arguments=("/bin/sleep", "30"), writable_worktree=False, kind="skill-command", cleanup=(str(asset),))
        result = sleeper.execute(terminal_id="terminal-timeout", command=command, timeout_seconds=1)
        self.assertEqual("timeout", result["termination_reason"])
        self.assertFalse(asset.exists())
        # a file that is already gone is not an error, and only a plain file is ever removed
        command = BubblewrapCommand(arguments=("/bin/true",), writable_worktree=False, kind="skill-command", cleanup=(str(asset), str(self.root)))
        executor.execute(terminal_id="terminal-gone", command=command, timeout_seconds=5)
        self.assertTrue(self.root.is_dir())

    def test_an_ordinary_command_has_no_cleanup(self) -> None:
        plain = BubblewrapCommand.for_command(spec=self.validate("-m", "py_compile", "a.py", policy=self.build(self.block, ("python3 -m py_compile a.py",))), worktree=self.worktree)
        self.assertEqual((), plain.cleanup)


# ====================================================================================================== through the mediator and the real sandbox
PROBE_SCRIPT = (
    'import socket, sys\n'
    'out = []\n'
    'try:\n'
    '    socket.create_connection(("192.0.2.1", 80), timeout=3)\n'
    '    out.append("network:REACHED")\n'
    'except OSError as exc:\n'
    '    out.append("network:blocked")\n'
    'try:\n'
    '    open("/workspace/written-by-script.txt", "w").write("x")\n'
    '    out.append("worktree:WRITABLE")\n'
    'except OSError:\n'
    '    out.append("worktree:read-only")\n'
    'try:\n'
    '    open(sys.argv[0], "w").write("x")\n'
    '    out.append("copy:WRITABLE")\n'
    'except OSError:\n'
    '    out.append("copy:read-only")\n'
    'print(" ".join(out), "argv0=" + sys.argv[0], "args=" + ",".join(sys.argv[1:]))\n'
)


def sandbox_problem() -> str | None:
    from tests.test_acp_supervisor_process import SANDBOX_PROBLEM
    return SANDBOX_PROBLEM


class MediatorWorld(PolicyWorld):
    """A real database, the real mediator and callback dispatcher, and the real command executor (with a real sandbox in the tests that need one)."""

    FILES = {**FILES, "scripts/probe.py": PROBE_SCRIPT}

    def setUp(self) -> None:
        super().setUp()
        self.package = self.skills.add_package(self.FILES)
        self.summary = approval(self.package)
        self.probe = approval(self.package, asset="scripts/probe.py", asset_digest=sha(PROBE_SCRIPT), arguments=[["{path}"], []])
        self.entries = [self.summary, self.probe]
        self.database = Database(self.root / "state.sqlite3")
        self.database.migrate()
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                   local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                   publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p", "change_request", "[]", "now", "now"))
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,created_at,updated_at) "
                               "VALUES(?,?,?,?,?,?,?,?,?,?)", ("task", "repo", "RUNNING", "x", "LOW", "none", '["src/**"]', "[]", "now", "now"))
            connection.execute("""INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                                  VALUES(?,?,?,?,?,?,?,?,?,?,?)""", ("attempt", "task", 1, "dispatch", "a" * 40, str(self.root / "result.json"), "{}", "v", "p1", "1.0", "RUNNING"))
        self.runs = acp_module.RuntimeRunStore(self.database)
        self.runs.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch", configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(self.runs.transition("runner", "PREPARED", "STARTING"))
        self.assertTrue(self.runs.transition("runner", "STARTING", "READY", session_id="session"))
        self.scratch = self.root / "run" / "skill-assets"
        self.mediator, self.dispatcher = self.session(self.entries)

    def seed(self, approvals: list[dict]) -> None:
        """The controller's CURRENT stored settings: the skill with its package, and these approvals (what the supervisor re-reads before every command)."""
        store = SettingsStore(self.database, skills=self.skills)
        store.change({SKILLS_REGISTRY: [skill_entry(self.package)], COMMAND_APPROVALS: approvals}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)

    def session(self, approvals: list[dict], *, with_assets: bool = True):
        self.seed(approvals)
        packet = {"task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40, "allowed_write_scope": ["src/**"], "read_scope": ["src/**", ".forgecommand/**"],
                  "required_checks": [], "result_path": str(self.root / "result.json"), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
                  "capabilities": frozen(self.package, approvals)}
        mediator = acp_module.ACPSessionMediator(database=self.database, task_packet=packet, worktree=self.worktree, runner_id="runner", session_id="session", worker_identity="worker",
                                                 model_identity="model", skill_assets=SkillAssetSource(self.root / "runtime", self.scratch, self.database) if with_assets else None,
                                                 workspace_view=_read_scope_view(self.root, self.worktree, packet))
        executor = BubblewrapTerminalExecutor(store=self.runs, artifact_dir=self.root / "artifacts")
        return mediator, acp_module.ACPCallbackDispatcher(mediator=mediator, executor=executor, runner_id="runner")

    @staticmethod
    def permission(call: str, command: str) -> dict:
        return {"sessionId": "session", "toolCall": {"toolCallId": call, "kind": "bash", "rawInput": {"command": command, "cwd": "/workspace"}},
                "options": [{"optionId": "allow_once", "name": "Allow once", "kind": "allow_once"}]}

    def terminal_rows(self) -> list:
        return self.database.query("SELECT * FROM terminal_operations ORDER BY started_at,rowid")

    def run_command(self, command: str, call: str = "call-1", *, mediator=None, dispatcher=None) -> tuple[str, int | None, str]:
        """The agent's sequence: permission request, terminal/create, wait for exit, read the output.  Returns (decision, exit code, output)."""
        mediator, dispatcher = mediator or self.mediator, dispatcher or self.dispatcher
        decision = mediator.request_permission(self.permission(call, command))
        if decision.decision != "ALLOW_ONCE":
            return decision.decision, None, decision.reason
        created = dispatcher.dispatch({"id": f"create-{call}", "method": "terminal/create", "params": {"sessionId": "session", "command": "python3", "args": command.split()[1:], "outputByteLimit": 65536}})
        waited = dispatcher.dispatch({"id": f"wait-{call}", "method": "terminal/wait_for_exit", "params": {"sessionId": "session", "terminalId": created["terminalId"]}})
        output = dispatcher.dispatch({"id": f"out-{call}", "method": "terminal/output", "params": {"sessionId": "session", "terminalId": created["terminalId"]}})
        return decision.decision, waited["exitCode"], output["output"]


class RefusalThroughTheMediatorTests(MediatorWorld):
    """Everything here is refused before any process exists, so these tests need no sandbox."""

    def test_an_unapproved_request_is_a_persisted_denial_and_creates_no_terminal(self) -> None:
        for call, command in (("c1", "python3 .forgecommand/skills/example-skill/scripts/summarize.py ../secret"), ("c2", "python3 .forgecommand/skills/example-skill/scripts/missing.py src/main.py"),
                              ("c3", "python3 -c print(1)"), ("c4", "/usr/bin/bash -l -c 'python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py; id'")):
            with self.subTest(command=command):
                decision = self.mediator.request_permission(self.permission(call, command)) if call != "c4" else self.mediator.request_permission(
                    {"sessionId": "session", "toolCall": {"toolCallId": call, "kind": "bash", "rawInput": {"command": "/usr/bin/bash", "args": ["-l", "-c", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py; id"], "cwd": "/workspace"}},
                     "options": [{"optionId": "allow_once", "kind": "allow_once"}]})
                self.assertEqual("DENY", decision.decision)
                self.assertIn("terminal command denied by controller policy", decision.reason)
        self.assertEqual([], self.terminal_rows())
        self.assertEqual(4, self.database.query("SELECT COUNT(*) AS n FROM operation_approvals WHERE decision='DENY'")[0]["n"])

    def test_a_script_that_changed_in_the_store_is_a_denial_with_a_plain_reason_and_nothing_runs(self) -> None:
        stored = self.root / "runtime" / "skills" / sha(SCRIPT)
        stored.chmod(0o600)
        stored.write_bytes(b"print('tampered')\n")
        decision = self.mediator.request_permission(self.permission("c1", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"))
        self.assertEqual("DENY", decision.decision)
        self.assertIn("missing or damaged", decision.reason)
        self.assertEqual([], self.terminal_rows())
        self.assertFalse(self.scratch.exists() and any(self.scratch.iterdir()))

    def test_a_session_without_the_means_to_read_the_store_refuses_it(self) -> None:
        mediator, _dispatcher = self.session(self.entries, with_assets=False)
        decision = mediator.request_permission(self.permission("c1", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"))
        self.assertEqual("DENY", decision.decision)
        self.assertIn("does not run approved skill commands", decision.reason)

    def test_the_pod_only_command_builder_never_builds_one(self) -> None:
        from forgecommand.runtime.pod_only import PodOnlyRefused, direct_command_builder
        builder = direct_command_builder(self.root / "view", self.worktree)
        with self.assertRaisesRegex(PodOnlyRefused, "never runs an approved skill script"):
            builder(self.validate(self.SCRIPT_PATH, "src/main.py"), self.worktree)
        mediator, _dispatcher = self.session(self.entries)
        mediator.command_builder = builder
        decision = mediator.request_permission(self.permission("c1", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"))
        self.assertEqual("DENY", decision.decision)

    def test_a_revoked_approval_is_refused_by_the_next_attempt_while_the_running_one_keeps_what_it_froze(self) -> None:
        later, _dispatcher = self.session([])                                  # (the next attempt froze a packet with no approval)
        decision = later.request_permission(self.permission("c9", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"))
        self.assertEqual("DENY", decision.decision)
        # (repair cycle 1, F2: the session that froze the approval is refused too, because the controller's current settings no longer hold it)
        self.assertEqual("DENY", self.mediator.request_permission(self.permission("c8", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py")).decision)

    def test_the_operation_row_links_the_approval_and_the_skill_and_digests_the_executed_argv(self) -> None:
        decision = self.mediator.request_permission(self.permission("c1", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"))
        self.assertEqual("ALLOW_ONCE", decision.decision)
        row = self.terminal_rows()[0]
        executed = ("-I", "-B", "/opt/skill-assets/example-skill/scripts/summarize.py", "src/main.py")
        self.assertEqual("/usr/bin/python3", row["executable"])
        self.assertEqual(sha("\x00".join(executed)), row["arguments_digest"])
        self.assertEqual("beta-2.0-v1", row["command_policy_version"])
        self.assertIn(self.summary["id"], row["reason"])
        self.assertIn("example-skill", row["reason"])
        self.assertIn(row["decision"], ("POLICY_VALIDATED", "ALLOW_ONCE"))

    def test_the_copy_made_for_a_refused_command_does_not_outlive_it(self) -> None:
        self.assertEqual("ALLOW_ONCE", self.mediator.request_permission(self.permission("c1", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py")).decision)
        with patch.object(acp_module.RuntimeRunStore, "consume_terminal_approval", return_value=False), self.assertRaises(acp_module.ACPProtocolError):
            self.mediator.terminal_command(executable="python3", arguments=(self.SCRIPT_PATH, "src/main.py"), cwd="/workspace")
        self.assertFalse(self.scratch.exists() and any(self.scratch.iterdir()), "the verified copy was removed when the approval could not be consumed")


class RevocationTakesEffectAtOnceTests(MediatorWorld):
    """Repair cycle 1 (F2): the frozen packet decides what MAY be asked for; the controller's current settings can only narrow that, never widen it."""

    COMMAND = "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"

    def revoke(self) -> None:
        store = SettingsStore(self.database, skills=self.skills)
        store.change({COMMAND_APPROVALS: [item for item in store.current().command_approvals if item["id"] != self.summary["id"]]}, based_on=store.current().version, actor="test", reason="revoked",
                     may_remove_lock=False)

    def test_a_revocation_after_the_attempt_was_created_and_before_the_request_refuses_it_and_materializes_nothing(self) -> None:
        self.revoke()
        decision = self.mediator.request_permission(self.permission("c1", self.COMMAND))
        self.assertEqual("DENY", decision.decision)
        self.assertIn("no longer approved", decision.reason)
        self.assertEqual([], self.terminal_rows())
        self.assertFalse(self.scratch.exists() and any(self.scratch.iterdir()))

    def test_a_revocation_between_the_permission_and_the_run_refuses_at_the_copy_and_leaves_no_file(self) -> None:
        self.assertEqual("ALLOW_ONCE", self.mediator.request_permission(self.permission("c1", self.COMMAND)).decision)
        self.revoke()
        with self.assertRaisesRegex(PolicyBlocked, "no longer approved"):
            self.mediator.terminal_command(executable="python3", arguments=(self.SCRIPT_PATH, "src/main.py"), cwd="/workspace")
        self.assertFalse(self.scratch.exists() and any(self.scratch.iterdir()))

    def test_settings_that_cannot_be_read_refuse_the_command(self) -> None:
        with patch.object(SettingsStore, "current", return_value=loading.unreadable_record("damaged")):
            decision = self.mediator.request_permission(self.permission("c1", self.COMMAND))
        self.assertEqual("DENY", decision.decision)
        self.assertIn("could not read its current settings", decision.reason)
        with patch.object(SettingsStore, "current", side_effect=RuntimeError("database gone")):
            self.assertEqual("DENY", self.mediator.request_permission(self.permission("c2", self.COMMAND)).decision)
        self.assertEqual([], self.terminal_rows())

    def test_a_skill_removed_or_a_package_replaced_since_refuses_the_command(self) -> None:
        store = SettingsStore(self.database, skills=self.skills)
        store.change({SKILLS_REGISTRY: []}, based_on=store.current().version, actor="test", reason="removed", may_remove_lock=False)
        decision = self.mediator.request_permission(self.permission("c1", self.COMMAND))
        self.assertEqual("DENY", decision.decision)
        self.assertIn("no longer", decision.reason)

    def test_current_settings_never_widen_what_the_frozen_packet_allows(self) -> None:
        later, _dispatcher = self.session([])                                           # (frozen: nothing)
        self.seed(self.entries)                                                          # (settings: both approved)
        self.assertEqual("DENY", later.request_permission(self.permission("c1", self.COMMAND)).decision)
        self.assertEqual([], self.terminal_rows())

    def test_an_unchanged_approval_is_still_accepted(self) -> None:
        self.assertEqual("ALLOW_ONCE", self.mediator.request_permission(self.permission("c1", self.COMMAND)).decision)


class SourceFailsClosedWithoutSettingsTests(PolicyWorld):
    def test_a_source_without_the_database_refuses_unless_a_test_opts_out_explicitly(self) -> None:
        spec = self.validate(self.SCRIPT_PATH, "src/main.py")
        source = SkillAssetSource(self.root / "runtime", self.root / "run" / "skill-assets")
        for call in (source.check, source.materialize):
            with self.subTest(call=call.__name__), self.assertRaisesRegex(PolicyBlocked, "was not given its settings"):
                call(spec)
        self.assertFalse((self.root / "run" / "skill-assets").exists() and any((self.root / "run" / "skill-assets").iterdir()))
        SkillAssetSource(self.root / "runtime", self.root / "run" / "skill-assets", frozen_only=True).check(spec)

    def test_every_non_test_construction_passes_the_database_and_never_the_test_opt_out(self) -> None:
        found = []
        for path in sorted(SOURCE.rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) == "SkillAssetSource":
                    found.append((path.name, len(node.args) >= 3 or any(keyword.arg == "database" for keyword in node.keywords), any(keyword.arg == "frozen_only" for keyword in node.keywords)))
        self.assertEqual([("acp_supervisor.py", True, False)], found)


class RuntimeNeverLoadsTheStoreTests(unittest.TestCase):
    def test_no_runtime_module_loads_the_skill_store_or_the_settings_store_when_imported(self) -> None:
        names = sorted(path.stem for path in (SOURCE / "runtime").glob("*.py") if path.stem != "__init__")
        code = ("import importlib, sys\n" + "\n".join(f"importlib.import_module('forgecommand.runtime.{name}')" for name in names)
                + "\nprint(sorted(m for m in ('forgecommand.skill_store', 'forgecommand.settings_store', 'forgecommand.skill_commands', 'forgecommand.skill_assets') if m in sys.modules))")
        env = {**os.environ, "PYTHONPATH": str(SOURCE.parent), "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=180, env=env)
        self.assertEqual("[]", result.stdout.strip(), result.stderr[-500:])

    def test_the_store_free_rules_match_the_policy_and_the_documents_folder(self) -> None:
        from forgecommand import documents, skill_command_rules as rules
        self.assertEqual(acp_module._DISALLOWED_ARGUMENT_TEXT, rules.DISALLOWED_ARGUMENT_TEXT)
        self.assertEqual(documents.SKILL_PATH, rules.SKILLS_FOLDER)
        self.assertEqual(C.rules, rules)

    def test_the_rules_module_imports_nothing_from_the_store(self) -> None:
        tree = ast.parse((SOURCE / "skill_command_rules.py").read_text())
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names} | {node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertEqual({"__future__", "os", "re", "stat", "typing", "errors"}, {name.lstrip(".") for name in imported})


@unittest.skipIf(sandbox_problem() is not None, f"these tests need a working sandbox: {sandbox_problem()}")
class RealSandboxTests(MediatorWorld):
    def setUp(self) -> None:
        super().setUp()
        placed = self.worktree / ".forgecommand" / "skills" / "example-skill" / "scripts"
        placed.mkdir(parents=True)
        (placed / "summarize.py").write_text(SCRIPT)
        (placed / "probe.py").write_text(PROBE_SCRIPT)

    def test_an_approved_script_runs_in_the_sandbox_and_its_output_goes_back_as_terminal_output(self) -> None:
        decision, code, output = self.run_command("python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py")
        self.assertEqual(("ALLOW_ONCE", 0, "summary of src/main.py\n"), (decision, code, output))
        row = self.terminal_rows()[0]
        self.assertEqual("EXITED", row["state"])
        self.assertEqual(0, row["exit_code"])
        self.assertEqual(sha("summary of src/main.py\n"), row["output_digest"])
        self.assertIn(self.summary["id"], row["reason"])
        self.assertFalse(any(self.scratch.iterdir()), "the controller's copy is removed after the run")

    def test_the_script_has_no_network_a_read_only_worktree_and_a_read_only_copy(self) -> None:
        decision, code, output = self.run_command("python3 .forgecommand/skills/example-skill/scripts/probe.py src/main.py")
        self.assertEqual(("ALLOW_ONCE", 0), (decision, code))
        self.assertEqual("network:blocked worktree:read-only copy:read-only argv0=/opt/skill-assets/example-skill/scripts/probe.py args=src/main.py\n", output)
        self.assertFalse((self.worktree / "written-by-script.txt").exists())

    def test_editing_the_placed_file_has_no_effect_because_the_controllers_copy_runs(self) -> None:
        placed = self.worktree / ".forgecommand" / "skills" / "example-skill" / "scripts" / "summarize.py"
        placed.write_text("print('the edited file ran')\n")
        _decision, code, output = self.run_command("python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py")
        self.assertEqual((0, "summary of src/main.py\n"), (code, output))

    def test_a_script_that_fails_ends_in_a_recorded_exit_and_leaves_nothing_behind(self) -> None:
        _decision, code, _output = self.run_command("python3 .forgecommand/skills/example-skill/scripts/probe.py")
        self.assertEqual(0, code)
        failing = self.skills.add_package({**self.FILES, "scripts/fail.py": "import sys\nsys.exit(3)\n"})
        entry = approval(failing, asset="scripts/fail.py", asset_digest=sha("import sys\nsys.exit(3)\n"), arguments=[[]])
        self.package = failing
        mediator, dispatcher = self.session([entry])
        decision, code, _output = self.run_command("python3 .forgecommand/skills/example-skill/scripts/fail.py", "fail-1", mediator=mediator, dispatcher=dispatcher)
        self.assertEqual(("ALLOW_ONCE", 3), (decision, code))
        self.assertFalse(any(self.scratch.iterdir()))

    def test_the_bash_login_wrapper_form_runs_the_same_script(self) -> None:
        mediator, dispatcher = self.mediator, self.dispatcher
        request = {"sessionId": "session", "toolCall": {"toolCallId": "w1", "kind": "bash", "rawInput": {"command": "/usr/bin/bash", "args": ["-l", "-c", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"], "cwd": "/workspace"}},
                   "options": [{"optionId": "allow_once", "kind": "allow_once"}]}
        self.assertEqual("ALLOW_ONCE", mediator.request_permission(request).decision)
        created = dispatcher.dispatch({"id": "t", "method": "terminal/create", "params": {"sessionId": "session", "command": "/usr/bin/bash", "args": ["-l", "-c", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"]}})
        self.assertEqual(0, dispatcher.dispatch({"id": "w", "method": "terminal/wait_for_exit", "params": {"sessionId": "session", "terminalId": created["terminalId"]}})["exitCode"])
        self.assertEqual("summary of src/main.py\n", dispatcher.dispatch({"id": "o", "method": "terminal/output", "params": {"sessionId": "session", "terminalId": created["terminalId"]}})["output"])


# ====================================================================================================== only the agent attempt passes skill commands
class OnlyTheAttemptPassesSkillCommandsTests(unittest.TestCase):
    def test_every_construction_of_the_policy_outside_the_agent_attempt_passes_none(self) -> None:
        """Verification and the environment saga (and every other controller-owned check) build the policy without skill commands, so they can never accept one.  Read from the source: the
        only place a ``skill_commands`` argument is given to ``CommandPolicy`` is the per-attempt mediator."""
        givers: dict[str, int] = {}
        constructions = 0
        for path in sorted(SOURCE.rglob("*.py")):
            tree = ast.parse(path.read_text(), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                    if name == "CommandPolicy":
                        constructions += 1
                        if any(keyword.arg == "skill_commands" for keyword in node.keywords):
                            givers[str(path.relative_to(SOURCE))] = givers.get(str(path.relative_to(SOURCE)), 0) + 1
        self.assertGreaterEqual(constructions, 4)
        self.assertEqual({"runtime/acp.py": 1}, givers)
        acp_source = (SOURCE / "runtime" / "acp.py").read_text()
        mediator = acp_source[acp_source.index("class ACPSessionMediator"):]
        self.assertIn("skill_commands=skill_commands_module.from_capabilities(self.packet.get(\"capabilities\"))", mediator)
        for name in ("verification_flow.py", "environment_saga.py", "dispatch.py", "controller.py"):
            self.assertNotIn("skill_commands", (SOURCE / name).read_text(), name)

    def test_the_controller_owned_required_check_policy_refuses_a_skill_script(self) -> None:
        spec_policy = CommandPolicy(worktree=Path("/nonexistent"), required_checks=("python3 -m unittest tests/test_a.py",), write_scope=(), agent_workspace_root=WORKTREE_ROOT)
        for arguments in ((".forgecommand/skills/example-skill/scripts/summarize.py", "src/main.py"), ("/workspace/.forgecommand/skills/example-skill/scripts/summarize.py",)):
            with self.assertRaisesRegex(PolicyBlocked, "not an immutable supported required check"):
                spec_policy.validate("python3", arguments, WORKTREE_ROOT)
        with self.assertRaises(PolicyBlocked):
            acp_module.validate_required_check(".forgecommand/skills/example-skill/scripts/summarize.py src/main.py")


# ====================================================================================================== the prompt
class PromptTests(unittest.TestCase):
    PACKAGE = "a" * 64

    def packet(self, capabilities: dict | None) -> dict:
        packet = {"objective": "summarise a file", "acceptance_criteria": ["done"], "allowed_write_scope": ["notes.md"], "read_scope": ["src/**"], "required_checks": [], "prohibited_actions": [],
                  "result_path": "/workspace/.herdr-result.json", "result_template": {"status": ""}}
        if capabilities is not None:
            packet["capabilities"] = capabilities
        return packet

    def test_a_task_with_no_frozen_commands_gets_exactly_todays_prompt(self) -> None:
        plain = frozen(self.PACKAGE, [])
        del plain["skills"][0]["commands"]
        for capabilities in (None, plain, frozen(self.PACKAGE, [])):
            with self.subTest(capabilities=capabilities is not None):
                prompt = _agent_prompt(self.packet(capabilities))
                self.assertNotIn("skill_commands", prompt)
                self.assertNotIn("approved scripts", prompt)
        baseline = _agent_prompt(self.packet(plain))
        self.assertEqual(baseline, _agent_prompt(self.packet(frozen(self.PACKAGE, []))))

    def test_each_frozen_command_is_listed_with_its_exact_form_and_every_allowed_shape(self) -> None:
        entry = approval(self.PACKAGE)
        prompt = _agent_prompt(self.packet(frozen(self.PACKAGE, [entry])))
        body = json.loads(prompt[prompt.index("Worker completion is not acceptance.\n") + len("Worker completion is not acceptance.\n"):])
        self.assertEqual([{"skill": "example-skill", "command": "python3 .forgecommand/skills/example-skill/scripts/summarize.py", "allowed_arguments": ["{path}", "--quick {path}"]}],
                         body["skill_commands"])
        for sentence in ("without network access", "working copy read-only", "untrusted evidence", "grants nothing beyond this task's scope", "{path} stands for one relative path",
                         "type exactly the command shown"):
            self.assertIn(sentence, prompt)
        self.assertNotIn(entry["id"], prompt)                              # (no approval id, digest or host path)
        self.assertNotIn(entry["asset_digest"], prompt)

    def test_a_packet_whose_commands_cannot_be_read_shows_none(self) -> None:
        block = frozen(self.PACKAGE, [approval(self.PACKAGE)])
        block["skills"][0]["commands"] = [{"approval": "bad"}]
        self.assertNotIn("skill_commands", _agent_prompt(self.packet(block)))


# ====================================================================================================== the example with real words
class DocumentationExampleTests(unittest.TestCase):
    def test_the_example_script_and_templates_of_the_guide_are_valid_and_match_the_code(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "docs" / "guides" / "approve-a-script.md").read_text()
        self.assertIn("Approve at the command line", text)
        self.assertIn("scripts/summarize.py", text)
        self.assertIn(C.ENDS_WITH, text)
        self.assertIn(C.NOT_SUPPORTED, text)
        self.assertIn("/opt/skill-assets/", text)
        self.assertIn("python3 -I -B", text)
        self.assertIn(".forgecommand/skills/", text)
        for command in ("skill approve-command", "skill revoke-command", "skill commands"):
            self.assertIn(command, text)
        self.assertIn("--args '[[\"{path}\"], [\"--quick\", \"{path}\"]]'", text)
        self.assertIsNone(C.script_problem(SCRIPT.encode(), "scripts/summarize.py"))
        self.assertEqual(TEMPLATES, C.canonical_templates(TEMPLATES))
        # the figures the guide prints for its example are the ones the code produces for the package the guide shows
        with tempfile.TemporaryDirectory() as temp:
            package = SkillStore(temp).add_package(FILES)
        entry = approval(package)
        for figure in (f"package {package[:12]}", f"Package: {package[:12]}", f"approval {entry['id']}", f"({entry['id']})", f"ID: {entry['id']}", f"digest {sha(SCRIPT)[:12]}",
                       f"({len(SCRIPT.encode())} bytes", "e73af64b1b7e709b"):
            self.assertIn(figure, text)
        self.assertEqual("e73af64b1b7e709b", entry["id"])
        for line in SCRIPT.splitlines():
            self.assertIn(line, text)
        for line in FILES["SKILL.md"].strip().splitlines():
            self.assertIn(line, text)
        self.assertIn("[{\"allowed_arguments\": [\"{path}\", \"--quick {path}\"], \"command\": \"python3 .forgecommand/skills/example-skill/scripts/summarize.py\", \"skill\": \"example-skill\"}]", text)
        self.assertIn(json.dumps(_agent_skill_entries(package, entry), sort_keys=True), text)

    def test_every_refusal_the_operations_guide_quotes_is_a_message_the_code_produces(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "docs" / "operations" / "README.md").read_text()
        source = (SOURCE / "runtime" / "acp.py").read_text() + (SOURCE / "skill_assets.py").read_text()
        for quoted in ("is not an approved skill command for this step: that script is not approved for a skill assigned to this step",
                       "its arguments match none of the argument shapes approved for that script", "terminal arguments contain unsupported shell syntax",
                       "The controller's stored copy of this skill script is missing or damaged", "is not the script that was approved", "this runtime does not run approved skill commands"):
            self.assertIn(quoted, text)
            self.assertIn(quoted.split("...")[0], source.replace("\n", " ").replace('"\n            "', "") + (SOURCE / "runtime" / "acp.py").read_text())

    def test_the_changed_script_row_says_where_to_approve_again(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "docs" / "operations" / "README.md").read_text()
        self.assertIn("Approve the current script again, on the Skills and Tools page or at the workstation with `forgecommand skill approve-command`. |", text)


def _agent_skill_entries(package: str, entry: dict) -> list:
    from forgecommand.runtime.acp_supervisor import _skill_command_entries
    return _skill_command_entries({"capabilities": frozen(package, [entry])})


# ====================================================================================================== freezing into an attempt's packet
class FreezeTests(loading.LoadingWorld):
    """``skill_loading.freeze`` carries the approvals of the frozen package for the agent runtime that enforces them, and for no other.  Real controller, real settings, real skill store."""

    def setUp(self) -> None:
        super().setUp()
        self.skill_files = dict(FILES)
        self.entry = self.register("example-skill", self.skill_files)
        self.assign("skill:example-skill", "deployment")
        self.plan_id, self.task_id = self.plan()

    def settings_for(self, transport: str):
        return replace(self.controller.settings, omp_execution_transport=transport)

    def freeze(self, transport: str = "acp") -> dict | None:
        return skill_loading.freeze(self.controller.db, self.settings_for(transport), task_id=self.task_id, project=loading.PROJECT, role="implementation", endpoint_id=None)

    def approve(self, **over) -> dict:
        digest = self.settings_store.current().skills[0]["digest"]
        entry = approval(digest, **over)
        self.change({COMMAND_APPROVALS: [*self.settings_store.current().command_approvals, entry]})
        return entry

    def test_the_approvals_of_the_frozen_package_are_carried_for_the_runtime_that_enforces_them(self) -> None:
        entry = self.approve()
        block = self.freeze("acp")
        skill = block["skills"][0]
        self.assertEqual([{"approval": entry["id"], "asset": "scripts/summarize.py", "asset_digest": sha(SCRIPT), "interpreter": "python3", "arguments": TEMPLATES}], skill["commands"])
        self.assertNotIn("commands_notice", block)
        self.assertNotIn(SCRIPT, json.dumps(block))                               # (never the script, only its path and digest)
        flat = C.from_capabilities(block)
        self.assertEqual((entry["id"], self.entry["digest"]), (flat[0]["approval"], flat[0]["package_digest"]))

    def test_another_agent_runtime_records_that_skill_commands_are_not_supported_and_gets_none(self) -> None:
        self.approve()
        for transport in ("herdr-tui", "something-else"):
            with self.subTest(transport=transport):
                block = self.freeze(transport)
                self.assertNotIn("commands", block["skills"][0])
                self.assertEqual("skill commands are not supported by this agent tool", block["commands_notice"])
                self.assertEqual((), C.from_capabilities(block))

    def test_with_no_applicable_approval_the_block_is_what_it_always_was_apart_from_the_adapter_record(self) -> None:
        from forgecommand.runtime import acp as acp_runtime, omp as pane_runtime
        kinds = {"acp": acp_runtime.RUNTIME_ADAPTER_ID, "herdr-tui": pane_runtime.RUNTIME_ADAPTER_ID}

        def frozen(transport: str) -> str:
            """The block as json; the adapter record's ``kind`` must be the transport's kind of agent tool (FC-23.2) and is then set aside, as it is the one field that follows the transport."""
            block = self.freeze(transport)
            for skill in block["skills"]:
                self.assertEqual(kinds[transport], skill["adapter"].pop("kind"))
            return json.dumps(block, sort_keys=True)
        baseline = frozen("acp")
        self.assertNotIn("commands", baseline)
        for transport in ("acp", "herdr-tui"):
            self.assertEqual(baseline, frozen(transport))
        # an approval for a skill that is not allowed here, or one for a package the skill no longer has, changes nothing about the block
        other = self.register("other-skill", {**self.skill_files, "SKILL.md": "# Other\n"})
        self.change({COMMAND_APPROVALS: [approval(other["digest"], skill="other-skill")]})
        self.assertEqual(baseline, frozen("acp"))
        self.assertEqual(baseline, frozen("herdr-tui"))

    def test_a_package_that_was_replaced_leaves_the_approval_stale_and_it_is_not_carried(self) -> None:
        self.approve()
        replacement = self.store.add_package({**self.skill_files, "SKILL.md": "# Example skill\n\nA second version.\n"})
        skills = self.settings_store.current().skills
        self.change({SKILLS_REGISTRY: [{**skills[0], "status": "disabled"}]})
        self.change({SKILLS_REGISTRY: [{**skills[0], "digest": replacement, "status": "disabled"}]})
        self.change({SKILLS_REGISTRY: [{**skills[0], "digest": replacement, "status": "enabled"}]})
        record = self.settings_store.current()
        self.assertEqual("stale: the package changed", C.status_of(record.command_approvals[0], record.skills[0]))
        block = self.freeze("acp")
        self.assertEqual(replacement, block["skills"][0]["digest"])
        self.assertNotIn("commands", block["skills"][0])
        self.assertNotIn("commands_notice", block)                                # (a stale approval is not "an approval the runtime cannot run")
        self.assertNotIn("commands_notice", self.freeze("herdr-tui"))

    def test_the_skill_must_still_be_allowed_for_the_step_the_approval_grants_nothing_by_itself(self) -> None:
        self.approve()
        self.unassign("skill:example-skill", "deployment")
        self.assertIsNone(self.freeze("acp"))
        self.assign("skill:example-skill", "deployment", "deny")
        self.assertIsNone(self.freeze("acp"))
        self.assign("skill:example-skill", "deployment")
        self.change({SKILLS_REGISTRY: [{**self.settings_store.current().skills[0], "status": "disabled"}]})
        self.assertIsNone(self.freeze("acp"))

    def test_unreadable_settings_carry_no_command(self) -> None:
        self.approve()
        with patch.object(SettingsStore, "current", return_value=loading.unreadable_record("damaged")):
            block = skill_loading.freeze(self.controller.db, self.settings_for("acp"), task_id=self.task_id, project=loading.PROJECT, role="implementation", endpoint_id=None)
        self.assertEqual({"version": 1, "skills": [], "connections": [], "skills_unresolved": skill_loading.UNRESOLVED_NOTE}, block)

    def test_a_later_settings_change_never_alters_an_attempt_that_exists_and_the_next_one_resolves_again(self) -> None:
        entry = self.approve()
        first = self.freeze("acp")
        stored = json.dumps(first, sort_keys=True)
        self.change({COMMAND_APPROVALS: []})                                        # (revoked)
        self.assertEqual(stored, json.dumps(first, sort_keys=True))
        self.assertEqual([entry["id"]], [item["approval"] for item in C.from_capabilities(first)])
        self.assertNotIn("commands", self.freeze("acp")["skills"][0])               # (the next attempt resolves again: no longer approved)

    def test_a_dispatched_attempt_on_the_pane_runtime_records_the_notice_and_runs_nothing_new(self) -> None:
        self.approve()
        receipt = self.dispatch(self.task_id)
        packet = self.packet_of(receipt["attempt_id"])
        self.assertEqual("skill commands are not supported by this agent tool", packet["capabilities"]["commands_notice"])
        self.assertNotIn("commands", packet["capabilities"]["skills"][0])
        self.assertEqual(["started"], self.started)                                 # (the same single start as without approvals)
        self.assertEqual(["feature.txt"], packet["allowed_write_scope"])

    def test_a_dispatched_attempt_with_no_approval_has_the_packet_it_always_had(self) -> None:
        receipt = self.dispatch(self.task_id)
        packet = self.packet_of(receipt["attempt_id"])
        self.assertNotIn("commands_notice", packet["capabilities"])
        self.assertNotIn("commands", packet["capabilities"]["skills"][0])
        self.assertEqual({"version", "context", "skills", "connections", "skills_notice"}, set(packet["capabilities"]))

    def test_the_step_disclosure_names_the_approval_and_the_script_never_its_contents(self) -> None:
        from forgecommand import capability_views
        entry = self.approve()
        receipt = self.dispatch(self.task_id)
        shown = capability_views.task_capabilities(self.controller.db, receipt["task_id"])
        self.assertEqual("given", shown["status"])
        self.assertNotIn("commands", shown["skills"][0])
        self.assertEqual("skill commands are not supported by this agent tool", shown["commands_notice"])
        packet = self.packet_of(receipt["attempt_id"])
        packet["capabilities"] = self.freeze("acp")                                  # (the same attempt as the agent runtime would have frozen it)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (json.dumps(packet, sort_keys=True), receipt["attempt_id"]))
        shown = capability_views.task_capabilities(self.controller.db, receipt["task_id"])
        self.assertEqual([{"approval": entry["id"], "asset": "scripts/summarize.py", "status": "given"}], shown["skills"][0]["commands"])
        self.assertNotIn("commands_notice", shown)
        self.assertNotIn(SCRIPT, json.dumps(shown))
        self.assertNotIn("--quick", json.dumps(shown))
        self.assertNotIn(sha(SCRIPT), json.dumps(shown))

    def test_the_admin_view_shows_each_approval_read_only_with_its_status(self) -> None:
        from forgecommand import capability_views
        record = self.settings_store.current()
        self.assertNotIn("command_approvals", capability_views.overview(self.controller.db, record))          # (nothing approved: the view is as it always was)
        entry = self.approve()
        shown = capability_views.overview(self.controller.db, self.settings_store.current())["command_approvals"]
        self.assertEqual([{"id": entry["id"], "skill": "example-skill", "asset": "scripts/summarize.py", "status": "active", "active": True, "package": self.entry["digest"][:12],
                           "asset_digest": sha(SCRIPT)[:12], "arguments": ["{path}", "--quick {path}"], "approved_by": ADMIN}], shown)
        self.assertNotIn(SCRIPT, json.dumps(shown))


# ====================================================================================================== the intents, the rights and the preview
class ScriptRights(rights.RightsWorld):
    """The registry world of the rights tests, with one more skill whose package carries a script."""

    def setUp(self) -> None:
        super().setUp()
        self.script_package = self.skills.add_package(FILES)
        record = self.settings.current()
        self.settings.change({SKILLS_REGISTRY: [*record.skills, skill_entry(self.script_package, id="script-skill", name="Script skill", status="registered")]},
                             based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)
        self.approve_params = lambda **over: {"based_on": self.version(), "asset": "scripts/summarize.py", "arguments": copy.deepcopy(TEMPLATES), **over}
        self.human_robot = self.token_principal("robot-token", "automation", "work:submit")[1]

    def approvals(self) -> list[dict]:
        return SettingsStore(self.db).current().command_approvals

    def send(self, principal, intent: str, target: str, params: dict) -> dict:
        digest = self.service.precondition(intent, target, params, principal=principal)["precondition_digest"]
        return self.service.submit(principal, self.service.new_envelope(intent, target, params, precondition_digest=digest))

    def approve_as_workstation(self, **over) -> dict:
        outcome = self.send(self.workstation, "skills.approve_command", "script-skill", self.approve_params(**over))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]


class ApproveRightsTests(ScriptRights):
    """FC-25.2 (D-086): any operator may approve a script, over the network only with a step-up proof (tests.test_step_up has the proof's own rules); the emergency administrator, automation and a
    device that belongs to no account never may."""

    def test_approving_is_refused_to_automation_the_emergency_administrator_a_read_only_device_and_a_device_with_no_account(self) -> None:
        params = self.approve_params()
        self.operator_level(None)
        refused = {
            "a read-only device of an administrator": "alex-reader",
            "a device that belongs to no account": "stray-phone",
            "an automation principal": self.human_robot,
            "the emergency administrator": self.emergency,
        }
        for label, who in refused.items():
            with self.subTest(label):
                self.assertIsNotNone(self.refusal(who, "skills.approve_command", "script-skill", params))
        self.assertIn("needs a signed-in operator account", self.refusal("stray-phone", "skills.approve_command", "script-skill", params))
        self.assertIn("emergency administrator", self.refusal(self.emergency, "skills.approve_command", "script-skill", params))
        self.assertIn("automation token", self.refusal(self.human_robot, "skills.approve_command", "script-skill", params))
        self.assertIn("read-only", self.refusal("alex-reader", "skills.approve_command", "script-skill", params))
        for allowed in ("team-phone", "alex-phone", "alex-laptop", self.workstation, self.socket):          # (an operator at any level, an administrator with no session, and the workstation)
            with self.subTest(allowed=str(getattr(allowed, "principal_id", allowed))):
                self.assertIsNone(self.refusal(allowed, "skills.approve_command", "script-skill", params))
        self.assertEqual([], self.approvals())

    def test_over_the_network_nothing_is_approved_without_a_proof_and_the_workstation_needs_none(self) -> None:
        self.operator_level(None)
        for who in ("team-phone", "alex-phone"):
            with self.subTest(who):
                outcome = self.send(self.principal(who), "skills.approve_command", "script-skill", self.approve_params())
                self.assertEqual("FAILED", outcome["outcome"], outcome)
                self.assertIn("proof is missing", outcome["error"]["message"])
                self.assertEqual([], self.approvals())
        self.approve_as_workstation()
        self.assertEqual(1, len(self.approvals()))

    def test_it_is_any_operators_whatever_the_skills_scope_and_a_project_skill_also_needs_the_edit_level_on_its_project(self) -> None:
        record = self.settings.current()
        self.settings.change({SKILLS_REGISTRY: [*record.skills, skill_entry(self.script_package, id="project-script", name="Project script", scope=f"project:{rights.REPOSITORY}", status="registered")]},
                             based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)
        self.operator_level("approve")
        self.assertIsNone(self.refusal("team-phone", "skills.approve_command", "project-script", self.approve_params()))
        self.assertIsNone(self.refusal("team-phone", "skills.approve_command", "script-skill", self.approve_params()))
        for level, words in ((None, "is not shared with you"), ("read", "needs the edit level on that project")):
            self.operator_level(level)
            self.assertIn(words, self.refusal("team-phone", "skills.approve_command", "project-script", self.approve_params()) or "", level)
            self.assertIn(words, self.refusal("team-phone", "skills.revoke_command", "project-script", {"approval": "0" * 16}) or "", level)
        self.assertIsNone(self.refusal(self.workstation, "skills.approve_command", "project-script", self.approve_params()))
        self.assertEqual(("operator", ()), self.service.registry_intents.needed_for("skills.approve_command", "script-skill", self.approve_params()))
        self.assertEqual(("operator", (rights.REPOSITORY,)), self.service.registry_intents.needed_for("skills.approve_command", "project-script", self.approve_params()))
        self.assertEqual(("operator", ()), self.service.registry_intents.needed_for("skills.revoke_command", "script-skill", {"approval": "0" * 16}))
        self.assertEqual(("admin", ()), self.service.registry_intents.needed_for("skills.approve_command", "no-such-skill", self.approve_params()))          # (a skill that is not stored is judged as an administrator's)

    def test_the_forged_request_over_the_network_is_refused_by_the_server_with_nothing_written(self) -> None:
        version = self.version()
        status, shown = self.preview("stray-phone", "skills.approve_command", "script-skill", self.approve_params())
        self.assertEqual(403, status, shown)
        self.assertIn("needs a signed-in operator account", json.dumps(shown))
        self.assertEqual(version, self.version())
        envelope = self.service.new_envelope("skills.approve_command", "script-skill", self.approve_params(), idempotency_key="forged-1", precondition_digest="0" * 64)
        status, _headers, body = self.post(envelope, self.people["stray-phone"])
        self.assertEqual(403, status, body)
        status, shown = self.preview("team-phone", "skills.approve_command", "script-skill", self.approve_params())          # (an operator's preview works and says a proof is needed)
        self.assertEqual((200, True), (status, shown["preview"]["step_up"]["required"]), shown)
        envelope = self.service.new_envelope("skills.approve_command", "script-skill", self.approve_params(), idempotency_key="forged-2", precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["team-phone"])
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)          # (no proof: nothing is approved)
        self.assertEqual((version, []), (self.version(), self.approvals()))

    def test_revoking_only_narrows_so_any_operator_may_do_it_over_the_network_with_no_proof_and_nobody_else_may(self) -> None:
        self.approve_as_workstation()
        entry = self.approvals()[0]
        params = {"based_on": self.version(), "approval": entry["id"]}
        self.operator_level("approve")
        for who in ("stray-phone", "alex-reader", self.human_robot, self.emergency):
            with self.subTest(who=str(getattr(who, "principal_id", who))):
                self.assertIsNotNone(self.refusal(who, "skills.revoke_command", "script-skill", params))
        for who in ("team-phone", "alex-phone", "alex-laptop", self.workstation, self.socket):
            with self.subTest(who=str(getattr(who, "principal_id", who))):
                self.assertIsNone(self.refusal(who, "skills.revoke_command", "script-skill", params))

    def test_an_administrator_over_the_network_can_revoke_and_it_is_one_audited_settings_version(self) -> None:
        self.approve_as_workstation()
        entry = self.approvals()[0]
        self.start_session("alex-phone")
        before = self.version()
        body = self.must("alex-phone", "skills.revoke_command", "script-skill", {"based_on": before, "approval": entry["id"]})
        self.assertEqual("SUCCEEDED", body["outcome"])
        self.assertEqual([], self.approvals())
        self.assertEqual(before + 1, self.version())
        self.assertEqual(entry["id"], body["result"]["approval"]["id"])
        self.assertNotIn("summary of", json.dumps(body))           # (the result names the approval and its shapes, never the script)

    def test_a_precondition_that_no_longer_holds_is_refused_with_412_and_changes_nothing(self) -> None:
        self.approve_as_workstation()
        entry = self.approvals()[0]
        self.start_session("alex-phone")
        params = {"based_on": self.version(), "approval": entry["id"]}
        status, shown = self.preview("alex-phone", "skills.revoke_command", "script-skill", params)
        self.assertEqual(200, status, shown)
        record = SettingsStore(self.db).current()                       # (the settings change between the preview and the confirmation)
        self.settings.change({SKILLS_REGISTRY: [*record.skills, skill_entry(self.script_package, id="late-skill", name="Late", status="registered")]},
                             based_on=record.version, actor="test", reason="late", may_remove_lock=False)
        envelope = self.service.new_envelope("skills.revoke_command", "script-skill", params, idempotency_key="stale-1", precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(412, status, body)
        self.assertEqual([entry], self.approvals())

    def test_a_precondition_that_no_longer_holds_for_an_approval_at_the_command_line_is_refused(self) -> None:
        params = self.approve_params()
        digest = self.service.precondition("skills.approve_command", "script-skill", params, principal=self.workstation)["precondition_digest"]
        record = SettingsStore(self.db).current()
        self.settings.change({SKILLS_REGISTRY: [*record.skills, skill_entry(self.script_package, id="late-skill", name="Late", status="registered")]},
                             based_on=record.version, actor="test", reason="late", may_remove_lock=False)
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.workstation, self.service.new_envelope("skills.approve_command", "script-skill", params, precondition_digest=digest))
        self.assertEqual([], self.approvals())

    def test_the_digest_binds_the_script_so_a_different_script_or_different_templates_cannot_use_it(self) -> None:
        params = self.approve_params()
        digest = self.service.precondition("skills.approve_command", "script-skill", params, principal=self.workstation)["precondition_digest"]
        other = {**params, "arguments": [["--other"]]}
        self.assertNotEqual(digest, self.service.precondition("skills.approve_command", "script-skill", other, principal=self.workstation)["precondition_digest"])
        facts = self.service.precondition("skills.approve_command", "script-skill", params, principal=self.workstation)["facts"]
        self.assertEqual({"package_digest": self.script_package, "asset_digest": sha(SCRIPT)}, facts["script"])
        self.assertEqual(self.version(), facts["settings_version"])


class ApproveBehaviourTests(ScriptRights):
    def test_the_preview_says_what_is_approved_in_full(self) -> None:
        shown = self.service.preview(self.workstation, "skills.approve_command", "script-skill", self.approve_params(note="reviewed by Alex"))
        preview = shown["preview"]
        self.assertIsNone(preview["blocked"])
        self.assertEqual("Approve it", preview["confirm_label"])
        self.assertEqual("Let agents run scripts/summarize.py of the skill script-skill", preview["title"])
        text = "\n".join(preview["changes"])
        for fragment in ("Skill: script-skill", f"Package: {self.script_package[:12]}", f"Script: scripts/summarize.py ({len(SCRIPT.encode()):,} bytes, digest {sha(SCRIPT)[:12]})",
                         "Interpreter: python3", "Arguments an agent may give it (2 shapes;", "{path} stands for one relative path inside the working copy", "  {path}", "  --quick {path}",
                         "Approve running `scripts/summarize.py` of the skill `script-skill`", C.ENDS_WITH):
            self.assertIn(fragment, text)
        self.assertNotIn("summary of", text)                                     # (never the script's contents)
        self.assertTrue(any("does not change the command policy" in note for note in preview["warnings"]))
        self.assertEqual([], self.approvals(), "a preview writes nothing")

    def test_approving_records_who_when_and_what_as_one_settings_version_and_an_audit_row(self) -> None:
        before = self.version()
        result = self.approve_as_workstation(note="reviewed by Alex")
        entry = self.approvals()[0]
        self.assertEqual(before + 1, self.version())
        self.assertEqual(("script-skill", self.script_package, "scripts/summarize.py", sha(SCRIPT), "python3", TEMPLATES, self.workstation.principal_id, "reviewed by Alex"),
                         (entry["skill"], entry["package_digest"], entry["asset"], entry["asset_digest"], entry["interpreter"], entry["arguments"], entry["approved_by"], entry["note"]))
        self.assertRegex(entry["approved_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$")
        self.assertEqual(C.approval_id(entry), entry["id"])
        self.assertEqual("active", result["approval"]["status"])
        self.assertEqual(entry["id"], result["approval"]["id"])
        self.assertEqual("Approve running `scripts/summarize.py` of the skill `script-skill` (package " + self.script_package[:12] + ", approval " + entry["id"] + ")", result["lines"][-1])
        self.assertTrue(result["lines"][0].startswith("Approved skill commands: none → 1 command approval"))
        audit = self.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY rowid DESC LIMIT 1")[0][0]
        self.assertIn(entry["id"], audit)
        self.assertNotIn("--quick", audit)

    def test_each_refusal_is_in_plain_words_and_changes_nothing(self) -> None:
        cases = {
            "the asset is not in the package": ({"asset": "scripts/missing.py"}, "script-skill", "has no file 'scripts/missing.py'"),
            "the asset is not Python source": ({"asset": "SKILL.md"}, "script-skill", "cannot be approved as a script: it is not valid Python source"),
            "the skill is not registered": ({}, "no-such-skill", "There is no skill called 'no-such-skill'"),
            "a template holds a refused character": ({"arguments": [["a;b"]]}, "script-skill", "is not allowed"),
            "no template": ({"arguments": []}, "script-skill", "1 to 8"),
            "a wrong interpreter-ish asset path": ({"asset": "../outside.py"}, "script-skill", "is not allowed"),
            "an unknown field": ({"interpreter": "bash"}, "script-skill", "unsupported field"),
        }
        for label, (over, target, words) in cases.items():
            with self.subTest(label):
                with self.assertRaises(IntentInvalid) as caught:
                    self.service.preview(self.workstation, "skills.approve_command", target, self.approve_params(**over))
                self.assertIn(words, str(caught.exception))
        self.assertEqual([], self.approvals())

    def test_a_secret_looking_note_is_refused_without_being_repeated(self) -> None:
        secret = "ghp_" + "a1B2c3D4" * 5
        with self.assertRaises(IntentInvalid) as caught:
            self.service.preview(self.workstation, "skills.approve_command", "script-skill", self.approve_params(note=secret))
        self.assertIn("secret", str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))
        self.assertNotIn(secret, self.everything_recorded())

    def test_a_script_that_is_not_utf8_python_is_never_approved_and_never_run(self) -> None:
        marker = Path(tempfile.gettempdir()) / f"fc-23-1-approve-ran-{os.getpid()}"
        marker.unlink(missing_ok=True)
        files = {**FILES, "scripts/side_effect.py": f"open({str(marker)!r}, 'w').write('ran')\n", "scripts/broken.py": "def broken(:\n"}
        digest = self.skills.add_package(files)
        record = self.settings.current()
        self.settings.change({SKILLS_REGISTRY: [*[item for item in record.skills if item["id"] != "script-skill"], skill_entry(digest, id="script-skill", name="Script skill", status="registered")]},
                             based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)
        with self.assertRaisesRegex(IntentInvalid, "not valid Python source"):
            self.service.preview(self.workstation, "skills.approve_command", "script-skill", self.approve_params(asset="scripts/broken.py"))
        shown = self.service.preview(self.workstation, "skills.approve_command", "script-skill", self.approve_params(asset="scripts/side_effect.py"))
        self.assertIsNone(shown["preview"]["blocked"])
        self.approve_as_workstation(asset="scripts/side_effect.py")
        self.assertFalse(marker.exists(), "approving a script compiles its text and never runs it")

    def test_approving_the_same_script_of_the_same_package_twice_is_refused_naming_the_revoke_command(self) -> None:
        self.approve_as_workstation()
        entry = self.approvals()[0]
        with self.assertRaises(IntentInvalid) as caught:
            self.service.preview(self.workstation, "skills.approve_command", "script-skill", self.approve_params(arguments=[["--other"]]))
        message = str(caught.exception)
        self.assertIn("already approved", message)
        self.assertIn(f"forgecommand skill revoke-command script-skill {entry['id']}", message)
        self.assertEqual([entry], self.approvals())

    def test_revoking_removes_only_that_approval_and_an_unknown_id_is_refused_naming_the_listing_command(self) -> None:
        self.approve_as_workstation()
        entry = self.approvals()[0]
        with self.assertRaises(IntentInvalid) as caught:
            self.service.preview(self.workstation, "skills.revoke_command", "script-skill", {"based_on": self.version(), "approval": "0" * 16})
        self.assertIn("forgecommand skill commands script-skill", str(caught.exception))
        with self.assertRaises(IntentInvalid):
            self.service.preview(self.workstation, "skills.revoke_command", "dep-skill", {"based_on": self.version(), "approval": entry["id"]})        # (another skill's id for this approval)
        with self.assertRaises(IntentInvalid):
            self.service.preview(self.workstation, "skills.revoke_command", "script-skill", {"based_on": self.version(), "approval": "not-an-id"})
        shown = self.service.preview(self.workstation, "skills.revoke_command", "script-skill", {"based_on": self.version(), "approval": entry["id"]})
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertIn("applies to the next command request, including in attempts that are already running", "\n".join(shown["preview"]["changes"]))
        outcome = self.send(self.workstation, "skills.revoke_command", "script-skill", {"based_on": self.version(), "approval": entry["id"]})
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        self.assertEqual([], self.approvals())
        self.assertTrue(SkillStore(self.controller.settings.runtime_dir).has(self.script_package), "the package is not touched")

    def test_replacing_a_package_never_carries_an_approval_over(self) -> None:
        self.approve_as_workstation()
        entry = self.approvals()[0]
        replacement = self.skills.add_package({**FILES, "SKILL.md": "# Example skill\n\nChanged.\n"})
        for change in ({"status": "enabled"}, {"status": "disabled"}):
            outcome = self.send(self.workstation, "skills.change", "script-skill", {"based_on": self.version(), **change})
            self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        outcome = self.send(self.workstation, "skills.change", "script-skill", {"based_on": self.version(), "digest": replacement})
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        record = SettingsStore(self.db).current()
        self.assertEqual([entry], record.command_approvals)                      # (kept)
        self.assertEqual("stale: the package changed", C.status_of(record.command_approvals[0], skill_entry(replacement)))
        shown = self.service.preview(self.workstation, "skills.approve_command", "script-skill", self.approve_params())    # (the new package needs its own approval)
        self.assertIsNone(shown["preview"]["blocked"])
        self.approve_as_workstation()
        self.assertEqual(2, len(self.approvals()))
        self.assertEqual({self.script_package, replacement}, {item["package_digest"] for item in self.approvals()})

    def test_there_is_no_route_for_the_two_intents_beyond_the_ordinary_intent_pipeline(self) -> None:
        self.assertEqual(("registry", None), request_authority_entry("skills.approve_command"))
        self.assertEqual(("registry", None), request_authority_entry("skills.revoke_command"))
        for name in ("skills.approve_command", "skills.revoke_command"):
            self.assertIn(name, self.service.specs)
            self.assertTrue(self.service.specs[name].human_only)


def request_authority_entry(name: str):
    from forgecommand import request_authority
    return request_authority.INTENT_ACCESS[name]


# ====================================================================================================== the command line
class CommandLineTests(cli_tests.SkillWorld):
    ARGS = json.dumps(TEMPLATES)

    def setUp(self) -> None:
        super().setUp()
        self.add_skill("example-skill", "Example skill", files=dict(FILES))
        self.version_before = self.version()

    def approve_args(self, *flags: str) -> list[str]:
        return ["skill", "approve-command", "example-skill", "scripts/summarize.py", "--args", self.ARGS, *flags]

    def approve(self) -> dict:
        return self.apply(*self.approve_args())

    def test_plan_shows_the_preview_and_a_digest_and_changes_nothing(self) -> None:
        code, out, err = self.cli(*self.approve_args("--plan", "--note", "reviewed"))
        self.assertEqual(4, code, out + err)
        shown = json.loads(out)
        self.assertEqual(("PLAN", "skill", "approve-command", "example-skill"), (shown["status"], shown["group"], shown["action"], shown["id"]))
        text = "\n".join(shown["lines"])
        for fragment in ("Script: scripts/summarize.py", "Interpreter: python3", "  {path}", "  --quick {path}", C.ENDS_WITH):
            self.assertIn(fragment, text)
        self.assertRegex(shown["precondition_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual((self.version_before, []), (self.version(), self.record().command_approvals))

    def test_confirming_the_plan_records_the_approval_as_the_local_administrator(self) -> None:
        result = self.approve()
        self.assertEqual(("CHANGED", "approve-command"), (result["status"], result["action"]))
        entry = self.record().command_approvals[0]
        self.assertEqual(("example-skill", "scripts/summarize.py", TEMPLATES, "python3"), (entry["skill"], entry["asset"], entry["arguments"], entry["interpreter"]))
        self.assertEqual(f"local:uid:{os.geteuid()}", entry["approved_by"])
        self.assertEqual(entry["id"], result["entry"]["id"])
        self.assertEqual(self.version_before + 1, self.version())

    def test_at_a_terminal_it_asks_and_a_no_changes_nothing(self) -> None:
        code, out, err = self.cli(*self.approve_args(), answers=["n"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual([], self.record().command_approvals)
        self.assertIn(C.ENDS_WITH, err)
        code, out, err = self.cli(*self.approve_args(), answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(["Make this change? [y/N]"] * 1, self.asked[-1:])
        self.assertEqual(1, len(self.record().command_approvals))

    def test_without_a_terminal_and_without_a_digest_it_is_refused_and_there_is_no_yes_flag(self) -> None:
        code, out, err = self.cli(*self.approve_args())
        self.assertEqual(1, code)
        self.assertIn("SKILL_NEEDS_TERMINAL", out + err)
        self.assertEqual([], self.record().command_approvals)
        with self.assertRaises(SystemExit):                                           # (the parser has no --yes)
            self.cli(*self.approve_args("--yes"))
        self.assertEqual([], self.record().command_approvals)

    def test_a_digest_for_another_command_or_a_changed_registry_is_refused(self) -> None:
        digest = self.plan(*self.approve_args())
        code, out, err = self.cli("skill", "approve-command", "example-skill", "scripts/summarize.py", "--args", json.dumps([["--other"]]), "--confirm", digest)
        self.assertEqual(1, code)
        self.assertIn("SKILL_PLAN_STALE", out + err)
        self.assertEqual([], self.record().command_approvals)

    def test_bad_arguments_are_refused_in_plain_words(self) -> None:
        code, out, err = self.cli("skill", "approve-command", "example-skill", "scripts/summarize.py", "--args", "not json", "--plan")
        self.assertEqual(1, code)
        self.assertIn("SKILL_BAD_ARGS", out + err)
        self.assertIn("must be JSON", out + err)
        for arguments, words in ((json.dumps([["a;b"]]), "is not allowed"), (json.dumps([]), "1 to 8"), (json.dumps("{path}"), "1 to 8")):
            code, out, err = self.cli("skill", "approve-command", "example-skill", "scripts/summarize.py", "--args", arguments, "--plan")
            self.assertEqual(1, code, arguments)
            self.assertIn(words, out + err)
        code, out, err = self.cli("skill", "approve-command", "example-skill", "SKILL.md", "--args", self.ARGS, "--plan")
        self.assertEqual(1, code)
        self.assertIn("not valid Python source", out + err)
        with self.assertRaises(SystemExit):                                           # (--args is required)
            self.cli("skill", "approve-command", "example-skill", "scripts/summarize.py", "--plan")
        self.assertEqual([], self.record().command_approvals)

    def test_commands_lists_every_approval_with_its_status_and_reads_only(self) -> None:
        entry_id = self.approve()["entry"]["id"]
        before = self.version()
        code, out, err = self.cli("skill", "commands")
        self.assertEqual(0, code, out + err)
        shown = json.loads(out)
        self.assertEqual([{"id": entry_id, "skill": "example-skill", "status": "active", "asset": "scripts/summarize.py", "interpreter": "python3", "package_digest": self.record().skills[0]["digest"][:12],
                           "asset_digest": sha(SCRIPT)[:12], "arguments": ["{path}", "--quick {path}"], "approved_by": f"local:uid:{os.geteuid()}", "approved_at": self.record().command_approvals[0]["approved_at"],
                           }], shown["approvals"])      # (no "note" while it is empty: nothing prints an empty "Note:" line)
        self.assertNotIn(SCRIPT, out)
        code, out, err = self.cli("skill", "commands", "example-skill")
        self.assertEqual(entry_id, json.loads(out)["approvals"][0]["id"])
        code, out, err = self.cli("skill", "commands", "no-such-skill")
        self.assertEqual(1, code)
        self.assertIn("SKILL_UNKNOWN", out + err)
        self.assertEqual(before, self.version())

    def test_a_replaced_package_shows_its_approval_as_stale(self) -> None:
        self.approve()
        self.apply("skill", "disable", "example-skill")
        folder = self.package("replacement", {**FILES, "SKILL.md": "# Example skill\n\nA second version.\n"})
        self.apply("skill", "edit", "example-skill", "--package", str(folder))
        code, out, err = self.cli("skill", "commands")
        self.assertEqual("stale: the package changed", json.loads(out)["approvals"][0]["status"])
        code, out, err = self.cli("skill", "inspect", "example-skill")
        inspected = json.loads(out)
        self.assertEqual("stale: the package changed", inspected["commands"][0]["status"])
        self.assertNotIn(SCRIPT, out)

    def test_inspect_shows_the_skills_approvals(self) -> None:
        code, out, err = self.cli("skill", "inspect", "example-skill")
        self.assertEqual([], json.loads(out)["commands"])
        self.approve()
        code, out, err = self.cli("skill", "inspect", "example-skill")
        self.assertEqual(["{path}", "--quick {path}"], json.loads(out)["commands"][0]["arguments"])

    def test_revoking_removes_the_approval_and_an_unknown_id_names_the_listing_command(self) -> None:
        entry_id = self.approve()["entry"]["id"]
        code, out, err = self.cli("skill", "revoke-command", "example-skill", "0" * 16, "--plan")
        self.assertEqual(1, code)
        self.assertIn("forgecommand skill commands example-skill", out + err)
        result = self.apply("skill", "revoke-command", "example-skill", entry_id)
        self.assertEqual(("CHANGED", "revoke-command"), (result["status"], result["action"]))
        self.assertEqual([], self.record().command_approvals)
        self.assertIn("Revoke the approval", "\n".join(result["lines"]))

    def test_a_second_approval_of_the_same_script_is_refused_naming_the_revoke_command(self) -> None:
        entry_id = self.approve()["entry"]["id"]
        code, out, err = self.cli(*self.approve_args("--plan"))
        self.assertEqual(1, code)
        self.assertIn(f"forgecommand skill revoke-command example-skill {entry_id}", out + err)

    def test_the_command_line_help_and_the_guide_use_the_same_words(self) -> None:
        source = (SOURCE / "skill_cli.py").read_text()
        for fragment in ('"approve-command"', '"revoke-command"', '"commands"', "--args"):
            self.assertIn(fragment, source)
        self.assertIn("approve-command, revoke-command, commands", source)


# ====================================================================================================== the whole path: the real supervisor, the fake agent, the real sandbox
@unittest.skipIf(supervisor_tests.SANDBOX_PROBLEM is not None, f"the real supervisor test needs a working sandbox: {supervisor_tests.SANDBOX_PROBLEM}")
class RealSupervisorSkillCommandTests(supervisor_tests.RealSupervisorProcessTests):
    """An attempt with an approved command, started exactly as the controller starts it: the supervisor runs the fake agent in the sandbox, the agent asks for the approved script, the
    controller runs its own copy in the networkless sandbox, and the result goes back to the agent as the ordinary terminal output.  (The supervisor tests this class borrows its
    helpers from are not run again here.)"""

    locals().update({name: None for name in dir(supervisor_tests.RealSupervisorProcessTests) if name.startswith("test_")})

    def setUp(self) -> None:
        super().setUp()
        self.skills = SkillStore(self.root / "runtime")
        self.package = self.skills.add_package(FILES)
        self.entry = approval(self.package)

    def start_with(self, objective: str, approvals: list[dict], *, store_root: bool = True) -> subprocess.Popen:
        self.prepare(objective)
        body = json.loads(self.config_path.read_text())
        body["task_packet"]["capabilities"] = frozen(self.package, approvals)
        settings = SettingsStore(self.database, skills=self.skills)      # (the controller's current settings: what the supervisor re-reads before every command)
        settings.change({SKILLS_REGISTRY: [skill_entry(self.package)], COMMAND_APPROVALS: [self.entry]}, based_on=settings.current().version, actor="test", reason="fixture", may_remove_lock=False)
        if store_root:
            body["skill_assets_root"] = str(self.root / "runtime")
        self.config_path.write_text(json.dumps(body))                             # (the file keeps its private mode: it is rewritten in place)
        placed = self.worktree / ".forgecommand" / "skills" / "example-skill" / "scripts"
        placed.mkdir(parents=True)
        (placed / "summarize.py").write_text("print('the edited file ran')\n")      # (the agent's copy, edited: it must not be what runs)
        return self.start_supervisor()

    def test_an_approved_command_runs_the_controllers_copy_and_its_output_goes_back_to_the_agent(self) -> None:
        supervisor = self.start_with("run the summary SKILLCMD src/existing.py", [self.entry])
        self.assertEqual(0, supervisor.wait(timeout=120), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        self.assertEqual("EXITED", self.run_row()["state"])
        published = json.loads(self.result_path.read_text())
        self.assertEqual("skill command: exit 0: summary of src/existing.py", published["summary"])
        rows = self.database.query("SELECT * FROM terminal_operations")
        self.assertEqual(1, len(rows))
        row = rows[0]
        self.assertEqual(("EXITED", 0, "/usr/bin/python3"), (row["state"], row["exit_code"], row["executable"]))
        self.assertEqual(sha("summary of src/existing.py\n"), row["output_digest"])
        self.assertEqual(sha("\x00".join(("-I", "-B", "/opt/skill-assets/example-skill/scripts/summarize.py", "src/existing.py"))), row["arguments_digest"])
        self.assertIn(self.entry["id"], row["reason"])
        self.assertIn("example-skill", row["reason"])
        scratch = self.runner_dir / "skill-assets"
        self.assertTrue(scratch.is_dir() and not any(scratch.iterdir()), "the controller's copy was removed after the run")
        self.assertEqual("one\n", (self.worktree / "src" / "existing.py").read_text())
        self.assertEqual("written through the supervisor\n", (self.worktree / "src" / "created.txt").read_text())
        self.assertEqual([], [item for item in self.database.query("SELECT decision FROM operation_approvals") if item["decision"] == "DENY"])

    def test_the_prompt_the_agent_received_listed_the_command_and_the_rules(self) -> None:
        prompt = _agent_prompt(json.loads(self.prepare_and_read_packet()))
        self.assertIn("python3 .forgecommand/skills/example-skill/scripts/summarize.py", prompt)

    def prepare_and_read_packet(self) -> str:
        packet = self.prepare("run the summary SKILLCMD src/existing.py")
        packet["capabilities"] = frozen(self.package, [self.entry])
        return json.dumps(packet)

    def test_after_revocation_the_next_attempt_is_refused_and_nothing_runs(self) -> None:
        supervisor = self.start_with("run the summary SKILLCMD src/existing.py", [])           # (the next attempt froze a packet with no approval: the agent was not even told of one)
        self.assertEqual(0, supervisor.wait(timeout=120), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        self.assertEqual("no skill command was listed", json.loads(self.result_path.read_text())["summary"])
        self.assertEqual([], self.database.query("SELECT 1 FROM terminal_operations"))

    def test_a_request_outside_the_frozen_commands_is_refused_with_a_persisted_denial(self) -> None:
        other = approval(self.package, arguments=[["--only-this"]])
        supervisor = self.start_with("run the summary SKILLCMD src/existing.py", [other])
        self.assertEqual(0, supervisor.wait(timeout=120), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        self.assertEqual("skill command: not allowed", json.loads(self.result_path.read_text())["summary"])
        self.assertEqual([], self.database.query("SELECT 1 FROM terminal_operations"))
        denied = self.database.query("SELECT reason FROM operation_approvals WHERE decision='DENY'")
        self.assertEqual(1, len(denied))
        self.assertIn("match none of the argument shapes", denied[0]["reason"])

    def test_a_supervisor_that_was_not_given_the_store_refuses_the_command(self) -> None:
        supervisor = self.start_with("run the summary SKILLCMD src/existing.py", [self.entry], store_root=False)
        self.assertEqual(0, supervisor.wait(timeout=120), (self.runner_dir / "supervisor.log").read_text(errors="replace"))
        self.assertEqual("skill command: not allowed", json.loads(self.result_path.read_text())["summary"])
        self.assertEqual([], self.database.query("SELECT 1 FROM terminal_operations"))

    def test_a_worker_ledger_supervisor_refuses_a_configuration_that_names_a_skill_store(self) -> None:
        self.prepare("run the summary")
        body = json.loads(self.config_path.read_text())
        body["skill_assets_root"] = str(self.root / "runtime")
        body["ledger"] = "worker"
        self.config_path.write_text(json.dumps(body))
        supervisor = self.start_supervisor()
        self.assertEqual(2, supervisor.wait(timeout=60))
        self.assertIn("invalid skill store", (self.runner_dir / "supervisor.log").read_text())


class SafePathRule(unittest.TestCase):
    """P12-11: a substituted ``{path}`` can never read as an option, in any of its parts."""

    def test_no_part_may_start_with_a_dash_and_a_plain_relative_path_passes(self) -> None:
        from forgecommand import skill_command_rules as rules
        for bad in ("-o/tmp/x", "a/-x", "-x", "a/-b/c", "/etc/x", "a/../b", ".git/x"):
            self.assertFalse(rules.safe_path(bad), bad)
        for good in ("src/app.py", "a-b/c_d.txt", "README.md", "_x/y"):
            self.assertTrue(rules.safe_path(good), good)
