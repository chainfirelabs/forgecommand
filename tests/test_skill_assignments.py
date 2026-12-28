"""FC-20.3 (D-052, ECO-D-006): assigning skills and tool-server connections, and what is effective for a task.

* The pure resolver: a table of assignment sets and contexts to (allowed, reason), deny at each level against allow at each other level, disabled and out-of-project items, and empty contexts.
* The stored form: strict entries, sorted, no pair twice, at most 400, no secret, an older document loads with ``[]``, export and import round-trip, a bounded audit row.
* The commands: ``skill|mcp assign|unassign`` are one intent each; a repeat with the other effect replaces the entry; unknown subjects, projects, accounts and agents are refused with nothing changed;
  a project-scoped item stays in its project; an item that assignments name cannot be removed; ``skill effective`` and ``inspect`` show the result.
* Nothing is loaded: the launch arguments, the session payload, the tool arguments and the command policy are byte-identical with and without assignments.
"""
from __future__ import annotations

import ast
import copy
import itertools
import json
import re
import sqlite3
import tempfile
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path

from forgecommand import settings_store as settings_module
from forgecommand import skill_assignments as A
from forgecommand import skill_store as skills_module
from forgecommand.database import Database
from forgecommand.settings_store import (
    DEFAULTS, MCP_CONNECTIONS, MODELS_CONNECTIONS, SETTING_WORDS, SKILL_ASSIGNMENTS, SKILLS_REGISTRY, SettingsInvalid, SettingsStore, digest_of_values, parse_value,
)
from forgecommand.skill_store import SkillEntryInvalid, SkillStore
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_settings_cli import SECOND
from tests.test_skill_cli import SKILL_MD, TOKEN, SkillWorld

OWNER = "ac-0123456789abcdef"
ACCOUNT = "ac-00000000000000aa"
LOCAL_MODEL = {"id": "local-a", "kind": "local-model", "label": "Local A", "endpoint_id": "endpoint-a"}
APP = "acme/app"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def skill(entry_id: str, status: str = "enabled", scope: str = "deployment") -> dict:
    return {"id": entry_id, "name": entry_id.title(), "status": status, "scope": scope}


def tools(entry_id: str, status: str = "enabled", scope: str = "deployment") -> dict:
    return {"id": entry_id, "name": entry_id.title(), "status": status, "scope": scope, "kind": "external-http"}


def entry(subject: str, target: str, effect: str = "allow") -> dict:
    return {"subject": subject, "target": target, "effect": effect}


# =============================================================================================================== the resolver (pure)
REGISTRY = [skill("on"), skill("off", "disabled"), skill("new", "registered"), skill("checked", "validated"), skill("scoped", "enabled", f"project:{APP}")]
CONNECTIONS = [tools("web"), tools("web-off", "disabled")]
FULL = {"project": APP, "role": "reviewer", "account": ACCOUNT, "agent": "local-a"}
LEVEL_TARGETS = {"deployment": "deployment", "project": f"project:{APP}", "role": "role:reviewer", "account": f"account:{ACCOUNT}", "agent": "agent:local-a"}
LEVEL_WORDS = {"deployment": "the whole deployment", "project": "this project", "role": "this role", "account": "this account", "agent": "this agent connection"}


def resolved(assignments: list, context: dict | None, registry: list | None = None, connections: list | None = None) -> dict[str, tuple[bool, str]]:
    return {subject: (allowed, reason) for subject, allowed, reason in A.resolve(REGISTRY if registry is None else registry, CONNECTIONS if connections is None else connections, assignments, context)}


class PrecedenceTableTests(unittest.TestCase):
    CASES = (
        # (label, assignments, context, subject, (allowed, reason))
        ("nothing assigned", [], FULL, "skill:on", (False, "not assigned")),
        ("allow for the deployment", [entry("skill:on", "deployment")], FULL, "skill:on", (True, "allowed for the whole deployment")),
        ("allow for the project", [entry("skill:on", f"project:{APP}")], FULL, "skill:on", (True, "allowed for this project")),
        ("allow for the role", [entry("skill:on", "role:reviewer")], FULL, "skill:on", (True, "allowed for this role")),
        ("allow for the account", [entry("skill:on", f"account:{ACCOUNT}")], FULL, "skill:on", (True, "allowed for this account")),
        ("allow for the agent", [entry("skill:on", "agent:local-a")], FULL, "skill:on", (True, "allowed for this agent connection")),
        ("allow for another project", [entry("skill:on", "project:acme/other")], FULL, "skill:on", (False, "not assigned")),
        ("allow for another role", [entry("skill:on", "role:planner")], FULL, "skill:on", (False, "not assigned")),
        ("allow for another account", [entry("skill:on", "account:ac-00000000000000bb")], FULL, "skill:on", (False, "not assigned")),
        ("allow for another agent", [entry("skill:on", "agent:local-b")], FULL, "skill:on", (False, "not assigned")),
        ("an assignment to another item", [entry("skill:other", "deployment")], FULL, "skill:on", (False, "not assigned")),
        ("a skill and a connection with the same id are different subjects", [entry("mcp:on", "deployment")], FULL, "skill:on", (False, "not assigned")),
        ("deny alone", [entry("skill:on", "deployment", "deny")], FULL, "skill:on", (False, "denied for the whole deployment")),
        ("a registered item is not effective", [entry("skill:new", "deployment")], FULL, "skill:new", (False, "not enabled yet")),
        ("a disabled item is not effective", [entry("skill:off", "deployment")], FULL, "skill:off", (False, "disabled")),
        ("a validated item may be effective", [entry("skill:checked", "deployment")], FULL, "skill:checked", (True, "allowed for the whole deployment")),
        ("a disabled item says disabled even when denied", [entry("skill:off", "deployment", "deny")], FULL, "skill:off", (False, "disabled")),
        ("a disabled connection", [entry("mcp:web-off", "deployment")], FULL, "mcp:web-off", (False, "disabled")),
        ("an enabled connection", [entry("mcp:web", "deployment")], FULL, "mcp:web", (True, "allowed for the whole deployment")),
        ("a project-scoped item inside its project", [entry("skill:scoped", f"project:{APP}")], FULL, "skill:scoped", (True, "allowed for this project")),
        ("a project-scoped item allowed by role inside its project", [entry("skill:scoped", "role:reviewer")], FULL, "skill:scoped", (True, "allowed for this role")),
        ("a project-scoped item in another project", [entry("skill:scoped", "role:reviewer")], {**FULL, "project": "acme/other"}, "skill:scoped", (False, "outside its project")),
        ("a project-scoped item with no project", [entry("skill:scoped", "role:reviewer")], {**FULL, "project": None}, "skill:scoped", (False, "outside its project")),
        ("a project-scoped item with an empty context", [entry("skill:scoped", "deployment")], {}, "skill:scoped", (False, "outside its project")),
        ("a deployment item does not need a project", [entry("skill:on", "deployment")], {"project": None, "role": None, "account": None, "agent": None}, "skill:on", (True, "allowed for the whole deployment")),
        ("a None context", [entry("skill:on", "deployment")], None, "skill:on", (True, "allowed for the whole deployment")),
        ("an empty context", [entry("skill:on", "deployment")], {}, "skill:on", (True, "allowed for the whole deployment")),
        ("a None project matches no project assignment", [entry("skill:on", f"project:{APP}")], {**FULL, "project": None}, "skill:on", (False, "not assigned")),
        ("a None role matches no role assignment", [entry("skill:on", "role:reviewer")], {**FULL, "role": None}, "skill:on", (False, "not assigned")),
        ("a None account matches no account assignment", [entry("skill:on", f"account:{ACCOUNT}")], {**FULL, "account": None}, "skill:on", (False, "not assigned")),
        ("a None agent matches no agent assignment", [entry("skill:on", "agent:local-a")], {**FULL, "agent": None}, "skill:on", (False, "not assigned")),
        ("an unknown role never matches", [entry("skill:on", "role:nobody-holds-this")], FULL, "skill:on", (False, "not assigned")),
        ("an empty string is not a role", [entry("skill:on", "role:reviewer")], {**FULL, "role": ""}, "skill:on", (False, "not assigned")),
        ("a context value that is not text matches nothing", [entry("skill:on", "role:reviewer")], {**FULL, "role": ["reviewer"]}, "skill:on", (False, "not assigned")),
        ("two allows name the strongest level", [entry("skill:on", "agent:local-a"), entry("skill:on", f"project:{APP}")], FULL, "skill:on", (True, "allowed for this project")),
        ("two denies name the strongest level", [entry("skill:on", "role:reviewer", "deny"), entry("skill:on", "deployment", "deny")], FULL, "skill:on", (False, "denied for the whole deployment")),
        ("a deny at one level beats an allow at the same level elsewhere", [entry("skill:on", "role:reviewer", "deny"), entry("skill:on", "role:planner")], FULL, "skill:on", (False, "denied for this role")),
        ("a deny for another project does not apply", [entry("skill:on", "project:acme/other", "deny"), entry("skill:on", "deployment")], FULL, "skill:on", (True, "allowed for the whole deployment")),
        ("a deny for a context that is missing does not apply", [entry("skill:on", "role:reviewer", "deny"), entry("skill:on", "deployment")], {**FULL, "role": None}, "skill:on", (True, "allowed for the whole deployment")),
        ("malformed entries apply to nothing", [{"subject": "skill:on"}, {"target": "deployment"}, "deployment", None, {"subject": 1, "target": 2, "effect": "allow"}], FULL, "skill:on", (False, "not assigned")),
        ("an unknown target kind applies to nothing", [entry("skill:on", "everyone")], FULL, "skill:on", (False, "not assigned")),
        ("a deployment-looking target with a suffix applies to nothing", [entry("skill:on", "deployment:all")], FULL, "skill:on", (False, "not assigned")),
    )

    def test_every_case_in_the_table(self) -> None:
        for label, assignments, context, subject, expected in self.CASES:
            with self.subTest(label):
                self.assertEqual(expected, resolved(assignments, context)[subject])

    def test_deny_at_each_level_beats_allow_at_each_other_level(self) -> None:
        for deny, allow in itertools.permutations(LEVEL_TARGETS, 2):
            with self.subTest(deny=deny, allow=allow):
                outcome = resolved([entry("skill:on", LEVEL_TARGETS[allow]), entry("skill:on", LEVEL_TARGETS[deny], "deny")], FULL)["skill:on"]
                self.assertEqual((False, f"denied for {LEVEL_WORDS[deny]}"), outcome)

    def test_an_allow_at_each_level_is_effective_and_names_its_level(self) -> None:
        for level, target in LEVEL_TARGETS.items():
            with self.subTest(level):
                self.assertEqual((True, f"allowed for {LEVEL_WORDS[level]}"), resolved([entry("skill:on", target)], FULL)["skill:on"])

    def test_the_outcome_never_depends_on_the_order_of_the_entries(self) -> None:
        entries = [entry("skill:on", "deployment"), entry("skill:on", "role:reviewer", "deny"), entry("skill:on", f"project:{APP}"), entry("skill:on", "agent:local-a", "deny"),
                   entry("mcp:web", f"account:{ACCOUNT}"), entry("skill:scoped", "deployment", "deny")]
        expected = resolved(entries, FULL)
        for ordering in itertools.permutations(entries):
            self.assertEqual(expected, resolved(list(ordering), FULL))
        self.assertEqual((False, "denied for this role"), expected["skill:on"])              # (the role comes before the agent)

    def test_the_reason_names_the_strongest_applicable_entry_by_the_documented_precedence(self) -> None:
        order = ["deployment", "project", "role", "account", "agent"]
        for upto in range(1, len(order) + 1):
            levels = order[:upto]
            for effect, verb in (("deny", "denied"), ("allow", "allowed")):
                with self.subTest(levels=levels, effect=effect):
                    outcome = resolved([entry("skill:on", LEVEL_TARGETS[level], effect) for level in reversed(levels)], FULL)["skill:on"]
                    self.assertEqual((effect == "allow", f"{verb} for {LEVEL_WORDS[levels[0]]}"), outcome)

    def test_the_result_lists_every_item_skills_first_each_sorted_and_changes_nothing(self) -> None:
        registry, connections, entries = copy.deepcopy(REGISTRY[::-1]), copy.deepcopy(CONNECTIONS[::-1]), [entry("skill:on", "deployment")]
        before = copy.deepcopy((registry, connections, entries, FULL))
        rows = A.resolve(registry, connections, entries, FULL)
        self.assertEqual(["skill:checked", "skill:new", "skill:off", "skill:on", "skill:scoped", "mcp:web", "mcp:web-off"], [row[0] for row in rows])
        self.assertEqual(before, (registry, connections, entries, FULL))
        self.assertEqual(rows, A.resolve(registry, connections, entries, FULL))                # (pure: the same answer again)
        for subject, allowed, reason in rows:
            self.assertIsInstance(allowed, bool)
            self.assertTrue(reason)

    def test_nothing_is_effective_without_a_registry_or_without_assignments(self) -> None:
        self.assertEqual([], A.resolve([], [], [entry("skill:on", "deployment")], FULL))
        self.assertEqual([], A.resolve(None, None, None, None))
        for junk in (None, [], "x", 3, [None, 3]):
            with self.subTest(assignments=junk):
                self.assertFalse(any(allowed for _subject, allowed, _reason in A.resolve(REGISTRY, CONNECTIONS, junk, FULL)))
        for junk in ("x", 3, ["project"]):
            with self.subTest(context=junk):
                outcome = resolved([entry("skill:on", "deployment")], junk)           # (a context that is not a mapping is an empty one: only the deployment applies)
                self.assertEqual((True, "allowed for the whole deployment"), outcome["skill:on"])
                self.assertEqual((False, "outside its project"), resolved([entry("skill:scoped", "deployment")], junk)["skill:scoped"])


# =============================================================================================================== the stored form
class CanonicalFormTests(unittest.TestCase):
    VALID_TARGETS = ("deployment", "project:acme/app", "project:app", "role:reviewer", "role:step-2", f"account:{ACCOUNT}", "agent:local-a")

    def test_every_kind_of_target_is_accepted_and_stable(self) -> None:
        for target in self.VALID_TARGETS:
            with self.subTest(target):
                once = A.canonical_assignments([entry("skill:on", target)])
                self.assertEqual(once, A.canonical_assignments(once))
                self.assertEqual(target, once[0]["target"])

    def test_the_stored_form_is_sorted_and_names_every_field_in_a_fixed_order(self) -> None:
        stored = A.canonical_assignments([entry("skill:b", "deployment"), entry("mcp:z", "role:a", "deny"), entry("skill:a", "role:b"), entry("skill:a", "agent:local-a")])
        self.assertEqual([("mcp:z", "role:a"), ("skill:a", "agent:local-a"), ("skill:a", "role:b"), ("skill:b", "deployment")], [(item["subject"], item["target"]) for item in stored])
        self.assertEqual(A.FIELDS, tuple(stored[0]))
        self.assertEqual(stored, A.canonical_assignments(stored[::-1]))

    def test_every_refusal_is_plain_and_changes_nothing(self) -> None:
        cases = (
            ("an unknown field", [{**entry("skill:on", "deployment"), "extra": 1}], "has no field called"),
            ("a missing field", [{"subject": "skill:on", "target": "deployment"}], "effect"),
            ("an entry that is not a mapping", ["skill:on"], "set of named values"),
            ("a list that is not a list", {"a": 1}, "is a list"),
            ("an unknown kind of subject", [entry("agent:on", "deployment")], "subject"),
            ("a subject with capitals", [entry("skill:On", "deployment")], "subject"),
            ("a subject with no id", [entry("skill:", "deployment")], "subject"),
            ("a subject that is not text", [entry(3, "deployment")], "subject"),
            ("an unknown kind of target", [entry("skill:on", "everyone")], "target"),
            ("a target with no value", [entry("skill:on", "project:")], "target"),
            ("a role with capitals", [entry("skill:on", "role:Reviewer")], "target"),
            ("a role that starts with a digit", [entry("skill:on", "role:1st")], "target"),
            ("an account that is not an account id", [entry("skill:on", "account:Alex")], "target"),
            ("an agent with capitals", [entry("skill:on", "agent:Local")], "target"),
            ("a project that climbs", [entry("skill:on", "project:../x")], "target"),
            ("a target with a newline", [entry("skill:on", "role:a\nb")], "target"),
            ("an effect that is neither", [entry("skill:on", "deployment", "maybe")], "allow, deny"),
            ("an effect with capitals", [entry("skill:on", "deployment", "Allow")], "allow, deny"),
            ("the same pair twice", [entry("skill:on", "deployment"), entry("skill:on", "deployment", "deny")], "twice"),
        )
        for label, raw, words in cases:
            with self.subTest(label):
                with self.assertRaises(SkillEntryInvalid) as raised:
                    A.canonical_assignments(raw)
                self.assertIn(words, str(raised.exception))
                self.assertIn("Nothing was changed", str(raised.exception))

    def test_a_secret_anywhere_is_refused_and_never_repeated(self) -> None:
        for field, raw in (("subject", entry(f"skill:{TOKEN}", "deployment")), ("target", entry("skill:on", f"role:{TOKEN}")), ("target", entry("skill:on", f"project:{TOKEN}"))):
            with self.subTest(field=field):
                with self.assertRaises(SkillEntryInvalid) as raised:
                    A.canonical_assignments([raw])
                self.assertNotIn(TOKEN, str(raised.exception))
                self.assertNotIn(TOKEN[:12], str(raised.exception))

    def test_at_most_four_hundred_entries(self) -> None:
        many = [entry("skill:on", f"role:r{index:03d}") for index in range(A.MAX_ASSIGNMENTS)]
        self.assertEqual(A.MAX_ASSIGNMENTS, len(A.canonical_assignments(many)))
        with self.assertRaisesRegex(SkillEntryInvalid, "at most 400"):
            A.canonical_assignments([*many, entry("skill:on", "role:one-more")])

    def test_the_words_of_a_list_are_short_and_plain(self) -> None:
        self.assertEqual("none", A.words_assignments([]))
        self.assertIn("4 assignments: skill:on to role:r0 (allow)", A.words_assignments([entry("skill:on", f"role:r{index}") for index in range(4)]))
        self.assertIn("and 1 more", A.words_assignments([entry("skill:on", f"role:r{index}") for index in range(4)]))

    def test_a_project_scoped_item_may_go_only_to_its_own_project_a_role_an_account_or_an_agent(self) -> None:
        table = (("project:acme/app", "deployment", False), ("project:acme/app", "project:acme/app", True), ("project:acme/app", "project:acme/other", False),
                 ("project:acme/app", "role:reviewer", True), ("project:acme/app", f"account:{ACCOUNT}", True), ("project:acme/app", "agent:local-a", True),
                 ("deployment", "deployment", True), ("deployment", "project:acme/other", True), ("deployment", "role:reviewer", True))
        for scope, target, allowed in table:
            with self.subTest(scope=scope, target=target):
                self.assertEqual(allowed, A.target_allowed_for_scope(scope, target))


# =============================================================================================================== settings, upgrade, export and audit
class Settings(SkillWorld):
    def setUp(self) -> None:
        super().setUp()
        self.skills_store = SkillStore(self.controller.settings.runtime_dir)
        self.digest = self.skills_store.add_package({"SKILL.md": SKILL_MD})
        self.store = SettingsStore(self.db, skills=self.skills_store)

    def change(self, updates: dict) -> dict:
        return self.store.change(updates, based_on=self.store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def full_skill(self, entry_id: str = "example-skill", **over: object) -> dict:
        base = {"id": entry_id, "name": "Example skill", "version": "", "digest": self.digest, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [],
                "declared_executables": [], "owner": OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled"}
        return {**base, **over}

    def full_tools(self, entry_id: str = "tools-one", **over: object) -> dict:
        base = {"id": entry_id, "name": "Tools one", "owner": OWNER, "scope": "deployment", "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp", "auth_key": None,
                "declared_tools": [], "health": None, "status": "enabled"}
        return {**base, **over}

    def account(self, name: str = "Alex") -> str:
        return self.service.accounts.create(name, "operator", actor="test")["account_id"]


class UpgradeAndRoundTripTests(Settings):
    def test_nothing_is_assigned_by_default_and_the_setting_has_words(self) -> None:
        self.assertEqual([], DEFAULTS[SKILL_ASSIGNMENTS])
        record = self.store.current()
        self.assertEqual(([], 0), (record.skill_assignments, record.version))
        self.assertEqual("none", settings_module.value_words(SKILL_ASSIGNMENTS, []))
        self.assertIn(SKILL_ASSIGNMENTS, SETTING_WORDS)
        self.assertIn(SKILL_ASSIGNMENTS, settings_module.STRUCTURED_KEYS)

    def test_the_defaults_are_never_shared(self) -> None:
        self.store.current().values[SKILL_ASSIGNMENTS].append("changed")
        self.assertEqual([], self.store.current().values[SKILL_ASSIGNMENTS])
        self.assertEqual([], DEFAULTS[SKILL_ASSIGNMENTS])

    def test_older_documents_load_with_no_assignments(self) -> None:
        shapes = {"legacy": settings_module.LEGACY_KEYS, "before models and jobs": settings_module.PRE_JOBS_KEYS, "before stored keys": settings_module.PRE_KEYS_KEYS,
                  "before remote": settings_module.PRE_REMOTE_KEYS, "before restarts": settings_module.PRE_RESTARTS_KEYS, "before skills": settings_module.PRE_SKILLS_KEYS,
                  "before assignments": settings_module.PRE_ASSIGNMENTS_KEYS}
        for label, keys in shapes.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                database = Database(Path(temp) / "controller.sqlite3")
                database.migrate()
                document = {key: DEFAULTS[key] for key in keys}
                with closing(sqlite3.connect(Path(temp) / "controller.sqlite3")) as connection:
                    connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','x')",
                                       (json.dumps(document, sort_keys=True, separators=(",", ":")), digest_of_values(document)))
                    connection.commit()
                record = SettingsStore(database).current()
                self.assertTrue(record.readable, record.problem)
                self.assertEqual([], record.skill_assignments)
                self.assertEqual(digest_of_values(document), record.digest)                  # (the digest of the document as it was stored)

    def test_the_first_change_after_an_upgrade_stores_the_new_key_and_keeps_the_old_values(self) -> None:
        before = {key: value for key, value in DEFAULTS.items() if key not in (SKILL_ASSIGNMENTS, settings_module.STOP_UNCONFIRMED, settings_module.COMMAND_APPROVALS, settings_module.VARIANTS, settings_module.ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP)}      # (FC-27.1 added the assessment connections key after these)
        self.assertEqual(settings_module.PRE_ASSIGNMENTS_KEYS, frozenset(before))
        text = json.dumps({**before, "cloud.connections": "on"}, sort_keys=True, separators=(",", ":"))
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','x')", (text, digest_of_values({**before, "cloud.connections": "on"})))
            connection.commit()
        self.change({SKILLS_REGISTRY: [self.full_skill()]})
        stored = json.loads(self.db.query("SELECT document_json FROM controller_settings_versions WHERE version=2")[0][0])
        self.assertEqual(set(DEFAULTS), set(stored))
        self.assertEqual(("on", []), (stored["cloud.connections"], stored[SKILL_ASSIGNMENTS]))

    def test_a_build_before_this_key_refuses_a_document_that_has_it(self) -> None:
        """The earlier build accepted exactly the key sets that existed then; the key set stored now is none of them, so it fails closed."""
        self.change({SKILLS_REGISTRY: [self.full_skill()]})
        stored = set(json.loads(self.db.query("SELECT document_json FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0][0]))
        self.assertIn(SKILL_ASSIGNMENTS, stored)
        self.assertNotIn(stored, [set(shape) for shape in (settings_module.PRE_SKILLS_KEYS, settings_module.PRE_RESTARTS_KEYS, settings_module.PRE_REMOTE_KEYS, settings_module.PRE_KEYS_KEYS)])

    def test_export_and_import_round_trip_the_assignments(self) -> None:
        self.change({SKILLS_REGISTRY: [self.full_skill()], MCP_CONNECTIONS: [self.full_tools()]})
        wanted = [entry("skill:example-skill", "deployment"), entry("skill:example-skill", "role:reviewer", "deny"), entry("mcp:tools-one", f"project:{REPOSITORY}")]
        self.change({SKILL_ASSIGNMENTS: wanted})
        document = self.store.export()
        self.assertEqual(A.canonical_assignments(wanted), document["settings"][SKILL_ASSIGNMENTS])
        self.change({SKILL_ASSIGNMENTS: []})
        self.assertEqual([], self.store.current().skill_assignments)
        document["version"] = self.store.current().version
        done = self.store.import_document(document, actor="Alex", reason="imported")
        self.assertIn(SKILL_ASSIGNMENTS, done["changed"])
        self.assertEqual(A.canonical_assignments(wanted), self.store.current().skill_assignments)
        again = self.store.export()
        self.assertEqual(document["settings"], again["settings"])

    def test_an_import_that_breaks_a_rule_is_refused_and_changes_nothing(self) -> None:
        self.change({SKILLS_REGISTRY: [self.full_skill()]})
        document = self.store.export()
        for label, wanted in (("an unregistered item", [entry("skill:ghost", "deployment")]), ("a project that is not registered", [entry("skill:example-skill", "project:acme/ghost")]),
                              ("an account that does not exist", [entry("skill:example-skill", f"account:{ACCOUNT}")]), ("an agent that does not exist", [entry("skill:example-skill", "agent:ghost")])):
            with self.subTest(label):
                before = self.store.current().version
                document["settings"][SKILL_ASSIGNMENTS] = wanted
                document["version"] = before
                with self.assertRaises(settings_module.SettingsError) as raised:
                    self.store.import_document(document, actor="Alex", reason="imported")
                self.assertIn("Nothing was changed", str(raised.exception))
                self.assertEqual((before, []), (self.store.current().version, self.store.current().skill_assignments))


class AuditTests(Settings):
    def test_the_audit_row_is_bounded_and_holds_only_plain_identifiers(self) -> None:
        self.change({SKILLS_REGISTRY: [self.full_skill()]})
        many = [entry("skill:example-skill", f"role:r{index:03d}") for index in range(120)]
        self.change({SKILL_ASSIGNMENTS: many})
        row = [dict(item) for item in self.db.query("SELECT * FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY audit_id")][-1]
        details = json.loads(row["details_json"])
        now = details["changes"][SKILL_ASSIGNMENTS]["now"]
        self.assertEqual(120, now["count"])
        self.assertEqual(A.MAX_AUDIT_ENTRIES, len(now["entries"]))
        self.assertEqual(120 - A.MAX_AUDIT_ENTRIES, now["not_listed"])
        self.assertRegex(now["digest"], r"^[0-9a-f]{64}$")
        self.assertEqual({"subject", "target", "effect"}, set(now["entries"][0]))
        self.assertLess(len(row["details_json"]), 12_000)
        self.assertEqual(0, details["changes"][SKILL_ASSIGNMENTS]["was"]["count"])

    def test_the_summary_of_a_list_changes_when_any_entry_changes(self) -> None:
        one, other = [entry("skill:a", "deployment")], [entry("skill:a", "deployment", "deny")]
        self.assertNotEqual(A.audit_summary(one)["digest"], A.audit_summary(other)["digest"])
        self.assertEqual("x", A.audit_summary("x"))


# =============================================================================================================== validation in the settings store
class ValidationTests(Settings):
    def setUp(self) -> None:
        super().setUp()
        self.change({SKILLS_REGISTRY: [self.full_skill(), self.full_skill("scoped-skill", scope=f"project:{REPOSITORY}")], MCP_CONNECTIONS: [self.full_tools()], MODELS_CONNECTIONS: [LOCAL_MODEL]})

    def refused(self, wanted: list, words: str) -> str:
        before = self.store.current().version
        with self.assertRaises(settings_module.SettingsError) as raised:
            self.change({SKILL_ASSIGNMENTS: wanted})
        message = str(raised.exception)
        self.assertIn(words, message)
        self.assertIn("Nothing was changed", message)
        self.assertEqual((before, []), (self.store.current().version, self.store.current().skill_assignments))
        return message

    def test_an_unknown_subject_is_refused(self) -> None:
        self.assertIn("is not registered", self.refused([entry("skill:ghost", "deployment")], "'ghost'"))
        self.refused([entry("mcp:ghost", "deployment")], "tool-server connection 'ghost' is not registered")
        self.refused([entry("mcp:example-skill", "deployment")], "is not registered")           # (a skill id is not a connection id)

    def test_an_unknown_project_account_or_agent_is_refused(self) -> None:
        self.refused([entry("skill:example-skill", "project:acme/ghost")], "not a registered repository")
        self.refused([entry("skill:example-skill", f"account:{ACCOUNT}")], "not an account")
        self.refused([entry("skill:example-skill", "agent:ghost")], "not a model connection")

    def test_known_targets_are_accepted(self) -> None:
        account = self.account()
        wanted = [entry("skill:example-skill", f"project:{REPOSITORY}"), entry("skill:example-skill", f"account:{account}"), entry("skill:example-skill", "agent:local-a"),
                  entry("skill:example-skill", "role:anything-at-all"), entry("mcp:tools-one", "deployment")]
        self.change({SKILL_ASSIGNMENTS: wanted})
        self.assertEqual(5, len(self.store.current().skill_assignments))

    def test_a_removed_account_is_no_longer_a_target(self) -> None:
        account = self.account("Gone")
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO account_removals(account_id,removed_at,removed_by,tokens_revoked) VALUES(?,?,?,0)", (account, "2026-10-19T00:00:00+00:00", "test"))
            connection.commit()
        self.refused([entry("skill:example-skill", f"account:{account}")], "not an account")

    def test_a_project_scoped_item_cannot_go_to_the_deployment_or_to_another_project(self) -> None:
        self.assertIn("never to the whole deployment", self.refused([entry("skill:scoped-skill", "deployment")], "limited to the repository"))
        self.assertIn("never to the project acme/other", self.refused([entry("skill:scoped-skill", "project:acme/other")], "limited to the repository"))
        self.refused([entry("skill:scoped-skill", f"project:{SECOND}")], "limited to the repository")
        self.change({SKILL_ASSIGNMENTS: [entry("skill:scoped-skill", f"project:{REPOSITORY}"), entry("skill:scoped-skill", "role:reviewer"), entry("skill:scoped-skill", "agent:local-a")]})

    def test_an_item_that_assignments_name_cannot_be_removed(self) -> None:
        self.change({SKILL_ASSIGNMENTS: [entry("skill:example-skill", "role:reviewer"), entry("skill:example-skill", "role:planner"), entry("mcp:tools-one", "deployment")]})
        for setting, others, words in ((SKILLS_REGISTRY, [self.full_skill("scoped-skill", scope=f"project:{REPOSITORY}")], "named by 2 assignments"),
                                       (MCP_CONNECTIONS, [], "named by 1 assignment")):
            with self.subTest(setting), self.assertRaises(settings_module.SettingsError) as raised:
                self.change({setting: others})
            self.assertIn(words, str(raised.exception))
            self.assertIn("Unassign it first", str(raised.exception))
            self.assertIn("unassign", str(raised.exception))
        self.change({SKILL_ASSIGNMENTS: [], SKILLS_REGISTRY: [self.full_skill("scoped-skill", scope=f"project:{REPOSITORY}")], MCP_CONNECTIONS: []})      # (unassigned in the same change: allowed)
        self.assertEqual(["scoped-skill"], [item["id"] for item in self.store.current().skills])

    def test_a_model_connection_that_assignments_name_cannot_be_removed(self) -> None:
        self.change({SKILL_ASSIGNMENTS: [entry("skill:example-skill", "agent:local-a")]})
        with self.assertRaises(settings_module.SettingsError) as raised:
            self.change({MODELS_CONNECTIONS: []})
        self.assertIn("named by 1 skill or tool-server assignment", str(raised.exception))
        self.assertIn("forgecommand skill unassign example-skill --to agent:local-a", str(raised.exception))
        self.assertEqual(["local-a"], [item["id"] for item in self.store.current().connections])

    def test_a_secret_is_refused_by_the_store_too(self) -> None:
        with self.assertRaises(SettingsInvalid) as raised:
            parse_value(SKILL_ASSIGNMENTS, [entry("skill:example-skill", f"role:{TOKEN}")])
        self.assertNotIn(TOKEN, str(raised.exception))

    def test_more_than_four_hundred_entries_are_refused_in_plain_words(self) -> None:
        with self.assertRaisesRegex(SettingsInvalid, "at most 400"):
            parse_value(SKILL_ASSIGNMENTS, [entry("skill:example-skill", f"role:r{index:03d}") for index in range(401)])

    def test_the_list_and_the_whole_document_stay_inside_the_limit_in_plain_words(self) -> None:
        """(The limits are lowered to 32 KiB so that a few entries show both guards; the real 256 KiB limit is tested exactly in tests/test_settings_document_limit.py.)"""
        with unittest.mock.patch.object(skills_module, "MAX_ENCODED_BYTES", 32_768), unittest.mock.patch.object(settings_module, "MAX_DOCUMENT_BYTES", 32_768):
            self.list_and_document_inside_the_limit()

    def list_and_document_inside_the_limit(self) -> None:
        def many(count: int) -> list:
            return [entry("skill:example-skill", f"role:r{index:03d}" + "x" * 40) for index in range(count)]
        with self.assertRaisesRegex(SettingsInvalid, "too large to keep"):
            parse_value(SKILL_ASSIGNMENTS, many(A.MAX_ASSIGNMENTS))                      # (400 long entries do not fit one stored list)
        count = 1
        while len(json.dumps(A.canonical_assignments(many(count + 1)), sort_keys=True, separators=(",", ":"))) < 32_000:
            count += 1
        stored = A.canonical_assignments(many(count))
        plan = self.store.plan({SKILL_ASSIGNMENTS: stored})
        self.assertIsNotNone(plan.blocked)
        self.assertIn("These settings are too large to keep", plan.blocked)               # (the list alone fits; the whole document, with the registries, does not)
        with self.assertRaises(settings_module.SettingsError):
            self.change({SKILL_ASSIGNMENTS: stored})
        self.assertEqual([], self.store.current().skill_assignments)


# =============================================================================================================== the commands
class CommandTests(Settings):
    def setUp(self) -> None:
        super().setUp()
        self.apply("skill", "add", str(self.package_folder("example-skill")), "--id", "example-skill", "--name", "Example skill")
        self.apply("mcp", "add", "--id", "tools-one", "--name", "Tools one", "--kind", "external-http", "--url", "https://tools.example.test/mcp")

    def package_folder(self, name: str) -> Path:
        return self.package(name)

    def registry(self) -> list:
        return self.record().skill_assignments

    def test_assign_shows_a_plan_then_applies_exactly_that_plan_as_one_intent(self) -> None:
        before = len(self.intents())
        events = [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events ORDER BY audit_id")]
        self.accepted, self.completed, self.settings_changes = (events.count(name) for name in ("INTENT_ACCEPTED", "INTENT_COMPLETED", "CLOUD_SETTINGS_CHANGED"))
        digest = self.plan("skill", "assign", "example-skill", "--to", f"project:{REPOSITORY}")
        self.assertEqual([], self.registry())
        self.assertEqual(before, len(self.intents()))
        code, out, err = self.cli("skill", "assign", "example-skill", "--to", f"project:{REPOSITORY}", "--confirm", digest)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("CHANGED", "assign"), (result["status"], result["action"]))
        self.assertEqual([entry("skill:example-skill", f"project:{REPOSITORY}")], self.registry())
        rows = self.intents()
        self.assertEqual(before + 1, len(rows))
        self.assertEqual(("skills.assign", "example-skill", "SUCCEEDED"), (rows[-1]["intent_type"], rows[-1]["target"], rows[-1]["outcome"]))
        events = [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events ORDER BY audit_id")]
        self.assertEqual(self.accepted + 1, events.count("INTENT_ACCEPTED"))
        self.assertEqual(self.completed + 1, events.count("INTENT_COMPLETED"))
        self.assertEqual(self.settings_changes + 1, events.count("CLOUD_SETTINGS_CHANGED"))

    def test_the_mcp_group_assigns_and_unassigns_the_same_way(self) -> None:
        self.apply("mcp", "assign", "tools-one", "--to", "role:reviewer")
        self.assertEqual([entry("mcp:tools-one", "role:reviewer")], self.registry())
        result = self.apply("mcp", "unassign", "tools-one", "--to", "role:reviewer")
        self.assertEqual("unassign", result["action"])
        self.assertEqual([], self.registry())

    def test_deny_records_a_deny_and_the_default_is_allow(self) -> None:
        self.apply("skill", "assign", "example-skill", "--to", "role:reviewer")
        self.apply("skill", "assign", "example-skill", "--to", "role:planner", "--deny")
        self.assertEqual([entry("skill:example-skill", "role:planner", "deny"), entry("skill:example-skill", "role:reviewer", "allow")], self.registry())

    def test_assigning_again_with_the_other_effect_replaces_the_entry_and_the_preview_says_so(self) -> None:
        self.apply("skill", "assign", "example-skill", "--to", "role:reviewer")
        code, out, err = self.cli("skill", "assign", "example-skill", "--to", "role:reviewer", "--deny", "--plan")
        self.assertEqual(4, code, out + err)
        plan = json.loads(out)
        self.assertTrue(any("replaces the earlier allow" in line for line in plan["lines"]), plan["lines"])
        self.apply("skill", "assign", "example-skill", "--to", "role:reviewer", "--deny")
        self.assertEqual([entry("skill:example-skill", "role:reviewer", "deny")], self.registry())       # (one entry for the pair, not two)

    def test_assigning_the_same_thing_again_changes_nothing(self) -> None:
        self.apply("skill", "assign", "example-skill", "--to", "deployment")
        version = self.version()
        code, out, err = self.cli("skill", "assign", "example-skill", "--to", "deployment", "--plan")
        self.assertEqual((0, "UNCHANGED"), (code, json.loads(out)["status"]), out + err)
        self.assertEqual(version, self.version())

    def test_unassigning_what_is_not_assigned_is_refused_and_changes_nothing(self) -> None:
        version = self.version()
        code, out, _err = self.cli("skill", "unassign", "example-skill", "--to", "deployment", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("is not assigned to the whole deployment", out)
        self.assertEqual(version, self.version())

    def test_every_refusal_is_plain_and_changes_nothing(self) -> None:
        cases = (
            ("skill", "ghost", "deployment", "There is no skill called 'ghost'"),
            ("mcp", "ghost", "deployment", "There is no tool-server connection called 'ghost'"),
            ("skill", "example-skill", "project:acme/ghost", "not a registered repository"),
            ("skill", "example-skill", f"account:{ACCOUNT}", "not an account"),
            ("skill", "example-skill", "agent:ghost", "not a model connection"),
            ("skill", "example-skill", "everyone", "is not allowed"),
            ("skill", "example-skill", f"role:{TOKEN}", "secret"),
            ("mcp", "tools-one", "project:acme/ghost", "not a registered repository"),
        )
        version = self.version()
        for group, item, target, words in cases:
            with self.subTest(group=group, item=item, target=target[:20]):
                code, out, _err = self.cli(group, "assign", item, "--to", target, "--plan", json_output=False)
                self.assertEqual(1, code, out)
                self.assertIn(words, out)
                self.assertNotIn(TOKEN, out)
                self.assertIn("What to do next:", out)
        self.assertEqual((version, []), (self.version(), self.registry()))

    def test_a_project_scoped_item_is_refused_for_the_deployment_and_for_another_project(self) -> None:
        self.apply("skill", "add", str(self.package("scoped-skill")), "--id", "scoped-skill", "--name", "Scoped skill", "--scope", f"project:{REPOSITORY}")
        for target in ("deployment", f"project:{SECOND}"):
            with self.subTest(target=target):
                code, out, _err = self.cli("skill", "assign", "scoped-skill", "--to", target, "--plan", json_output=False)
                self.assertEqual(1, code)
                self.assertIn("is limited to the repository", out)
                self.assertEqual([], self.registry())
        self.apply("skill", "assign", "scoped-skill", "--to", f"project:{REPOSITORY}")
        self.apply("skill", "assign", "scoped-skill", "--to", "role:reviewer")
        self.assertEqual(2, len(self.registry()))

    def test_an_assigned_item_cannot_be_removed_until_it_is_unassigned(self) -> None:
        self.apply("skill", "assign", "example-skill", "--to", "deployment")
        self.apply("skill", "assign", "example-skill", "--to", "role:reviewer")
        code, out, _err = self.cli("skill", "remove", "example-skill", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("named by 2 assignments", out)
        self.assertIn("forgecommand skill unassign example-skill --to", out)
        self.assertEqual(2, len(self.registry()))
        self.apply("skill", "unassign", "example-skill", "--to", "deployment")
        self.apply("skill", "unassign", "example-skill", "--to", "role:reviewer")
        self.apply("skill", "remove", "example-skill")
        self.assertEqual([], self.record().skills)

    def test_assigning_an_item_that_is_not_enabled_warns_that_it_has_no_effect_until_it_is(self) -> None:
        for status, setup in (("registered", None), ("disabled", ("skill", "enable", "example-skill")), ("disabled", ("skill", "disable", "example-skill"))):
            if setup is not None:
                self.apply(*setup)
            code, out, _err = self.cli("skill", "assign", "example-skill", "--to", "deployment", "--plan")
            self.assertEqual(4, code)
            notes = json.loads(out)["notes"]
            enabled = self.record().skills[0]["status"] == "enabled"
            self.assertEqual(not enabled, any(f"is {status}, not enabled, so this has no effect" in note for note in notes), (status, enabled, notes))

    def test_a_change_needs_a_terminal_or_a_digest_like_every_other_change(self) -> None:
        code, out, _err = self.cli("skill", "assign", "example-skill", "--to", "deployment", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("needs one, or a plan digest", out)
        self.assertEqual([], self.registry())
        code, out, _err = self.cli("skill", "assign", "example-skill", "--to", "deployment", "--confirm", "0" * 64, json_output=False)
        self.assertEqual(1, code)
        self.assertEqual([], self.registry())

    def test_a_stale_plan_is_refused(self) -> None:
        digest = self.plan("skill", "assign", "example-skill", "--to", "deployment")
        self.apply("skill", "assign", "example-skill", "--to", "role:reviewer")
        code, out, _err = self.cli("skill", "assign", "example-skill", "--to", "deployment", "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("not what that plan described", out)
        self.assertEqual([entry("skill:example-skill", "role:reviewer")], self.registry())

    def test_settings_set_refuses_and_names_the_commands(self) -> None:
        version = self.version()
        code, out, _err = self.cli("settings", "set", SKILL_ASSIGNMENTS, "[]", "--yes", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("forgecommand skill assign|unassign", out)
        self.assertIn("forgecommand mcp assign|unassign", out)
        self.assertNotIn("is not a setting", out)
        self.assertEqual(version, self.version())


class InspectAndEffectiveTests(Settings):
    def setUp(self) -> None:
        super().setUp()
        self.apply("skill", "add", str(self.package("example-skill")), "--id", "example-skill", "--name", "Example skill")
        self.apply("skill", "add", str(self.package("scoped-skill")), "--id", "scoped-skill", "--name", "Scoped skill", "--scope", f"project:{REPOSITORY}")
        self.apply("mcp", "add", "--id", "tools-one", "--name", "Tools one", "--kind", "external-http", "--url", "https://tools.example.test/mcp")
        for group, item in (("skill", "example-skill"), ("skill", "scoped-skill"), ("mcp", "tools-one")):
            self.apply(group, "enable", item)

    def effective(self, *args: str) -> dict:
        code, out, err = self.cli("skill", "effective", *args)
        self.assertEqual(0, code, out + err)
        return json.loads(out)

    def rows(self, result: dict) -> dict[str, tuple[bool, str]]:
        return {row["subject"]: (row["allowed"], row["reason"]) for row in [*result["skills"], *result["connections"]]}

    def test_inspect_lists_the_assignments_of_the_item_only(self) -> None:
        self.apply("skill", "assign", "example-skill", "--to", "deployment")
        self.apply("skill", "assign", "example-skill", "--to", "role:reviewer", "--deny")
        self.apply("mcp", "assign", "tools-one", "--to", "deployment")
        shown = json.loads(self.cli("skill", "inspect", "example-skill")[1])
        self.assertEqual([entry("skill:example-skill", "deployment"), entry("skill:example-skill", "role:reviewer", "deny")], shown["assignments"])
        self.assertEqual([entry("mcp:tools-one", "deployment")], json.loads(self.cli("mcp", "inspect", "tools-one")[1])["assignments"])
        self.assertEqual([], json.loads(self.cli("skill", "inspect", "scoped-skill")[1])["assignments"])
        plain = self.cli("skill", "inspect", "example-skill", json_output=False)[1]
        self.assertIn("Assigned (2):", plain)
        self.assertIn("allowed for the whole deployment", plain)
        self.assertIn("denied for the role reviewer", plain)

    def test_nothing_is_effective_until_something_is_assigned(self) -> None:
        result = self.effective("--project", REPOSITORY)
        self.assertEqual({"skill:example-skill": (False, "not assigned"), "skill:scoped-skill": (False, "not assigned"), "mcp:tools-one": (False, "not assigned")}, self.rows(result))

    def test_the_effective_set_follows_the_context(self) -> None:
        self.apply("skill", "assign", "example-skill", "--to", "deployment")
        self.apply("skill", "assign", "example-skill", "--to", "role:reviewer", "--deny")
        self.apply("skill", "assign", "scoped-skill", "--to", f"project:{REPOSITORY}")
        self.apply("mcp", "assign", "tools-one", "--to", f"project:{SECOND}")
        here = self.rows(self.effective("--project", REPOSITORY))
        self.assertEqual((True, "allowed for the whole deployment"), here["skill:example-skill"])
        self.assertEqual((True, "allowed for this project"), here["skill:scoped-skill"])
        self.assertEqual((False, "not assigned"), here["mcp:tools-one"])
        reviewing = self.rows(self.effective("--project", REPOSITORY, "--role", "reviewer"))
        self.assertEqual((False, "denied for this role"), reviewing["skill:example-skill"])
        elsewhere = self.rows(self.effective("--project", SECOND))
        self.assertEqual((False, "outside its project"), elsewhere["skill:scoped-skill"])
        self.assertEqual((True, "allowed for this project"), elsewhere["mcp:tools-one"])

    def test_the_json_names_the_context_and_the_version(self) -> None:
        result = self.effective("--project", REPOSITORY, "--role", "reviewer")
        self.assertEqual({"project": REPOSITORY, "role": "reviewer", "account": None, "agent": None}, result["context"])
        self.assertEqual((self.version(), True), (result["version"], result["readable"]))
        self.assertEqual({"allowed", "id", "name", "reason", "subject"}, set(result["skills"][0]))

    def test_an_unknown_project_account_or_agent_is_refused_and_a_role_needs_only_a_name(self) -> None:
        for args, words in ((("--project", "acme/ghost"), "not a registered repository"), (("--project", REPOSITORY, "--account", ACCOUNT), "There is no account"),
                            (("--project", REPOSITORY, "--agent", "ghost"), "There is no model connection"), (("--project", REPOSITORY, "--role", "Not A Role"), "is not allowed")):
            with self.subTest(args=args):
                code, out, _err = self.cli("skill", "effective", *args, json_output=False)
                self.assertEqual(1, code)
                self.assertIn(words, out)
        self.assertEqual(0, self.cli("skill", "effective", "--project", REPOSITORY, "--role", "nobody-holds-this")[0])

    def test_reading_never_writes(self) -> None:
        before = (self.version(), len(self.intents()))
        self.cli("skill", "effective", "--project", REPOSITORY)
        self.cli("skill", "inspect", "example-skill")
        self.assertEqual(before, (self.version(), len(self.intents())))


# =============================================================================================================== nothing is loaded
class LaunchInvarianceTests(Settings):
    """Assignments only record: the sandbox launch, the session payload, the tool arguments and the command policy are byte-identical with and without them."""

    def surface(self, place_skills: bool = False) -> dict:
        import os
        import shutil
        from forgecommand import agent_tools
        from forgecommand.runtime.acp import ACPStreamDriver, CommandPolicy, OMPACPLaunch
        directory = Path(tempfile.mkdtemp(prefix="fcn-", dir="/tmp"))
        os.chmod(directory, 0o700)
        self.addCleanup(shutil.rmtree, directory, True)
        worktree = directory / "wt"
        (worktree / "src").mkdir(parents=True)
        omp = directory / "omp"
        omp.write_text("binary")
        read_scope = ("src/**",)
        if place_skills:      # FC-20.4a: the assigned skills are read-only files in the working copy, and their folder is part of the read scope, exactly as dispatch places them
            from forgecommand.documents import SKILL_PATH, Documents
            Documents.write_reference_files(worktree, directory / "exclude", [], [(f"{SKILL_PATH}/example-skill/SKILL.md", b"# Example\n"), (f"{SKILL_PATH}/example-skill/notes/usage.md", b"Use it.\n")])
            read_scope = ("src/**", f"{SKILL_PATH}/**")
        launch = OMPACPLaunch.build(omp_executable=omp, worktree=worktree, configuration_root=directory / "cfg", state_dir=directory / "state", model_identity="example/model", runtime_limit=60,
                                    read_scope=read_scope, workspace_view=directory / "views" / "view-main", inference_url="http://127.0.0.1:8001/v1", forwarder_socket=directory / "inference.sock")
        written: list = []
        responses = iter([json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"sessionId": "session"}}).encode()])
        driver = ACPStreamDriver(read=lambda: next(responses), write=written.append)
        driver.new_session()
        argv = {kind: agent_tools.tool_argv(agent_tools.ToolSpec(kind=kind, model="example-model", effort="high"), "/opt/tool", directory="/work", schema={"type": "object"})
                for kind in agent_tools.TOOL_KINDS if agent_tools.unsupported_reason(kind) is None}
        policy = CommandPolicy(worktree=worktree, required_checks=("python3 -m unittest discover -s tests -q",), write_scope=("src/**",))
        specs = [policy.validate(executable, arguments, worktree).operation_digest for executable, arguments in (("git", ["status", "--short"]), ("python3", ["-m", "unittest", "discover", "-s", "tests", "-q"]))]
        return {"arguments": [item.replace(str(directory), "<dir>") for item in launch.arguments], "environment": {key: str(value).replace(str(directory), "<dir>") for key, value in launch.environment.items()},
                "forward": {key: str(value).replace(str(directory), "<dir>") for key, value in (launch.inference_forward or {}).items()},
                "session": [item.decode() if isinstance(item, bytes) else item for item in written], "tool_argv": argv, "policy": specs, "version": policy.version}

    def test_assignments_for_every_target_kind_change_no_launch_value(self) -> None:
        none = self.surface()
        self.assertEqual([], json.loads(none["session"][0])["params"]["mcpServers"])
        self.assertEqual(2, len(none["tool_argv"]))
        self.change({SKILLS_REGISTRY: [self.full_skill()], MCP_CONNECTIONS: [self.full_tools()], MODELS_CONNECTIONS: [LOCAL_MODEL]})
        account = self.account()
        wanted = [entry("skill:example-skill", target, effect) for target, effect in (("deployment", "allow"), (f"project:{REPOSITORY}", "allow"), ("role:reviewer", "deny"), (f"account:{account}", "allow"),
                                                                                       ("agent:local-a", "deny"))]
        wanted += [entry("mcp:tools-one", "deployment"), entry("mcp:tools-one", f"project:{REPOSITORY}", "deny")]
        self.change({SKILL_ASSIGNMENTS: wanted})
        self.assertEqual(7, len(self.store.current().skill_assignments))
        after = self.surface()
        self.assertEqual(json.dumps(none, sort_keys=True), json.dumps(after, sort_keys=True))              # (byte-identical)

    def test_placed_skills_change_no_launch_value(self) -> None:
        """FC-20.4a: skills are reference files, not runtime extensions: with skill files placed in the working copy (and their folder in the read scope) the launch arguments, environment,
        forwarder, session payload (``mcpServers`` stays empty), tool arguments and command policy are byte-identical."""
        none = self.surface()
        placed = self.surface(place_skills=True)
        self.assertEqual(json.dumps(none, sort_keys=True), json.dumps(placed, sort_keys=True))
        self.assertEqual([], json.loads(placed["session"][0])["params"]["mcpServers"])
        self.assertIn("--no-skills", placed["arguments"])
        self.assertIn("--no-extensions", placed["arguments"])

    FORBIDDEN = frozenset({"skill_assignments", "settings_store", "skill_store", "skill_loading", "registry_intents"})

    @classmethod
    def runtime_violations(cls, source: str) -> list[str]:
        """What a runtime module may not do (FC-20.3, kept exact by FC-20.4a): import the assignments, the settings store, the skill store or the loader, or call the resolver through them.
        Reading the packet's frozen ``capabilities`` key is allowed: that is a value the controller already resolved and handed over, not a way to resolve anything."""
        found = []
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom):
                names = [*(node.module or "").split("."), *(alias.name for alias in node.names)]
            elif isinstance(node, ast.Import):
                names = [part for alias in node.names for part in alias.name.split(".")]
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "resolve" and isinstance(node.func.value, ast.Name) and node.func.value.id in cls.FORBIDDEN:
                names = [node.func.value.id]
            else:
                continue
            found += [name for name in names if name in cls.FORBIDDEN]
        return found

    def test_no_runtime_module_imports_or_calls_the_assignments_the_settings_store_or_the_loader(self) -> None:
        source = Path(settings_module.__file__).parent
        for path in [*(source / "runtime").glob("*.py"), source / "agent_tools.py"]:
            self.assertEqual([], self.runtime_violations(path.read_text(encoding="utf-8")), path.name)

    def test_the_check_still_catches_an_import_or_a_call_and_still_allows_reading_the_packets_capabilities(self) -> None:
        for bad in ("from .. import skill_assignments", "from ..skill_assignments import resolve", "import forgecommand.skill_assignments as a", "from ..settings_store import SettingsStore",
                    "from .. import settings_store as s", "from ..skill_store import SkillStore", "from ..skill_loading import freeze",
                    "from .. import skill_assignments\nskill_assignments.resolve([], [], [], {})", "def f():\n    import skill_assignments"):
            with self.subTest(bad):
                self.assertTrue(self.runtime_violations(bad), bad)
        for fine in ('capabilities = packet.get("capabilities")\nskills = capabilities.get("skills")', "from pathlib import Path\nPath('x').resolve()", "from ..packets import atomic_write_json"):
            with self.subTest(fine):
                self.assertEqual([], self.runtime_violations(fine), fine)

    def test_no_runtime_module_reads_an_assignment_or_the_resolver(self) -> None:
        source = Path(settings_module.__file__).parent
        for path in [*(source / "runtime").glob("*.py"), source / "agent_tools.py"]:
            text = path.read_text(encoding="utf-8")
            for word in ("skill_assignments", "registry_intents", "capabilities.assignments", "SKILL_ASSIGNMENTS", "skill_assignments"):
                self.assertNotIn(word, text, f"{path.name} refers to {word}")

    def test_the_resolver_has_only_the_command_line_and_the_loader_as_readers_in_the_source(self) -> None:
        """FC-20.4a: the command line shows what is effective; ``skill_loading`` (called when an attempt is created) is the only other reader (FC-24: and `skill_adapt`, which checks that a skill is effective for a project before asking an agent to adapt it)."""
        source = Path(settings_module.__file__).parent
        callers = sorted(path.name for path in source.rglob("*.py") if re.search(r"\bresolve\(", path.read_text(encoding="utf-8")) and "skill_assignments" in path.read_text(encoding="utf-8"))
        self.assertEqual(["skill_adapt.py", "skill_cli.py", "skill_loading.py"], callers)


class RenameTests(unittest.TestCase):
    def test_the_old_admin_names_are_gone_from_the_source(self) -> None:
        source = Path(settings_module.__file__).parent
        self.assertFalse((source / "admin_skills.py").exists())
        for path in source.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("admin.skills.", text, path.name)
            self.assertNotIn("admin.mcp.", text, path.name)
            self.assertNotIn("admin_skills", text, path.name)


if __name__ == "__main__":
    unittest.main()
