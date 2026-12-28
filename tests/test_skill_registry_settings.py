"""FC-20.1 (ECO-D-006, D-050): the skill registry and the tool-server connections in the controller's stored settings.

Two lists, ``skills.registry`` and ``mcp.connections``, empty by default.  Each entry is validated into one canonical form; a secret anywhere in either list is refused (a connection names a
stored key, never holds one); a skill names a package that must be in the skill store; every change is one settings version and one bounded, secret-safe audit row; a settings document stored
before these keys existed still reads; and registering is only recording: nothing here grants permission.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import tempfile
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path

from forgecommand import settings_store as settings_module
from forgecommand import skill_store as S
from forgecommand.database import Database
from forgecommand.settings_store import (
    CONNECTIONS, DEFAULTS, MCP_CONNECTIONS, SETTING_WORDS, SKILLS_REGISTRY, SettingsError, SettingsInvalid, SettingsOutdated, SettingsStore, digest_of_values, parse_value,
)
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures

OWNER = "ac-0123456789abcdef"
SKILL_MD = "# Notes helper\n\nWhen asked for notes, write them as a short list.\n"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def fake_token() -> str:
    return "ghp_" + "a1B2c3D4" * 5      # (built at run time: a shape the secret check recognises, not a real token)


def skill(package: str, **over):
    entry = {"id": "notes-helper", "name": "Notes helper", "version": "1.0", "digest": package, "format": "instruction-package", "adapter_kinds": ["example-adapter"],
             "declared_tools": ["read-file"], "declared_executables": ["git"], "owner": OWNER, "scope": "deployment",
             "provenance": {"kind": "imported-file", "ref": "notes-helper.md"}, "status": "registered"}
    entry.update(over)
    return {key: value for key, value in entry.items() if value is not ...}


def small(package: str, index: int):
    """The smallest valid skill entry (a long list of them fits in one stored settings document)."""
    return skill(package, id=f"s{index:03d}", name=f"S{index}", version="", adapter_kinds=[], declared_tools=[], declared_executables=[], provenance={"kind": "imported-file", "ref": "a"})


def stdio(**over):
    entry = {"id": "files-server", "name": "Files server", "owner": OWNER, "scope": "project:acme/app", "kind": "managed-stdio", "command": ["server-program", "--stdio"],
             "url": None, "auth_key": None, "declared_tools": [], "health": None, "status": "registered"}
    entry.update(over)
    return {key: value for key, value in entry.items() if value is not ...}


def http(**over):
    entry = {"id": "web-server", "name": "Web server", "owner": OWNER, "scope": "deployment", "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp",
             "auth_key": None, "declared_tools": [], "health": None, "status": "registered"}
    entry.update(over)
    return {key: value for key, value in entry.items() if value is not ...}


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.skills = SkillStore(Path(self.temp.name) / "runtime")
        self.store = SettingsStore(self.db, skills=self.skills)
        self.digest = self.skills.add_package({"SKILL.md": SKILL_MD})

    def change(self, updates: dict, *, store: SettingsStore | None = None) -> dict:
        store = store or self.store
        return store.change(updates, based_on=store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def add_key(self, name: str, purpose: str = "api") -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES(?,'encrypted','{}','[\"tools.example.test\"]','e1','t','admin','t','admin',?)", (name, purpose))
            connection.commit()

    def audit(self) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY audit_id")

    def insert_version(self, document: dict, *, digest: str | None = None) -> None:
        text = json.dumps(document, sort_keys=True, separators=(",", ":"))
        with closing(sqlite3.connect(self.path)) as connection:
            version = (connection.execute("SELECT MAX(version) FROM controller_settings_versions").fetchone()[0] or 0) + 1
            connection.execute("INSERT INTO controller_settings_versions VALUES(?,?,?,?,?,?,?)", (version, text, digest or digest_of_values(document), version - 1, "t", "setup", "x"))
            connection.commit()


class DefaultsAndUpgradeTests(World):
    def test_a_fresh_install_registers_nothing_and_nothing_is_enabled(self) -> None:
        record = self.store.current()
        self.assertEqual(([], []), (DEFAULTS[SKILLS_REGISTRY], DEFAULTS[MCP_CONNECTIONS]))
        self.assertEqual(([], []), (record.skills, record.mcp_connections))
        self.assertEqual("off", record.state)
        self.assertIn(SKILLS_REGISTRY, SETTING_WORDS)
        self.assertIn(MCP_CONNECTIONS, SETTING_WORDS)
        self.assertEqual("none", settings_module.value_words(SKILLS_REGISTRY, []))
        self.assertEqual("none", settings_module.value_words(MCP_CONNECTIONS, []))

    def test_the_defaults_are_never_shared(self) -> None:
        values = self.store.current().values
        values[SKILLS_REGISTRY].append("changed")
        values[MCP_CONNECTIONS].append("changed")
        self.assertEqual(([], []), (self.store.current().values[SKILLS_REGISTRY], self.store.current().values[MCP_CONNECTIONS]))
        self.assertEqual(([], []), (DEFAULTS[SKILLS_REGISTRY], DEFAULTS[MCP_CONNECTIONS]))

    def test_a_document_stored_before_these_keys_existed_loads_with_both_lists_empty(self) -> None:
        before = {key: value for key, value in DEFAULTS.items() if key not in (SKILLS_REGISTRY, MCP_CONNECTIONS, settings_module.SKILL_ASSIGNMENTS, settings_module.STOP_UNCONFIRMED, settings_module.COMMAND_APPROVALS, settings_module.VARIANTS, settings_module.ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP)}      # (FC-27.1 added the assessment connections key after these)
        self.assertEqual(settings_module.PRE_SKILLS_KEYS, frozenset(before))
        self.insert_version({**before, CONNECTIONS: "on"})
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual(([], [], 1), (record.skills, record.mcp_connections, record.version))
        self.assertEqual(digest_of_values({**before, CONNECTIONS: "on"}), record.digest)       # (the digest of the document as it was stored)
        self.assertEqual("on", record.values[CONNECTIONS])
        done = self.change({SKILLS_REGISTRY: [skill(self.digest)]})
        self.assertEqual(2, done["version"])
        self.assertEqual(set(DEFAULTS), set(json.loads(self.db.query("SELECT document_json FROM controller_settings_versions WHERE version=2")[0][0])))
        self.assertEqual("on", self.store.current().values[CONNECTIONS])         # (the earlier values came through the upgrade)

    def test_every_earlier_shape_of_the_document_still_loads(self) -> None:
        shapes = {"legacy": settings_module.LEGACY_KEYS, "before models and jobs": settings_module.PRE_JOBS_KEYS, "before stored keys": settings_module.PRE_KEYS_KEYS,
                  "before remote": settings_module.PRE_REMOTE_KEYS, "before restarts": settings_module.PRE_RESTARTS_KEYS, "before skills": settings_module.PRE_SKILLS_KEYS,
                  "before assignments": settings_module.PRE_ASSIGNMENTS_KEYS, "before the stop deadline": settings_module.PRE_STOP_KEYS}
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
                self.assertEqual(([], []), (record.skills, record.mcp_connections))

    def test_a_document_with_unknown_future_keys_is_refused_and_the_controller_fails_closed(self) -> None:
        full = settings_module.defaults()
        cases = {"an extra key": {**full, "skills.future": []}, "an extra key beside the old ones": {**{k: full[k] for k in settings_module.PRE_SKILLS_KEYS}, "skills.future": []},
                 "only one of the new keys": {**{k: full[k] for k in settings_module.PRE_SKILLS_KEYS}, SKILLS_REGISTRY: []},
                 "a new key with a legacy document": {**{k: full[k] for k in settings_module.LEGACY_KEYS}, MCP_CONNECTIONS: []}}
        for label, document in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                database = Database(Path(temp) / "controller.sqlite3")
                database.migrate()
                with closing(sqlite3.connect(Path(temp) / "controller.sqlite3")) as connection:
                    connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','x')",
                                       (json.dumps(document, sort_keys=True, separators=(",", ":")), digest_of_values(document)))
                    connection.commit()
                store = SettingsStore(database, skills=self.skills)
                record = store.current()
                self.assertEqual((False, "unreadable", False), (record.readable, record.state, record.cloud_connections_on))
                self.assertEqual(([], []), (record.skills, record.mcp_connections))
                with self.assertRaisesRegex(SettingsError, "cannot be read safely"):
                    store.change({CONNECTIONS: "off"}, based_on=1, actor="Alex", reason="x", may_remove_lock=True)
                with self.assertRaisesRegex(SettingsError, "cannot be read safely"):
                    store.export()

    def test_a_build_before_these_keys_refuses_a_document_that_has_them(self) -> None:
        """The earlier build accepted exactly the document shapes below (``_strict_values`` compared the key set with each); the key set stored now is none of them, so it fails closed."""
        earlier = [settings_module.PRE_STOP_KEYS, settings_module.PRE_ASSIGNMENTS_KEYS, settings_module.PRE_SKILLS_KEYS, settings_module.PRE_RESTARTS_KEYS, settings_module.PRE_REMOTE_KEYS, settings_module.PRE_KEYS_KEYS, settings_module.PRE_JOBS_KEYS,
                   settings_module.LEGACY_KEYS]
        self.change({SKILLS_REGISTRY: [skill(self.digest)]})
        stored = set(json.loads(self.db.query("SELECT document_json FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0][0]))
        self.assertEqual({SKILLS_REGISTRY, MCP_CONNECTIONS, settings_module.SKILL_ASSIGNMENTS, settings_module.STOP_UNCONFIRMED, settings_module.COMMAND_APPROVALS, settings_module.VARIANTS, settings_module.ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP}, stored - settings_module.PRE_SKILLS_KEYS)
        self.assertNotIn(stored, [set(shape) for shape in earlier])

    def test_an_unknown_setting_name_is_refused_for_a_change_and_an_import(self) -> None:
        with self.assertRaisesRegex(SettingsInvalid, "not a setting"):
            parse_value("skills.future", [])
        document = self.store.export()
        document["settings"]["skills.future"] = []
        with self.assertRaisesRegex(SettingsInvalid, "not a setting"):
            self.store.import_plan(document)
        self.assertEqual(0, self.store.current().version)


class ExportImportTests(World):
    def populate(self) -> dict:
        self.add_key("tools-key")
        return self.change({SKILLS_REGISTRY: [skill(self.digest, id="zeta", name="Zeta"), skill(self.digest, adapter_kinds=[], declared_tools=[], declared_executables=[], version="", scope="project:acme/app",
                                                                                            provenance={"kind": "url-recorded", "ref": "https://docs.example.test/skills/notes"}, status="enabled")],
                            MCP_CONNECTIONS: [stdio(auth_key="tools-key"), http(status="disabled")]})

    def test_export_then_import_round_trips_both_lists_exactly(self) -> None:
        self.populate()
        exported = self.store.export()
        original = copy.deepcopy(exported["settings"])
        self.assertEqual(["notes-helper", "zeta"], [item["id"] for item in original[SKILLS_REGISTRY]])      # (kept in the canonical order)
        self.assertEqual(["files-server", "web-server"], [item["id"] for item in original[MCP_CONNECTIONS]])
        wire = json.loads(json.dumps(exported))                      # (through a file)
        self.change({SKILLS_REGISTRY: [], MCP_CONNECTIONS: []})
        self.assertEqual(([], []), (self.store.current().skills, self.store.current().mcp_connections))
        wire["version"] = self.store.current().version
        done = self.store.import_document(wire, actor="Alex", reason="imported from settings.json")
        self.assertEqual({SKILLS_REGISTRY, MCP_CONNECTIONS}, set(done["changed"]))
        self.assertEqual(original, self.store.current().values)
        self.assertEqual(original, self.store.export()["settings"])
        self.assertEqual(self.store.current().digest, self.store.export()["digest"])

    def test_the_same_document_imports_into_another_install_that_has_the_package_and_the_key(self) -> None:
        self.populate()
        wire = json.loads(json.dumps(self.store.export()))
        with tempfile.TemporaryDirectory() as temp:
            database = Database(Path(temp) / "controller.sqlite3")
            database.migrate()
            other_skills = SkillStore(Path(temp) / "runtime")
            other = SettingsStore(database, skills=other_skills)
            wire["version"] = 0
            with self.assertRaisesRegex(SettingsError, "not in the skill store"):
                other.import_document(wire, actor="Alex", reason="imported")          # (the package has to come first)
            self.assertEqual(self.digest, other_skills.add_package({"SKILL.md": SKILL_MD}))
            with self.assertRaisesRegex(SettingsError, "does not exist"):
                other.import_document(wire, actor="Alex", reason="imported")          # (and the key)
            with closing(sqlite3.connect(Path(temp) / "controller.sqlite3")) as connection:
                connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by) "
                                   "VALUES('tools-key','encrypted','{}','[\"tools.example.test\"]','e1','t','admin','t','admin')")
                connection.commit()
            other.import_document(wire, actor="Alex", reason="imported")
            self.assertEqual(wire["settings"], other.current().values)

    def test_importing_what_is_already_there_changes_nothing(self) -> None:
        self.populate()
        wire = json.loads(json.dumps(self.store.export()))
        plan, _ = self.store.import_plan(wire)
        self.assertEqual(((), None), (plan.changed, plan.blocked))
        done = self.store.import_document(wire, actor="Alex", reason="again")
        self.assertTrue(done["unchanged"])
        self.assertEqual(1, self.store.current().version)
        self.assertEqual(1, len(self.audit()))

    def test_a_list_given_in_any_order_is_stored_in_one_canonical_order(self) -> None:
        self.change({SKILLS_REGISTRY: [skill(self.digest, id="zeta"), skill(self.digest, id="alpha")]})
        self.assertEqual(["alpha", "zeta"], [item["id"] for item in self.store.current().skills])
        again = self.store.export()
        again["settings"][SKILLS_REGISTRY].reverse()
        plan, _ = self.store.import_plan(again)
        self.assertEqual((), plan.changed)


class SecretsAreRefusedTests(World):
    def cases(self) -> dict:
        token = fake_token()
        long_secret = "q" * 24
        return {
            "argv token": (MCP_CONNECTIONS, [stdio(command=["server-program", f"--access={token}"])], token),
            "argv key=value flag": (MCP_CONNECTIONS, [stdio(command=["server-program", "--api-key=" + long_secret])], long_secret),
            "argv password flag then value": (MCP_CONNECTIONS, [stdio(command=["server-program", "--password", long_secret])], long_secret),
            "argv assignment": (MCP_CONNECTIONS, [stdio(command=["server-program", "TOKEN=" + long_secret])], long_secret),
            "argv private key": (MCP_CONNECTIONS, [stdio(command=["server-program", "-----BEGIN PRIVATE KEY-----"])], "BEGIN PRIVATE KEY"),
            "url query token": (MCP_CONNECTIONS, [http(url="https://tools.example.test/mcp?token=" + long_secret)], long_secret),
            "url query api_key": (MCP_CONNECTIONS, [http(url="https://tools.example.test/mcp?api_key=" + long_secret)], long_secret),
            "url query key": (MCP_CONNECTIONS, [http(url="https://tools.example.test/mcp?key=" + long_secret)], long_secret),
            "url query among others": (MCP_CONNECTIONS, [http(url="https://tools.example.test/mcp?mode=a&signature=" + long_secret)], long_secret),
            "url fragment token": (MCP_CONNECTIONS, [http(url="https://tools.example.test/mcp#access_token=" + long_secret)], long_secret),
            "url user and password": (MCP_CONNECTIONS, [http(url="https://person:" + long_secret + "@tools.example.test/mcp")], long_secret),
            "url user alone": (MCP_CONNECTIONS, [http(url="https://" + long_secret + "@tools.example.test/mcp")], long_secret),
            "url token in the path": (MCP_CONNECTIONS, [http(url="https://tools.example.test/" + token)], token),
            "connection name": (MCP_CONNECTIONS, [http(name="Server " + token)], token),
            "connection owner": (MCP_CONNECTIONS, [http(owner=token)], token),
            "connection scope": (MCP_CONNECTIONS, [http(scope="project:" + token)], token),
            "connection auth key": (MCP_CONNECTIONS, [http(auth_key=token)], token),
            "skill name": (SKILLS_REGISTRY, [skill("0" * 64, name="Notes " + token)], token),
            "skill version": (SKILLS_REGISTRY, [skill("0" * 64, version=token[:32])], token),
            "skill tool": (SKILLS_REGISTRY, [skill("0" * 64, declared_tools=[token])], token),
            "skill executable": (SKILLS_REGISTRY, [skill("0" * 64, declared_executables=[token])], token),
            "skill adapter kind": (SKILLS_REGISTRY, [skill("0" * 64, adapter_kinds=[token])], token),
            "skill owner": (SKILLS_REGISTRY, [skill("0" * 64, owner=token)], token),
            "skill id": (SKILLS_REGISTRY, [skill("0" * 64, id=token)], token),
            "skill provenance ref": (SKILLS_REGISTRY, [skill("0" * 64, provenance={"kind": "imported-file", "ref": "from " + token})], token),
            "skill provenance url with a credential": (SKILLS_REGISTRY, [skill("0" * 64, provenance={"kind": "url-recorded", "ref": "https://docs.example.test/s?token=" + long_secret})], long_secret),
            "skill provenance url with a user name": (SKILLS_REGISTRY, [skill("0" * 64, provenance={"kind": "url-recorded", "ref": "https://u:" + long_secret + "@docs.example.test/s"})], long_secret),
            "skill provenance request id": (SKILLS_REGISTRY, [skill("0" * 64, provenance={"kind": "agent-created", "ref": token})], token),
        }

    def test_a_secret_in_either_list_is_refused_naming_the_field_and_never_the_value(self) -> None:
        for label, (key, value, secret) in self.cases().items():
            with self.subTest(label):
                with self.assertRaises(SettingsInvalid) as caught:
                    parse_value(key, value)
                words = str(caught.exception)
                self.assertNotIn(secret, words)
                self.assertIn("Nothing was changed", words)
                self.assertRegex(words, r"`(name|owner|scope|id|version|command|url|auth_key|declared_tools|declared_executables|adapter_kinds|digest)`|argument|address|request id|file name|provenance|credential|user name")

    def test_a_secret_is_refused_by_a_change_and_by_an_import_and_leaves_no_version_and_no_audit_row(self) -> None:
        for label, (key, value, secret) in self.cases().items():
            with self.subTest(label):
                with self.assertRaises(SettingsInvalid) as caught:
                    self.change({key: value})
                self.assertNotIn(secret, str(caught.exception))
                document = self.store.export()
                document["settings"][key] = value
                with self.assertRaises(SettingsInvalid) as imported:
                    self.store.import_document(document, actor="Alex", reason="imported")
                self.assertNotIn(secret, str(imported.exception))
                self.assertEqual((0, []), (self.store.current().version, self.audit()))

    def test_a_secret_message_says_what_to_do(self) -> None:
        with self.assertRaisesRegex(SettingsInvalid, "forgecommand secrets add"):
            parse_value(MCP_CONNECTIONS, [http(url="https://tools.example.test/mcp?token=" + "q" * 24)])

    def test_a_key_is_named_by_its_name_only(self) -> None:
        self.add_key("tools-key")
        self.change({MCP_CONNECTIONS: [http(auth_key="tools-key")]})
        self.assertEqual("tools-key", self.store.current().mcp_connections[0]["auth_key"])
        for bad in ("Tools-Key", "tools key", "1key", "k" * 49, "", "a/b", 7):
            with self.subTest(bad), self.assertRaises(SettingsInvalid):
                parse_value(MCP_CONNECTIONS, [http(auth_key=bad)])


class OutdatedTests(World):
    def test_a_change_based_on_an_older_version_is_refused_for_both_lists(self) -> None:
        self.change({CONNECTIONS: "on"})
        for key, value in ((SKILLS_REGISTRY, [skill(self.digest)]), (MCP_CONNECTIONS, [http()])):
            with self.subTest(key), self.assertRaisesRegex(SettingsOutdated, "changed since you looked"):
                self.store.change({key: value}, based_on=0, actor="Alex", reason="x", may_remove_lock=False)
        self.assertEqual(1, self.store.current().version)

    def test_an_import_based_on_an_older_version_is_refused_for_both_lists(self) -> None:
        document = self.store.export()
        self.change({SKILLS_REGISTRY: [skill(self.digest)]})
        document["settings"][MCP_CONNECTIONS] = [http()]
        with self.assertRaisesRegex(SettingsOutdated, "based on settings version 0, but the controller is at version 1"):
            self.store.import_plan(document)
        with self.assertRaisesRegex(SettingsOutdated, "based on settings version 0"):
            self.store.import_document(document, actor="Alex", reason="x")
        self.assertEqual(([], 1), (self.store.current().mcp_connections, self.store.current().version))


class AuditTests(World):
    def test_every_change_to_either_list_writes_one_audit_row(self) -> None:
        self.add_key("tools-key")
        steps = [{SKILLS_REGISTRY: [skill(self.digest)]}, {MCP_CONNECTIONS: [stdio(auth_key="tools-key")]}, {SKILLS_REGISTRY: [skill(self.digest, status="enabled")]},
                 {MCP_CONNECTIONS: [stdio(auth_key="tools-key"), http()]}, {SKILLS_REGISTRY: [], MCP_CONNECTIONS: []}]
        for index, step in enumerate(steps, 1):
            done = self.change(step)
            self.assertEqual((index, index), (done["version"], len(self.audit())), step.keys())
        for row, step in zip(self.audit(), steps):
            details = json.loads(row["details_json"])
            self.assertEqual(set(step), set(details["changes"]))
            for key in step:
                self.assertEqual({"was", "now"}, set(details["changes"][key]))

    def test_a_change_to_both_lists_is_one_version_and_one_row_and_a_repeat_is_neither(self) -> None:
        self.change({SKILLS_REGISTRY: [skill(self.digest)], MCP_CONNECTIONS: [http()]})
        self.assertEqual((1, 1), (self.store.current().version, len(self.audit())))
        again = self.change({SKILLS_REGISTRY: [skill(self.digest)], MCP_CONNECTIONS: [http()]})
        self.assertTrue(again["unchanged"])
        self.assertEqual((1, 1), (self.store.current().version, len(self.audit())))

    def test_the_audit_row_has_ids_digests_and_key_names_and_never_a_command_an_address_or_a_path(self) -> None:
        self.add_key("tools-key")
        self.change({SKILLS_REGISTRY: [skill(self.digest, provenance={"kind": "imported-file", "ref": "/home/person/notes-helper.md"})],
                     MCP_CONNECTIONS: [stdio(auth_key="tools-key", command=["server-program", "--stdio", "--root", "/srv/data"]), http()]})
        text = self.audit()[0]["details_json"]
        details = json.loads(text)["changes"]
        self.assertEqual("notes-helper", details[SKILLS_REGISTRY]["now"]["entries"][0]["id"])
        self.assertEqual(self.digest, details[SKILLS_REGISTRY]["now"]["entries"][0]["digest"])
        self.assertEqual({"files-server": "tools-key", "web-server": None},
                         {row["id"]: row.get("auth_key") for row in details[MCP_CONNECTIONS]["now"]["entries"]})
        self.assertEqual(0, details[SKILLS_REGISTRY]["was"]["count"])
        for private in ("server-program", "/srv/data", "tools.example.test", "/home/person", "notes-helper.md", "--stdio"):
            self.assertNotIn(private, text)

    def test_a_changed_command_is_visible_in_the_audit_row_without_showing_it(self) -> None:
        self.change({MCP_CONNECTIONS: [stdio(command=["server-program", "--stdio"])]})
        self.change({MCP_CONNECTIONS: [stdio(command=["server-program", "--stdio", "--read-only"])]})
        first, second = [json.loads(row["details_json"])["changes"][MCP_CONNECTIONS] for row in self.audit()]
        self.assertNotEqual(first["now"]["entries"][0]["entry"], second["now"]["entries"][0]["entry"])
        self.assertEqual(first["now"], second["was"])
        self.assertNotIn("read-only", json.dumps(second))

    def test_a_long_list_is_bounded_in_the_audit_row_but_never_hides_its_size(self) -> None:
        many = [small(self.digest, index) for index in range(80)]
        self.change({SKILLS_REGISTRY: many})
        details = json.loads(self.audit()[0]["details_json"])["changes"][SKILLS_REGISTRY]["now"]
        self.assertEqual((80, S.MAX_AUDIT_ENTRIES, 80 - S.MAX_AUDIT_ENTRIES), (details["count"], len(details["entries"]), details["not_listed"]))
        self.assertRegex(details["digest"], r"^[0-9a-f]{64}$")
        self.assertLess(len(self.audit()[0]["details_json"]), 25_000)
        smaller = many[:-1]
        self.change({SKILLS_REGISTRY: smaller})
        self.assertNotEqual(details["digest"], json.loads(self.audit()[1]["details_json"])["changes"][SKILLS_REGISTRY]["now"]["digest"])

    def test_the_history_and_the_plan_say_what_changed_in_plain_words_and_stay_bounded(self) -> None:
        plan = self.store.plan({SKILLS_REGISTRY: [skill(self.digest)], MCP_CONNECTIONS: [http()]})
        self.assertIsNone(plan.blocked)
        text = "\n".join(plan.lines)
        self.assertIn("Skills registered with the controller: none → 1 skill: notes-helper (registered)", text)
        self.assertIn("Add the skill `notes-helper`", text)
        self.assertIn("Add the tool-server connection `web-server`", text)
        notes = " ".join(plan.notes)
        self.assertIn("only a record", notes)
        self.assertIn("neither the sandbox command policy nor the adapter tool policy", notes)
        self.change({SKILLS_REGISTRY: [skill(self.digest)]})
        self.assertEqual(["skills.registry: none → 1 skill: notes-helper (registered)"], self.store.history()[0]["changes"])
        many = self.store.plan({SKILLS_REGISTRY: [small(self.digest, index) for index in range(40)]})
        self.assertLessEqual(len(many.lines), 1 + 1 + S.MAX_LINES + 1)
        self.assertTrue(any("more change" in line for line in many.lines))


class TheSkillMustBeInTheStoreTests(World):
    def test_a_skill_whose_digest_is_not_in_the_store_is_refused(self) -> None:
        with self.assertRaisesRegex(SettingsError, r"names a package \(f{12}\) that is not in the skill store") as caught:
            self.change({SKILLS_REGISTRY: [skill("f" * 64)]})
        self.assertIn("Add the package to the skill store first", str(caught.exception))
        self.assertEqual((0, []), (self.store.current().version, self.audit()))
        plan = self.store.plan({SKILLS_REGISTRY: [skill("f" * 64)]})
        self.assertIn("not in the skill store", plan.blocked)

    def test_a_skill_whose_package_is_damaged_is_refused(self) -> None:
        (self.skills.directory() / __import__("hashlib").sha256(SKILL_MD.encode()).hexdigest()).write_bytes(b"changed")
        with self.assertRaisesRegex(SettingsError, "integrity check"):
            self.change({SKILLS_REGISTRY: [skill(self.digest)]})
        self.assertEqual(0, self.store.current().version)

    def test_a_skill_cannot_be_added_where_no_skill_store_is_available(self) -> None:
        bare = SettingsStore(self.db)
        with self.assertRaisesRegex(SettingsError, "skill store is not available"):
            self.change({SKILLS_REGISTRY: [skill(self.digest)]}, store=bare)
        self.assertEqual(0, self.store.current().version)
        self.change({MCP_CONNECTIONS: [http()]}, store=bare)             # (a connection needs no package)

    def test_a_loose_skill_directory_blocks_the_change_with_the_reason(self) -> None:
        __import__("os").chmod(self.skills.directory(), 0o755)
        with self.assertRaisesRegex(SettingsError, "not a private directory"):
            self.change({SKILLS_REGISTRY: [skill(self.digest)]})

    def test_an_entry_left_as_it_was_is_not_looked_at_again_so_a_damaged_store_never_makes_the_settings_unreadable(self) -> None:
        self.change({SKILLS_REGISTRY: [skill(self.digest)]})
        (self.skills.directory() / self.digest).write_bytes(b"changed")
        self.assertTrue(self.store.current().readable)
        self.assertEqual(1, len(self.store.current().skills))
        self.change({CONNECTIONS: "on"})                                           # another setting changes; the skill is not re-judged
        with self.assertRaisesRegex(SettingsError, "integrity check"):
            self.change({SKILLS_REGISTRY: [skill(self.digest), skill(self.digest, id="a-new-one")]})        # a new entry on the damaged package is
        self.change({SKILLS_REGISTRY: []})                                         # and an entry can always be removed
        self.assertEqual([], self.store.current().skills)

    def test_registering_a_skill_again_with_a_new_digest_needs_that_digest_in_the_store(self) -> None:
        self.change({SKILLS_REGISTRY: [skill(self.digest)]})
        newer = self.skills.add_package({"SKILL.md": SKILL_MD + "Also keep each note under ten words.\n"})
        done = self.change({SKILLS_REGISTRY: [skill(newer, version="1.1")]})
        self.assertEqual(newer, self.store.current().skills[0]["digest"])
        self.assertEqual(2, done["version"])
        with self.assertRaisesRegex(SettingsError, "not in the skill store"):
            self.change({SKILLS_REGISTRY: [skill("e" * 64, version="1.2")]})


class TheKeyMustExistTests(World):
    def test_a_connection_naming_a_key_that_does_not_exist_is_refused(self) -> None:
        with self.assertRaisesRegex(SettingsError, "stored key `tools-key`, which does not exist"):
            self.change({MCP_CONNECTIONS: [http(auth_key="tools-key")]})
        self.assertEqual((0, []), (self.store.current().version, self.audit()))

    def test_a_connection_naming_an_ssh_key_is_refused(self) -> None:
        self.add_key("machine-key", "ssh")
        with self.assertRaisesRegex(SettingsError, "SSH key"):
            self.change({MCP_CONNECTIONS: [http(auth_key="machine-key")]})

    def test_a_connection_naming_an_existing_key_or_none_is_accepted(self) -> None:
        self.add_key("tools-key")
        self.change({MCP_CONNECTIONS: [http(auth_key="tools-key"), stdio()]})
        self.assertEqual(["files-server", "web-server"], [item["id"] for item in self.store.current().mcp_connections])

    def broken_store(self) -> SettingsStore:
        class Broken:
            def __init__(self, inner):
                self.inner = inner

            def query(self, sql, *args, **kwargs):
                if "api_keys" in sql:
                    raise sqlite3.OperationalError("no such table: api_keys")
                return self.inner.query(sql, *args, **kwargs)

            def __getattr__(self, name):
                return getattr(self.inner, name)

        return SettingsStore(Broken(self.db), skills=self.skills)

    def test_where_the_key_store_cannot_be_read_a_connection_naming_a_key_is_refused(self) -> None:
        store = self.broken_store()
        plan = store.plan({MCP_CONNECTIONS: [http(auth_key="tools-key")]})
        self.assertIsNotNone(plan.blocked)
        self.assertIn("could not be looked up here", plan.blocked)
        self.assertIn("Nothing was changed", plan.blocked)
        with self.assertRaisesRegex(SettingsError, "could not be looked up here"):
            self.change({MCP_CONNECTIONS: [http(auth_key="tools-key")]}, store=store)
        self.assertEqual((0, []), (self.store.current().version, self.audit()))
        with self.assertRaises(SettingsInvalid):
            store.plan({MCP_CONNECTIONS: [http(auth_key="Not A Name")]})

    def test_where_the_key_store_cannot_be_read_a_connection_without_a_key_or_left_as_it_was_is_accepted(self) -> None:
        self.add_key("tools-key")
        self.change({MCP_CONNECTIONS: [http(auth_key="tools-key")]})
        store = self.broken_store()
        plan = store.plan({MCP_CONNECTIONS: [http(auth_key="tools-key"), stdio()]})
        self.assertIsNone(plan.blocked, plan.blocked)


class EntryRulesTests(World):
    def refused(self, key: str, value, words: str) -> None:
        with self.assertRaisesRegex(SettingsInvalid, words) as caught:
            parse_value(key, value)
        self.assertIn("Nothing was changed", str(caught.exception))

    def test_a_value_that_is_not_a_list_is_refused(self) -> None:
        for key in (SKILLS_REGISTRY, MCP_CONNECTIONS):
            for value in (None, {}, "off", 3, {"id": "x"}, "[]"):
                with self.subTest(key=key, value=value):
                    self.refused(key, value, "is a list")

    def test_an_entry_that_is_not_a_set_of_named_values_is_refused(self) -> None:
        self.refused(SKILLS_REGISTRY, ["notes-helper"], "set of named values")
        self.refused(MCP_CONNECTIONS, [["x"]], "set of named values")

    def test_unknown_fields_are_refused_including_an_environment_in_this_release(self) -> None:
        self.refused(SKILLS_REGISTRY, [skill("0" * 64, enabled_by_default=True)], "no field called 'enabled_by_default'")
        self.refused(MCP_CONNECTIONS, [http(env={"A": "b"})], "no field called 'env'")
        self.refused(MCP_CONNECTIONS, [http(headers={"A": "b"})], "no field called 'headers'")
        self.refused(SKILLS_REGISTRY, [skill("0" * 64, provenance={"kind": "imported-file", "ref": "a", "note": "x"})], "no field called 'note'")

    def test_an_unknown_field_name_that_looks_like_a_secret_is_not_repeated(self) -> None:
        token = fake_token()
        with self.assertRaises(SettingsInvalid) as caught:
            parse_value(SKILLS_REGISTRY, [skill("0" * 64, **{token: 1})])
        self.assertNotIn(token, str(caught.exception))

    def test_a_missing_required_field_is_refused(self) -> None:
        for name in ("id", "name", "digest", "owner", "scope", "provenance"):
            with self.subTest(name):
                self.refused(SKILLS_REGISTRY, [skill("0" * 64, **{name: ...})], name)
        for name in ("id", "name", "owner", "scope", "kind"):
            with self.subTest(name):
                self.refused(MCP_CONNECTIONS, [http(**{name: ...})], name)

    def test_the_defaults_for_the_optional_fields(self) -> None:
        digest = self.digest
        minimal = {"id": "a", "name": "A", "digest": digest, "owner": OWNER, "scope": "deployment", "provenance": {"kind": "agent-created", "ref": "rq-0123456789abcdef"}}
        [stored] = parse_value(SKILLS_REGISTRY, [minimal])
        self.assertEqual(("", "instruction-package", [], [], [], "registered"),
                         (stored["version"], stored["format"], stored["adapter_kinds"], stored["declared_tools"], stored["declared_executables"], stored["status"]))
        [connection] = parse_value(MCP_CONNECTIONS, [{"id": "a", "name": "A", "owner": OWNER, "scope": "deployment", "kind": "external-http", "url": "https://tools.example.test"}])
        self.assertEqual((None, [], None, "registered", None), (connection["auth_key"], connection["declared_tools"], connection["health"], connection["status"], connection["command"]))

    def test_ids_names_versions_and_owners_have_bounds(self) -> None:
        for label, over in (("uppercase id", {"id": "Notes"}), ("long id", {"id": "a" * 49}), ("space id", {"id": "a b"}), ("leading hyphen", {"id": "-a"}), ("empty id", {"id": ""}),
                            ("empty name", {"name": " "}), ("long name", {"name": "n" * 81}), ("newline name", {"name": "a\nb"}), ("long version", {"version": "v" * 33}),
                            ("bad owner", {"owner": "has space"}), ("empty owner", {"owner": ""}), ("number name", {"name": 5})):
            with self.subTest(label):
                with self.assertRaises(SettingsInvalid):
                    parse_value(SKILLS_REGISTRY, [skill("0" * 64, **over)])
        parse_value(SKILLS_REGISTRY, [skill("0" * 64, id="a" * 48, name="n" * 80, version="v" * 32)])     # (the bounds themselves are allowed)

    def test_the_digest_format_scope_and_status_are_fixed_sets(self) -> None:
        for label, over in (("short digest", {"digest": "abc"}), ("upper digest", {"digest": "A" * 64}), ("no digest", {"digest": None}),
                            ("other format", {"format": "archive"}), ("bad scope", {"scope": "global"}), ("empty project", {"scope": "project:"}), ("project path climbs", {"scope": "project:../x"}),
                            ("bad status", {"status": "active"}), ("upper status", {"status": "Enabled"})):
            with self.subTest(label), self.assertRaises(SettingsInvalid):
                parse_value(SKILLS_REGISTRY, [skill("0" * 64, **over)])
        for scope in ("deployment", "project:acme/app", "project:app"):
            parse_value(SKILLS_REGISTRY, [skill("0" * 64, scope=scope)])
        for status in ("registered", "validated", "enabled", "disabled"):
            parse_value(SKILLS_REGISTRY, [skill("0" * 64, status=status)])

    def test_provenance_has_three_kinds_and_a_url_is_recorded_not_fetched(self) -> None:
        for label, provenance in (("no kind", {"ref": "a"}), ("other kind", {"kind": "downloaded", "ref": "a"}), ("not a set", "imported-file"), ("no ref", {"kind": "imported-file"}),
                                  ("long ref", {"kind": "imported-file", "ref": "r" * 301}), ("ftp url", {"kind": "url-recorded", "ref": "ftp://docs.example.test/s"}),
                                  ("not a url", {"kind": "url-recorded", "ref": "notes"}), ("bad request id", {"kind": "agent-created", "ref": "has space"})):
            with self.subTest(label), self.assertRaises(SettingsInvalid):
                parse_value(SKILLS_REGISTRY, [skill("0" * 64, provenance=provenance)])
        for provenance in ({"kind": "imported-file", "ref": "notes.md"}, {"kind": "url-recorded", "ref": "https://docs.example.test/skills/notes"},
                           {"kind": "agent-created", "ref": "rq-0123456789abcdef"}):
            parse_value(SKILLS_REGISTRY, [skill("0" * 64, provenance=provenance)])

    def test_the_lists_inside_an_entry_are_bounded_and_have_no_duplicates(self) -> None:
        for name in ("adapter_kinds", "declared_tools", "declared_executables"):
            with self.subTest(name):
                parse_value(SKILLS_REGISTRY, [skill("0" * 64, **{name: [f"a{index}" for index in range(S.MAX_ITEMS)]})])
                self.refused(SKILLS_REGISTRY, [skill("0" * 64, **{name: [f"a{index}" for index in range(S.MAX_ITEMS + 1)]})], "at most 64 items")
                self.refused(SKILLS_REGISTRY, [skill("0" * 64, **{name: ["a", "a"]})], "same item twice")
                self.refused(SKILLS_REGISTRY, [skill("0" * 64, **{name: "a"})], "must be a list")
                self.refused(SKILLS_REGISTRY, [skill("0" * 64, **{name: [3]})], "must be text")
                self.refused(SKILLS_REGISTRY, [skill("0" * 64, **{name: ["has space"]})], "not allowed")
        self.refused(SKILLS_REGISTRY, [skill("0" * 64, declared_executables=["/usr/bin/git"])], "not allowed")      # (a program name, not a path)

    def test_the_number_of_entries_is_bounded_and_ids_are_unique(self) -> None:
        entries = [small("0" * 64, index) for index in range(S.MAX_ENTRIES)]
        with unittest.mock.patch.object(S, "MAX_ENCODED_BYTES", 10 ** 7):             # (200 entries are more than one stored settings document holds; the count rule is tested apart from the size rule)
            self.assertEqual(S.MAX_ENTRIES, len(parse_value(SKILLS_REGISTRY, entries)))
        self.refused(SKILLS_REGISTRY, [*entries, small("0" * 64, 999)], "at most 200 entries")
        self.refused(SKILLS_REGISTRY, [skill("0" * 64), skill("0" * 64, name="Other")], "'notes-helper' is used twice")
        connections = [http(id=f"c{index}") for index in range(S.MAX_ENTRIES)]
        with unittest.mock.patch.object(S, "MAX_ENCODED_BYTES", 10 ** 7):
            self.assertEqual(S.MAX_ENTRIES, len(parse_value(MCP_CONNECTIONS, connections)))
        self.refused(MCP_CONNECTIONS, [*connections, http(id="one-more")], "at most 200 entries")
        self.refused(MCP_CONNECTIONS, [http(), http(name="Other")], "'web-server' is used twice")

    def test_a_list_too_large_to_keep_is_refused(self) -> None:
        entries = [skill("0" * 64, id=f"s{index}", adapter_kinds=[f"kind-{index}-{n}" for n in range(S.MAX_ITEMS)], declared_tools=[f"tool-{index}-{n}" + "x" * 50 for n in range(S.MAX_ITEMS)])
                   for index in range(40)]
        self.assertGreater(len(json.dumps(entries, sort_keys=True, separators=(",", ":"))), S.MAX_ENCODED_BYTES)       # (40 of them are more than the 128 KiB one list may hold)
        self.refused(SKILLS_REGISTRY, entries, "too large to keep")

    def test_settings_that_together_pass_the_document_limit_are_refused_in_plain_words_before_storing(self) -> None:
        """Each list may be valid by itself and the whole document still too large for its stored form; the refusal is plain and nothing is stored.  (The limits are lowered to 32 KiB so that two lists
        are enough to show it; the real 256 KiB limit is tested exactly in tests/test_settings_document_limit.py.)"""
        with unittest.mock.patch.object(S, "MAX_ENCODED_BYTES", 32_768), unittest.mock.patch.object(settings_module, "MAX_DOCUMENT_BYTES", 32_768):
            self.together_pass_the_document_limit()

    def together_pass_the_document_limit(self) -> None:
        heavy = [skill(self.digest, id=f"s{index:03d}", name="n" * 80, declared_tools=[f"tool-{index}-{n}" + "x" * 40 for n in range(8)]) for index in range(24)]
        self.assertLess(len(json.dumps(parse_value(SKILLS_REGISTRY, heavy), separators=(",", ":"))), S.MAX_ENCODED_BYTES)
        self.change({SKILLS_REGISTRY: heavy})
        more = [http(id=f"c{index:03d}", name="n" * 80, url="https://tools.example.test/" + "p" * 200) for index in range(40)]
        with self.assertRaisesRegex(SettingsError, "too large to keep: all of them together may hold at most 32 KiB") as caught:
            self.change({MCP_CONNECTIONS: more})
        self.assertIn("Nothing was changed", str(caught.exception))
        self.assertEqual((1, []), (self.store.current().version, self.store.current().mcp_connections))
        plan = self.store.plan({MCP_CONNECTIONS: more})
        self.assertIn("too large to keep", plan.blocked)

    def test_a_connection_is_either_started_or_reached_never_both(self) -> None:
        self.refused(MCP_CONNECTIONS, [stdio(kind="stdio")], "must be one of: managed-stdio, external-http")
        self.refused(MCP_CONNECTIONS, [stdio(command=...)], "must be a list of arguments")
        self.refused(MCP_CONNECTIONS, [stdio(command=[])], "must be a list of arguments")
        self.refused(MCP_CONNECTIONS, [stdio(command="server-program --stdio")], "must be a list of arguments")
        self.refused(MCP_CONNECTIONS, [stdio(command=["server-program", 5])], "must be text")
        self.refused(MCP_CONNECTIONS, [stdio(command=["a"] * (S.MAX_ITEMS + 1))], "at most 64 arguments")
        self.refused(MCP_CONNECTIONS, [stdio(command=["server-program", "x" * (S.MAX_ARGUMENT_CHARS + 1)])], "plain characters")
        self.refused(MCP_CONNECTIONS, [stdio(url="https://tools.example.test/mcp")], "has no `url`")
        self.refused(MCP_CONNECTIONS, [http(command=["server-program"])], "has no `command`")
        self.refused(MCP_CONNECTIONS, [http(url=...)], "needs a `url`")
        self.refused(MCP_CONNECTIONS, [http(url=5)], "must be text")
        parse_value(MCP_CONNECTIONS, [stdio(command=["a"] * S.MAX_ITEMS)])

    def test_an_address_is_http_or_https_with_a_host_and_nothing_secret(self) -> None:
        for url in ("ftp://tools.example.test/mcp", "file:///etc/passwd", "javascript:alert(1)", "tools.example.test/mcp", "https://", "https:///mcp", "//tools.example.test/mcp",
                    "https://tools.example.test/a b", "https://tools.example.test:notaport/", "https://tools.example.test/\x00", "https://" + "h" * 2050):
            with self.subTest(url[:40]), self.assertRaises(SettingsInvalid):
                parse_value(MCP_CONNECTIONS, [http(url=url)])
        for url in ("http://tools.example.test", "https://tools.example.test:8443/mcp/v1?mode=read&page=2", "HTTPS://tools.example.test/mcp", "http://127.0.0.1:9000/mcp",
                    "https://tools.example.test/mcp?monkey=1"):
            with self.subTest(url):
                self.assertEqual(url, parse_value(MCP_CONNECTIONS, [http(url=url)])[0]["url"])

    def test_declared_tools_are_plain_names_and_health_stays_null(self) -> None:
        """FC-20.5b: the tools a probe found may be accepted into ``declared_tools`` (plain names, at most 500, each once, a started or an address-reached connection); health is never in the settings."""
        self.assertEqual(["read_file", "list.dir:v2", "Search-Text"], parse_value(MCP_CONNECTIONS, [http(declared_tools=["read_file", "list.dir:v2", "Search-Text"])])[0]["declared_tools"])
        self.assertEqual(500, len(parse_value(MCP_CONNECTIONS, [http(declared_tools=[f"tool-{n}" for n in range(500)])])[0]["declared_tools"]))
        self.refused(MCP_CONNECTIONS, [http(declared_tools=[f"tool-{n}" for n in range(501)])], "at most 500")
        self.refused(MCP_CONNECTIONS, [http(declared_tools=["a", "a"])], "same item twice")
        self.refused(MCP_CONNECTIONS, [http(declared_tools=["has space"])], "is not allowed")
        self.refused(MCP_CONNECTIONS, [http(declared_tools=["ghp_" + "a" * 36])], "looks like it holds a secret")
        self.refused(MCP_CONNECTIONS, [http(declared_tools="read-file")], "must be a list")
        self.assertEqual(["read-file"], parse_value(MCP_CONNECTIONS, [stdio(declared_tools=["read-file"])])[0]["declared_tools"])      # FC-20.4b4b: a started program may declare tools too
        self.refused(MCP_CONNECTIONS, [stdio(declared_tools=["a", "a"])], "same item twice")
        self.refused(MCP_CONNECTIONS, [http(health={"ok": True})], "stays null")
        self.assertEqual(([], None), (parse_value(MCP_CONNECTIONS, [http()])[0]["declared_tools"], parse_value(MCP_CONNECTIONS, [http()])[0]["health"]))

    def test_the_stored_form_is_stable_so_a_stored_document_reads_back(self) -> None:
        for key, value in ((SKILLS_REGISTRY, [skill("0" * 64, id="b"), skill("0" * 64, id="a", version=" 2 ")]), (MCP_CONNECTIONS, [http(id="b"), stdio(id="a", name="  Padded  ")])):
            once = parse_value(key, value)
            self.assertEqual(once, parse_value(key, once))
            self.assertEqual(["a", "b"], [item["id"] for item in once])
        self.assertEqual("2", parse_value(SKILLS_REGISTRY, [skill("0" * 64, version=" 2 ")])[0]["version"])
        self.assertEqual("Padded", parse_value(MCP_CONNECTIONS, [stdio(name="  Padded  ")])[0]["name"])

    def test_the_stored_form_names_every_field_in_a_fixed_order(self) -> None:
        self.assertEqual(S.SKILL_FIELDS, tuple(parse_value(SKILLS_REGISTRY, [skill("0" * 64)])[0]))
        self.assertEqual(tuple(name for name in S.MCP_FIELDS if name != "read_only_tools"), tuple(parse_value(MCP_CONNECTIONS, [http()])[0]))          # (the marks key is left out while empty; FC-20.4b1)
        self.assertEqual(S.MCP_FIELDS, tuple(parse_value(MCP_CONNECTIONS, [{**http(), "declared_tools": ["read_file"], "read_only_tools": ["read_file"]}])[0]))


class RegisteringGrantsNothingTests(World):
    def test_registering_changes_no_other_setting_and_turns_nothing_on(self) -> None:
        before = self.store.current()
        self.add_key("tools-key")
        self.change({SKILLS_REGISTRY: [skill(self.digest, status="enabled")], MCP_CONNECTIONS: [stdio(auth_key="tools-key", status="enabled")]})
        after = self.store.current()
        self.assertEqual({key: value for key, value in before.values.items() if key not in (SKILLS_REGISTRY, MCP_CONNECTIONS)},
                         {key: value for key, value in after.values.items() if key not in (SKILLS_REGISTRY, MCP_CONNECTIONS)})
        self.assertEqual(("off", False), (after.state, after.cloud_connections_on))
        self.assertEqual(before.silent_machine, after.silent_machine)

    def test_nothing_but_the_settings_reads_the_registry_so_no_policy_can_change_because_of_it(self) -> None:
        """Phase 1 records and validates only: no sandbox command policy, adapter tool policy, dispatcher or adapter refers to the registry yet (later releases add readers, and this test is then updated)."""
        package = Path(settings_module.__file__).parent
        readers = sorted(path.name for path in package.rglob("*.py") if any(word in path.read_text(encoding="utf-8") for word in ("skill_store", "SKILLS_REGISTRY", "MCP_CONNECTIONS", "skills.registry", "mcp.connections")))
        # FC-20.2 and FC-20.3: the registry's own intents, assignments and command line, and the two places that hand them the skill store to check packages against.
        # FC-20.4a: dispatch.py (it asks the loader to resolve when an attempt is created, and reads the skill store to place the packages), result_transfer_controller.py (the controller's own copy
        # of a transferred result places the same packages so it can be verified) and skill_loading.py (the loader: it resolves the assignments for a task and reads the packages).
        # Still no sandbox command policy, adapter tool policy or runtime module: they receive only the packet's frozen result, never the registry.
        # FC-23.1: skill_commands.py (the approvals of a skill's scripts, checked against the same entry rules) and skill_assets.py (the controller's verified copy of an approved script, read from the store
        # for the command mediator, which is handed it and never imports the store itself).  Still no runtime module and no command policy imports or names the store.
        # FC-23.2 (D-071): skill_adapters.py (the format adapters: it applies the skill store's own package rules to what an adapter returns; pure, no file or store access of its own).
        # FC-25 (D-075): skill_candidates.py (the candidate rule, entry and enable gate: pure), skill_candidate_adoption.py (reads the approved candidate commit, as skill_variant_adoption does) and skill_suggestions.py (reads the registered skills' names and descriptions to suggest one; reading only).
        # FC-34.1 (D-089): agent_configurations.py checks a configuration's skill and tool-server names against the registry's ids when a configuration is registered (names only; it grants nothing).
        # FC-22.6 (D-069): agent_map.py reads registry names for display only (the name of the skill or connection a stopped task names, through skill_store.by_id); it is not a policy, dispatcher or adapter module.
        # FC-20.4b2b2b: tool_gateway_authority.py (the gateway's per-call authority reads the entry, outside runtime/) and tool_names.py (names the store only in its docstring; store-free).
        # FC-45a: starter_skills.py (the shipped starter packages and their pinned digests: it reads the installed files through the skill store's own checks and stores nothing).
        # RC-S1: kube_adapter.py builds the machine adapter and hands the pull adapter a SkillStore, so a managed machine that reports the skills feature can be sent its checked skill files (it grants nothing itself).
        self.assertEqual(["agent_configurations.py", "agent_map.py", "assessment_connections.py", "assessment_intents.py", "capability_views.py", "cli.py", "dispatch.py", "intents.py", "kube_adapter.py", "mcp_probe.py", "registry_intents.py", "result_transfer_controller.py", "settings_import_intent.py", "settings_store.py", "skill_adapt.py", "skill_adapters.py", "skill_assets.py", "skill_assignments.py", "skill_candidate_adoption.py", "skill_candidates.py", "skill_cli.py",
                          "skill_commands.py", "skill_fixtures.py", "skill_lint.py", "skill_loading.py", "skill_store.py", "skill_suggestions.py", "skill_variant_adoption.py", "skill_variants.py", "starter_skills.py", "tool_gateway_authority.py", "tool_names.py"], readers)      # (FC-27.1: assessment_connections and assessment_intents hold the assessment connection setting's own checks and intents; they use the shared entry rules of skill_store and the settings, and are not policy, dispatcher or adapter modules; FC-23.3: skill_fixtures reads a registered skill and its package to run its fixtures in a throwaway root at the command line, and keeps only evidence; it is not policy; FC-20.5a: skill_lint reads a skill's package from the store to check it; FC-20.5b: mcp_probe reads a connection's address and key name to probe it and keeps only evidence; neither is policy; FC-20.6: capability_views builds the read-only dashboard views of the registry, and no policy reads them)
        under_policy = sorted(str(path.relative_to(package)) for path in package.rglob("*.py") if (path.relative_to(package).parts[0] == "runtime" or path.name == "agent_tools.py")
                              and any(word in path.read_text(encoding="utf-8") for word in ("skill_store", "SKILLS_REGISTRY", "MCP_CONNECTIONS", "skills.registry", "mcp.connections")))
        self.assertEqual([], under_policy)
        # FC-23.1 repair: the rule holds transitively too: importing any runtime module loads neither the skill store nor the settings store
        import os
        import subprocess
        import sys
        names = sorted(path.stem for path in (package / "runtime").glob("*.py") if path.stem != "__init__")
        code = ("import importlib, sys\n" + "\n".join(f"importlib.import_module('forgecommand.runtime.{name}')" for name in names)
                + "\nprint(sorted(m for m in ('forgecommand.skill_store', 'forgecommand.settings_store') if m in sys.modules))")
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=180, env={**os.environ, "PYTHONPATH": str(package.parent), "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual("[]", result.stdout.strip(), result.stderr[-500:])
        self.change({SKILLS_REGISTRY: [skill(self.digest, declared_executables=["git", "rm"], status="enabled")]})
        self.assertEqual(["git", "rm"], self.store.current().skills[0]["declared_executables"])      # (declared, recorded, and nothing more)

    def test_the_defaults_name_no_model_vendor_or_workstation(self) -> None:
        text = json.dumps(DEFAULTS).lower()
        for word in ("claude", "codex", "openai", "gemini", "opus", "sonnet", "haiku"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
