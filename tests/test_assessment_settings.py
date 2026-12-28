"""FC-27.1 (D-076, ECO-D-013): the setting ``security.assessment_connections`` (no SQL migration; the schema stays 66 at FC-27.1; FC-27.2 adds migration 067).

* A list, empty by default and never shared; one audited version for a change, with no address and no profile option in the audit; export and import; the generic ``settings set`` refusal.
* The ``PRE_*_KEYS`` pattern: a document stored by the previous release still loads (with no connections), and a document with the new key is none of the shapes an older build accepts.
* The caps hold (50 connections, 50 targets, 10 profiles, 8 KiB for a profile's options) and unknown fields are refused, and a refusal never echoes a value.
* A profile's ``config`` may not name ``target_id`` or ``callback_url`` (at any depth), and a secret-looking value or a secret-named option is refused without being repeated.
* At registration the key must exist, be an API key and be bound to the address's host; entries left as they were are not looked at again; removal is refused while something refers to the connection.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import assessment_connections as A
from forgecommand import settings_store as settings_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.settings_store import ASSESSMENTS, DEFAULTS, KEYS_OPENBAO, SettingsError, SettingsInvalid, SettingsStore, digest_of_values, parse_value
from tests import fast_fixtures

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
OWNER = "ac-0123456789abcdef"
URL = "https://testsecurity.example.test/api"
SECRET = "ghp_" + "a1B2c3D4" * 5


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def entry(**over) -> dict:
    """A valid connection entry (every field given)."""
    fields = {"id": "assess-one", "name": "Assessment one", "owner": OWNER, "scope": "deployment", "url": URL, "auth_key": "ts-key", "targets": ["target-b", "target-a"],
              "profiles": [{"name": "quick-scan", "config": {"tool_configs": [{"tool_id": "tool-one", "config": {"scan_timeout_minutes": 5}}]}}], "status": "registered"}
    fields.update(over)
    return fields


def stored(**over) -> dict:
    return A.canonical_connection(entry(**over))


class RecordTests(unittest.TestCase):
    def test_a_valid_entry_is_stored_with_exactly_its_fields_sorted_and_plain(self) -> None:
        one = stored()
        self.assertEqual(set(A.FIELDS), set(one))
        self.assertEqual(["target-a", "target-b"], one["targets"])
        self.assertEqual("deployment", one["scope"])
        self.assertEqual(one, A.canonical_connection(one))                          # (the stored form is its own canonical form)
        self.assertEqual(["quick-scan"], [item["name"] for item in one["profiles"]])
        many = stored(profiles=[{"name": "b-scan", "config": {}}, {"name": "a-scan", "config": {"x": 1}}])
        self.assertEqual(["a-scan", "b-scan"], [item["name"] for item in many["profiles"]])

    def test_the_scope_is_deployment_or_a_list_of_projects_and_one_project_string_is_a_list_of_one(self) -> None:
        self.assertEqual(["project:acme/app"], stored(scope="project:acme/app")["scope"])
        self.assertEqual(["project:acme/app", "project:acme/site"], stored(scope=["project:acme/site", "project:acme/app"])["scope"])
        for bad in ([], "everyone", ["deployment"], ["project:acme/app", "project:acme/app"], ["project:"], ["project:acme/app", 7], None, 7, [f"project:p{n}" for n in range(51)]):
            with self.subTest(scope=bad), self.assertRaises(A.AssessmentInvalid):
                stored(scope=bad)
        self.assertEqual(["acme/app"], A.projects_of(["project:acme/app"]))
        self.assertIsNone(A.projects_of("deployment"))
        self.assertIsNone(A.projects_of(["deployment"]))            # (anything that is not a checked project list is judged as deployment-wide: fail closed)

    def test_the_address_must_end_in_api_with_no_query_fragment_or_credential(self) -> None:
        self.assertEqual("http://127.0.0.1:8000/api", stored(url="http://127.0.0.1:8000/api")["url"])
        self.assertEqual("https://example.test/prefix/api", stored(url="https://example.test/prefix/api")["url"])
        for bad in ("https://testsecurity.example.test", "https://testsecurity.example.test/", "https://testsecurity.example.test/api/", "https://testsecurity.example.test/api/v1",
                    "https://testsecurity.example.test/api?x=1", "https://testsecurity.example.test/api#frag", "ftp://testsecurity.example.test/api", "https://user:pass@testsecurity.example.test/api",
                    "https://testsecurity.example.test/api?token=abc", "/api", "", None, 5):
            with self.subTest(url=bad), self.assertRaises(A.AssessmentInvalid):
                stored(url=bad)
        with self.assertRaisesRegex(A.AssessmentInvalid, "ends in /api"):
            stored(url="https://testsecurity.example.test/")

    def test_the_key_is_required_and_is_a_name(self) -> None:
        for bad in (None, "", "Not A Name", "x" * 49, 7):
            with self.subTest(auth_key=bad), self.assertRaises(A.AssessmentInvalid):
                stored(auth_key=bad)
        raw = entry()
        del raw["auth_key"]
        with self.assertRaisesRegex(A.AssessmentInvalid, "auth_key.*required"):
            A.canonical_connection(raw)

    def test_targets_are_one_to_fifty_plain_ids_each_once(self) -> None:
        self.assertEqual(50, len(stored(targets=[f"target-{n}" for n in range(50)])["targets"]))
        self.assertEqual(["x" * 64], stored(targets=["x" * 64])["targets"])
        for bad in ([], [f"target-{n}" for n in range(51)], ["a", "a"], ["x" * 65], ["has space"], ["-start"], [7], "target-a", None, [SECRET], ["../x"]):
            with self.subTest(targets=bad), self.assertRaises(A.AssessmentInvalid):
                stored(targets=bad)

    def test_profiles_are_one_to_ten_with_unique_names_and_exactly_name_and_config(self) -> None:
        ten = [{"name": f"scan-{n}", "config": {}} for n in range(10)]
        self.assertEqual(10, len(stored(profiles=ten)["profiles"]))
        for bad in ([], [*ten, {"name": "scan-x", "config": {}}], [{"name": "a", "config": {}}, {"name": "a", "config": {}}], [{"name": "a"}], [{"config": {}}], [{"name": "a", "config": []}],
                    [{"name": "a", "config": "text"}], [{"name": "has space", "config": {}}], [{"name": "a", "config": {}, "extra": 1}], ["text"], None, {"name": "a", "config": {}}):
            with self.subTest(profiles=bad), self.assertRaises(A.AssessmentInvalid):
                stored(profiles=bad)

    def test_a_profiles_options_may_not_name_a_target_or_a_callback_at_any_depth(self) -> None:
        for config in ({"target_id": "x"}, {"Callback_URL": "https://example.test/hook"}, {"tool_configs": [{"tool_id": "t", "config": {"target_id": "x"}}]},
                       {"a": {"b": [{"callback_url": None}]}}):
            with self.subTest(config=config), self.assertRaises(A.AssessmentInvalid) as caught:
                stored(profiles=[{"name": "a", "config": config}])
            self.assertIn("never holds", str(caught.exception))
        self.assertEqual({"target": "x", "callbacks": 2}, stored(profiles=[{"name": "a", "config": {"target": "x", "callbacks": 2}}])["profiles"][0]["config"])

    def test_forbidden_names_are_compared_normalised(self) -> None:
        for name in (" target_id", "target-id", "callback_url ", "Callback-Url", "TARGET-ID"):
            with self.subTest(name=name), self.assertRaises(A.AssessmentInvalid):
                stored(profiles=[{"name": "a", "config": {"tool_configs": [{"tool_id": "t", "config": {name: "x"}}]}}])
        self.assertEqual("target_id", A.forbidden_key_path({"a": [{"b": {" Target-ID": 1}}]}))
        self.assertIsNone(A.forbidden_key_path({"a": [{"targets": 1}]}))

    def test_a_profile_is_plain_data_within_8_kib_and_a_bounded_depth(self) -> None:
        ok = {"text": "x" * 8000}
        self.assertEqual(ok, stored(profiles=[{"name": "a", "config": ok}])["profiles"][0]["config"])
        deep: dict = {}
        node = deep
        for _ in range(A.MAX_CONFIG_DEPTH + 2):
            node["n"] = {}
            node = node["n"]
        wide = {f"k{n}": n for n in range(A.MAX_CONFIG_NODES + 5)}
        for label, config in (("too big", {"a": "x" * 5000, "b": "y" * 5000}), ("too deep", deep), ("too many values", wide), ("not plain data", {"a": object()}), ("not a number", {"a": float("nan")}),
                              ("a long name", {"n" * 101: 1}), ("an int key", {1: "x"})):
            with self.subTest(label), self.assertRaises(A.AssessmentInvalid):
                stored(profiles=[{"name": "a", "config": config}])

    def test_a_secret_looking_value_or_a_secret_named_option_is_refused_without_being_repeated(self) -> None:
        for label, config in (("a token value", {"note": SECRET}), ("nested value", {"a": [{"b": f"token={SECRET}"}]}), ("a password option", {"password": "hunter2-hunter2"}),
                              ("an api key option", {"api_key": "plainvalue123"}), ("a secret name", {SECRET: 1})):
            with self.subTest(label), self.assertRaises(A.AssessmentInvalid) as caught:
                stored(profiles=[{"name": "a", "config": config}])
            self.assertIn("secret", str(caught.exception))
            for fragment in (SECRET, "hunter2", "plainvalue123"):
                self.assertNotIn(fragment, str(caught.exception))
        self.assertEqual({"api_key": ""}, stored(profiles=[{"name": "a", "config": {"api_key": ""}}])["profiles"][0]["config"])      # (an empty option holds no secret)
        with self.assertRaises(A.AssessmentInvalid) as caught:
            stored(name=SECRET)
        self.assertNotIn(SECRET, str(caught.exception))

    def test_unknown_fields_a_wrong_status_and_a_wrong_shape_are_refused(self) -> None:
        with self.assertRaisesRegex(A.AssessmentInvalid, "no field called"):
            A.canonical_connection({**entry(), "health": None})
        with self.assertRaisesRegex(A.AssessmentInvalid, "no field called"):
            A.canonical_connection({**entry(), "kind": "external-http"})
        for status in ("validated", "on", None, 3):
            with self.subTest(status=status), self.assertRaises(A.AssessmentInvalid):
                stored(status=status)
        for status in A.STATUSES:
            self.assertEqual(status, stored(status=status)["status"])
        self.assertEqual("registered", A.canonical_connection({k: v for k, v in entry().items() if k != "status"})["status"])
        for bad in ("text", None, 7, ["a"]):
            with self.subTest(entry=bad), self.assertRaises(A.AssessmentInvalid):
                A.canonical_connection(bad)

    def test_the_list_is_sorted_has_unique_ids_and_is_capped_at_fifty(self) -> None:
        many = [entry(id=f"c-{n:02d}") for n in range(50)]
        self.assertEqual(50, len(A.canonical_connections(list(reversed(many)))))
        self.assertEqual([f"c-{n:02d}" for n in range(50)], [item["id"] for item in A.canonical_connections(list(reversed(many)))])
        with self.assertRaisesRegex(A.AssessmentInvalid, "at most 50"):
            A.canonical_connections([*many, entry(id="c-99")])
        with self.assertRaisesRegex(A.AssessmentInvalid, "used twice"):
            A.canonical_connections([entry(), entry()])
        with self.assertRaises(A.AssessmentInvalid):
            A.canonical_connections({"id": "x"})
        self.assertEqual([], A.canonical_connections([]))

    def test_the_list_byte_guard_refuses_a_list_that_is_too_large(self) -> None:
        big = {"text": "x" * 8000}
        heavy = [entry(id=f"c-{n:02d}", profiles=[{"name": f"p-{m}", "config": big} for m in range(10)]) for n in range(3)]
        with self.assertRaisesRegex(A.AssessmentInvalid, "too large to keep"):
            A.canonical_connections(heavy)

    def test_words_audit_and_change_lines_never_hold_an_address_or_a_profiles_options(self) -> None:
        one = stored(profiles=[{"name": "quick-scan", "config": {"marker": "PROFILE-OPTION"}}])
        self.assertEqual("none", A.words_connections([]))
        self.assertIn("assess-one (registered)", A.words_connections([one]))
        audit = json.dumps(A.audit_summary([one]))
        for fragment in ("example.test", "PROFILE-OPTION", "target-a"):
            self.assertNotIn(fragment, audit)
        self.assertIn("quick-scan", audit)
        self.assertIn("ts-key", audit)
        self.assertEqual(2, A.audit_summary([one])["entries"][0]["targets"])
        lines = A.change_lines([], [one])
        self.assertEqual(1, len(lines))
        self.assertIn("2 targets", lines[0])
        self.assertTrue(A.change_lines([one], []) and A.change_lines([one], [])[0].startswith("Remove the assessment connection"))
        self.assertEqual([], A.change_lines([one], [one]))
        self.assertEqual("the whole deployment", A.scope_words("deployment"))
        self.assertIn("acme/app", A.scope_words(["project:acme/app"]))

    def test_referrers_has_no_referrer_yet(self) -> None:
        self.assertEqual([], A.referrers({}, "assess-one"))


class SettingsWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.store = SettingsStore(self.db)
        self.add_key("ts-key")

    def add_key(self, name: str, *, hosts: tuple[str, ...] = ("testsecurity.example.test",), purpose: str = "api") -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES(?,'encrypted','{}',?,'e1','t','admin','t','admin',?)", (name, json.dumps(list(hosts)), purpose))
            connection.commit()

    def remove_key(self, name: str) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("DELETE FROM api_keys WHERE name=?", (name,))
            connection.commit()

    def change(self, updates: dict, *, store: SettingsStore | None = None) -> dict:
        store = store or self.store
        return store.change(updates, based_on=store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def insert_version(self, document: dict) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("INSERT INTO controller_settings_versions VALUES(1,?,?,0,'t','setup','x')", (json.dumps(document, sort_keys=True, separators=(",", ":")), digest_of_values(document)))
            connection.commit()


class SettingTests(SettingsWorld):
    def test_the_default_is_an_empty_list_that_is_never_shared_and_has_words(self) -> None:
        record = self.store.current()
        self.assertEqual("security.assessment_connections", ASSESSMENTS)
        self.assertEqual([], DEFAULTS[ASSESSMENTS])
        self.assertEqual([], record.assessment_connections)
        self.assertIn(ASSESSMENTS, settings_module.SETTING_WORDS)
        self.assertIn(ASSESSMENTS, settings_module.STRUCTURED_KEYS)
        self.assertEqual("none", settings_module.value_words(ASSESSMENTS, []))
        record.values[ASSESSMENTS].append("changed")
        self.assertEqual([], self.store.current().values[ASSESSMENTS])
        self.assertEqual([], DEFAULTS[ASSESSMENTS])
        self.assertEqual(CURRENT_SCHEMA_VERSION, self.db.query("PRAGMA user_version")[0][0])  # reading this document setting leaves the database at the supported schema

    def test_a_connection_round_trips_and_is_one_audited_version_with_no_address_or_option_in_the_audit(self) -> None:
        one = stored(profiles=[{"name": "quick-scan", "config": {"marker": "PROFILE-OPTION"}}])
        done = self.change({ASSESSMENTS: [one]})
        self.assertEqual([ASSESSMENTS], done["changed"])
        self.assertEqual([one], self.store.current().assessment_connections)
        audit = json.dumps(self.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY rowid DESC LIMIT 1")[0][0])
        self.assertIn("assess-one", audit)
        self.assertIn("ts-key", audit)
        for fragment in ("example.test", "PROFILE-OPTION"):
            self.assertNotIn(fragment, audit)
        plan = self.store.plan({ASSESSMENTS: []})
        self.assertTrue(any(line.startswith("Remove the assessment connection") for line in plan.lines))
        added = self.store.plan({ASSESSMENTS: [stored(id="assess-two")]})
        self.assertTrue(any("only a record" in note and "assessments.probe" in note for note in added.notes))
        self.assertTrue(any("Agents never call the service" in note for note in added.notes))

    def test_settings_set_refuses_the_key_with_the_generic_message(self) -> None:
        with self.assertRaisesRegex(SettingsInvalid, "list of assessment connections"):
            parse_value("security.assessment_connections", "on")
        source = (SOURCE / "cli.py").read_text()
        block = source[source.index('elif verb == "set":'):source.index("else:   # import")]
        self.assertNotIn("ASSESSMENTS", block)                       # (no special-case: the generic "not a setting this controller has" message answers it)
        self.assertNotIn("security.assessment_connections", block)
        self.assertIn("is not a setting this controller has", block)

    def test_export_import_and_an_import_of_an_earlier_version_remove_the_connection(self) -> None:
        before = self.store.export()
        self.assertEqual([], before["settings"][ASSESSMENTS])
        one = stored()
        self.change({ASSESSMENTS: [one]})
        exported = self.store.export()
        self.assertEqual([one], exported["settings"][ASSESSMENTS])
        earlier = copy.deepcopy(before)
        earlier["version"] = self.store.current().version                 # (an export made before the registration, edited to be based on the current version, as the command line asks)
        done = self.store.import_document(earlier, actor="Alex", reason="rolled back")
        self.assertEqual([ASSESSMENTS], done["changed"])
        self.assertEqual([], self.store.current().assessment_connections)
        again = self.store.export()
        again["settings"][ASSESSMENTS] = [one]
        self.assertEqual([ASSESSMENTS], self.store.import_document(again, actor="Alex", reason="restored")["changed"])
        self.assertEqual([one], self.store.current().assessment_connections)

    def test_an_import_is_judged_by_the_same_rules_as_a_change(self) -> None:
        exported = self.store.export()
        exported["settings"][ASSESSMENTS] = [stored(auth_key="no-such-key")]
        with self.assertRaisesRegex(SettingsError, "does not exist"):
            self.store.import_document(exported, actor="Alex", reason="restored")
        exported["settings"][ASSESSMENTS] = [{**stored(), "extra": 1}]
        with self.assertRaises(SettingsError):
            self.store.import_document(exported, actor="Alex", reason="restored")
        self.assertEqual([], self.store.current().assessment_connections)

    def test_a_document_stored_by_the_previous_release_still_loads_with_no_connections(self) -> None:
        before = {key: value for key, value in DEFAULTS.items() if key not in (ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP)}
        self.assertEqual(settings_module.PRE_ASSESSMENTS_KEYS, frozenset(before))
        self.insert_version(before)
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        self.assertEqual([], record.assessment_connections)
        self.assertEqual(digest_of_values(before), record.digest)
        self.change({ASSESSMENTS: [stored()]})
        self.assertIn(ASSESSMENTS, json.loads(self.db.query("SELECT document_json FROM controller_settings_versions WHERE version=2")[0][0]))

    def test_an_older_build_refuses_a_document_that_has_the_key(self) -> None:
        """The previous build accepted exactly the key sets below; the document stored now is none of them, so that build fails closed (export before upgrading, import after a rollback)."""
        earlier = [settings_module.PRE_ASSESSMENTS_KEYS, settings_module.PRE_VARIANTS_KEYS, settings_module.PRE_COMMAND_APPROVALS_KEYS, settings_module.PRE_STOP_KEYS,
                   settings_module.PRE_ASSIGNMENTS_KEYS, settings_module.PRE_SKILLS_KEYS, settings_module.PRE_RESTARTS_KEYS, settings_module.PRE_REMOTE_KEYS, settings_module.PRE_KEYS_KEYS,
                   settings_module.PRE_JOBS_KEYS, settings_module.LEGACY_KEYS]
        self.change({ASSESSMENTS: [stored()]})
        document = set(json.loads(self.db.query("SELECT document_json FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0][0]))
        self.assertEqual({ASSESSMENTS, settings_module.CALLBACK_HTTP, *settings_module.AGENT_KEYS, settings_module.UNATTENDED_RENEWAL, settings_module.PROJECT_CACHE_CAP}, document - settings_module.PRE_ASSESSMENTS_KEYS)
        self.assertNotIn(document, [set(shape) for shape in earlier[1:]])          # (every shape an older build accepted: none is this document)
        self.assertEqual(settings_module.PRE_VARIANTS_KEYS | {settings_module.VARIANTS}, settings_module.PRE_ASSESSMENTS_KEYS)

    def test_unknown_fields_secrets_duplicates_and_the_cap_are_refused_through_the_store(self) -> None:
        one = stored()
        with self.assertRaisesRegex(SettingsInvalid, "no field called"):
            self.change({ASSESSMENTS: [{**one, "extra": "x"}]})
        with self.assertRaises(SettingsInvalid) as caught:
            self.change({ASSESSMENTS: [{**one, "profiles": [{"name": "a", "config": {"note": SECRET}}]}]})
        self.assertNotIn(SECRET, str(caught.exception))
        with self.assertRaisesRegex(SettingsInvalid, "used twice"):
            self.change({ASSESSMENTS: [one, one]})
        with self.assertRaisesRegex(SettingsInvalid, "at most 50"):
            self.change({ASSESSMENTS: [stored(id=f"c-{n:02d}") for n in range(51)]})
        with self.assertRaisesRegex(SettingsInvalid, "never holds"):
            self.change({ASSESSMENTS: [{**one, "profiles": [{"name": "a", "config": {"target_id": "x"}}]}]})
        self.assertEqual(0, self.store.current().version)           # (nothing was stored)


class KeyRuleTests(SettingsWorld):
    """At registration the key must exist, be an API key and be bound to the address's host: judged for every change, whoever sends it."""

    def test_a_key_that_does_not_exist_is_refused_with_the_command_that_adds_it(self) -> None:
        with self.assertRaises(SettingsError) as caught:
            self.change({ASSESSMENTS: [stored(auth_key="no-such-key")]})
        self.assertIn("names the stored key `no-such-key`, which does not exist", str(caught.exception))
        self.assertIn("forgecommand secrets add no-such-key --source encrypted --host testsecurity.example.test", str(caught.exception))
        self.assertEqual([], self.store.current().assessment_connections)

    def test_an_ssh_key_is_refused(self) -> None:
        self.add_key("machine-key", purpose="ssh")
        with self.assertRaisesRegex(SettingsError, "SSH key"):
            self.change({ASSESSMENTS: [stored(auth_key="machine-key")]})

    def test_a_key_bound_to_another_host_is_refused_with_the_command_that_rebinds_it(self) -> None:
        self.add_key("other-key", hosts=("other.example.test",))
        with self.assertRaises(SettingsError) as caught:
            self.change({ASSESSMENTS: [stored(auth_key="other-key")]})
        self.assertIn("is at testsecurity.example.test, but the stored key `other-key` may be sent only to other.example.test", str(caught.exception))
        self.assertIn("forgecommand secrets rotate other-key --host testsecurity.example.test", str(caught.exception))
        self.add_key("two-hosts", hosts=("other.example.test", "testsecurity.example.test"))
        self.change({ASSESSMENTS: [stored(auth_key="two-hosts")]})
        self.assertEqual("two-hosts", self.store.current().assessment_connections[0]["auth_key"])

    def test_a_key_bound_to_the_host_is_accepted_and_the_port_does_not_matter(self) -> None:
        self.change({ASSESSMENTS: [stored(url="https://testsecurity.example.test:8443/api")]})
        self.assertEqual(1, len(self.store.current().assessment_connections))

    def test_changing_the_address_checks_the_key_against_the_new_host(self) -> None:
        self.change({ASSESSMENTS: [stored()]})
        with self.assertRaisesRegex(SettingsError, "may be sent only to testsecurity.example.test"):
            self.change({ASSESSMENTS: [stored(url="https://elsewhere.example.test/api")]})

    def test_an_entry_left_as_it_was_is_not_looked_at_again_so_a_removed_key_never_makes_the_settings_unreadable(self) -> None:
        self.change({ASSESSMENTS: [stored(), stored(id="assess-two")]})
        self.remove_key("ts-key")
        self.add_key("second-key")
        self.change({ASSESSMENTS: [stored(), stored(id="assess-two", auth_key="second-key")]})        # (the first is as it was: not judged again)
        record = self.store.current()
        self.assertTrue(record.readable, record.problem)
        with self.assertRaisesRegex(SettingsError, "does not exist"):
            self.change({ASSESSMENTS: [stored(name="Renamed"), stored(id="assess-two", auth_key="second-key")]})      # (a changed entry is)

    def test_a_key_that_cannot_be_looked_up_is_refused_and_nothing_is_assumed(self) -> None:
        with patch("forgecommand.key_rules.hosts_in", side_effect=sqlite3.OperationalError("locked")):
            with self.assertRaisesRegex(SettingsError, "could not be looked up here"):
                self.change({ASSESSMENTS: [stored()]})
        self.assertEqual([], self.store.current().assessment_connections)

    def test_the_key_the_controller_logs_in_to_the_key_store_with_is_never_sent_to_a_service(self) -> None:
        self.add_key("role-key", hosts=("vault.example.test",))
        self.add_key("secret-key", hosts=("vault.example.test",))
        self.add_key("shared-host-key", hosts=("vault.example.test", "testsecurity.example.test"))
        self.change({ASSESSMENTS: [stored(auth_key="shared-host-key")]})
        login = {"address": "https://vault.example.test", "role_id_key": "shared-host-key", "secret_id_key": "secret-key"}
        with self.assertRaisesRegex(SettingsError, "logs in to the key store with"):
            self.change({KEYS_OPENBAO: login})
        self.assertIsNone(self.store.current().values[KEYS_OPENBAO])

    def test_a_connection_that_something_refers_to_cannot_be_removed(self) -> None:
        self.change({ASSESSMENTS: [stored(), stored(id="assess-two")]})
        self.change({ASSESSMENTS: [stored(id="assess-two")]})                  # (nothing refers to it in FC-27.1: it can be removed)
        with patch("forgecommand.assessment_connections.referrers", return_value=["a plan step named `check`"]):
            with self.assertRaises(SettingsError) as caught:
                self.change({ASSESSMENTS: []})
        self.assertIn("still referred to (a plan step named `check`)", str(caught.exception))
        self.assertIn("Nothing was changed", str(caught.exception))
        self.assertEqual(["assess-two"], [item["id"] for item in self.store.current().assessment_connections])


if __name__ == "__main__":
    unittest.main()
