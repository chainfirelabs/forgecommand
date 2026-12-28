"""Stage 17a.5 (D-027 addendum, D-028, D-035): the two settings this stage adds, and the admin changes that turn the identity provider on, test it and turn it off.

``cloud.new_projects_default`` is local unless an administrator says cloud, and only chooses what the request form shows first.  ``sign_in.oidc`` is off unless an administrator
configures it; it is a structured value, validated conservatively, kept with the exact-key-set and digest guarantees of the versioned store, tested before it is saved, and free
of any secret everywhere it is kept.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from forgecommand import oidc
from forgecommand.database import Database
from forgecommand.settings_store import (
    CONNECTIONS, DEFAULTS, LOCK, NEW_PROJECTS_DEFAULT, OUTDATED, SIGN_IN_OIDC, SettingsInvalid, SettingsOutdated, SettingsStore, digest_of_values, parse_value,
)
from tests import fast_fixtures
from tests.oidc_world import CLIENT_SECRET, OidcWorld, certificates

CONFIG = {"issuer": "https://id.example.test", "client_id": "forgecommand", "client_secret_source": "systemd:forgecommand-oidc", "label": "Example ID",
          "admin_groups": ["forge-admins"], "operator_groups": ["forge-operators"]}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()
        self.store = SettingsStore(self.db)

    def change(self, updates: dict, **kwargs) -> dict:
        return self.store.change(updates, based_on=self.store.current().version, actor="Alex", reason="test", may_remove_lock=kwargs.get("remove_lock", False))

    def test_the_defaults_keep_new_projects_unselected_and_the_provider_off(self) -> None:
        record = self.store.current()
        self.assertEqual({CONNECTIONS: "off", LOCK: False, NEW_PROJECTS_DEFAULT: "local", SIGN_IN_OIDC: None, "models.connections": [], "jobs.assignments": {}, "keys.admin_entry": "off", "keys.openbao": None, "remote.silent_machine": "retry", "remote.service_restarts": "off", "skills.registry": [], "mcp.connections": [], "capabilities.assignments": [], "work.stop_unconfirmed_after_seconds": 120, "skills.command_approvals": [], "skills.variants": [], "security.assessment_connections": [], "jobs.callback_plain_http": "off", "qualification.unattended_renewal": "off", "agents.configurations_enabled": "off", "agents.configurations": [], "agents.selection": {"bindings": [], "fallback_to_baseline": []}, "workers.project_cache_cap_bytes": 10737418240}, record.values)
        self.assertEqual(("local", None), (record.new_projects_default, record.oidc))

    def test_the_new_project_default_is_local_or_cloud_and_nothing_else(self) -> None:
        for value in ("maybe", True, 1, None, "", "on"):
            with self.assertRaises(SettingsInvalid) as raised:
                parse_value(NEW_PROJECTS_DEFAULT, value)
            self.assertIn("either local or cloud", str(raised.exception))
            self.assertIn("Nothing was changed", str(raised.exception))
        self.assertEqual("cloud", parse_value(NEW_PROJECTS_DEFAULT, " Cloud "))
        done = self.change({NEW_PROJECTS_DEFAULT: "cloud"})
        self.assertEqual(("cloud", [NEW_PROJECTS_DEFAULT]), (done["settings"][NEW_PROJECTS_DEFAULT], done["changed"]))
        self.assertEqual("cloud", self.store.current().new_projects_default)
        self.assertEqual(["cloud.new_projects_default: local (the request form does not pre-select cloud; the person chooses) → cloud (the request form pre-selects cloud planning and review)"],
                         self.store.history()[0]["changes"])
        self.assertIn("no longer pre-selects", " ".join(self.store.plan({NEW_PROJECTS_DEFAULT: "local"}).notes))
        self.change({NEW_PROJECTS_DEFAULT: "local"})
        self.assertIn("confirms it", " ".join(self.store.plan({NEW_PROJECTS_DEFAULT: "cloud"}).notes))

    def test_the_new_project_default_does_not_depend_on_or_change_the_cloud_switches(self) -> None:
        self.change({LOCK: True})
        done = self.change({NEW_PROJECTS_DEFAULT: "cloud"})
        self.assertEqual((True, "off", "cloud"), (done["settings"][LOCK], done["settings"][CONNECTIONS], done["settings"][NEW_PROJECTS_DEFAULT]))     # a preference, not a permission
        self.assertFalse(self.store.current().cloud_connections_on)

    def test_a_document_stored_by_stage_17a3_is_still_read_and_keeps_its_digest(self) -> None:
        legacy = {CONNECTIONS: "on", LOCK: False}
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(1,?,?,0,'t','Alex','legacy')",
                               (json.dumps(legacy, sort_keys=True, separators=(",", ":")), digest_of_values(legacy)))
        record = self.store.current()
        self.assertEqual((True, "on", "local", None), (record.readable, record.values[CONNECTIONS], record.new_projects_default, record.oidc))
        self.assertEqual(digest_of_values(legacy), record.digest)
        done = self.change({NEW_PROJECTS_DEFAULT: "cloud"})                              # the next version holds every setting
        self.assertEqual({CONNECTIONS: "on", LOCK: False, NEW_PROJECTS_DEFAULT: "cloud", SIGN_IN_OIDC: None, "models.connections": [], "jobs.assignments": {}, "keys.admin_entry": "off", "keys.openbao": None, "remote.silent_machine": "retry", "remote.service_restarts": "off", "skills.registry": [], "mcp.connections": [], "capabilities.assignments": [], "work.stop_unconfirmed_after_seconds": 120, "skills.command_approvals": [], "skills.variants": [], "security.assessment_connections": [], "jobs.callback_plain_http": "off", "qualification.unattended_renewal": "off", "agents.configurations_enabled": "off", "agents.configurations": [], "agents.selection": {"bindings": [], "fallback_to_baseline": []}, "workers.project_cache_cap_bytes": 10737418240}, json.loads(self.db.query("SELECT document_json FROM controller_settings_versions WHERE version=2")[0][0]))
        self.assertEqual(["cloud.new_projects_default: local (the request form does not pre-select cloud; the person chooses) → cloud (the request form pre-selects cloud planning and review)"],
                         self.store.history()[0]["changes"])
        self.assertEqual([], self.store.history()[1]["changes"][1:])

    def test_a_stored_document_with_a_missing_unknown_or_non_canonical_key_is_unreadable(self) -> None:
        full = {**DEFAULTS}
        cases = {"one key": {CONNECTIONS: "on"}, "unknown key": {**full, "cloud.x": "on"}, "bad default": {**full, NEW_PROJECTS_DEFAULT: "sometimes"},
                 "oidc as text": {**full, SIGN_IN_OIDC: "yes"}, "oidc not canonical": {**full, SIGN_IN_OIDC: {**CONFIG}}}
        for name, document in cases.items():
            with self.subTest(name):
                with self.db.transaction() as connection:
                    version = (connection.execute("SELECT COALESCE(MAX(version),0) FROM controller_settings_versions").fetchone()[0]) + 1
                    connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(?,?,?,?, 't','Alex','x')",
                                       (version, json.dumps(document, sort_keys=True, separators=(",", ":")), digest_of_values(document), version - 1))
                record = self.store.current()
                self.assertFalse(record.readable, name)
                self.assertEqual("unreadable", record.state)
                self.assertFalse(record.cloud_connections_on)
                self.assertEqual("local", record.new_projects_default)                      # unreadable: nothing is pre-selected
                self.assertIsNone(record.oidc)                                              # unreadable: no provider sign-in

    def test_the_provider_setting_is_canonical_validated_and_versioned(self) -> None:
        with self.assertRaises(SettingsInvalid) as raised:
            parse_value(SIGN_IN_OIDC, "on")
        self.assertIn("forgecommand sign-in oidc configure", str(raised.exception))
        self.assertIsNone(parse_value(SIGN_IN_OIDC, "off"))
        self.assertIsNone(parse_value(SIGN_IN_OIDC, None))
        with self.assertRaises(SettingsInvalid) as raised:
            parse_value(SIGN_IN_OIDC, {**CONFIG, "issuer": "http://id.example.test"})
        self.assertIn("https://", str(raised.exception))
        done = self.change({SIGN_IN_OIDC: CONFIG})
        stored = done["settings"][SIGN_IN_OIDC]
        self.assertEqual(oidc.canonical_config(CONFIG), stored)
        self.assertEqual(stored, self.store.current().oidc)
        self.assertEqual(stored, parse_value(SIGN_IN_OIDC, stored))                       # canonical in, canonical out
        self.assertLess(len(self.db.query("SELECT document_json FROM controller_settings_versions WHERE version=1")[0][0]), 4096)
        self.assertEqual(["sign_in.oidc: off → on (sign in with Example ID at https://id.example.test)"], self.store.history()[0]["changes"])
        again = self.change({SIGN_IN_OIDC: CONFIG})
        self.assertTrue(again["unchanged"])
        off = self.change({SIGN_IN_OIDC: None})
        self.assertEqual((2, None), (off["version"], off["settings"][SIGN_IN_OIDC]))

    def test_the_audit_row_names_the_provider_and_the_digest_never_the_whole_setting(self) -> None:
        self.change({SIGN_IN_OIDC: CONFIG})
        (row,) = self.db.query("SELECT * FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED'")
        details = json.loads(row["details_json"])
        change = details["changes"][SIGN_IN_OIDC]
        self.assertIsNone(change["was"])
        self.assertEqual({"on": True, "issuer": "https://id.example.test", "label": "Example ID", "digest": oidc.config_digest(oidc.canonical_config(CONFIG))}, change["now"])
        self.assertNotIn("forgecommand-oidc", row["details_json"])
        self.assertNotIn("forge-admins", row["details_json"])

    def test_the_plan_describes_the_provider_change_field_by_field_without_a_secret(self) -> None:
        plan = self.store.plan({SIGN_IN_OIDC: CONFIG})
        text = "\n".join([*plan.lines, *plan.notes])
        for words in ("off → on (sign in with Example ID", "Provider address (issuer): https://id.example.test", "Client id: forgecommand", "systemd:forgecommand-oidc",
                      "Groups that become Admin: forge-admins", "Groups that become Operator: forge-operators", "button above the password form", "Password and access-token sign-in keep working",
                      "their role comes from their groups at every sign-in"):
            self.assertIn(words, text)
        self.change({SIGN_IN_OIDC: CONFIG})
        plan = self.store.plan({SIGN_IN_OIDC: {**CONFIG, "label": "Other ID", "issuer": "https://login.example.test"}})
        text = "\n".join([*plan.lines, *plan.notes])
        self.assertIn("Button label: Example ID → Other ID", text)
        self.assertNotIn("Client id", text)                                                   # only what changes
        self.assertIn("everyone signed in through the earlier provider is signed out", text)
        off = self.store.plan({SIGN_IN_OIDC: None})
        self.assertIn("Everyone signed in through the identity provider is signed out", " ".join(off.notes))

    def test_export_and_import_carry_the_new_settings_and_never_a_secret(self) -> None:
        self.change({NEW_PROJECTS_DEFAULT: "cloud", SIGN_IN_OIDC: CONFIG})
        document = self.store.export()
        self.assertEqual("cloud", document["settings"][NEW_PROJECTS_DEFAULT])
        self.assertNotIn(CLIENT_SECRET, json.dumps(document))
        edited = {**document, "settings": {NEW_PROJECTS_DEFAULT: "local"}}
        plan, updates = self.store.import_plan(edited)
        self.assertEqual((NEW_PROJECTS_DEFAULT,), plan.changed)
        done = self.store.import_document(edited, actor="Alex", reason="import")
        self.assertEqual("local", done["settings"][NEW_PROJECTS_DEFAULT])
        self.assertEqual(oidc.canonical_config(CONFIG), done["settings"][SIGN_IN_OIDC])
        with self.assertRaises(SettingsOutdated):
            self.store.import_document(edited, actor="Alex", reason="import again")

    def test_a_provider_setting_that_does_not_match_its_digest_makes_the_record_unreadable(self) -> None:
        self.change({SIGN_IN_OIDC: CONFIG})
        document = {**self.store.current().values}
        document[SIGN_IN_OIDC] = {**document[SIGN_IN_OIDC], "issuer": "https://evil.example.test"}
        with self.db.transaction() as connection:                                          # a new version whose document was changed after its digest was made
            connection.execute("INSERT INTO controller_settings_versions(version,document_json,document_digest,based_on,changed_at,changed_by,reason) VALUES(2,?,?,1,'t','x','x')",
                               (json.dumps(document, sort_keys=True, separators=(",", ":")), digest_of_values(self.store.current().values)))
        record = self.store.current()
        self.assertFalse(record.readable)
        self.assertIn("digest", record.problem)
        self.assertIsNone(record.oidc)
        self.assertEqual("local", record.new_projects_default)


class AdminWorldTests(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session("alex-phone")[0])

    def set_params(self, **changes) -> dict:
        """What the admin page sends: only the fields that do not decide where the secret goes, and the settings version the page looked at."""
        return {**changes, "based_on": self.settings_version()}

    def test_the_new_project_default_is_an_admin_change_with_a_preview_a_digest_and_an_audit_row(self) -> None:
        version = self.settings_version()
        status, shown = self.preview("alex-phone", "admin.cloud.set_new_projects_default", "cloud", {"value": "cloud", "based_on": version})
        self.assertEqual(200, status, shown)
        self.assertEqual("Pre-select cloud planning and review for new projects", shown["preview"]["title"])
        self.assertIn("local (the request form does not pre-select cloud; the person chooses) → cloud", shown["preview"]["changes"][0])
        self.assertIsNone(shown["preview"]["blocked"])
        body = self.must("alex-phone", "admin.cloud.set_new_projects_default", "cloud", {"value": "cloud", "based_on": version})
        self.assertEqual("cloud", body["result"]["settings"][NEW_PROJECTS_DEFAULT])
        self.assertEqual("cloud", self.service.admin.settings.current().new_projects_default)
        self.assertEqual("alex-phone", self.audit("CLOUD_SETTINGS_CHANGED")[-1]["actor"])
        status, shown = self.preview("alex-phone", "admin.cloud.set_new_projects_default", "cloud", {"value": "local", "based_on": version})        # the page is one version behind
        self.assertEqual(OUTDATED, shown["preview"]["blocked"])
        envelope = self.service.new_envelope("admin.cloud.set_new_projects_default", "cloud", {"value": "local", "based_on": version}, idempotency_key="stale-1",
                                             precondition_digest=shown["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual("cloud", self.service.admin.settings.current().new_projects_default)
        status, shown = self.preview("alex-phone", "admin.cloud.set_new_projects_default", "cloud", {"value": "local", "based_on": version})
        self.assertEqual(OUTDATED, shown["preview"]["blocked"])
        status, shown = self.preview("alex-phone", "admin.cloud.set_new_projects_default", "cloud", {"value": "sometimes", "based_on": self.settings_version()})
        self.assertEqual(400, status)

    def test_the_session_tells_the_request_form_the_default(self) -> None:
        status, _h, session = self.get("/api/v1/session", self.people["alex-phone"])
        self.assertEqual("local", session["cloud"]["new_projects_default"])
        self.must("alex-phone", "admin.cloud.set_new_projects_default", "cloud", {"value": "cloud", "based_on": self.settings_version()})
        self.assertEqual("cloud", self.get("/api/v1/session", self.people["alex-phone"])[2]["cloud"]["new_projects_default"])
        status, _h, session = self.get("/api/v1/session", self.people["team-phone"])
        self.assertEqual("cloud", session["cloud"]["new_projects_default"])                # everyone sees the same default; whether they may grant is decided separately

    def test_a_change_is_previewed_tested_saved_and_audited(self) -> None:
        self.turn_on()                                                   # (set up at the workstation)
        params = self.set_params(label="Renamed ID", operator_groups=["forge-operators", "forge-staff"])
        status, shown = self.preview("alex-phone", "admin.signin.set_oidc", "sign_in", params)
        self.assertEqual(200, status, shown)
        preview = shown["preview"]
        self.assertEqual("Change sign-in with Renamed ID", preview["title"])
        text = "\n".join(preview["changes"])
        self.assertIn("Before it is saved, the controller tests it", text)
        self.assertIn("Button label: Example ID → Renamed ID", text)
        self.assertNotIn(CLIENT_SECRET, json.dumps(shown))
        self.assertIsNone(preview["blocked"])
        self.assertEqual([], [item for item in self.provider.requests])                    # a preview contacts nobody
        body = self.must("alex-phone", "admin.signin.set_oidc", "sign_in", params)
        self.assertEqual((2, 1, True), (body["result"]["version"], body["result"]["was_version"], body["result"]["sign_in_provider"]["configured"]))
        self.assertIn("/token", [item["path"] for item in self.provider.requests])         # the test reached the stand-in's token endpoint before saving
        saved = self.service.oidc.config()
        self.assertEqual(("Renamed ID", ["forge-operators", "forge-staff"], self.provider.issuer), (saved["label"], saved["operator_groups"], saved["issuer"]))
        row = self.audit("CLOUD_SETTINGS_CHANGED")[-1]
        self.assertEqual("alex-phone", row["actor"])
        self.assertNotIn(CLIENT_SECRET, row["details_json"])
        overview = self.overview("alex-phone")[1]["sign_in_provider"]
        self.assertEqual((True, self.dashboard_origin + "/sign-in", f"file:{self.secret_file}"), (overview["configured"], overview["redirect_address"], overview["config"]["client_secret_source"]))
        self.assertNotIn(CLIENT_SECRET, json.dumps(self.overview("alex-phone")[1]))
        self.assertNotIn(CLIENT_SECRET, self.everything_recorded())

    def test_a_setting_that_fails_its_test_is_not_saved(self) -> None:
        self.turn_on()
        for label, setup, words in (("the provider refuses the client", lambda: setattr(self.provider, "secret", "rotated-at-the-provider"), "refused this client"),
                                    ("the secret file is gone", lambda: (setattr(self.provider, "secret", CLIENT_SECRET), os.remove(self.secret_file)), "cannot be opened")):
            setup()
            before = self.settings_version()
            status, body = self.change("alex-phone", "admin.signin.set_oidc", "sign_in", self.set_params(label="Renamed ID"))
            self.assertEqual("FAILED", body.get("outcome"), (label, body))
            message = json.dumps(body)
            self.assertIn("were not saved because the test did not pass", message)
            self.assertIn(words, message)
            self.assertEqual(before, self.settings_version())
            self.assertEqual("Example ID", self.service.oidc.config()["label"])

    def test_the_workstation_path_refuses_to_save_what_fails_its_test(self) -> None:
        for change, words in (({"client_secret_source": f"file:{self.secret_dir}/missing"}, "cannot be opened"), ({"ca_file": str(self.other_ca_file)}, "not accepted"),
                              ({"client_id": "someone-else"}, "refused this client")):
            before = self.settings_version()
            with self.assertRaises(oidc.OidcUnavailable) as raised:
                self.service.oidc.configure({**self.config, **change}, based_on=before, actor="test", reason="x", origin=self.dashboard_origin)
            self.assertIn("were not saved because the test did not pass", str(raised.exception))
            self.assertIn(words, str(raised.exception))
            self.assertEqual(before, self.settings_version())
            self.assertIsNone(self.service.oidc.config())

    def test_the_test_action_reports_each_step_and_changes_nothing(self) -> None:
        self.turn_on()
        version = self.settings_version()
        body = self.must("alex-phone", "admin.signin.test_oidc", "sign_in", {"label": "Another ID"})
        result = body["result"]
        self.assertTrue(result["ok"], result)
        self.assertEqual(["The setting", "Client secret", "Certificate authority", "Provider settings", "Token exchange"], [step["name"] for step in result["steps"]])
        self.assertTrue(all(step["ok"] for step in result["steps"]))
        self.assertEqual(version, self.settings_version())
        self.assertNotIn(CLIENT_SECRET, json.dumps(body))
        self.provider.secret = "rotated-at-the-provider"
        bad = self.must("alex-phone", "admin.signin.test_oidc", "sign_in", {})["result"]
        self.assertFalse(bad["ok"])
        self.assertIn("refused this client", bad["summary"])
        self.assertEqual([False], [step["ok"] for step in bad["steps"] if step["name"] == "Token exchange"])
        self.provider.secret = CLIENT_SECRET
        os.remove(self.secret_file)
        worse = self.must("alex-phone", "admin.signin.test_oidc", "sign_in", {})["result"]
        self.assertFalse(worse["ok"])
        self.assertEqual(["Client secret"], [step["name"] for step in worse["steps"] if not step["ok"]])
        self.assertEqual(version, self.settings_version())

    def test_a_changed_setting_is_refused_when_the_page_is_out_of_date(self) -> None:
        self.turn_on()
        stale = self.set_params(label="Renamed ID")
        self.must("alex-phone", "admin.cloud.set_new_projects_default", "cloud", {"value": "cloud", "based_on": self.settings_version()})
        status, shown = self.preview("alex-phone", "admin.signin.set_oidc", "sign_in", stale)
        self.assertEqual(OUTDATED, shown["preview"]["blocked"])
        envelope = self.service.new_envelope("admin.signin.set_oidc", "sign_in", stale, idempotency_key="stale-2", precondition_digest=shown["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual("Example ID", self.service.oidc.config()["label"])

    def test_turning_it_off_needs_a_provider_and_ends_the_provider_sign_ins(self) -> None:
        status, shown = self.preview("alex-phone", "admin.signin.disable_oidc", "sign_in", {"based_on": self.settings_version()})
        self.assertIn("already off", shown["preview"]["blocked"])
        self.turn_on()
        session = self.sign_in_with_provider("team-sam")[2]
        body = self.must("alex-phone", "admin.signin.disable_oidc", "sign_in", {"based_on": self.settings_version()})
        self.assertEqual((False, 1), (body["result"]["sign_in_provider"]["configured"], body["result"]["sessions_ended"]))
        self.assertEqual(401, self.get("/api/v1/session", session["session"])[0])
        self.assertIsNone(self.service.oidc.config())
        self.assertIsNone(json.loads(self.db.query("SELECT document_json FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0][0])[SIGN_IN_OIDC])

    def test_changing_the_provider_address_at_the_workstation_signs_out_the_people_of_the_earlier_provider(self) -> None:
        from tests.oidc_world import StandInProvider
        self.turn_on()
        session = self.sign_in_with_provider("team-sam")[2]
        other = StandInProvider()
        self.addCleanup(other.stop)
        done = self.service.oidc.configure({**self.config, "issuer": other.issuer, "label": "Other ID"}, based_on=self.settings_version(), actor="test", reason="x", origin=self.dashboard_origin)
        self.assertEqual(1, done["sessions_ended"])
        self.assertEqual(401, self.get("/api/v1/session", session["session"])[0])
        self.assertEqual("Other ID", self.service.oidc.config()["label"])
        self.assertEqual(200, self.get("/api/v1/session", self.people["alex-phone"])[0])

    def test_a_label_change_alone_keeps_everyone_signed_in(self) -> None:
        self.turn_on()
        session = self.sign_in_with_provider("team-sam")[2]
        body = self.must("alex-phone", "admin.signin.set_oidc", "sign_in", self.set_params(label="Renamed ID"))
        self.assertEqual(0, body["result"]["sessions_ended"])
        self.assertEqual(200, self.get("/api/v1/session", session["session"])[0])

    def test_only_an_administrator_with_a_live_admin_session_may_change_it(self) -> None:
        self.turn_on()
        params = self.set_params(label="Renamed ID")
        for device in ("team-phone", "alex-reader", "stray-phone"):
            status, shown = self.preview(device, "admin.signin.set_oidc", "sign_in", params)
            self.assertIn(status, (401, 403), (device, shown))
            envelope = self.service.new_envelope("admin.signin.set_oidc", "sign_in", params, idempotency_key="deny-" + device, precondition_digest="0" * 64)
            status, _h, body = self.post(envelope, self.people[device])
            self.assertNotEqual("SUCCEEDED", body.get("outcome"), device)
            self.assertNotEqual(200, status, device)
        self.assertEqual("Example ID", self.service.oidc.config()["label"])

    def test_bad_requests_are_refused_in_plain_words(self) -> None:
        for params, words in (({**self.config, "based_on": 0, "extra": 1}, "unsupported field"), ({**self.config}, "which version"), ({**self.config, "based_on": "0"}, "which version"),
                              ({**self.config, "based_on": 0, "issuer": "ftp://x"}, "https://"), ({**self.config, "based_on": 0, "admin_groups": "forge-admins"}, "list")):
            status, shown = self.preview("alex-phone", "admin.signin.set_oidc", "sign_in", params)
            self.assertEqual(400, status, params)
            self.assertIn(words, shown["message"], params)
        status, shown = self.preview("alex-phone", "admin.signin.set_oidc", "elsewhere", {**self.config, "based_on": 0})
        self.assertEqual(400, status)
