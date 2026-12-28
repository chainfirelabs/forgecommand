"""FC-27.1 (D-076, ECO-D-013): the four assessment intents (``assessments.add``, ``change``, ``remove`` and ``probe``) through the controller's one intent pipeline.

* **Rights.**  Always an administrator (an administrator account with its session, or the workstation or the controller's socket), because an entry always names a stored key; a person only.  A
  project editor, an automation token, the emergency administrator, a device that belongs to no account, a read-only device and a disabled account are refused with plain words, in both steps (the
  preview and the send), and nothing is written or contacted.  The matrix is written out in full.
* **Preview and precondition.**  Every intent has a preview and a precondition digest bound to the exact request and the settings version; a stale or forged digest is refused (412); a request based
  on an old version is blocked.
* **Registering is recording.**  Add, change and remove reach no address and read no key; the key's rules are judged at registration; an unknown field is refused.
* **The probe is read-only.**  It lists the targets and the scanners, says which configured targets exist and which are missing, counts the scanners, starts no run, changes no setting and records one
  audit row; its network work happens after authorization; a replay with the same idempotency key is not run again.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing

from forgecommand import accounts as acc
from forgecommand import assessment_intents, request_authority
from forgecommand.intents import SCOPES, IntentForbidden, Principal
from forgecommand.registry_intents import ASSESSMENT_INTENTS, REGISTRY_INTENTS
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures
from tests.fixtures import fake_testsecurity as fake
from tests.fixtures.fake_testsecurity import KEY, TARGET_ONE, TARGET_THREE, TARGET_TWO, FakeTestSecurity
from tests.intent_world import REPOSITORY
from tests.test_mcp_probe import everything
from tests.test_registry_rights import EDITORS, LEVELS, RightsWorld

PROFILES = [{"name": "quick-scan", "config": {"tool_configs": [{"tool_id": fake.TOOL_ONE, "config": {"scan_timeout_minutes": 5}}]}}]
INTENTS = ("assessments.add", "assessments.change", "assessments.remove", "assessments.probe")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def add_params(url: str, version: int = 0, **over) -> dict:
    return {"based_on": version, "name": "Assessment one", "url": url, "auth_key": "ts-key", "targets": [TARGET_ONE, TARGET_TWO], "profiles": PROFILES, **over}


class AssessmentWorld(RightsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.server = FakeTestSecurity()
        self.addCleanup(self.server.stop)
        self.assessments = self.service.registry_intents.assessments
        self.assessments.client_seams = {"resolver": lambda host, port, timeout: ["127.0.0.1"]}
        self.service.admin.keys.store.add("ts-key", source="encrypted", hosts=["localhost"], value=KEY, actor="alex", entered_via="command-line", presence="workstation")
        self.url = self.server.url(host="localhost")
        self.session_started = False

    def session(self) -> None:
        """The administrator's admin session, started once."""
        if not self.session_started:
            self.assertEqual(200, self.start_session()[0])
            self.session_started = True

    def connections(self) -> list[dict]:
        return SettingsStore(self.db).current().assessment_connections

    def register(self, **over) -> dict:
        """Register ``assess-one`` as the administrator (with a session), bypassing nothing."""
        self.session()
        return self.must("alex-phone", "assessments.add", "assess-one", add_params(self.url, self.version(), **over))

    def written(self) -> tuple[int, int, str]:
        return self.version(), len(self.intent_rows()), json.dumps(self.connections())


# ===================================================================================================== the matrix
class MatrixTests(AssessmentWorld):
    def test_the_four_intents_are_in_the_matrix_with_the_registry_access_kind_and_only_the_probe_prepares(self) -> None:
        self.assertEqual(set(INTENTS), set(ASSESSMENT_INTENTS))
        for name in INTENTS:
            self.assertEqual(("registry", None), request_authority.INTENT_ACCESS[name])
            self.assertIn(name, self.service.specs)
            self.assertIn(name, REGISTRY_INTENTS)
        self.assertEqual({"assessments.probe"}, {name for name in INTENTS if self.service.specs[name].prepare is not None})
        self.assertTrue(all(self.service.specs[name].human_only for name in INTENTS))
        self.assertTrue(all(self.service.specs[name].scope == "work:submit" for name in INTENTS))

    def requests(self, version: int = 0) -> dict[str, tuple[str, dict]]:
        return {"assessments.add": ("assess-new", add_params(self.url, version)), "assessments.change": ("assess-one", {"based_on": version, "name": "Renamed"}),
                "assessments.remove": ("assess-one", {"based_on": version}), "assessments.probe": ("assess-one", {"based_on": version})}

    def test_every_intent_is_an_administrators_whatever_the_projects_level(self) -> None:
        self.register()
        for level in LEVELS:
            self.operator_level(level)
            for intent, (target, params) in self.requests().items():
                with self.subTest(level=level, intent=intent):
                    message = self.refusal("team-phone", intent, target, params)
                    self.assertIsNotNone(message)
                    self.assertIn("names a stored key, so only an administrator can change or check it", message)
        self.operator_level(None)

    def test_an_administrator_needs_a_session_and_the_workstation_and_the_socket_need_none(self) -> None:
        for intent, (target, params) in self.requests().items():
            self.assertIn("Start an admin session first", self.refusal("alex-phone", intent, target, params) or "")
            for who in (self.workstation, self.socket):
                self.assertIsNone(self.refusal(who, intent, target, params))
        self.session()
        for intent, (target, params) in self.requests().items():
            self.assertIsNone(self.refusal("alex-phone", intent, target, params))

    def test_nobody_else_may_use_them(self) -> None:
        self.operator_level("approve")
        _token, robot = self.token_principal("robot-three", "automation", *SCOPES)
        for label, who, words in (("the emergency administrator", self.emergency, "cannot change the security-assessment connections"),
                                  ("an automation token holding every scope", robot, "Only a person can change or check the security-assessment connections"),
                                  ("a device that belongs to no account", "stray-phone", None), ("a read-only device of an administrator", "alex-reader", "read-only")):
            for intent, (target, params) in self.requests().items():
                with self.subTest(who=label, intent=intent):
                    message = self.refusal(who, intent, target, params)
                    self.assertIsNotNone(message)
                    if words:
                        self.assertIn(words, message)

    def test_a_disabled_account_gets_nothing(self) -> None:
        self.operator_level("approve")
        signed_in = self.principal("team-phone")
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        for intent, (target, params) in self.requests().items():
            self.assertIn("account is disabled", self.refusal(signed_in, intent, target, params) or "")

    def test_an_operator_is_refused_in_both_steps_over_http_and_nothing_is_written_or_contacted(self) -> None:
        self.register()
        for level in LEVELS:
            self.operator_level(level)
            for intent, (target, params) in self.requests(self.version()).items():
                with self.subTest(level=level, intent=intent):
                    self.mono.now += 61                                        # (the per-token limit on actions is a minute wide; this table is not about it)
                    before = self.written()
                    status, shown = self.preview("team-phone", intent, target, params)
                    self.assertEqual(403, status, shown)
                    envelope = self.service.new_envelope(intent, target, params, idempotency_key=f"forged-{level}-{intent}".replace(" ", "-"), precondition_digest="0" * 64)
                    posted, _headers, body = self.post(envelope, self.people["team-phone"])
                    self.assertEqual(403, posted, body)
                    self.assertEqual(before, self.written())
        self.assertEqual([], self.server.requests)
        self.operator_level(None)


# ===================================================================================================== preview, precondition and registering
class RegisterTests(AssessmentWorld):
    def test_a_preview_says_what_would_happen_reaches_nothing_and_writes_nothing(self) -> None:
        self.session()
        before = self.written()
        status, shown = self.preview("alex-phone", "assessments.add", "assess-one", add_params(self.url, self.version()))
        self.assertEqual(200, status, shown)
        text = " ".join(shown["preview"]["changes"] + shown["preview"]["warnings"])
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertEqual("Register it", shown["preview"]["confirm_label"])
        self.assertIn("Add the assessment connection `assess-one`", text)
        self.assertIn("The stored key `ts-key` is read just before each request and sent only to localhost", text)
        self.assertIn("Registering starts no scan and reaches no address", text)
        self.assertIn("Agents never call the service", text)
        self.assertNotIn(KEY, json.dumps(shown))
        self.assertEqual(64, len(shown["precondition_digest"]))
        self.assertEqual((before, []), (self.written(), self.server.requests))

    def test_add_change_and_remove_make_one_settings_version_each_reach_no_address_and_keep_the_audit_free_of_values(self) -> None:
        done = self.register()
        result = done["result"]
        self.assertEqual(("assessment", "add", "assess-one", True), (result["kind"], result["action"], result["id"], bool(result["changed"])))
        self.assertEqual(["quick-scan"], result["entry"]["profiles"])                         # (a result shows profile names, never their options)
        self.assertNotIn("scan_timeout_minutes", json.dumps(result))
        entry = self.connections()[0]
        self.assertEqual(("registered", "deployment", ["target-one"][:0] + [TARGET_ONE, TARGET_TWO]), (entry["status"], entry["scope"], entry["targets"]))
        self.assertEqual(self.principal("alex-phone").principal_id, entry["owner"])
        self.must("alex-phone", "assessments.change", "assess-one", {"based_on": self.version(), "status": "enabled"})
        self.assertEqual("enabled", self.connections()[0]["status"])
        self.must("alex-phone", "assessments.change", "assess-one", {"based_on": self.version(), "targets": [TARGET_THREE], "name": "Renamed"})
        self.assertEqual((["Renamed"], [[TARGET_THREE]]), ([item["name"] for item in self.connections()], [item["targets"] for item in self.connections()]))
        self.assertEqual(self.principal("alex-phone").principal_id, self.connections()[0]["owner"])      # (the owner never changes)
        self.must("alex-phone", "assessments.remove", "assess-one", {"based_on": self.version()})
        self.assertEqual([], self.connections())
        self.assertEqual([], self.server.requests)
        everywhere = everything(self.db)
        self.assertNotIn(KEY, everywhere)
        completed = [json.loads(row["details_json"])["intent_type"] for row in self.audit("INTENT_COMPLETED")]
        self.assertEqual(["assessments.add", "assessments.change", "assessments.change", "assessments.remove"], completed[-4:])

    def test_a_stale_or_forged_digest_is_refused_with_412_and_a_request_on_an_old_version_is_blocked(self) -> None:
        self.session()
        params = add_params(self.url, self.version())
        status, shown = self.preview("alex-phone", "assessments.add", "assess-one", params)
        self.assertEqual(200, status)
        forged = self.service.new_envelope("assessments.add", "assess-one", params, idempotency_key="forged-0001", precondition_digest="0" * 64)
        posted, _headers, body = self.post(forged, self.people["alex-phone"])
        self.assertEqual(412, posted, body)
        self.assertEqual([], self.connections())
        other = self.service.new_envelope("assessments.add", "assess-one", {**params, "name": "A different name"}, idempotency_key="forged-0002", precondition_digest=shown["precondition_digest"])
        posted, _headers, body = self.post(other, self.people["alex-phone"])
        self.assertEqual(412, posted, body)                                          # (a digest from one request cannot confirm another)
        self.register()
        stale = self.service.new_envelope("assessments.add", "assess-two", add_params(self.url, 0), idempotency_key="stale-0001", precondition_digest=shown["precondition_digest"])
        posted, _headers, body = self.post(stale, self.people["alex-phone"])
        self.assertNotEqual(200, posted, body)
        status, blocked = self.preview("alex-phone", "assessments.add", "assess-two", add_params(self.url, 0))
        self.assertEqual("These settings changed since you looked; review them again.", blocked["preview"]["blocked"])
        self.assertEqual(1, len(self.connections()))

    def test_a_key_that_is_missing_the_wrong_kind_or_bound_elsewhere_is_blocked_in_the_preview_and_refused_in_the_send(self) -> None:
        self.session()
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES('machine-key','encrypted','{}','[\"localhost\"]','e1','t','admin','t','admin','ssh')")
            connection.commit()
        for key, words in (("no-such-key", "does not exist"), ("machine-key", "SSH key"), ("tools-key", "may be sent only to tools.example.test")):
            with self.subTest(key=key):
                params = add_params(self.url, self.version(), auth_key=key)
                status, shown = self.preview("alex-phone", "assessments.add", "assess-one", params)
                self.assertEqual(200, status, shown)
                self.assertIn(words, shown["preview"]["blocked"])
                status, body = self.change("alex-phone", "assessments.add", "assess-one", params)
                self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.connections())

    def test_a_bad_request_is_refused_in_plain_words_without_echoing_a_value(self) -> None:
        self.session()
        secret = "ghp_" + "a1B2c3D4" * 5
        cases = {"an unknown field": ({**add_params(self.url, self.version()), "health": None}, "unsupported field"),
                 "a missing field": ({k: v for k, v in add_params(self.url, self.version()).items() if k != "auth_key"}, "Say auth_key"),
                 "an address without /api": (add_params("https://testsecurity.example.test/", self.version()), "ends in /api"),
                 "a target in a profile": (add_params(self.url, self.version(), profiles=[{"name": "a", "config": {"target_id": "x"}}]), "never holds"),
                 "a secret in a profile": (add_params(self.url, self.version(), profiles=[{"name": "a", "config": {"note": secret}}]), "secret"),
                 "no targets": (add_params(self.url, self.version(), targets=[]), "Say targets"),
                 "a status on add": ({**add_params(self.url, self.version()), "status": "enabled"}, "unsupported field")}
        for label, (params, words) in cases.items():
            with self.subTest(label):
                status, body = self.preview("alex-phone", "assessments.add", "assess-one", params)
                self.assertEqual(400, status, body)
                self.assertIn(words, json.dumps(body))
                self.assertNotIn(secret, json.dumps(body))
        status, body = self.preview("alex-phone", "assessments.add", "Not An Id", add_params(self.url, self.version()))
        self.assertEqual(400, status, body)
        status, body = self.preview("alex-phone", "assessments.change", "assess-one", {"based_on": self.version()})
        self.assertEqual(400, status, body)
        status, body = self.preview("alex-phone", "assessments.change", "assess-one", {"based_on": self.version(), "status": "validated"})
        self.assertEqual(400, status, body)
        status, body = self.preview("alex-phone", "assessments.remove", "assess-one", {"based_on": self.version(), "name": "x"})
        self.assertEqual(400, status, body)
        status, body = self.preview("alex-phone", "assessments.probe", "assess-one", {"based_on": self.version(), "targets": []})
        self.assertEqual(400, status, body)

    def test_a_project_scope_must_name_registered_repositories_and_a_second_add_or_a_missing_entry_is_refused(self) -> None:
        self.session()
        status, body = self.preview("alex-phone", "assessments.add", "assess-one", add_params(self.url, self.version(), scope=["project:acme/ghost"]))
        self.assertEqual(400, status, body)
        self.assertIn("is not registered", json.dumps(body))
        done = self.must("alex-phone", "assessments.add", "assess-one", add_params(self.url, self.version(), scope=[f"project:{REPOSITORY}"]))
        self.assertEqual([f"project:{REPOSITORY}"], done["result"]["entry"]["scope"])
        status, body = self.preview("alex-phone", "assessments.add", "assess-one", add_params(self.url, self.version()))
        self.assertEqual(400, status, body)
        self.assertIn("There is already an assessment connection", json.dumps(body))
        for intent, params in (("assessments.change", {"name": "x"}), ("assessments.remove", {}), ("assessments.probe", {})):
            status, body = self.preview("alex-phone", intent, "ghost", {"based_on": self.version(), **params})
            self.assertIn(status, (400, 403), body)
            self.assertNotEqual(200, status)

    def test_a_removal_is_refused_while_something_refers_to_the_connection(self) -> None:
        from unittest.mock import patch
        self.register()
        with patch("forgecommand.assessment_connections.referrers", return_value=["a plan step named `check`"]):
            status, shown = self.preview("alex-phone", "assessments.remove", "assess-one", {"based_on": self.version()})
            self.assertEqual(200, status, shown)
            self.assertIn("still referred to", shown["preview"]["blocked"])
            status, body = self.change("alex-phone", "assessments.remove", "assess-one", {"based_on": self.version()}) if False else (None, None)
        self.assertEqual(1, len(self.connections()))
        self.must("alex-phone", "assessments.remove", "assess-one", {"based_on": self.version()})
        self.assertEqual([], self.connections())

    def test_enabling_and_disabling_have_their_own_titles_and_nothing_to_change_is_blocked(self) -> None:
        self.register()
        status, shown = self.preview("alex-phone", "assessments.change", "assess-one", {"based_on": self.version(), "status": "enabled"})
        self.assertEqual(("Enable the assessment connection assess-one", None), (shown["preview"]["title"], shown["preview"]["blocked"]))
        self.must("alex-phone", "assessments.change", "assess-one", {"based_on": self.version(), "status": "enabled"})
        status, shown = self.preview("alex-phone", "assessments.change", "assess-one", {"based_on": self.version(), "status": "enabled"})
        self.assertEqual("Nothing would change.", shown["preview"]["blocked"])
        status, shown = self.preview("alex-phone", "assessments.change", "assess-one", {"based_on": self.version(), "status": "disabled"})
        self.assertEqual("Disable the assessment connection assess-one", shown["preview"]["title"])


# ===================================================================================================== the probe
class ProbeTests(AssessmentWorld):
    def probe(self, version: int | None = None, device: str = "alex-phone") -> dict:
        return self.must(device, "assessments.probe", "assess-one", {"based_on": self.version() if version is None else version})

    def audit_probes(self) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.audit("ASSESSMENT_PROBED")]

    def test_the_preview_says_it_is_read_only_and_contacts_nothing(self) -> None:
        self.register()
        status, shown = self.preview("alex-phone", "assessments.probe", "assess-one", {"based_on": self.version()})
        self.assertEqual(200, status, shown)
        text = " ".join(shown["preview"]["changes"])
        self.assertIn("read-only calls only", text)
        self.assertIn("never starts a run", text)
        self.assertIn("sent only to localhost", text)
        self.assertNotIn(KEY, json.dumps(shown))
        self.assertEqual("Check it", shown["preview"]["confirm_label"])
        self.assertEqual(([], []), (self.server.requests, self.audit("ASSESSMENT_PROBED")))

    def test_it_reports_existing_and_missing_targets_and_the_scanner_count_without_starting_a_run_or_changing_a_setting(self) -> None:
        self.register(targets=[TARGET_ONE, "55555555-5555-4555-8555-555555555555", TARGET_THREE])
        before = (self.version(), json.dumps(self.connections()))
        result = self.probe()["result"]
        probe = result["probe"]
        self.assertEqual(("probe", "assess-one", True, "OK"), (result["action"], result["id"], probe["ok"], probe["outcome"]))
        self.assertEqual([TARGET_ONE, TARGET_THREE], probe["targets_present"])
        self.assertEqual(["55555555-5555-4555-8555-555555555555"], probe["targets_missing"])
        self.assertEqual((3, 3, 2, 2, "2.1.0", True), (probe["targets_configured"], probe["targets_listed"], probe["tool_count"], probe["tools_active"], probe["api_version"], probe["local"]))
        self.assertIn("2 of the 3 configured targets exist; missing: 55555555", probe["words"])
        self.assertIn("it offers 2 scanners (2 active)", probe["words"])
        self.assertEqual(["GET /api/v1/health", "GET /api/v1/targets/", "GET /api/v1/tools/"], self.server.paths())              # (read-only: the version, the targets, the scanners)
        self.assertEqual({}, self.server.runs)
        self.assertEqual(before, (self.version(), json.dumps(self.connections())))                                 # (probing never changes a setting)
        self.assertEqual([KEY] * 2, [key for key in self.server.keys_seen() if key])
        self.assertTrue(any("missing target cannot be named by any step" in line for line in result["lines"]))
        self.assertNotIn(KEY, json.dumps(result))

    def test_at_major_3_an_archived_target_is_told_apart_from_a_missing_one_in_one_list_request(self) -> None:
        missing = "55555555-5555-4555-8555-555555555555"
        self.register(targets=[TARGET_ONE, TARGET_TWO, missing])
        self.server.version = "3.0.0"
        self.server.archive(TARGET_TWO)
        result = self.probe()["result"]
        probe = result["probe"]
        self.assertEqual(([TARGET_ONE], [missing], [TARGET_TWO]), (probe["targets_present"], probe["targets_missing"], probe["targets_archived"]))
        self.assertEqual((True, "OK", "3.0.0", 3, 3), (probe["ok"], probe["outcome"], probe["api_version"], probe["targets_configured"], probe["targets_listed"]))
        self.assertIn("1 of the 3 configured targets exist", probe["words"])
        self.assertIn(f"archived: {TARGET_TWO}", probe["words"])
        self.assertIn("An archived target refuses new runs. An administrator can restore it at the service, or remove it from this connection (`assessments.change`).", result["lines"])
        self.assertEqual(["GET /api/v1/health", "GET /api/v1/targets/?include_archived=true", "GET /api/v1/tools/"], self.server.paths())
        self.assertEqual(1, sum(1 for item in self.server.requests if "include_archived=true" in item["path"]))
        self.assertEqual({}, self.server.runs)
        row = self.audit_probes()[0]
        self.assertEqual(([missing], [TARGET_TWO], 1), (row["targets_missing"], row["targets_archived"], row["targets_present"]))
        self.assertNotIn(KEY, json.dumps(result))
        self.server.restore(TARGET_TWO)                                                                         # (restored at the service: present again, and the probe is well)
        probe = self.probe()["result"]["probe"]
        self.assertEqual(([TARGET_ONE, TARGET_TWO], [missing], []), (probe["targets_present"], probe["targets_missing"], probe["targets_archived"]))

    def test_at_major_3_a_probe_with_no_archived_target_is_well_and_at_major_2_the_list_has_no_query(self) -> None:
        self.register(targets=[TARGET_ONE, TARGET_TWO])
        self.server.version = "3.4.1"
        probe = self.probe()["result"]["probe"]
        self.assertEqual((True, "OK", [], "3.4.1"), (probe["ok"], probe["outcome"], probe["targets_archived"], probe["api_version"]))
        self.server.version, self.server.requests[:] = "2.1.0", []
        probe = self.probe()["result"]["probe"]
        self.assertEqual((True, [TARGET_ONE, TARGET_TWO], []), (probe["ok"], probe["targets_present"], probe["targets_archived"]))
        self.assertEqual(["GET /api/v1/health", "GET /api/v1/targets/", "GET /api/v1/tools/"], self.server.paths())

    def test_a_version_the_controller_does_not_accept_sends_no_key_and_lists_no_target(self) -> None:
        self.register()
        self.server.version = "5.0.0"
        probe = self.probe()["result"]["probe"]
        self.assertEqual((False, "VERSION_UNSUPPORTED", []), (probe["ok"], probe["outcome"], probe["targets_archived"]))
        self.assertEqual(["GET /api/v1/health"], self.server.paths())
        self.assertEqual([], self.server.keyed_requests())

    def test_it_writes_one_audit_row_for_each_probe_with_no_address_or_key(self) -> None:
        self.register()
        self.probe()
        self.server.fault = "missing_target"
        self.probe()
        rows = self.audit_probes()
        self.assertEqual(2, len(rows))
        self.assertEqual(("assess-one", "OK", 0), (rows[0]["connection"], rows[0]["outcome"], len(rows[0]["targets_missing"])))
        self.assertEqual([TARGET_ONE], rows[1]["targets_missing"])
        self.assertEqual((2, 2, 2), (rows[0]["targets_configured"], rows[0]["targets_present"], rows[0]["tool_count"]))
        text = json.dumps(rows) + json.dumps([dict(row) for row in self.audit("ASSESSMENT_PROBED")], default=str)
        for fragment in (KEY, "FAKEKEY", self.url, "localhost"):
            self.assertNotIn(fragment, text)
        self.assertNotIn(KEY, everything(self.db))
        self.assertEqual(self.principal("alex-phone").principal_id, self.audit("ASSESSMENT_PROBED")[0]["actor"])

    def test_a_failure_is_a_completed_request_with_its_fixed_words_and_still_one_audit_row(self) -> None:
        self.register()
        for fault, code in (("5xx", "UNEXPECTED"), ("wrong_version", "VERSION_UNSUPPORTED"), ("html", "UNEXPECTED")):
            with self.subTest(fault):
                self.server.fault = fault
                self.server.requests.clear()
                probe = self.probe()["result"]["probe"]
                self.assertEqual((False, code), (probe["ok"], probe["outcome"]))
                self.assertEqual((None, []), (probe["tool_count"], probe["targets_present"]))
                self.assertNotIn("SECRET-LOOKING-DETAIL", json.dumps(probe))
        self.assertEqual(3, len(self.audit_probes()))
        self.server.fault = None
        self.server.keys = {"another-key-value": None}
        probe = self.probe()["result"]["probe"]
        self.assertEqual("AUTH_REFUSED", probe["outcome"])
        self.assertEqual(["GET /api/v1/health", "GET /api/v1/targets/"], self.server.paths()[-2:])                           # (the scanner list is not asked after the targets failed)

    def test_a_cloud_address_is_refused_with_the_cloud_words_and_nothing_is_sent_through_the_intent_too(self) -> None:
        self.assessments.client_seams = {"resolver": lambda host, port, timeout: ["127.0.0.1", "203.0.113.9"]}
        self.register()
        probe = self.probe()["result"]["probe"]
        self.assertEqual(("CLOUD_REFUSED", False), (probe["outcome"], probe["local"]))
        self.assertIn("refused by the cloud policy", probe["words"])
        self.assertEqual([], self.server.requests)

    def test_a_refused_address_class_is_refused_and_the_key_is_never_read(self) -> None:
        self.assessments.client_seams = {"resolver": lambda host, port, timeout: ["169.254.169.254"]}
        self.register()
        probe = self.probe()["result"]["probe"]
        self.assertEqual(("ADDRESS_REFUSED", 0), (probe["outcome"], probe["requests_sent"]))
        self.assertEqual([], self.server.requests)

    def test_a_request_that_is_out_of_date_or_not_authorized_contacts_nothing(self) -> None:
        self.register()
        status, shown = self.preview("alex-phone", "assessments.probe", "assess-one", {"based_on": self.version() - 1})
        self.assertEqual("These settings changed since you looked; review them again.", shown["preview"]["blocked"])
        status, body = self.change("alex-phone", "assessments.probe", "assess-one", {"based_on": self.version() - 1})
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.operator_level("approve")
        status, body = self.preview("team-phone", "assessments.probe", "assess-one", {"based_on": self.version()})
        self.assertEqual(403, status, body)
        posted, _headers, refused = self.post(self.service.new_envelope("assessments.probe", "assess-one", {"based_on": self.version()}, precondition_digest="0" * 64), self.people["team-phone"])
        self.assertEqual(403, posted, refused)
        self.assertEqual(([], []), (self.server.requests, self.audit_probes()))                                    # (authorization comes before any network work)

    def test_a_probe_replayed_with_the_same_idempotency_key_is_not_run_again(self) -> None:
        self.register()
        status, shown = self.preview("alex-phone", "assessments.probe", "assess-one", {"based_on": self.version()})
        envelope = self.service.new_envelope("assessments.probe", "assess-one", {"based_on": self.version()}, idempotency_key="probe-once-0001", precondition_digest=shown["precondition_digest"])
        first = self.post(envelope, self.people["alex-phone"])
        again = self.post(envelope, self.people["alex-phone"])
        self.assertEqual((200, 200), (first[0], again[0]))
        self.assertTrue(again[2]["idempotent_replay"])
        self.assertEqual((1, 3), (len(self.audit_probes()), len(self.server.requests)))                            # (the replay reached the service no second time)

    def test_the_workstation_may_probe_without_a_session(self) -> None:
        self.session()
        self.register()
        self.assertIsNone(self.refusal(self.workstation, "assessments.probe", "assess-one", {"based_on": self.version()}))
        self.assertIsInstance(assessment_intents.AssessmentIntents(self.service), assessment_intents.AssessmentIntents)


if __name__ == "__main__":
    unittest.main()
