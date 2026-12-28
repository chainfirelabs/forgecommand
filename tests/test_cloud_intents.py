"""Stage 17a.3 (D-027, D-028): cloud connections, the air-gapped lock and repository cloud access through the one intent pipeline, as the admin page uses it.

Every change is previewed, bound to the state it was computed from, confirmed, audited and kept free of secrets.  The lock is removed only at the workstation or by
the emergency administrator; a repository's cloud access is changed by an administrator, the workstation, or an operator holding the approve level on it.
"""
from __future__ import annotations

import json
import os
import urllib.parse
import unittest
from unittest.mock import patch

from forgecommand.cloud_access import ASSESSMENT_KEEPS_GOING
from forgecommand.settings_store import CONNECTIONS, LOCK, OUTDATED, SettingsStore
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.intent_world import REPOSITORY
from tests.account_world import SECOND
from tests.test_dashboard_actions import ACTION_SCOPES

EMERGENCY_SESSION_HEADER = "X-ForgeCommand-Emergency-Session"
SIGN_IN = "/api/v1/admin/emergency/sign-in"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CloudWorld(AdminWorld):
    CLOUD_ALLOWED = False   # these tests start from a fresh install

    def setUp(self) -> None:
        super().setUp()
        self.store = SettingsStore(self.db)
        self.access = self.service.admin.cloud
        self.assertEqual(0, self.store.current().version)
        self.assertEqual(200, self.start_session()[0])

    def version(self) -> int:
        return self.store.current().version

    def connections(self, device: str, value: str, *, based_on: int | None = None):
        return self.change(device, "admin.cloud.set_connections", "cloud", {"value": value, "based_on": self.version() if based_on is None else based_on})

    def lock(self, device: str, value: bool, *, based_on: int | None = None):
        return self.change(device, "admin.cloud.set_lock", "cloud", {"value": value, "based_on": self.version() if based_on is None else based_on})

    def audit_details(self, event_type: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.audit(event_type)]

    def emergency(self) -> dict[str, str]:
        passphrase = self.service.emergency.initialize(actor="local")["passphrase"]
        port = self.loopback()
        status, _h, body = self.lo(port, "POST", SIGN_IN, {"passphrase": passphrase})
        self.assertEqual(200, status, body)
        self.emergency_port = port
        return {EMERGENCY_SESSION_HEADER: body["session"]}

    def emergency_change(self, headers: dict[str, str], intent: str, target: str, params: dict):
        query = f"/api/v1/admin/preview?type={intent}&target={urllib.parse.quote(target)}&params={urllib.parse.quote(json.dumps(params))}"
        status, _h, shown = self.lo(self.emergency_port, "GET", query, headers=headers)
        if status != 200:
            return status, shown
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="ui-emergency-" + os.urandom(6).hex(), precondition_digest=shown["precondition_digest"])
        status, _h, body = self.lo(self.emergency_port, "POST", "/api/v1/intents", envelope, headers=headers)
        return status, body


class ConnectionsAndLockTests(CloudWorld):
    def test_turning_cloud_connections_on_is_previewed_bound_to_its_digest_confirmed_and_audited(self) -> None:
        status, shown = self.preview("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.assertEqual(200, status, shown)
        preview = shown["preview"]
        self.assertEqual("Turn cloud connections on", preview["title"])
        self.assertIn("Cloud connections (agent command-line tools and hosted APIs): off → on", preview["changes"][0])
        self.assertIn("granted cloud access", " ".join(preview["changes"]))
        self.assertIsNone(preview["blocked"])
        self.assertRegex(shown["precondition_digest"], r"^[0-9a-f]{64}$")
        wrong = self.service.new_envelope("admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0}, precondition_digest="0" * 64)
        self.assertEqual(412, self.post(wrong, self.people["alex-phone"])[0])
        self.assertEqual("off", self.store.current().state)                                    # nothing changed without the right digest
        body = self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.assertEqual((1, 0, ["cloud.connections"]), (body["result"]["version"], body["result"]["was_version"], body["result"]["changed"]))
        self.assertEqual("on", self.store.current().state)
        (details,) = self.audit_details("CLOUD_SETTINGS_CHANGED")
        self.assertEqual({"cloud.connections": {"was": "off", "now": "on"}}, details["changes"])
        self.assertEqual("alex-phone", self.audit("CLOUD_SETTINGS_CHANGED")[0]["actor"])
        self.assertEqual("Cloud connections: on, 0 repositories may use them", body["result"]["cloud"]["line"])

    def test_a_change_based_on_an_outdated_version_is_blocked_in_the_preview_and_refused_when_sent(self) -> None:
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        status, shown = self.preview("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "off", "based_on": 0})
        self.assertEqual(OUTDATED, shown["preview"]["blocked"])
        envelope = self.service.new_envelope("admin.cloud.set_connections", "cloud", {"value": "off", "based_on": 0}, precondition_digest=shown["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual((422, "FAILED"), (status, body["outcome"]))
        self.assertIn(OUTDATED, body["error"]["message"])
        self.assertEqual("on", self.store.current().state)

    def test_invalid_values_and_extra_fields_are_refused_in_plain_words(self) -> None:
        for params, words in (({"value": "maybe", "based_on": 0}, "either on or off"), ({"value": "on"}, "which version"), ({"value": "on", "based_on": "0"}, "which version"),
                              ({"based_on": 0}, "new value"), ({"value": "on", "based_on": 0, "extra": 1}, "unsupported field")):
            with self.subTest(params):
                status, body = self.preview("alex-phone", "admin.cloud.set_connections", "cloud", params)
                self.assertIn(status, {400, 422})
                self.assertIn(words, json.dumps(body))
        status, body = self.preview("alex-phone", "admin.cloud.set_connections", "elsewhere", {"value": "on", "based_on": 0})
        self.assertIn("The target of this change is 'cloud'", json.dumps(body))
        self.assertEqual(0, self.version())

    def test_the_lock_can_be_set_from_an_admin_device_and_forces_cloud_off(self) -> None:
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        status, shown = self.preview("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 1})
        self.assertEqual("Turn the air-gapped lock on", shown["preview"]["title"])
        self.assertIn("The lock turns cloud connections off.", shown["preview"]["changes"])
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 1})
        record = self.store.current()
        self.assertEqual(("locked", "off"), (record.state, record.values[CONNECTIONS]))
        status, shown = self.preview("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 2})
        self.assertIn("air-gapped lock is on", shown["preview"]["blocked"])
        status, body = self.connections("alex-phone", "on")
        self.assertEqual(422, status)
        self.assertIn("air-gapped lock is on", body["error"]["message"])
        self.assertEqual("locked", self.store.current().state)

    def test_an_admin_device_cannot_remove_the_lock_in_the_preview_or_when_sent(self) -> None:
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 0})
        status, shown = self.preview("alex-phone", "admin.cloud.set_lock", "cloud", {"value": False, "based_on": 1})
        self.assertEqual(403, status)
        for words in ("only at the workstation command line or by the emergency administrator", "not from an admin device", "forgecommand settings set cloud.air_gapped_lock false"):
            self.assertIn(words, shown["message"])
        precondition = self.service.precondition_digest("admin.cloud.set_lock", "cloud", {"value": False, "based_on": 1})
        envelope = self.service.new_envelope("admin.cloud.set_lock", "cloud", {"value": False, "based_on": 1}, precondition_digest=precondition)
        status, _h, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(403, status)
        self.assertIn("not from an admin device", body["message"])
        self.assertTrue(self.store.current().locked)
        self.assertTrue(any("not from an admin device" in row["reason"] for row in self.audit("INTENT_REFUSED")))
        overview = self.overview("alex-phone")[1]["cloud"]
        self.assertEqual((True, False), (overview["air_gapped_lock"], overview["can_remove_lock"]))
        self.assertIn("forgecommand settings set cloud.air_gapped_lock false", overview["how_to_remove_lock"])

    def test_every_spelling_that_means_remove_the_lock_is_refused_for_an_admin_device_and_invalid_ones_are_invalid(self) -> None:
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 0})
        for spelling in (False, "false", "FALSE", " Off", "no", "No", "off", "False "):
            with self.subTest(spelling):
                status, body = self.preview("alex-phone", "admin.cloud.set_lock", "cloud", {"value": spelling, "based_on": 1})
                self.assertEqual(403, status, body)
                self.assertIn("not from an admin device", body["message"])
                params = {"value": spelling, "based_on": 1}
                envelope = self.service.new_envelope("admin.cloud.set_lock", "cloud", params, precondition_digest=self.service.precondition_digest("admin.cloud.set_lock", "cloud", params),
                                                     idempotency_key="spell-" + os.urandom(6).hex())
                status, _h, body = self.post(envelope, self.people["alex-phone"])
                self.assertEqual(403, status, body)                 # refused as forbidden, not a failed attempt
        self.assertTrue(self.store.current().locked)
        self.assertGreaterEqual(len([row for row in self.audit("INTENT_REFUSED") if "not from an admin device" in row["reason"]]), 8)
        for bad in ("maybe", "", 7, None):
            with self.subTest(bad):
                status, body = self.preview("alex-phone", "admin.cloud.set_lock", "cloud", {"value": bad, "based_on": 1})
                self.assertIn(status, {400, 422}, body)
        self.assertEqual(1, self.version())

    def test_every_spelling_that_means_set_the_lock_is_allowed_for_an_admin_device(self) -> None:
        status, shown = self.preview("alex-phone", "admin.cloud.set_lock", "cloud", {"value": " TRUE", "based_on": 0})
        self.assertEqual(200, status, shown)
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": "yes", "based_on": 0})
        self.assertTrue(self.store.current().locked)

    def test_the_workstation_removes_the_lock_through_the_pipeline_and_cloud_stays_off(self) -> None:
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 0})
        params = {"value": False, "based_on": 1}
        envelope = self.service.new_envelope("admin.cloud.set_lock", "cloud", params, precondition_digest=self.service.precondition_digest("admin.cloud.set_lock", "cloud", params))
        outcome = self.service.submit(self.local, envelope)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(("off", False), (self.store.current().state, self.store.current().locked))

    def test_the_emergency_administrator_removes_the_lock_but_not_a_repositorys_cloud_access(self) -> None:
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 0})
        headers = self.emergency()
        overview = self.lo(self.emergency_port, "GET", "/api/v1/admin/overview", headers=headers)[2]["cloud"]
        self.assertTrue(overview["can_remove_lock"])
        status, body = self.emergency_change(headers, "admin.cloud.set_lock", "cloud", {"value": False, "based_on": 1})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(("off", False), (self.store.current().state, self.store.current().locked))
        status, body = self.emergency_change(headers, "cloud.grant", "cloud", {"repositories": [REPOSITORY]})
        self.assertEqual(403, status)
        self.assertEqual(set(), self.access.granted_ids())

    def test_an_operator_and_a_read_only_device_cannot_change_cloud_connections_or_the_lock(self) -> None:
        for device in ("team-phone", "alex-reader", "stray-phone"):
            for intent, params in (("admin.cloud.set_connections", {"value": "on", "based_on": 0}), ("admin.cloud.set_lock", {"value": True, "based_on": 0})):
                with self.subTest(device=device, intent=intent):
                    status, body = self.preview(device, intent, "cloud", params)
                    self.assertEqual(403, status, body)
        self.assertEqual(0, self.version())

    def test_an_admin_without_a_live_session_is_refused(self) -> None:
        self.assertEqual(200, self.change("alex-phone", "admin.session.end", "session")[0])
        status, body = self.preview("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.assertEqual(403, status)
        self.assertIn("Start an admin session first", body["message"])

    def test_the_overview_shows_the_cloud_section_in_words_and_holds_no_secret(self) -> None:
        cloud = self.overview("alex-phone")[1]["cloud"]
        self.assertEqual(("Cloud connections: off", "off", False, 0), (cloud["line"], cloud["connections"], cloud["air_gapped_lock"], cloud["version"]))
        self.assertEqual({REPOSITORY: "local only", SECOND: "local only"}, {item["repository_id"]: item["words"] for item in cloud["repositories"]})
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.must("alex-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY]})
        cloud = self.overview("alex-phone")[1]["cloud"]
        self.assertEqual("Cloud connections: on, 1 repository may use them", cloud["line"])
        self.assertEqual("granted cloud access", next(item["words"] for item in cloud["repositories"] if item["repository_id"] == REPOSITORY))
        self.assertNotIn("fct1.", self.everything_recorded())
        self.assertNotIn("fct1.", json.dumps(cloud))


class RepositoryAccessTests(CloudWorld):
    def test_an_administrator_grants_one_and_several_repositories_with_a_preview_and_digest(self) -> None:
        status, shown = self.preview("alex-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY, SECOND]})
        self.assertEqual(200, status, shown)
        self.assertEqual([f"{REPOSITORY}: local only → may use cloud connections", f"{SECOND}: local only → may use cloud connections"], shown["preview"]["changes"][:2])
        self.assertIn("kept but has no effect yet: cloud connections are off", shown["preview"]["changes"][-1])
        body = self.must("alex-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY, SECOND]})
        self.assertEqual(([REPOSITORY, SECOND], "off"), (body["result"]["changed"], body["result"]["cloud"]["state"]))     # a grant never turns cloud connections on
        self.assertEqual("off", self.store.current().state)
        status, shown = self.preview("alex-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY]})
        self.assertIn("already granted", shown["preview"]["blocked"])
        body = self.must("alex-phone", "cloud.revoke", "cloud", {"repositories": [SECOND]})
        self.assertEqual([SECOND], body["result"]["changed"])
        self.assertEqual({REPOSITORY}, self.access.granted_ids())
        self.assertEqual(3, len(self.audit_details("CLOUD_ACCESS_GRANTED")) + len(self.audit_details("CLOUD_ACCESS_REVOKED")))

    def test_an_unknown_repository_is_blocked_in_the_preview_and_refused_when_sent(self) -> None:
        status, shown = self.preview("alex-phone", "cloud.grant", "cloud", {"repositories": ["nope/missing"]})
        self.assertIn("not registered", shown["preview"]["blocked"])
        status, body = self.change("alex-phone", "cloud.grant", "cloud", {"repositories": ["nope/missing"]})
        self.assertEqual(422, status)
        self.assertIn("not registered", body["error"]["message"])
        for bad in ({"repositories": []}, {"repositories": "x"}, {"repositories": ["../x"]}, {}):
            with self.subTest(bad):
                self.assertIn(self.preview("alex-phone", "cloud.grant", "cloud", bad)[0], {400, 422})

    def test_an_operator_needs_the_approve_level_on_every_repository_named(self) -> None:
        status, body = self.preview("team-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY]})
        self.assertEqual(403, status)
        self.assertIn("needs the approve level on it, or an administrator", body["message"])
        for level in ("read", "edit", "review"):
            with self.subTest(level):
                self.accounts.grant(REPOSITORY, "team-reviewer", level, actor="Alex")
                self.assertEqual(403, self.preview("team-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY]})[0])
        self.accounts.grant(REPOSITORY, "team-reviewer", "approve", actor="Alex")
        status, body = self.change("team-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY]})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual({REPOSITORY}, self.access.granted_ids())
        self.assertEqual("team-phone", self.audit("CLOUD_ACCESS_GRANTED")[0]["actor"])
        status, body = self.preview("team-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY, SECOND]})       # one repository without the level refuses the whole change
        self.assertEqual(403, status)
        self.assertIn(SECOND, body["message"])
        status, body = self.change("team-phone", "cloud.revoke", "cloud", {"repositories": [REPOSITORY]})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(set(), self.access.granted_ids())
        self.assertEqual(0, self.version())      # an operator changes nobody's connections setting

    def test_a_device_that_belongs_to_nobody_and_a_read_only_device_cannot_grant(self) -> None:
        self.assertEqual(403, self.preview("stray-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY]})[0])
        envelope = self.service.new_envelope("cloud.grant", "cloud", {"repositories": [REPOSITORY]}, precondition_digest="0" * 64)
        self.assertEqual(403, self.post(envelope, self.people["alex-reader"])[0])
        self.assertEqual(set(), self.access.granted_ids())

    def test_the_workstation_grants_without_a_session_and_an_admin_device_needs_its_session(self) -> None:
        params = {"repositories": [REPOSITORY]}
        envelope = self.service.new_envelope("cloud.grant", "cloud", params, precondition_digest=self.service.precondition_digest("cloud.grant", "cloud", params))
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, envelope)["outcome"])
        self.assertEqual({REPOSITORY}, self.access.granted_ids())
        self.assertEqual(200, self.change("alex-phone", "admin.session.end", "session")[0])
        status, body = self.preview("alex-phone", "cloud.revoke", "cloud", params)
        self.assertEqual(403, status)
        self.assertIn("Start an admin session first", body["message"])
        self.assertEqual({REPOSITORY}, self.access.granted_ids())

    def test_a_grant_is_kept_but_has_no_effect_until_connections_are_on_and_the_lock_is_off(self) -> None:
        self.must("alex-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY]})
        self.assertFalse(self.access.decision(REPOSITORY).allowed)
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.assertTrue(self.access.decision(REPOSITORY).allowed)
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 1})
        self.assertFalse(self.access.decision(REPOSITORY).allowed)
        self.assertEqual({REPOSITORY}, self.access.granted_ids())


RID = "rq-" + "a" * 16
PARAMS = {"repositories": [REPOSITORY]}


class OperatorTurnOffTests(CloudWorld):
    """FC-37.15a: anyone who may ask for work in a project can turn its cloud access off; who may turn it on does not change."""

    def rows(self) -> int:
        return int(self.db.query("SELECT COUNT(*) FROM repository_cloud_events")[0][0])

    def on(self) -> None:
        self.access.grant([REPOSITORY], actor="test-setup")

    def allow_request(self, request_id: str = RID) -> None:
        """Alex (an administrator) allows cloud for one request of REPOSITORY while cloud connections are on."""
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": self.version()})
        self.access.set_request_choice(request_id, REPOSITORY, allow=True, actor="alex-phone", is_local=False, human=True)
        self.assertEqual("REQUEST_ALLOWED", self.access.decision(REPOSITORY, request_id=request_id).code)

    def refused(self, device: str, intent: str = "cloud.revoke", params: dict | None = None) -> str:
        """The preview and the send are both refused (403), nothing is written, and the plain words come back."""
        before = self.rows()
        status, body = self.preview(device, intent, "cloud", params or PARAMS)
        self.assertEqual(403, status, body)
        envelope = self.service.new_envelope(intent, "cloud", params or PARAMS, precondition_digest="0" * 64)
        self.assertEqual(403, self.post(envelope, self.people[device])[0])
        self.assertEqual(before, self.rows(), "a refused change writes no ledger row")
        return body["message"]

    def test_edit_review_and_approve_holders_the_owner_and_an_administrator_turn_it_off(self) -> None:
        for level in ("edit", "review", "approve"):
            with self.subTest(level):
                self.on()
                self.accounts.grant(REPOSITORY, "team-reviewer", level, actor="Alex")
                body = self.must("team-phone", "cloud.revoke", "cloud", PARAMS)
                self.assertEqual([REPOSITORY], body["result"]["changed"])
                self.assertEqual(set(), self.access.granted_ids())
                self.assertEqual("team-phone", self.audit("CLOUD_ACCESS_REVOKED")[-1]["actor"])
        self.accounts.revoke(REPOSITORY, "team-reviewer", actor="Alex")
        self.accounts.set_owner(REPOSITORY, "team-reviewer", actor="Alex")
        self.on()
        self.must("team-phone", "cloud.revoke", "cloud", PARAMS)
        self.on()
        self.must("alex-phone", "cloud.revoke", "cloud", PARAMS)           # an administrator with a live session
        self.assertEqual(set(), self.access.granted_ids())

    def test_a_read_share_no_share_a_disabled_account_and_a_device_with_no_account_are_refused(self) -> None:
        self.on()
        self.assertIn("edit access or more", self.refused("team-phone"))               # no share
        self.accounts.grant(REPOSITORY, "team-reviewer", "read", actor="Alex")
        self.assertIn("edit level", self.refused("team-phone"))
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        self.assertIn("edit access or more", self.refused("stray-phone"))              # a device that belongs to nobody
        self.accounts.set_state("team-reviewer", "disabled", actor="Alex")
        self.assertIn("disabled", self.refused("team-phone"))
        self.assertEqual({REPOSITORY}, self.access.granted_ids())

    def test_a_non_human_token_is_refused(self) -> None:
        self.people["bot"], _ = self.token_principal("bot", "automation", *ACTION_SCOPES)    # (automation cannot belong to an account, so it holds no share)
        self.on()
        self.refused("bot")
        viewer = self.service.viewer(self.tokens.authenticate("Bearer " + self.people["bot"]))
        self.assertFalse(viewer.may_turn_off_cloud(REPOSITORY))

    def test_the_emergency_administrator_cannot_turn_it_off(self) -> None:
        self.on()
        headers = self.emergency()
        status, _body = self.emergency_change(headers, "cloud.revoke", "cloud", PARAMS)
        self.assertEqual(403, status)
        self.assertEqual({REPOSITORY}, self.access.granted_ids())

    def test_one_repository_that_is_not_allowed_refuses_all_of_them(self) -> None:
        self.access.grant([REPOSITORY, SECOND], actor="test-setup")
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        before = self.rows()
        words = self.refused("team-phone", params={"repositories": [REPOSITORY, SECOND]})
        self.assertIn(SECOND, words)
        self.assertNotIn(REPOSITORY, words)
        self.assertEqual({REPOSITORY, SECOND}, self.access.granted_ids())
        self.assertEqual(before, self.rows())

    def test_someone_who_asked_in_the_project_earlier_but_has_no_share_now_is_refused(self) -> None:
        self.on()
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        self.allow_request("rq-" + "b" * 16)
        self.accounts.revoke(REPOSITORY, "team-reviewer", actor="Alex")
        self.assertIn("edit access or more", self.refused("team-phone"))

    def test_the_workstation_turns_it_off_and_so_does_a_human_device_before_any_account_exists(self) -> None:
        self.on()
        envelope = self.service.new_envelope("cloud.revoke", "cloud", PARAMS, precondition_digest=self.service.precondition_digest("cloud.revoke", "cloud", PARAMS))
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, envelope)["outcome"])
        self.assertEqual(set(), self.access.granted_ids())

    def test_turning_it_on_is_unchanged_edit_and_review_are_refused_and_the_owner_needs_no_administrator(self) -> None:
        for level in ("edit", "review"):
            with self.subTest(level):
                self.accounts.grant(REPOSITORY, "team-reviewer", level, actor="Alex")
                self.assertIn("needs the approve level", self.refused("team-phone", "cloud.grant"))
        self.accounts.revoke(REPOSITORY, "team-reviewer", actor="Alex")
        self.accounts.set_owner(REPOSITORY, "team-reviewer", actor="Alex")
        self.must("team-phone", "cloud.grant", "cloud", PARAMS)            # the owner: no administrator involved
        self.assertEqual({REPOSITORY}, self.access.granted_ids())
        self.assertEqual("team-phone", self.audit("CLOUD_ACCESS_GRANTED")[-1]["actor"])

    def test_the_connections_setting_and_the_lock_still_win_and_an_operator_cannot_change_them(self) -> None:
        self.accounts.set_owner(REPOSITORY, "team-reviewer", actor="Alex")
        self.must("team-phone", "cloud.grant", "cloud", PARAMS)
        self.assertEqual("OFF", self.access.decision(REPOSITORY).code)
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.assertTrue(self.access.decision(REPOSITORY).allowed)
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 1})
        self.assertEqual("LOCKED", self.access.decision(REPOSITORY).code)
        for intent, params in (("admin.cloud.set_connections", {"value": "off", "based_on": 2}), ("admin.cloud.set_lock", {"value": False, "based_on": 2})):
            self.assertEqual(403, self.preview("team-phone", intent, "cloud", params)[0])

    def test_an_edit_share_is_still_refused_machine_approval(self) -> None:
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        viewer = self.service.viewer(self.tokens.authenticate("Bearer " + self.people["team-phone"]))
        self.assertTrue(viewer.may_turn_off_cloud(REPOSITORY))
        self.assertFalse(viewer.may_grant_cloud(REPOSITORY))
        params = {"trust_zone": "restricted", "repositories": [REPOSITORY], "concurrency": 1}
        status, body = self.preview("team-phone", "machine.approve", "example-machine", params)
        self.assertEqual(403, status, body)
        self.assertIn("approve level", body["message"])

    def test_a_live_request_choice_makes_off_a_change_and_an_edit_holder_stops_it(self) -> None:
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        self.allow_request()
        self.assertEqual(set(), self.access.granted_ids())                                # the repository itself reads off
        plan = self.access.plan([REPOSITORY], grant=False)
        self.assertEqual(([REPOSITORY], [REPOSITORY]), (plan["change"], plan["still_usable"]))
        status, shown = self.preview("team-phone", "cloud.revoke", "cloud", PARAMS)
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertIn("can still use it", " ".join(shown["preview"]["changes"]))
        before = self.rows()
        self.must("team-phone", "cloud.revoke", "cloud", PARAMS)
        self.assertEqual(before + 1, self.rows())
        decision = self.access.decision(REPOSITORY, request_id=RID)                       # another person's request stops
        self.assertEqual("REQUEST_REVOKED", decision.code)
        self.assertIn("turned off by team-reviewer after", decision.words)                 # FC-37.15c: the stopped request names who turned it off
        self.assertEqual("team-phone", self.audit("CLOUD_ACCESS_REVOKED")[-1]["actor"])
        self.assertEqual(0, len(self.access.stoppable_ids([REPOSITORY])))

    def test_the_turn_off_words_name_the_workstation_or_the_recorded_actor(self) -> None:
        self.assertEqual("the workstation", self.access._revoker("local:operator"))         # noqa: SLF001 - FC-37.15c naming rule
        self.assertEqual("the workstation", self.access._revoker("local"))                   # noqa: SLF001
        self.assertEqual("team-reviewer", self.access._revoker("team-phone"))                # noqa: SLF001 - a device names its account
        self.assertEqual("stray-device", self.access._revoker("stray-device"))               # noqa: SLF001 - no account: the recorded actor

    def test_off_or_locked_still_stops_a_dormant_choice_for_good(self) -> None:
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        self.allow_request()
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "off", "based_on": 1})
        self.assertEqual(200, self.preview("team-phone", "cloud.revoke", "cloud", PARAMS)[0])
        self.must("team-phone", "cloud.revoke", "cloud", PARAMS)
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 2})
        self.assertEqual("REQUEST_REVOKED", self.access.decision(REPOSITORY, request_id=RID).code)
        self.must("alex-phone", "cloud.grant", "cloud", PARAMS)                           # a later grant does not revive it
        self.assertEqual("REQUEST_REVOKED", self.access.decision(REPOSITORY, request_id=RID).code)

    def test_the_preview_says_what_turning_off_does_and_who_can_turn_it_back_on(self) -> None:
        self.on()
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        lines = " ".join(self.preview("team-phone", "cloud.revoke", "cloud", PARAMS)[1]["preview"]["changes"])
        self.assertIn("including other people's", lines)
        self.assertIn("Cloud calls already made stay on record", lines)
        self.assertIn("does not revive them", lines)
        self.assertIn(ASSESSMENT_KEEPS_GOING, lines)
        self.assertIn("only the project's owner, someone with approve access to it, or an administrator", lines)
        self.accounts.grant(REPOSITORY, "team-reviewer", "approve", actor="Alex")
        lines = " ".join(self.preview("team-phone", "cloud.revoke", "cloud", PARAMS)[1]["preview"]["changes"])
        self.assertIn("including other people's", lines)
        self.assertNotIn("You cannot turn it back on yourself", lines)

    def cloud_view(self, device: str) -> dict:
        principal = self.tokens.authenticate("Bearer " + self.people[device])
        with patch("forgecommand.intents.cloud_route_configured", return_value=True), patch("forgecommand.intents.local_planner_configured", return_value=False):
            return self.service._cloud_view(principal, self.service.viewer(principal))

    def test_the_page_lists_an_on_project_to_an_edit_holder_but_never_offers_turn_on(self) -> None:
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        self.accounts.grant(SECOND, "team-reviewer", "edit", actor="Alex")
        self.on()
        view = self.cloud_view("team-phone")
        self.assertEqual({REPOSITORY: (True, False, False)}, {item["repository_id"]: (item["granted"], item["stoppable"], item["can_grant"]) for item in view["projects"]})
        self.assertEqual(([], []), (view["grantable"], view["requestable"]))
        owner = self.cloud_view("alex-phone")
        self.assertTrue(all(item["can_grant"] for item in owner["projects"]))
        self.accounts.revoke(SECOND, "team-reviewer", actor="Alex")

    def test_the_view_lists_granted_repositories_the_person_may_ask_in_for_the_cloud_default(self) -> None:
        """FC-CLOUD-DEFAULT: ``granted`` is what the page pre-ticks cloud for; empty while connections are off and for someone who may not grant."""
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        self.assertEqual([], self.cloud_view("alex-phone")["granted"])               # connections not on yet
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.on()
        self.assertIn(REPOSITORY, self.cloud_view("alex-phone")["granted"])
        self.assertNotIn(REPOSITORY, self.cloud_view("alex-phone")["grantable"])
        self.assertEqual([], self.cloud_view("team-phone")["granted"])               # edit only: may not use the project's cloud grant
        self.accounts.revoke(REPOSITORY, "team-reviewer", actor="Alex")

    def test_a_project_a_live_choice_keeps_usable_is_stoppable_and_listed_while_connections_are_off_or_locked(self) -> None:
        self.accounts.grant(REPOSITORY, "team-reviewer", "edit", actor="Alex")
        self.allow_request()
        view = self.cloud_view("team-phone")
        self.assertEqual([(REPOSITORY, False, True)], [(item["repository_id"], item["granted"], item["stoppable"]) for item in view["projects"]])
        self.on()
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "off", "based_on": 1})
        off = self.cloud_view("team-phone")
        self.assertEqual("off", off["state"])
        self.assertEqual(([], []), (off["grantable"], off["requestable"]))
        self.assertEqual([(REPOSITORY, True, True, False)], [(item["repository_id"], item["granted"], item["stoppable"], item["can_grant"]) for item in off["projects"]])
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 2})
        self.assertEqual("locked", self.cloud_view("team-phone")["state"])
        self.assertEqual([REPOSITORY], [item["repository_id"] for item in self.cloud_view("team-phone")["projects"]])
        self.accounts.revoke(REPOSITORY, "team-reviewer", actor="Alex")
        self.assertEqual([], self.cloud_view("team-phone")["projects"])               # nothing for someone who may not turn it off

    def test_unreadable_settings_show_nothing(self) -> None:
        self.on()
        with patch.object(type(self.access.settings), "current", side_effect=RuntimeError("unreadable")):
            view = self.cloud_view("alex-phone")
        self.assertEqual(("unreadable", []), (view["state"], view["projects"]))

    def test_with_more_than_200_eligible_projects_the_one_that_can_be_stopped_is_still_listed(self) -> None:
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        names = [f"example/repo-{index:03d}" for index in range(201)] + ["zzz/last"]
        controller = self.service._controller()
        with patch.object(controller.registry, "repositories", {name: None for name in names}), patch.object(type(self.access), "granted_ids", return_value={"zzz/last"}), \
                patch("forgecommand.intents.IntentService._active_projects", return_value=set(names)):
            view = self.cloud_view("alex-phone")
        self.assertEqual(200, len(view["projects"]))
        self.assertEqual("zzz/last", view["projects"][0]["repository_id"])


class StatusAndCardTests(CloudWorld):
    def health_row(self, device: str) -> dict:
        status, _h, body = self.get("/api/v1/health-summary", self.people[device])
        self.assertEqual(200, status)
        return next(row for row in body["data"]["rows"] if row["area"] == "cloud")

    def test_status_shows_one_line_to_everyone_including_a_read_only_device_and_a_stranger(self) -> None:
        for device in ("alex-phone", "alex-reader", "team-phone", "stray-phone"):
            row = self.health_row(device)
            self.assertEqual("Cloud connections: off.", row["sentence"], device)
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.must("alex-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY, SECOND]})
        self.assertEqual("Cloud connections: on, 2 repositories may use them.", self.health_row("alex-reader")["sentence"])
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 1})
        row = self.health_row("team-phone")
        self.assertEqual("Cloud connections: locked off (air-gapped).", row["sentence"])
        self.assertEqual(("HEALTHY", "locked"), (row["state"], row["facts"]["cloud_state"]))

    def test_request_cards_follow_explicit_request_choice_and_the_live_cloud_lock(self) -> None:
        asked = self.ask("team-phone", "Tidy the readme")
        card = lambda: self.get(f"/api/v1/requests/{asked['request_id']}", self.people["team-phone"])[2]["request"]   # noqa: E731
        shown = card()
        self.assertTrue(shown["local_only"])
        self.assertIn("planning and review use the local route, or a person", shown["local_only_words"])
        self.assertIn("cloud connections are off", shown["local_only_words"])
        self.must("alex-phone", "admin.cloud.set_connections", "cloud", {"value": "on", "based_on": 0})
        self.assertIn("this Work request is local", card()["local_only_words"])
        self.must("alex-phone", "cloud.grant", "cloud", {"repositories": [REPOSITORY]})
        self.assertTrue(card()["local_only"], "a repository grant does not change this request's local choice")
        status, body = self.attempt("team-phone", "request.allow_cloud", asked["request_id"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertFalse(card()["local_only"])
        self.must("alex-phone", "admin.cloud.set_lock", "cloud", {"value": True, "based_on": 1})
        self.assertTrue(card()["local_only"])
        self.assertIn("air-gapped lock is on", card()["local_only_words"])


if __name__ == "__main__":
    unittest.main()
