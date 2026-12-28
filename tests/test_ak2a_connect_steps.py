"""FC-ASSIST-KEY AK2a: the server half of "Connect an assistant" (contract sections 4 and 8, S3 and S4).

* S3: each offered hosted API has a ``default_base_url`` whose probe and completion addresses are exactly the provider's own.
* S4: ``admin.models.add`` hands back the connection's identity digest (API, address, model, key name, key's current version) and the settings version; the new intent
  ``admin.models.test`` and the existing ``jobs.qualify`` and ``jobs.assign`` take ``expected_connection`` and ``consented_host`` and refuse with "Something changed, review it:" when
  the stored connection differs.  An idempotency key is the operation id: a retry after a lost response returns the first outcome and does nothing a second time.
"""
from __future__ import annotations

import json
import unittest

from forgecommand import hosted_api
from forgecommand.adapter_builtins import ANTHROPIC_MESSAGES_API, GOOGLE_GEMINI_API, HOSTED_APIS, OPENAI_CHAT_API
from forgecommand.connections import checked_base_url
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures
from tests.keys_world import SEEDED, SEEDED_NEW
from tests.test_key_admin_remove import RemoveWorld

CHANGED = "Something changed, review it:"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class DefaultAddressTests(unittest.TestCase):
    """S3: the address a page prefills yields exactly the provider's probe and completion URLs."""

    def spec(self, api: str) -> hosted_api.HostedSpec:
        return hosted_api.HostedSpec(api, HOSTED_APIS[api].default_base_url, "model-one", "hosted-one")

    def test_the_chat_completions_api_probes_and_completes_at_its_own_addresses(self) -> None:
        spec = self.spec(OPENAI_CHAT_API)
        self.assertEqual("https://api.openai.com/v1/models", hosted_api.list_request(spec))
        self.assertEqual("https://api.openai.com/v1/chat/completions", hosted_api.request_for(spec, "s", "u", json_mode=False, max_tokens=10)[0])

    def test_the_messages_api_probes_and_completes_at_its_own_addresses(self) -> None:
        spec = self.spec(ANTHROPIC_MESSAGES_API)
        self.assertEqual(f"https://api.anthropic.com/v1/models?limit={hosted_api.LIST_PAGE}", hosted_api.list_request(spec))
        self.assertEqual("https://api.anthropic.com/v1/messages", hosted_api.request_for(spec, "s", "u", json_mode=False, max_tokens=10)[0])

    def test_every_default_is_an_address_a_connection_accepts_on_the_apis_own_host(self) -> None:
        for api, info in HOSTED_APIS.items():
            if not info.default_base_url:
                self.assertEqual(GOOGLE_GEMINI_API, api, "only the API this release does not offer may have none")
                continue
            self.assertEqual(info.default_base_url, checked_base_url(info.default_base_url))
            self.assertIn(hosted_api.HostedSpec(api, info.default_base_url, "m", "k").host, info.official_hosts)


class StepWorld(RemoveWorld):
    """A person with the key entered, a provider, and a hosted connection added through the page's own intent."""

    def make(self):
        self.option()
        self.provider = self.hosted()
        self.device, self.seed = self.person()
        self.add_key(self.device, self.seed)
        return self.provider

    def add_connection(self, name: str = "hosted-a", *, key: str | None = None) -> dict:
        body = self.connect(self.device, self.provider, name=name)
        self.connection = name
        return body["result"]

    def stored(self, name: str = "hosted-a") -> dict:
        return {item["id"]: item for item in SettingsStore(self.db).current().connections}[name]

    def version(self) -> int:
        return SettingsStore(self.db).current().version

    def post_test(self, params: dict, *, key: str | None = None, name: str = "hosted-a") -> tuple[int, dict]:
        return self.change(self.device, "admin.models.test", name, params, key=key)

    def qualify(self, params: dict, name: str = "hosted-a") -> dict:
        full = {"job": "reviewer", **params}
        return self.service.submit(self.local, self.service.new_envelope("jobs.qualify", name, full, precondition_digest=self.service.precondition_digest("jobs.qualify", name, full, self.local)))

    def assign(self, params: dict, name: str = "hosted-a") -> dict:
        full = {"entries": [name], "based_on": self.version(), "connection": name, **params}
        return self.service.submit(self.local, self.service.new_envelope("jobs.assign", "reviewer", full, precondition_digest=self.service.precondition_digest("jobs.assign", "reviewer", full, self.local)))

    def probes(self) -> int:
        return len(self.provider.requests)

    def intent_rows(self, intent: str) -> int:
        return len(self.db.query("SELECT * FROM controller_intents WHERE intent_type=?", (intent,)))

    def audit_rows(self) -> int:
        return len(self.db.query("SELECT * FROM audit_events"))

    def assert_no_key(self, *things) -> None:
        for thing in things:
            for value in (SEEDED, SEEDED_NEW):
                self.assertNotIn(value, json.dumps(thing, default=str))
        self.assertNotIn(SEEDED, self.recorded_text())


class AddReturnsDigestTests(StepWorld):
    def test_adding_a_hosted_connection_returns_its_identity_digest_the_host_and_the_settings_version(self) -> None:
        self.make()
        result = self.add_connection()
        stored = self.stored()
        self.assertEqual(self.service.admin.keys.connection_digest(stored), result["connection_digest"])
        self.assertRegex(result["connection_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual((self.version(), "localhost", "hosted-a"), (result["settings_version"], result["host"], result["connection"]))
        self.assertEqual(self.service.admin.keys.store.require("hosted-one").current_version, result["key_version"])
        self.assert_no_key(result)

    def test_the_digest_follows_the_model_the_address_and_the_keys_version(self) -> None:
        self.make()
        first = self.add_connection()["connection_digest"]
        keys = self.service.admin.keys
        stored = self.stored()
        self.assertEqual(first, keys.connection_digest(dict(stored)))
        self.assertNotEqual(first, keys.connection_digest({**stored, "model": "model-two"}))
        self.assertNotEqual(first, keys.connection_digest({**stored, "base_url": stored["base_url"] + "/other"}))
        self.assertNotEqual(first, keys.connection_digest({**stored, "key": "hosted-two"}))
        self.assertNotEqual(first, keys.connection_digest({**stored, "api": "anthropic-messages"}))

    def test_the_overview_offers_the_default_address_of_each_api(self) -> None:
        self.make()
        apis = {item["api"]: item["default_base_url"] for kind in self.overview(self.device)[1]["models"]["kinds"] if kind["kind"] == "hosted-api" for item in kind["apis"]}
        self.assertEqual("https://api.openai.com/v1", apis[OPENAI_CHAT_API])
        self.assertEqual("https://api.anthropic.com", apis[ANTHROPIC_MESSAGES_API])

    def test_a_local_model_has_no_digest_to_carry(self) -> None:
        self.make()
        status, body = self.change(self.device, "admin.models.add", "tool-one", {"kind": "claude-code-cli", "model": "model-one", "based_on": self.version()})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertNotIn("connection_digest", body["result"])


class TestStepTests(StepWorld):
    def test_the_test_runs_the_one_probe_for_the_connection_the_person_reviewed(self) -> None:
        self.make()
        added = self.add_connection()
        status, body = self.post_test({"expected_connection": added["connection_digest"], "consented_host": added["host"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        result = body["result"]
        self.assertEqual((True, True, False), (result["ok"], result["found"], result["asked_a_model"]))
        self.assertEqual(added["connection_digest"], result["connection_digest"])
        self.assertEqual(1, self.probes())
        self.assertEqual("GET", self.provider.requests[0]["method"])
        self.assertTrue(self.provider.requests[0]["path"].endswith("/models"))
        self.assert_no_key(body)

    def test_without_the_precondition_params_the_test_runs_as_it_always_did(self) -> None:
        self.make()
        self.add_connection()
        status, body = self.post_test({})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertTrue(body["result"]["ok"])

    def test_a_digest_that_is_not_the_stored_connections_is_refused_and_nothing_is_sent(self) -> None:
        self.make()
        added = self.add_connection()
        before = self.probes()
        status, shown = self.preview(self.device, "admin.models.test", "hosted-a", {"expected_connection": "0" * 64})
        self.assertIn(CHANGED, shown["preview"]["blocked"])
        status, body = self.post_test({"expected_connection": "0" * 64, "consented_host": added["host"]})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertTrue(body["error"]["message"].startswith(CHANGED), body)
        self.assertIn("model-one", body["error"]["message"])
        self.assertEqual(before, self.probes())
        self.assert_no_key(body)

    def test_a_host_the_person_did_not_agree_to_is_refused(self) -> None:
        self.make()
        added = self.add_connection()
        status, body = self.post_test({"expected_connection": added["connection_digest"], "consented_host": "api.example.test"})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertTrue(body["error"]["message"].startswith(CHANGED), body)
        self.assertIn("localhost", body["error"]["message"])
        self.assertIn("api.example.test", body["error"]["message"])
        self.assertEqual(0, self.probes())

    def test_malformed_precondition_params_and_anything_else_are_invalid(self) -> None:
        self.make()
        self.add_connection()
        for params in ({"expected_connection": "abc"}, {"expected_connection": 5}, {"consented_host": "not a host"}, {"consented_host": ["x"]}, {"value": SEEDED}, {"based_on": 1}):
            status, shown = self.preview(self.device, "admin.models.test", "hosted-a", params)
            self.assertEqual(400, status, (params, shown))
        self.assertNotIn(SEEDED, json.dumps(shown))
        self.assertEqual(0, self.probes())

    def test_only_a_person_signed_in_may_run_it_not_a_device_token_or_the_workstation(self) -> None:
        self.make()
        self.add_connection()
        self.assertEqual(200, self.start_session("alex-phone")[0])
        status, shown = self.preview("alex-phone", "admin.models.test", "hosted-a", {})
        self.assertEqual(403, status, shown)
        self.assertIsNotNone(self.service.admin.extra_refusal("admin.models.test", {}, self.local, "hosted-a"))
        self.assertEqual(0, self.probes())

    def test_a_connection_that_is_not_hosted_or_not_there_is_refused(self) -> None:
        self.make()
        status, body = self.change(self.device, "admin.models.add", "tool-one", {"kind": "claude-code-cli", "model": "model-one", "based_on": self.version()})
        status, body = self.post_test({}, name="tool-one")
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("not a hosted API connection", body["error"]["message"])
        status, body = self.post_test({}, name="nothing-here")
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("There is no model connection", body["error"]["message"])
        status, body = self.post_test({"expected_connection": "1" * 64}, name="nothing-here")
        self.assertTrue(body["error"]["message"].startswith(CHANGED), body)

    def test_with_cloud_off_nothing_is_sent_and_the_words_say_so(self) -> None:
        self.make()
        added = self.add_connection()
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "off"}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        status, shown = self.preview(self.device, "admin.models.test", "hosted-a", {"expected_connection": added["connection_digest"]})
        self.assertIn("nothing was sent", shown["preview"]["blocked"])
        status, body = self.post_test({"expected_connection": added["connection_digest"]})
        self.assertFalse(body["result"]["ok"])
        self.assertIn("nothing was sent", body["result"]["words"])
        self.assertEqual(0, self.probes())


class ChangedBetweenStepsTests(StepWorld):
    """S4: what happens between steps (another administrator, a rotation) is refused by every step that carries the digest."""

    def steps_refuse(self, added: dict) -> None:
        carried = {"expected_connection": added["connection_digest"], "consented_host": added["host"]}
        before = self.probes()
        status, body = self.post_test(carried)
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertTrue(body["error"]["message"].startswith(CHANGED), body)
        qualified = self.qualify(carried)
        self.assertEqual("FAILED", qualified["outcome"], qualified)
        self.assertTrue(qualified["error"]["message"].startswith(CHANGED), qualified)
        assigned = self.assign(carried)
        self.assertEqual("FAILED", assigned["outcome"], assigned)
        self.assertTrue(assigned["error"]["message"].startswith(CHANGED), assigned)
        self.assertEqual(before, self.probes(), "nothing was sent to the provider")
        self.assertEqual([], self.db.query("SELECT * FROM job_qualifications"))
        self.assertEqual({}, SettingsStore(self.db).current().assignments)
        self.assert_no_key(body, qualified, assigned)

    def test_a_concurrent_change_of_the_connection_between_add_and_the_steps_is_refused(self) -> None:
        self.make()
        added = self.add_connection()
        status, body = self.change(self.device, "admin.models.change", "hosted-a", {"model": "model-two", "based_on": self.version()})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertNotEqual(added["connection_digest"], body["result"]["connection_digest"])
        self.steps_refuse(added)

    def test_a_change_of_the_address_made_elsewhere_is_refused_and_names_the_host(self) -> None:
        self.make()
        added = self.add_connection()
        store = SettingsStore(self.db)
        self.provider.accepted.append(SEEDED_NEW)           # (the key's hosts are widened by a rotation at the workstation, then the address is moved)
        self.service.admin.keys.rotate("hosted-one", value=SEEDED_NEW, hosts=["localhost", "other.example.test"], actor="workstation", entered_via="command-line", presence="workstation")
        moved = [{**self.stored(), "base_url": "https://other.example.test/v1"}]
        store.change({"models.connections": moved}, based_on=store.current().version, actor="workstation", reason="test", may_remove_lock=True)
        self.steps_refuse(added)
        status, body = self.post_test({"consented_host": added["host"]})            # (the host alone is enough to refuse)
        self.assertTrue(body["error"]["message"].startswith(CHANGED), body)
        self.assertIn("other.example.test", body["error"]["message"])

    def test_a_key_rotated_between_add_and_the_steps_is_refused(self) -> None:
        self.make()
        added = self.add_connection()
        self.provider.accepted.append(SEEDED_NEW)
        status, rotated, _shown = self.enter(self.device, "admin.keys.rotate", "hosted-one", {}, {"value": SEEDED_NEW, "code": self.next_code(self.seed)})
        self.assertEqual("SUCCEEDED", rotated["outcome"], rotated)
        self.assertNotEqual(added["key_version"], self.service.admin.keys.store.require("hosted-one").current_version)
        self.probe_base = self.probes()
        carried = {"expected_connection": added["connection_digest"], "consented_host": added["host"]}
        before = self.probes()
        status, body = self.post_test(carried)
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertTrue(body["error"]["message"].startswith(CHANGED), body)
        self.assertIn("version", body["error"]["message"])
        for refused in (self.qualify(carried), self.assign(carried)):
            self.assertEqual("FAILED", refused["outcome"], refused)
            self.assertTrue(refused["error"]["message"].startswith(CHANGED), refused)
        self.assertEqual(before, self.probes())
        self.assert_no_key(body, rotated)

    def test_the_connection_removed_between_the_steps_is_refused(self) -> None:
        self.make()
        added = self.add_connection()
        status, body = self.change(self.device, "admin.models.remove", "hosted-a", {"based_on": self.version()})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        carried = {"expected_connection": added["connection_digest"]}
        qualified = self.qualify(carried)
        self.assertTrue(qualified["error"]["message"].startswith(CHANGED), qualified)

    def test_the_same_steps_with_the_right_digest_and_host_get_past_the_check(self) -> None:
        self.make()
        added = self.add_connection()
        carried = {"expected_connection": added["connection_digest"], "consented_host": added["host"]}
        assigned = self.assign(carried)                      # (past the check, it is judged as any assignment is: this world treats the entry as qualified)
        self.assertEqual("SUCCEEDED", assigned["outcome"], assigned)
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "off"}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        qualified = self.qualify(carried)
        self.assertFalse(qualified["error"]["message"].startswith(CHANGED), qualified)
        self.assertIn("cloud connections are off", qualified["error"]["message"])

    def test_without_the_params_qualify_and_assign_behave_as_before(self) -> None:
        self.make()
        self.add_connection()
        assigned = self.service.submit(self.local, self.service.new_envelope("jobs.assign", "reviewer", {"entries": ["hosted-a"], "based_on": self.version()},
                                                                             precondition_digest=self.service.precondition_digest("jobs.assign", "reviewer", {"entries": ["hosted-a"], "based_on": self.version()}, self.local)))
        self.assertEqual("SUCCEEDED", assigned["outcome"], assigned)
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "off"}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        qualified = self.qualify({})
        self.assertIn("cloud connections are off", qualified["error"]["message"])

    def test_an_assignment_must_say_which_entry_the_digest_describes(self) -> None:
        self.make()
        added = self.add_connection()
        from forgecommand.intents import IntentInvalid
        params = {"entries": ["hosted-a"], "based_on": self.version(), "expected_connection": added["connection_digest"]}
        with self.assertRaises(IntentInvalid):
            self.service.preview(self.local, "jobs.assign", "reviewer", params)
        with self.assertRaises(IntentInvalid):
            self.service.preview(self.local, "jobs.assign", "reviewer", {**params, "connection": "hosted-z"})


class RetryTests(StepWorld):
    """S4: the idempotency key is the operation id; a retry after a lost response is the first outcome, done once."""

    def sent(self, envelope: dict) -> dict:
        status, _headers, body = self.post(envelope, self.people[self.device])
        return body

    def test_a_lost_response_then_a_retry_of_the_test_returns_the_first_outcome_and_asks_the_provider_once(self) -> None:
        self.make()
        added = self.add_connection()
        params = {"expected_connection": added["connection_digest"], "consented_host": added["host"]}
        status, shown = self.preview(self.device, "admin.models.test", "hosted-a", params)
        envelope = self.service.new_envelope("admin.models.test", "hosted-a", params, idempotency_key="step-test-0001", precondition_digest=shown["precondition_digest"])
        first = self.sent(envelope)
        self.assertEqual("SUCCEEDED", first["outcome"], first)
        probes, audits, intents = self.probes(), self.audit_rows(), self.intent_rows("admin.models.test")
        second = self.sent(envelope)                                            # (the response was lost; the page sends the same step again)
        self.assertEqual(first["intent_id"], second["intent_id"])
        self.assertTrue(second.get("idempotent_replay"), second)
        self.assertEqual(first["result"], second["result"])
        self.assertEqual((probes, audits, intents), (self.probes(), self.audit_rows(), self.intent_rows("admin.models.test")))
        self.assert_no_key(first, second)

    def test_a_retry_with_the_same_key_but_other_params_is_refused_not_run(self) -> None:
        self.make()
        added = self.add_connection()
        params = {"expected_connection": added["connection_digest"]}
        status, shown = self.preview(self.device, "admin.models.test", "hosted-a", params)
        envelope = self.service.new_envelope("admin.models.test", "hosted-a", params, idempotency_key="step-test-0002", precondition_digest=shown["precondition_digest"])
        self.assertEqual("SUCCEEDED", self.sent(envelope)["outcome"])
        probes = self.probes()
        other = dict(envelope, params={**params, "consented_host": "localhost"})
        status, _headers, body = self.post(other, self.people[self.device])
        self.assertEqual(409, status, body)
        self.assertEqual(probes, self.probes())

    def test_a_lost_response_then_a_retry_of_the_add_is_the_first_outcome_and_one_connection(self) -> None:
        self.make()
        store = SettingsStore(self.db)
        store.change({"cloud.connections": "on"}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        params = {"kind": "hosted-api", "api": "openai-chat", "base_url": self.provider.base_url, "model": "model-one", "key": "hosted-one", "based_on": self.version()}
        status, shown = self.preview(self.device, "admin.models.add", "hosted-a", params)
        envelope = self.service.new_envelope("admin.models.add", "hosted-a", params, idempotency_key="step-add-0001", precondition_digest=shown["precondition_digest"])
        first = self.sent(envelope)
        self.assertEqual("SUCCEEDED", first["outcome"], first)
        audits, versions = self.audit_rows(), self.version()
        second = self.sent(envelope)
        self.assertTrue(second.get("idempotent_replay"), second)
        self.assertEqual(first["result"]["connection_digest"], second["result"]["connection_digest"])
        self.assertEqual((audits, versions), (self.audit_rows(), self.version()))
        self.assertEqual(["hosted-a"], [item["id"] for item in SettingsStore(self.db).current().connections])

    def test_a_lost_response_then_a_retry_of_a_refused_step_is_the_same_refusal(self) -> None:
        self.make()
        self.add_connection()
        params = {"expected_connection": "2" * 64}
        status, shown = self.preview(self.device, "admin.models.test", "hosted-a", params)
        envelope = self.service.new_envelope("admin.models.test", "hosted-a", params, idempotency_key="step-test-0003", precondition_digest=shown["precondition_digest"])
        first = self.sent(envelope)
        second = self.sent(envelope)
        self.assertEqual("FAILED", first["outcome"])
        self.assertEqual((first["intent_id"], first["error"]), (second["intent_id"], second["error"]))
        self.assertEqual(0, self.probes())

    def test_a_retry_of_qualify_with_the_same_key_is_the_first_outcome(self) -> None:
        self.make()
        self.add_connection()
        params = {"job": "reviewer", "expected_connection": "3" * 64}
        envelope = self.service.new_envelope("jobs.qualify", "hosted-a", params, idempotency_key="step-qualify-0001", precondition_digest=self.service.precondition_digest("jobs.qualify", "hosted-a", params, self.local))
        first = self.service.submit(self.local, envelope)
        second = self.service.submit(self.local, envelope)
        self.assertTrue(first["error"]["message"].startswith(CHANGED), first)
        self.assertEqual((first["intent_id"], first["error"]), (second["intent_id"], second["error"]))
        self.assertTrue(second.get("idempotent_replay"), second)
        self.assertEqual(0, self.probes())


class SentinelTests(StepWorld):
    def test_the_key_value_is_in_no_outcome_row_log_or_preview_of_any_step(self) -> None:
        self.make()
        added = self.add_connection()
        carried = {"expected_connection": added["connection_digest"], "consented_host": added["host"]}
        seen = [added, self.preview(self.device, "admin.models.test", "hosted-a", carried)[1], self.post_test(carried)[1], self.post_test({"expected_connection": "0" * 64})[1],
                self.qualify({"expected_connection": "0" * 64}), self.assign({"expected_connection": "0" * 64})]
        self.assert_no_key(*seen)
        self.assertEqual([], [row for row in self.db.query("SELECT result_json FROM controller_intents WHERE result_json LIKE ?", (f"%{SEEDED}%",))])
        self.assertNotIn(SEEDED, self.recorded_text())


if __name__ == "__main__":
    unittest.main()
