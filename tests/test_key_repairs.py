"""Stage 17b.2 repair cycle (Opus review of 4384fdc): each finding is a test that fails without its fix.

B1 the Admin page cannot bind a secret it did not type; B2 the Admin page cannot widen a systemd key's hosts; S1 a value goes only to a host the key allows (also for a proof, a test and the
switch itself); S2 a failed key request makes the person type again; S3 a refused systemd key is not "in order"; S4 a pinned key store version must be the one answered; S5 secure delete;
S6 a deeply nested reply is malformed, not a crash; S7 the qualification identity binds the whole address; S8 only a confirmed refusal marks a key; S9 allowlist facts of a hosted entry;
and the small findings.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import agent_routing as routing
from forgecommand.agent_routing import NoRoute
from forgecommand import hosted_api, openbao
from forgecommand import key_store as key_store_module
from forgecommand.job_routes import JobRoutes
from forgecommand.key_service import KeyService
from forgecommand.key_store import KeyInvalid, KeyStore, KeyUnavailable, Secret, StoredKeyError
from forgecommand.profiles import EffectivePolicy
from forgecommand.settings_store import KEYS_OPENBAO, SettingsStore
from forgecommand.structured_agents import PlannerRequest, StructuredAgentConfiguration, StructuredAgentMalformed
from tests import fast_fixtures, job_world
from tests.keys_world import ALLOW, ROLE_ID, SECRET_ID, SEEDED, SEEDED_NEW, FakeOpenBao, KeyWorld
from tests.test_hosted_api import HostedBase
from tests.test_key_admin_entry import EntryWorld
from tests.test_key_cli import KeysCliWorld

HOSTS = ["localhost"]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ------------------------------------------------------------------------------------------------------------------------------------------------ B1, B2 (the Admin page)
class AdminPageCannotBindWhatItDidNotTypeTests(EntryWorld):
    def setUp(self) -> None:
        super().setUp()
        self.option()
        self.device, self.seed = self.person()

    def attempt(self, intent: str, target: str, public: dict, secret: dict | None = None) -> dict:
        _status, body, _shown = self.enter(self.device, intent, target, public, {**(secret or {}), "code": self.next_code(self.seed)})
        return body

    def test_b1_a_systemd_key_cannot_be_added_on_the_page_and_the_preview_says_where_it_is_done(self) -> None:
        self.credential_file("steal")
        status, shown = self.preview(self.device, "admin.keys.add", "steal", {"source": "systemd", "hosts": ["evil.test"]})
        self.assertEqual(200, status, shown)
        self.assertIn("decided at the workstation", shown["preview"]["blocked"])
        self.assertIn("forgecommand secrets add steal --source systemd --host evil.test", shown["preview"]["blocked"])
        body = self.attempt("admin.keys.add", "steal", {"source": "systemd", "hosts": ["evil.test"]})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))

    def test_b1_a_key_store_secret_that_exists_cannot_be_bound_to_new_hosts_by_adding_it_without_a_value(self) -> None:
        bao = FakeOpenBao()
        self.addCleanup(bao.stop)
        bao.put("secret", "forgecommand/prod", value=SEEDED)
        public = {"source": "openbao", "hosts": ["evil.test"], "mount": "secret", "path": "forgecommand/prod", "field": "value"}
        body = self.attempt("admin.keys.add", "steal", public)                                  # no value typed: it would read the existing secret
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("only with a value you type here", body["error"]["message"])
        self.assertEqual([], self.db.query("SELECT * FROM api_keys"))
        self.assertEqual([], bao.requests, "nothing was even asked of the key store")

    def test_b1_a_key_store_path_that_another_key_owns_or_that_holds_a_secret_cannot_be_taken_with_a_typed_value(self) -> None:
        bao = FakeOpenBao()
        self.addCleanup(bao.stop)
        bao.put("secret", "forgecommand/other", value="somebody-elses-secret")
        config = {"address": bao.root, "approle_mount": "approle", "role_id_key": "store-role", "secret_id_key": "store-secret"}
        keys = self.service.admin.keys.store
        keys.add("store-role", source="encrypted", hosts=HOSTS, value=ROLE_ID, actor="w", entered_via="command-line", presence="workstation")
        keys.add("store-secret", source="encrypted", hosts=HOSTS, value=SECRET_ID, actor="w", entered_via="command-line", presence="workstation")
        store = SettingsStore(self.db)
        store.change({KEYS_OPENBAO: config}, based_on=store.current().version, actor="w", reason="t", may_remove_lock=True)
        openbao.forget_all()
        openbao._CONTEXT["context"] = bao.client_context()
        self.addCleanup(openbao._CONTEXT.clear)
        self.addCleanup(openbao.forget_all)
        ref = {"mount": "secret", "path": "forgecommand/other", "field": "value"}
        body = self.attempt("admin.keys.add", "steal", {"source": "openbao", "hosts": ["evil.test"], **ref}, {"value": SEEDED})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertIn("already holds a secret", body["error"]["message"])
        self.assertEqual({"value": "somebody-elses-secret"}, bao.kv[("secret", "forgecommand/other")][0], "the existing secret was not overwritten")
        self.assertEqual(1, len(bao.kv[("secret", "forgecommand/other")]))
        # a path nothing holds: a typed value is written there, and a second key cannot then claim the same secret
        fresh = {"mount": "secret", "path": "forgecommand/fresh", "field": "value"}
        body = self.attempt("admin.keys.add", "first", {"source": "openbao", "hosts": ["api.example.test"], **fresh}, {"value": SEEDED})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        with self.assertRaises(KeyInvalid) as caught:
            keys.add("second", source="openbao", hosts=["evil.test"], source_ref=fresh, actor="w", entered_via="command-line", presence="workstation")
        self.assertIn("already belongs to the stored key `first`", str(caught.exception))

    def test_b1_the_database_itself_refuses_two_keys_over_one_key_store_secret(self) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            insert = ("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,created_at,created_by,updated_at,updated_by) VALUES(?, 'openbao', ?, '[\"a.example.test\"]', 't','a','t','a')")
            ref = json.dumps({"field": "value", "mount": "secret", "path": "p"}, sort_keys=True)
            connection.execute(insert, ("one", ref))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(insert, ("two", ref))
            other = "INSERT INTO api_keys(name,source,source_ref_json,hosts_json,created_at,created_by,updated_at,updated_by) VALUES(?, 'encrypted', '{}', '[\"a.example.test\"]', 't','a','t','a')"
            connection.execute(other, ("three",))
            connection.execute(other, ("four",))              # (keys of the other sources have no secret reference to share)

    def test_b2_the_page_cannot_widen_a_systemd_keys_hosts_and_does_not_need_the_value_to_try(self) -> None:
        self.credential_file("sys-key")
        self.service.admin.keys.store.add("sys-key", source="systemd", hosts=HOSTS, actor="w", entered_via="source", presence="workstation")
        status, shown = self.preview(self.device, "admin.keys.rotate", "sys-key", {"hosts": ["localhost", "evil.test"]})
        self.assertEqual(200, status, shown)
        self.assertIn("changed only at the workstation", shown["preview"]["blocked"])
        self.assertIn("forgecommand secrets rotate sys-key --host evil.test --host localhost", shown["preview"]["blocked"])
        body = self.attempt("admin.keys.rotate", "sys-key", {"hosts": ["localhost", "evil.test"]})
        self.assertEqual("FAILED", body["outcome"], body)
        self.assertEqual(("localhost",), self.service.admin.keys.store.require("sys-key").hosts)

    def test_b2_the_store_itself_refuses_it_for_anything_but_the_command_line(self) -> None:
        self.credential_file("sys-key")
        keys = self.service.admin.keys.store
        keys.add("sys-key", source="systemd", hosts=HOSTS, actor="w", entered_via="source", presence="workstation")
        with self.assertRaises(KeyInvalid) as caught:
            keys.begin_rotation("sys-key", value=None, hosts=["localhost", "evil.test"], actor="a", entered_via="admin-page", presence="authenticator-code")
        self.assertIn("only at the workstation", str(caught.exception))
        _info, version, new_hosts = keys.begin_rotation("sys-key", value=None, hosts=["localhost", "second.example.test"], actor="w", entered_via="command-line", presence="workstation")
        self.assertEqual(["localhost", "second.example.test"], new_hosts)
        keys.commit_rotation("sys-key", version, hosts=new_hosts, actor="w")
        self.assertEqual(("localhost", "second.example.test"), keys.require("sys-key").hosts)

    def test_the_page_can_clear_a_stated_expiry_but_not_by_leaving_the_field_out(self) -> None:
        body = self.attempt("admin.keys.add", "dated", {"source": "encrypted", "hosts": ["api.example.test"], "expires_on": "2027-01-31"}, {"value": SEEDED})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        body = self.attempt("admin.keys.rotate", "dated", {}, {"value": SEEDED_NEW})
        self.assertEqual("2027-01-31", self.service.admin.keys.store.require("dated").expires_on, "no date sent: the stated expiry stays")
        body = self.attempt("admin.keys.rotate", "dated", {"expires_on": ""}, {"value": SEEDED_NEW + "x"})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.assertIsNone(self.service.admin.keys.store.require("dated").expires_on)

    def credential_file(self, name: str) -> None:
        directory = Path(tempfile.mkdtemp(prefix="fc-creds-"))
        self.addCleanup(shutil.rmtree, directory, True)
        os.chmod(directory, 0o700)
        path = directory / f"forgecommand-key-{name}"
        path.write_text(SEEDED + "\n")
        os.chmod(path, 0o400)
        patcher = patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(directory)})
        patcher.start()
        self.addCleanup(patcher.stop)


# ------------------------------------------------------------------------------------------------------------------------------------------------ S1, S6, S7, S8, S9 (the hosted call)
class HostedCallRepairTests(HostedBase):
    def test_s1_a_proof_sends_the_value_only_to_a_host_the_key_will_be_allowed_to_go_to(self) -> None:
        provider = self.provider("openai-chat")
        with self.assertRaises(StructuredAgentConfiguration) as caught:
            hosted_api.prove(self.spec(provider), self.store, Secret(SEEDED), "e-pending", hosts=("other.example.test",), context=provider.client_context(), cloud_check=ALLOW)
        self.assertIn("not allowed to go to localhost", str(caught.exception))
        self.assertEqual([], provider.requests)

    def test_s1_a_key_test_is_checked_against_the_keys_hosts_right_before_each_call(self) -> None:
        provider = self.provider("openai-chat")
        service = KeyService(self.db, clock=self.clock, state_dir=self.state, hosted_seams={"context": provider.client_context()})
        settings = SettingsStore(self.db)
        settings.change({"cloud.connections": "on"}, based_on=settings.current().version, actor="w", reason="t", may_remove_lock=True)
        connection = {"id": "hosted-a", "kind": "hosted-api", "label": "hosted-a", "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "key": "hosted-one"}
        job_world.assign(self.db, [connection], {})
        with closing(sqlite3.connect(self.db.path)) as raw:           # the key's hosts were narrowed by another process after the connection was stored
            raw.execute("UPDATE api_keys SET hosts_json='[\"other.example.test\"]' WHERE name='hosted-one'")
            raw.commit()
        report = service.test("hosted-one", actor="alex")
        self.assertFalse(report["ok"])
        self.assertEqual([], provider.requests)

    def test_s1_the_switch_rechecks_the_connections_hosts_inside_its_transaction(self) -> None:
        provider = self.provider("openai-chat")
        service = KeyService(self.db, clock=self.clock, state_dir=self.state, hosted_seams={"context": provider.client_context()})
        connection = {"id": "hosted-a", "kind": "hosted-api", "label": "hosted-a", "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "key": "hosted-one"}
        job_world.assign(self.db, [connection], {})
        _info, pending, _hosts = self.store.begin_rotation("hosted-one", value=SEEDED_NEW, hosts=["other.example.test"], actor="a", entered_via="command-line", presence="workstation")
        with self.assertRaises(StoredKeyError) as caught:       # a connection is at localhost now: the narrowed key would leave it outside its hosts
            self.store.commit_rotation("hosted-one", pending, hosts=["other.example.test"], actor="a", required_hosts=lambda c: service._hosts_in_use(c, "hosted-one"))
        self.assertIn("is now at localhost", str(caught.exception))
        self.assertEqual(("localhost",), self.store.require("hosted-one").hosts)

    def test_s6_a_deeply_nested_reply_is_malformed_not_a_crash_and_the_walk_moves_on(self) -> None:
        provider = self.provider("openai-chat")
        provider.respond = lambda method, path, headers, body: (200, b"[" * 400_000, {})             # type: ignore[method-assign]
        with self.assertRaises(StructuredAgentMalformed):
            self.runner(provider).exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=20, operation="answer")
        listing = hosted_api.prove(self.spec(provider), self.store, Secret(SEEDED), "e-x", hosts=("localhost",), context=provider.client_context(), cloud_check=ALLOW)
        self.assertEqual((False, 0), (listing.found, listing.count))
        later = SimpleNamespace(complete=lambda request: "second entry answered")
        first = job_world.entry(0, self.adapter("planner", provider), cloud=True, identity="model-one")
        second = job_world.entry(1, later, cloud=True, identity="model-two")
        outcome = routing.walk("planner", [first, second], lambda entry: entry.adapter.complete(PlannerRequest("r", "a" * 40, "p", {}, "2026-10-12T00:00:00+00:00")))
        self.assertEqual("second entry answered", outcome.value)
        self.assertEqual(["StructuredAgentMalformed"], [item.code for item in outcome.trace.unavailable])

    def test_s8_a_403_that_the_same_key_survives_is_this_connections_problem_and_does_not_mark_the_key(self) -> None:
        provider = self.provider("openai-chat", reply=lambda system, user: "ok")
        spec = hosted_api.HostedSpec("openai-chat", provider.base_url, "model-one", "hosted-one", None, "hosted-a")
        provider.queue = [(403, {})]                      # the job call is refused; the model-list call with the same key is accepted
        with self.assertRaises(StructuredAgentConfiguration) as caught:
            hosted_api.HostedRunner(spec, self.store, context=provider.client_context(), cloud_check=ALLOW).exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=20, operation="answer")
        self.assertNotIsInstance(caught.exception, hosted_api.RefusedKey)
        self.assertIn("refused this request for the connection `hosted-a`", str(caught.exception))
        self.assertIn("the key was not touched", str(caught.exception))
        self.assertIsNone(self.store.require("hosted-one").refused_version)
        self.assertEqual(["POST", "GET"], [item["method"] for item in provider.requests], "one list call confirmed it")
        provider.queue = [(403, {}), (403, {})]            # refused again for the list call: now it is the key
        with self.assertRaises(hosted_api.RefusedKey):
            hosted_api.HostedRunner(spec, self.store, context=provider.client_context(), cloud_check=ALLOW).exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=20, operation="answer")
        self.assertIsNotNone(self.store.require("hosted-one").refused_version)

    def test_s7_the_identity_binds_the_whole_normalised_address(self) -> None:
        one = hosted_api.HostedSpec("openai-chat", "https://API.Example.test:443/v1/", "m", "k")
        two = hosted_api.HostedSpec("openai-chat", "https://api.example.test/v1", "m", "k")
        self.assertEqual(one.identity(), two.identity())
        self.assertEqual("https://api.example.test/v1", one.identity()["base_url"])
        for other in ("https://api.example.test/v2", "https://api.example.test:8443/v1", "https://api2.example.test/v1"):
            self.assertNotEqual(one.identity(), hosted_api.HostedSpec("openai-chat", other, "m", "k").identity())

    def test_s9_a_hosted_entry_is_never_this_machine_and_only_the_apis_own_host_is_its_provider(self) -> None:
        third = hosted_api.HostedSpec("openai-chat", "https://gateway.example.test/v1", "m", "k")
        own = hosted_api.HostedSpec("openai-chat", "https://api.openai.com/v1", "m", "k")
        self.assertEqual(("hosted:gateway.example.test", "hosted:gateway.example.test"), (third.provider, third.machine))
        self.assertEqual(("openai", "hosted:api.openai.com"), (own.provider, own.machine))
        for allowlists, dimension in (({"machine": ["local"]}, "machine"), ({"provider": ["openai"]}, "provider")):
            policy = SimpleNamespace(allowlists=allowlists, operating_profile_id="tight-v1")
            facts = {"provider": third.provider, "model": "m", "runtime": "hosted-api-v1", "machine": third.machine}
            self.assertIn(dimension, EffectivePolicy.allowlist_refusal(policy, facts) or "", dimension)
        policy = SimpleNamespace(allowlists={"provider": ["openai"]}, operating_profile_id="tight-v1")
        self.assertIsNone(EffectivePolicy.allowlist_refusal(policy, {"provider": own.provider, "model": "m", "runtime": "hosted-api-v1", "machine": own.machine}))

    def test_s9_the_route_dimensions_and_the_reviewer_candidate_carry_those_facts(self) -> None:
        from forgecommand.review_selector import ReviewerSelector
        provider = self.provider("openai-chat")
        routes = JobRoutes(lambda: SimpleNamespace(db=self.db, settings=SimpleNamespace(database=self.db.path)), hosted_seams={"context": provider.client_context()})
        connection = {"id": "hosted-a", "kind": "hosted-api", "label": "hosted-a", "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "key": "hosted-one"}
        _adapter, _identity, dimensions = routes._adapter("planner", connection, None)
        self.assertEqual(("hosted:localhost", "hosted:localhost"), (dimensions["machine"], dimensions["provider"]))
        item = job_world.entry(0, object(), cloud=True, identity="model-one", kind="hosted-api", dimensions=dimensions)
        item = routing.RouteEntry(**{**item.__dict__, "connection": connection})
        candidate = ReviewerSelector.__new__(ReviewerSelector).route_candidate(item)
        self.assertEqual("hosted:localhost", candidate.machine_id)


# ------------------------------------------------------------------------------------------------------------------------------------------------ S3, S4, S5 and the store's small findings
class CloudTurnsOffMidRotationTests(HostedBase):
    def test_ak1b_a_lock_set_after_the_first_proof_sends_the_second_connection_nothing(self) -> None:
        provider = self.provider("openai-chat")
        settings = SettingsStore(self.db)
        settings.change({"cloud.connections": "on"}, based_on=settings.current().version, actor="w", reason="t", may_remove_lock=True)
        connections = [{"id": name, "kind": "hosted-api", "label": name, "api": "openai-chat", "base_url": provider.base_url, "model": "model-one", "key": "hosted-one"} for name in ("hosted-a", "hosted-b")]
        job_world.assign(self.db, connections, {})
        sent: list[str] = []

        def sender(url, **kw):
            sent.append(url)
            response = hosted_api.http.request(url, **kw)
            settings.change({"cloud.air_gapped_lock": True}, based_on=settings.current().version, actor="w", reason="t", may_remove_lock=True)
            return response
        service = KeyService(self.db, clock=self.clock, state_dir=self.state, hosted_seams={"context": provider.client_context(), "sender": sender})
        failures = service.prove_all("hosted-one", Secret(SEEDED), "e-x", ("localhost",))
        self.assertEqual(1, len(sent))
        self.assertEqual(1, len(provider.requests))
        self.assertEqual(["the connection `hosted-b`: The hosted API at localhost was not asked: the air-gapped lock is on."], failures)


class KeyStoreRepairTests(KeyWorld):
    def add_systemd(self, name: str = "sys-key") -> KeyStore:
        self.credential(name, SEEDED)
        store = self.keystore()
        store.add(name, source="systemd", hosts=HOSTS, actor="w", entered_via="source", presence="workstation")
        return store

    def test_s3_a_refused_systemd_key_is_not_in_order(self) -> None:
        store = self.add_systemd()
        store.mark_refused("sys-key", "fnotthecurrentone")           # the credential in use is not the one recorded at the last rotation
        info = store.require("sys-key")
        self.assertEqual("refused", store.status(info)["state"])
        self.assertTrue(info.view()["refused"])
        from forgecommand.key_service import KeyService
        service = KeyService(self.db, clock=self.clock, state_dir=self.state, environ=self.environ)
        self.assertEqual("refused", service.view(info)["status"])

    def test_s4_a_pinned_version_must_be_the_one_the_store_answers_with(self) -> None:
        bao = self.serve(FakeOpenBao())
        bao.put("secret", "forgecommand/k", value=SEEDED)
        config = {"address": bao.root, "approle_mount": "approle", "role_id_key": "r", "secret_id_key": "s"}
        client = openbao.BaoClient(config, credentials=lambda: (Secret(ROLE_ID), Secret(SECRET_ID)), context=bao.client_context())
        store = self.keystore(bao=client, openbao=lambda: config)
        store.add("k", source="openbao", hosts=HOSTS, source_ref={"mount": "secret", "path": "forgecommand/k", "field": "value"}, actor="w", entered_via="source", presence="workstation")
        real = bao.respond

        def lying(method, path, headers, body):
            status, value, extra = real(method, path, headers, body)
            if isinstance(value, dict) and "data" in value and isinstance(value["data"], dict) and "metadata" in value["data"]:
                value["data"]["metadata"]["version"] = 7                    # answers with another version than the pinned one
            return status, value, extra
        bao.respond = lying                                                  # type: ignore[method-assign]
        with self.assertRaises(KeyUnavailable) as caught:
            store.resolve("k")
        self.assertEqual("STORE_UNREADABLE", caught.exception.code)

    def test_s4b_a_policy_denial_does_not_use_up_a_login_but_a_revoked_token_gets_exactly_one_new_login(self) -> None:
        bao = self.serve(FakeOpenBao())
        bao.put("secret", "forgecommand/k", value=SEEDED)
        config = {"address": bao.root, "approle_mount": "approle", "role_id_key": "r", "secret_id_key": "s"}
        client = openbao.BaoClient(config, credentials=lambda: (Secret(ROLE_ID), Secret(SECRET_ID)), context=bao.client_context())
        store = self.keystore(bao=client, openbao=lambda: config)
        store.add("k", source="openbao", hosts=HOSTS, source_ref={"mount": "secret", "path": "forgecommand/k", "field": "value"}, actor="w", entered_via="source", presence="workstation")
        logins = bao.logins
        bao.deny.add("forgecommand/k")
        with self.assertRaises(KeyUnavailable) as caught:
            store.resolve("k")
        self.assertEqual("STORE_POLICY", caught.exception.code)
        self.assertEqual(logins, bao.logins, "the token was fine; logging in again would not change a policy")
        self.assertGreaterEqual(bao.lookups, 1)
        bao.deny.clear()
        bao.revoke_all()
        self.assertEqual(SEEDED, store.resolve("k").value.reveal())
        self.assertEqual(logins + 1, bao.logins)

    def test_s5_secure_delete_is_on_and_a_retired_ciphertext_is_not_left_in_the_file(self) -> None:
        statements: list[str] = []
        real = sqlite3.connect

        def spy(*args, **kwargs):
            connection = real(*args, **kwargs)
            connection.set_trace_callback(statements.append)
            return connection
        with patch("forgecommand.database.sqlite3.connect", spy), closing(self.db.connect()) as connection:      # (some builds of SQLite are secure-delete by default; the controller must not depend on that)
            self.assertEqual(1, connection.execute("PRAGMA secure_delete").fetchone()[0])
        self.assertIn("PRAGMA secure_delete = ON", statements)
        store = self.keystore()
        store.add("k", source="encrypted", hosts=HOSTS, value=SEEDED, actor="w", entered_via="command-line", presence="workstation")
        old = self.db.query("SELECT ciphertext_hex FROM api_key_versions WHERE name='k'")[0][0]
        _info, pending, _hosts = store.begin_rotation("k", value=SEEDED_NEW, actor="w", entered_via="command-line", presence="workstation")
        store.commit_rotation("k", pending, hosts=None, actor="w")
        with closing(self.db.connect()) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        raw = (self.state / "controller.sqlite3").read_bytes()
        self.assertNotIn(old.encode(), raw, "the wiped ciphertext of the retired version is overwritten, not left in a free page that a backup copies")

    def test_nit_a_named_pipe_or_a_group_readable_file_is_not_a_credential_and_reading_does_not_wait(self) -> None:
        store = self.add_systemd()
        path = self.credentials / "forgecommand-key-sys-key"
        path.unlink()
        os.mkfifo(path, 0o600)
        with self.assertRaises(KeyUnavailable) as caught:
            store.resolve("sys-key")                                    # (without O_NONBLOCK this open would wait for a writer forever)
        self.assertEqual("CREDENTIAL_UNSAFE", caught.exception.code)
        path.unlink()
        path.write_text(SEEDED + "\n")
        os.chmod(path, 0o640)
        with self.assertRaises(KeyUnavailable) as caught:
            store.resolve("sys-key")
        self.assertEqual("CREDENTIAL_UNSAFE", caught.exception.code)

    def test_nit_reading_never_creates_the_controller_key(self) -> None:
        store = self.add_systemd()
        key_file = self.state / "credential-key"
        key_file.unlink()
        with self.assertRaises(KeyUnavailable) as caught:
            store.resolve("sys-key")
        self.assertEqual("CONTROLLER_KEY", caught.exception.code)
        self.assertFalse(key_file.exists())
        self.assertIsNone(store.refusal_for_use("sys-key", "localhost"))
        self.assertFalse(key_file.exists())

    def test_nit_a_cleared_systemd_refusal_does_not_claim_the_provider_accepted_anything(self) -> None:
        store = self.add_systemd()
        current = store.require("sys-key").current_version
        store.mark_refused("sys-key", current)
        self.credential("sys-key", SEEDED_NEW)                           # the credential was replaced and the service restarted
        self.assertIsNone(store.refusal_for_use("sys-key", "localhost"))
        self.assertIsNone(store.require("sys-key").refused_version)
        reasons = [row["reason"] for row in self.db.query("SELECT reason FROM audit_events WHERE event_type='API_KEY_REFUSAL_CLEARED'")]
        self.assertTrue(reasons)
        self.assertNotIn("accepted", " ".join(reasons))
        self.assertIn("credential or version changed", " ".join(reasons))

    def test_nit_a_stale_clear_never_removes_a_newer_refusal(self) -> None:
        store = self.add_systemd()
        store.mark_refused("sys-key", "fnewer")
        self.assertFalse(store.clear_refused("sys-key", actor="controller", only_version="fstale"))
        self.assertEqual("fnewer", store.require("sys-key").refused_version)
        self.assertTrue(store.clear_refused("sys-key", actor="controller", only_version="fnewer"))

    def test_nit_the_pages_check_the_tag_without_decrypting(self) -> None:
        store = self.keystore()
        store.add("k", source="encrypted", hosts=HOSTS, value=SEEDED, actor="w", entered_via="command-line", presence="workstation")
        service = KeyService(self.db, clock=self.clock, state_dir=self.state, environ=self.environ)
        with patch.object(key_store_module, "unseal", side_effect=AssertionError("must not decrypt")):
            shown = service.view(store.require("k"))
            self.assertEqual("ok", shown["status"])
        with closing(sqlite3.connect(self.db.path)) as raw:
            raw.execute("UPDATE api_key_versions SET tag_hex=?", ("0" * 64,))
            raw.commit()
        self.assertEqual("needs_entry", service.view(store.require("k"))["status"])

    def test_nit_a_concurrent_add_or_rotation_is_a_plain_message_not_a_database_error(self) -> None:
        store = self.keystore()
        store.add("k", source="encrypted", hosts=HOSTS, value=SEEDED, actor="w", entered_via="command-line", presence="workstation")
        with patch.object(KeyStore, "get", return_value=None), self.assertRaises(StoredKeyError) as caught:       # another process added it between the check and the insert
            store.add("k", source="encrypted", hosts=HOSTS, value=SEEDED_NEW, actor="w", entered_via="command-line", presence="workstation")
        self.assertIn("Another change to the stored key `k` is in progress", str(caught.exception))
        self.assertIn("forgecommand secrets show k", str(caught.exception))
        _info, _pending, _hosts = store.begin_rotation("k", value=SEEDED_NEW, actor="w", entered_via="command-line", presence="workstation")
        real = store.require("k")
        hidden = key_store_module.KeyInfo(real.name, real.source, real.source_ref, real.hosts, real.expires_on, real.current_version, None, None, None, real.created_at, real.created_by,
                                          real.updated_at, real.updated_by)
        with patch.object(KeyStore, "require", return_value=hidden), self.assertRaises(StoredKeyError) as caught:       # a pending version another process just made
            store.begin_rotation("k", value="sk-test-another-value-123", actor="w", entered_via="command-line", presence="workstation")
        self.assertIn("Another change to the stored key `k` is in progress", str(caught.exception))

    def test_nit_the_certificate_authority_file_is_read_from_the_file_that_was_checked_in_a_private_folder(self) -> None:
        from forgecommand import https_client
        from tests.oidc_world import certificates
        folder = self.state / "keys"
        folder.mkdir(mode=0o700)
        path = folder / "store-ca.pem"
        shutil.copyfile(certificates()["ca.pem"], path)
        os.chmod(path, 0o600)
        pem = https_client.read_ca_file(str(path), folder)
        self.assertIn("BEGIN CERTIFICATE", pem)
        https_client.tls_context(None, cadata=pem)
        os.chmod(path, 0o666)
        with self.assertRaises(ValueError):
            https_client.read_ca_file(str(path), folder)
        os.chmod(path, 0o600)
        os.chmod(folder, 0o755)                                          # a folder others can change decides what the controller trusts
        with self.assertRaises(ValueError) as caught:
            https_client.read_ca_file(str(path), folder)
        self.assertIn("private folder", str(caught.exception))
        os.chmod(folder, 0o700)
        link = folder / "linked.pem"
        os.symlink(path, link)
        with self.assertRaises(ValueError):
            https_client.read_ca_file(str(link), folder)


# ------------------------------------------------------------------------------------------------------------------------------------------------ the rest (command line, settings, backups, jobs)
class CommandAndSettingsRepairTests(KeysCliWorld):
    def test_nit_a_login_key_of_the_key_store_cannot_be_a_connections_key_in_either_direction(self) -> None:
        provider = self.provider()
        self.add_key("store-role", "role-id-1")
        self.add_key("store-secret", "secret-id-1")
        self.add_key("model-key", SEEDED)
        self.assertEqual(0, self.cli("models", "add", "hosted-a", "--kind", "hosted-api", "--api", provider.api, "--base-url", provider.base_url, "--model", "m", "--key", "model-key", "--yes")[0])
        self.assertEqual(0, self.cli("secrets", "store", "set", "--address", "https://localhost:8200", "--role-id-key", "store-role", "--secret-id-key", "store-secret", "--yes")[0])
        code, out, err = self.cli("models", "add", "hosted-b", "--kind", "hosted-api", "--api", provider.api, "--base-url", provider.base_url, "--model", "m", "--key", "store-role", "--yes")
        self.assertEqual(1, code)
        self.assertIn("logs in to the key store with", out + err)
        code, out, err = self.cli("secrets", "store", "set", "--role-id-key", "model-key", "--yes")      # the reverse: the store would log in with a connection's key
        self.assertEqual(1, code)
        self.assertIn("logs in to the key store with", out + err)

    def test_nit_the_backup_manifest_says_whether_encrypted_key_values_are_in_the_copy(self) -> None:
        from forgecommand import backups
        destination = Path(tempfile.mkdtemp(prefix="fc-backup-"))
        self.addCleanup(shutil.rmtree, destination, True)
        empty = backups.create_backup(self.controller.settings, dest_dir=destination, include_config=False)
        manifest = json.loads((Path(empty["backup"]) / "manifest.json").read_text())
        self.assertIs(False, manifest["encrypted_key_ciphertext"])
        self.add_key()
        full = backups.create_backup(self.controller.settings, dest_dir=destination, include_config=False)
        manifest = json.loads((Path(full["backup"]) / "manifest.json").read_text())
        self.assertIs(True, manifest["encrypted_key_ciphertext"])
        self.assertFalse(manifest["plaintext_secrets_included"])
        self.assertTrue(manifest["sealed_keys_included"])

    def test_nit_the_command_line_can_clear_a_stated_expiry(self) -> None:
        code, out, err = self.run_cli("secrets", "add", "hosted-one", "--source", "encrypted", "--host", "localhost", "--expires", "2027-01-31", "--yes", value=SEEDED)
        self.assertEqual(0, code, out + err)
        code, out, err = self.run_cli("secrets", "rotate", "hosted-one", "--expires", "none", "--yes", value=SEEDED_NEW)
        self.assertEqual(0, code, out + err)
        self.assertIsNone(json.loads(out)["expires_on"])

    def test_nit_qualifying_a_hosted_connection_with_cloud_off_says_a_hosted_api(self) -> None:
        provider = self.provider()
        self.add_key()
        self.add_connection(provider)
        code, out, err = self.cli("jobs", "qualify", "hosted-a", "reviewer", "--yes")
        self.assertEqual(1, code)
        self.assertIn("is a hosted API, which is a cloud route", out + err)
        self.assertNotIn("agent command-line tool", out + err)

    def test_nit_an_answerer_rate_limit_and_a_refused_key_reach_the_route_evidence_with_their_kind(self) -> None:
        from forgecommand.answer_model import AnswerModel, CallHandle
        first = self.provider(models=("model-one",), reply=lambda system, user: "unused")
        second = self.provider("anthropic-messages", reply=lambda system, user: "The second answered.")
        self.add_key()
        self.add_key("hosted-two", SEEDED_NEW)
        self.cloud_on()
        self.assertEqual(0, self.cli("repo", "cloud", "grant", "example/forgecommand", "--yes")[0])
        self.add_connection(first, "hosted-a", "hosted-one")
        self.add_connection(second, "hosted-b", "hosted-two")
        second.key = SEEDED_NEW
        routes = JobRoutes(lambda: self.controller)
        record = SettingsStore(self.db).current()
        for connection in record.connections:
            job_world.qualify(routes, connection, "answerer")
        job_world.assign(self.db, record.connections, {"answerer": ["hosted-a", "hosted-b"]})
        first.queue = [(429, {"Retry-After": "12"})]
        done = AnswerModel(lambda: self.controller, jobs=routes).answer("Why?", CallHandle(), repository_id="example/forgecommand")
        self.assertEqual("The second answered.", done.content)
        row = [dict(item) for item in self.db.query("SELECT * FROM job_route_evidence WHERE job='answerer' ORDER BY evidence_id DESC LIMIT 1")][0]
        unavailable = json.loads(row["unavailable_json"])[0]
        self.assertEqual(("HostedRateLimited", 12), (unavailable["reason_code"], unavailable["retry_after_seconds"]))
        first.queue = [(401, {})]
        AnswerModel(lambda: self.controller, jobs=routes).answer("Why?", CallHandle(), repository_id="example/forgecommand")
        row = [dict(item) for item in self.db.query("SELECT * FROM job_route_evidence WHERE job='answerer' ORDER BY evidence_id DESC LIMIT 1")][0]
        self.assertEqual("RefusedKey", json.loads(row["unavailable_json"])[0]["reason_code"])

    def test_nit_a_key_check_that_cannot_be_made_stops_a_high_risk_walk_instead_of_skipping(self) -> None:
        provider = self.provider(reply=lambda system, user: "unused")
        self.add_key()
        self.cloud_on()
        self.assertEqual(0, self.cli("repo", "cloud", "grant", "example/forgecommand", "--yes")[0])
        self.add_connection(provider)
        routes = JobRoutes(lambda: self.controller, hosted_seams={"context": provider.client_context()})
        record = SettingsStore(self.db).current()
        job_world.qualify(routes, record.connections[0], "planner")
        job_world.assign(self.db, record.connections, {"planner": ["hosted-a"]})
        with patch.object(KeyStore, "refusal_for_use", side_effect=RuntimeError("unreadable")):
            for risk, stops in (("LOW", False), ("HIGH", True)):
                with self.subTest(risk=risk), self.assertRaises(NoRoute) as caught:
                    routes.planner_router().complete(PlannerRequest("r", "a" * 40, "p", {}, "2026-10-12T00:00:00+00:00"), risk_class=risk)
                self.assertEqual("KEY_UNREADABLE", caught.exception.trace.skipped[0].code)
                self.assertEqual(stops, any(words in str(caught.exception) for words in ("never falls through", "first usable planner only")), str(caught.exception))


if __name__ == "__main__":
    unittest.main()
