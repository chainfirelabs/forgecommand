"""FC-20.5b (D-056): the controller's own probe of a tool-server connection, against a local stand-in server (``tests.fake_mcp_server``, 127.0.0.1 only, JSON and event-stream answers).

* The probe sends ``initialize``, the ``initialized`` notice and ``tools/list`` (every page up to a bound), in both answer modes, with and without a session id, and keeps the tool count and the names.
* Every failure has its plain words and a test: unreachable, certificate, 401 and 403, not a tool server (a web page, bad JSON, an error answer, a wrong id, no tools capability, a bad status),
  timed out, an answer or an event that is too large, a redirect (never followed), too many pages or tools, a repeated cursor.
* The cloud gate: a target is local only when every address its host resolves to is loopback or private; one public address makes it cloud.  A cloud target needs cloud connections on, no lock and
  (for a project) a grant, and https; the gate is read again before every message; a refusal sends nothing.
* The key goes only to the host it is bound to, is resolved just before each message, and its value is nowhere else.
* Health: the plain words for each state, "tool list changed since it was declared" included.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import ssl
import unittest
from contextlib import closing
from unittest.mock import patch

from forgecommand import mcp_probe
from forgecommand.cloud_access import WORDS_LOCKED, WORDS_OFF, WORDS_UNGRANTED, CloudAccess
from forgecommand.key_store import KeyStore
from forgecommand.mcp_probe import McpProber, ProbeResults
from forgecommand.settings_store import CONNECTIONS, LOCK, SettingsStore
from tests import fast_fixtures
from tests.fake_mcp_server import SESSION, FakeMcpServer, tool
from tests.keys_world import SEEDED, KeyWorld
from tests.oidc_world import certificates

PUBLIC = "203.0.113.9"          # (a documentation address: not loopback, not private, so a cloud target)
REPOSITORIES = ("acme/app", "acme/site")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CaptureLogs(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.text: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.text.append(record.getMessage() + " " + " ".join(str(item) for item in (record.args or ())))


def everything(database) -> str:
    """Every row of every table, as one string (for the checks that a value is nowhere)."""
    parts = []
    for (table,) in database.query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        try:
            parts.append(json.dumps([list(row) for row in database.query(f"SELECT * FROM {table}")], default=str))
        except Exception:      # noqa: BLE001 - a table that cannot be dumped has nothing to scan
            continue
    return "\n".join(parts)


class ProbeWorld(KeyWorld):
    def setUp(self) -> None:
        super().setUp()
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('p','1.0','1','{}','now')")
            for name in REPOSITORIES:
                connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
                                   "credential_profile,policy_profile,created_at,updated_at) VALUES(?,'1.0','github','acme','u','origin','/c','main','private','c','p','now','now')", (name,))
            connection.commit()
        self.settings = SettingsStore(self.db)
        self.access = CloudAccess(self.db, settings=self.settings)
        self.store = self.keystore()
        self.resolutions: dict[str, object] = {}
        self.logs = CaptureLogs()
        logging.getLogger().addHandler(self.logs)
        self.addCleanup(logging.getLogger().removeHandler, self.logs)

    # ---- fixtures
    def resolver(self, host: str, port: int, timeout: float) -> list[str]:
        value = self.resolutions.get(host, ["127.0.0.1"])
        if isinstance(value, Exception):
            raise value
        return list(value)    # type: ignore[arg-type]

    def mcp(self, **kwargs) -> FakeMcpServer:
        server = FakeMcpServer(**kwargs)
        self.addCleanup(server.stop)
        return server

    @staticmethod
    def entry(url: str, **over) -> dict:
        return {"id": "tools-one", "name": "Tools one", "owner": "local:uid:0", "scope": "deployment", "kind": "external-http", "command": None, "url": url, "auth_key": None,
                "declared_tools": [], "health": None, "status": "registered", **over}

    def trusting(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=certificates()["ca.pem"])

    def prober(self, **kwargs) -> McpProber:
        kwargs.setdefault("resolver", self.resolver)
        kwargs.setdefault("cloud", self.access)
        return McpProber(self.db, self.store, **kwargs)

    def probe(self, server: FakeMcpServer, **over):
        return self.prober(context=self.trusting() if server.tls else None).probe(self.entry(server.url(**{k: over.pop(k) for k in ("host", "path") if k in over}), **over))

    def set_cloud(self, **updates) -> None:
        self.settings.change(updates, based_on=self.settings.current().version, actor="Alex", reason="test", may_remove_lock=True)

    def add_key(self, name: str = "tools-key", host: str = "localhost", value: str = SEEDED) -> None:
        self.store.add(name, source="encrypted", hosts=[host], value=value, actor="alex", entered_via="command-line", presence="workstation")


# ===================================================================================================== acceptance 1: success
class SuccessTests(ProbeWorld):
    def test_both_answer_modes_with_and_without_a_session_id_send_the_three_messages_and_keep_the_count_and_names(self) -> None:
        for mode in ("json", "sse"):
            for session in (False, True):
                with self.subTest(mode=mode, session=session):
                    server = self.mcp(mode=mode, session=session)
                    result = self.probe(server)
                    self.assertEqual((mcp_probe.OK, 3, ("read_file", "search-text", "write.file")), (result.outcome, result.tool_count, result.tool_names), result.words)
                    self.assertEqual(mcp_probe.tools_digest(["read_file", "write.file", "search-text"]), result.tools_digest)
                    self.assertEqual(["initialize", "notifications/initialized", "tools/list"], server.methods())
                    self.assertEqual([None, SESSION, SESSION] if session else [None, None, None], server.headers_seen("mcp-session-id"))
                    self.assertTrue(all(item["headers"]["accept"] == "application/json, text/event-stream" for item in server.requests))
                    self.assertTrue(result.local)
                    self.assertEqual("the tool server answered and listed 3 tools", result.words)

    def test_the_protocol_version_is_a_constant_and_nothing_but_the_three_methods_is_ever_sent(self) -> None:
        server = self.mcp()
        self.probe(server)
        first = server.requests[0]["body"]
        self.assertEqual((mcp_probe.PROTOCOL_VERSION, "forgecommand"), (first["params"]["protocolVersion"], first["params"]["clientInfo"]["name"]))
        self.assertEqual({"initialize", "notifications/initialized", "tools/list"}, set(server.methods()))
        self.assertTrue(all(item["method"] == "POST" for item in server.requests))
        self.assertTrue(all(item["body"]["jsonrpc"] == "2.0" for item in server.requests))
        self.assertNotIn("id", server.requests[1]["body"])             # (the notice has no id: it expects no answer)

    def test_an_event_stream_answer_is_read_to_the_matching_id_and_a_multi_line_event_is_joined(self) -> None:
        server = self.mcp(mode="sse")
        server.multiline = True
        result = self.probe(server)
        self.assertEqual((mcp_probe.OK, 3), (result.outcome, result.tool_count), result.words)

    def test_every_page_is_read_with_its_cursor(self) -> None:
        server = self.mcp(tools=[tool(f"tool-{n}") for n in range(5)], page_size=2)
        result = self.probe(server)
        self.assertEqual((mcp_probe.OK, 5, 5), (result.outcome, result.tool_count, len(result.tool_names)))
        pages = [item["body"]["params"] for item in server.requests if item["body"].get("method") == "tools/list"]
        self.assertEqual([{}, {"cursor": "2"}, {"cursor": "4"}], pages)

    def test_ten_pages_are_read_and_an_eleventh_is_too_many(self) -> None:
        self.assertEqual((mcp_probe.OK, 10), (lambda r: (r.outcome, r.tool_count))(self.probe(self.mcp(tools=[tool(f"t{n}") for n in range(10)], page_size=1))))
        result = self.probe(self.mcp(tools=[tool(f"t{n}") for n in range(11)], page_size=1))
        self.assertEqual(mcp_probe.TOO_MANY, result.outcome)

    def test_descriptions_and_schemas_are_counted_and_never_kept(self) -> None:
        server = self.mcp(tools=[tool("one", description="SECRET-LOOKING-TEXT-DESCRIPTION"), tool("two", description=None, schema=False), tool("three", description="", schema=True)])
        result = self.probe(server)
        self.assertEqual((3, 1, 2), (result.tool_count, result.described, result.with_schema))
        recorded = ProbeResults(self.db).record("tools-one", result, actor="alex")
        self.assertNotIn("DESCRIPTION", json.dumps(recorded) + everything(self.db))

    def test_names_that_are_not_plain_or_look_like_a_secret_or_repeat_are_dropped_and_said_so(self) -> None:
        tools = [tool("good_one"), tool("has space"), tool("ghp_" + "a" * 36), tool("good_one"), {"name": 7}, {"nothing": True}, "text", tool("x" * 129), tool("_under"), tool("café")]
        result = self.probe(self.mcp(tools=tools))
        self.assertEqual((mcp_probe.OK, 10, ("_under", "good_one")), (result.outcome, result.tool_count, result.tool_names), result.words)
        self.assertIn("8 names were not kept", result.words)
        self.assertEqual(mcp_probe.tools_digest(["good_one", "_under"]), result.tools_digest)

    def test_a_server_with_no_tools_is_a_success_with_none(self) -> None:
        result = self.probe(self.mcp(tools=[]))
        self.assertEqual((mcp_probe.OK, 0, ()), (result.outcome, result.tool_count, result.tool_names))
        self.assertEqual(mcp_probe.tools_digest([]), result.tools_digest)

    def test_names_longer_in_all_than_the_bound_are_too_many_not_cut(self) -> None:
        names = [f"{'n' * 120}{n:04d}" for n in range(300)]
        result = self.probe(self.mcp(tools=[tool(name) for name in names]))
        self.assertEqual(mcp_probe.TOO_MANY, result.outcome)

    def test_a_probe_of_a_started_server_is_refused_plainly_and_sends_nothing(self) -> None:
        server = self.mcp()
        with self.assertRaisesRegex(mcp_probe.NotProbeable, "this check does not start tool programs") as caught:
            self.prober().probe(self.entry(None, kind="managed-stdio", command=["server-program"]))
        self.assertIn("Nothing was started", str(caught.exception))
        self.assertEqual([], server.requests)


# ===================================================================================================== acceptance 2: every failure in plain words
class FailureTests(ProbeWorld):
    def assert_failed(self, result, outcome: str, words: str) -> None:
        self.assertEqual(outcome, result.outcome, result.words)
        self.assertTrue(result.words.startswith(words), result.words)
        self.assertEqual((0, ()), (result.tool_count, result.tool_names))
        self.assertIsNone(result.tools_digest)

    def test_unreachable(self) -> None:
        server = self.mcp()
        url = server.url()
        server.stop()
        result = self.prober().probe(self.entry(url))
        self.assert_failed(result, mcp_probe.UNREACHABLE, "could not reach")

    def test_a_name_that_does_not_resolve_is_unreachable_and_a_slow_lookup_is_timed_out(self) -> None:
        self.resolutions["gone.example.test"] = OSError("no such host")
        self.assert_failed(self.prober().probe(self.entry("http://gone.example.test:9/mcp")), mcp_probe.UNREACHABLE, "could not reach")
        self.resolutions["slow.example.test"] = TimeoutError("the name lookup took too long")
        self.assert_failed(self.prober().probe(self.entry("http://slow.example.test:9/mcp")), mcp_probe.TIMED_OUT, "timed out")
        self.resolutions["empty.example.test"] = []
        self.assert_failed(self.prober().probe(self.entry("http://empty.example.test:9/mcp")), mcp_probe.UNREACHABLE, "could not reach")

    def test_a_certificate_that_is_not_trusted(self) -> None:
        server = self.mcp(tls=True)
        self.resolutions["localhost"] = ["127.0.0.1"]
        other = ssl.create_default_context(cafile=certificates()["other-ca.pem"])
        result = self.prober(context=other).probe(self.entry(server.url(host="localhost")))
        self.assert_failed(result, mcp_probe.CERTIFICATE, "could not reach")
        self.assertEqual([], server.requests)

    def test_authentication_refused_for_401_and_403_in_both_modes(self) -> None:
        for mode in ("json", "sse"):
            for status in (401, 403):
                with self.subTest(mode=mode, status=status):
                    server = self.mcp(mode=mode, token="needed-token-value", deny_status=status)
                    result = self.probe(server)
                    self.assert_failed(result, mcp_probe.AUTH_REFUSED, "authentication refused")
                    self.assertEqual(["initialize"], server.methods())

    def test_not_a_tool_server(self) -> None:
        cases = {"a web page": {"fault": "html"}, "bad JSON": {"fault": "bad_json"}, "a JSON-RPC error": {"fault": "error"}, "an answer with the wrong id": {"fault": "wrong_id"},
                 "no tools capability": {"fault": "no_tools"}, "status 500": {"fault": "status:500"}, "status 404": {"fault": "status:404"}, "status 204": {"fault": "status:204"}}
        for label, kwargs in cases.items():
            for mode in ("json", "sse"):
                with self.subTest(label, mode=mode):
                    server = self.mcp(mode=mode, **kwargs)
                    self.assert_failed(self.probe(server), mcp_probe.NOT_A_TOOL_SERVER, "not a tool server")

    def test_a_session_id_that_is_not_visible_ascii_is_not_a_tool_server(self) -> None:
        server = self.mcp(session=True)
        server.session_id = "has a space"
        self.assert_failed(self.probe(server), mcp_probe.NOT_A_TOOL_SERVER, "not a tool server")

    def test_a_tools_list_that_is_not_a_list_is_not_a_tool_server(self) -> None:
        self.assert_failed(self.probe(self.mcp(fault="tools_not_list")), mcp_probe.NOT_A_TOOL_SERVER, "not a tool server")

    def test_timed_out(self) -> None:
        server = self.mcp(fault="hang")
        with patch.object(mcp_probe, "TOTAL_SECONDS", 1.0):
            self.assert_failed(self.probe(server), mcp_probe.TIMED_OUT, "timed out")

    def test_oversize_answers_and_events(self) -> None:
        self.assert_failed(self.probe(self.mcp(fault="oversize")), mcp_probe.TOO_LARGE, "not a tool server: an answer was larger")
        self.assert_failed(self.probe(self.mcp(mode="sse", fault="oversize_event")), mcp_probe.TOO_LARGE, "not a tool server: an answer was larger")

    def test_a_redirect_is_refused_and_never_followed(self) -> None:
        elsewhere = self.mcp()
        server = self.mcp(fault="redirect", redirect_to=elsewhere.url(path="/elsewhere"))
        self.assert_failed(self.probe(server), mcp_probe.REDIRECTED, "not a tool server: it answered with a redirect")
        self.assertEqual(1, len(server.requests))
        self.assertEqual([], elsewhere.requests)

    def test_too_many_pages_tools_and_a_repeated_cursor(self) -> None:
        self.assert_failed(self.probe(self.mcp(endless_pages=True)), mcp_probe.TOO_MANY, "not a tool server: it lists more")
        self.assert_failed(self.probe(self.mcp(tools=[tool(f"t{n}") for n in range(501)])), mcp_probe.TOO_MANY, "not a tool server: it lists more")
        self.assert_failed(self.probe(self.mcp(fault="same_cursor")), mcp_probe.TOO_MANY, "not a tool server: it lists more")
        exactly = self.probe(self.mcp(tools=[tool(f"t{n}") for n in range(500)]))
        self.assertEqual((mcp_probe.OK, 500), (exactly.outcome, exactly.tool_count))        # (500 is the bound, not over it)

    def test_no_failure_repeats_what_the_server_said(self) -> None:
        for kwargs in ({"fault": "html"}, {"fault": "error"}, {"fault": "bad_json"}):
            server = self.mcp(**kwargs)
            self.assertNotIn("Welcome to a web page", self.probe(server).words)
            self.assertNotIn("no such method", self.probe(server).words)


# ===================================================================================================== acceptance 3: the cloud gate
class ClassificationTests(unittest.TestCase):
    def test_the_ranges(self) -> None:
        local = ("127.0.0.1", "127.8.9.10", "::1", "10.0.0.1", "172.16.5.5", "172.31.255.255", "192.168.1.1", "169.254.3.4", "100.64.0.1", "100.127.255.255", "fc00::1", "fd12:3456::1", "fe80::1",
                 "::ffff:10.0.0.1", "::ffff:127.0.0.1")
        cloud = ("203.0.113.9", "8.8.8.8", "172.32.0.1", "100.128.0.1", "192.169.0.1", "0.0.0.0", "::", "2001:db8::1", "2606:4700::1", "::ffff:8.8.8.8", "11.0.0.1")
        import ipaddress
        for address in local:
            with self.subTest(local=address):
                self.assertTrue(mcp_probe.is_local_address(ipaddress.ip_address(address)))
        for address in cloud:
            with self.subTest(cloud=address):
                self.assertFalse(mcp_probe.is_local_address(ipaddress.ip_address(address)))

    def test_a_target_is_local_only_when_every_address_is(self) -> None:
        def classify(url: str, *addresses: str) -> mcp_probe.Target:
            return mcp_probe.classify(url, resolver=lambda host, port, timeout: list(addresses))
        self.assertTrue(classify("http://tools.example.test/mcp", "10.1.2.3", "127.0.0.1").local)
        self.assertFalse(classify("http://tools.example.test/mcp", "10.1.2.3", PUBLIC).local)                  # (one public address among private ones: cloud)
        self.assertFalse(classify("http://tools.example.test/mcp", PUBLIC, "10.1.2.3").local)
        self.assertTrue(classify("http://tools.example.test/mcp", "127.0.0.1").loopback)
        self.assertFalse(classify("http://tools.example.test/mcp", "10.1.2.3").loopback)
        self.assertFalse(classify("http://tools.example.test/mcp", "127.0.0.1", "10.1.2.3").loopback)
        literal = mcp_probe.classify("http://10.1.2.3:8080/mcp", resolver=lambda *_: (_ for _ in ()).throw(AssertionError("a literal is not looked up")))
        self.assertEqual((True, False, ("10.1.2.3",), 8080), (literal.local, literal.loopback, literal.addresses, literal.port))
        self.assertEqual(("::1",), mcp_probe.classify("http://[::1]:9/mcp").addresses)
        self.assertEqual(443, classify("https://tools.example.test/mcp", "127.0.0.1").port)
        self.assertEqual(("10.0.0.1",), classify("http://tools.example.test/mcp", "::ffff:10.0.0.1").addresses)       # (an IPv4-mapped address is judged as the IPv4 address it carries)


class TranslatedAddressTests(ProbeWorld):
    """D-076: translated IPv6 forms of a refused address are refused as the address they lead to (the shared rule, ``address_rules``)."""

    def test_translated_forms_of_the_metadata_address_are_refused_before_a_connection_and_before_a_key(self) -> None:
        server = self.mcp()
        self.add_key()
        for literal in ("64:ff9b::a9fe:a9fe", "64:ff9b:1::a9fe:a9fe", "::ffff:0:a9fe:a9fe", "::a9fe:a9fe", "2002:a9fe:a9fe::"):
            with self.subTest(address=literal):
                self.resolutions["meta.example.test"] = ["203.0.113.9", literal]
                with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")):
                    result = self.prober().probe(self.entry(server.url(host="meta.example.test"), auth_key="tools-key"))
                self.assertEqual((mcp_probe.ADDRESS_REFUSED, 0), (result.outcome, result.requests_sent), result.words)
        self.assertEqual([], server.requests)


class CloudGateTests(ProbeWorld):
    def mixed(self, host: str = "localhost") -> None:
        """A host name that resolves to this machine and to a public address: a cloud target, though the first address is the stand-in server."""
        self.resolutions[host] = ["127.0.0.1", PUBLIC]

    def test_a_cloud_host_with_connections_off_locked_or_ungranted_is_refused_and_nothing_is_sent(self) -> None:
        server = self.mcp(tls=True)
        self.mixed()
        url = server.url(host="localhost")
        # (label, scope, the stored state to set up, the words the refusal carries)
        cases = (("off", "deployment", {CONNECTIONS: "off", LOCK: False}, WORDS_OFF),
                 ("off, project", "project:acme/app", {CONNECTIONS: "off", LOCK: False}, WORDS_OFF),
                 ("locked", "deployment", {CONNECTIONS: "off", LOCK: True}, WORDS_LOCKED),
                 ("locked, project", "project:acme/app", {CONNECTIONS: "off", LOCK: True}, WORDS_LOCKED),
                 ("ungranted", "project:acme/app", {CONNECTIONS: "on", LOCK: False}, WORDS_UNGRANTED))
        for label, scope, state, words in cases:
            with self.subTest(label):
                if "acme/app" in self.access.granted_ids():
                    self.access.revoke(["acme/app"], actor="Alex")
                self.set_cloud(**{LOCK: False})
                self.set_cloud(**state)
                if label == "locked, project":
                    self.access.grant(["acme/app"], actor="Alex")      # (a grant is kept but has no effect while the lock is on)
                result = self.prober(context=self.trusting()).probe(self.entry(url, scope=scope))
                self.assertEqual((mcp_probe.CLOUD_REFUSED, False), (result.outcome, result.local), result.words)
                self.assertTrue(result.words.startswith("refused by the cloud policy"), result.words)
                self.assertIn(words, result.words)
                self.assertIn("Nothing was sent", result.words)
                self.assertEqual(0, result.requests_sent)
                self.assertEqual([], server.requests)

    def test_a_loopback_or_private_host_is_allowed_with_cloud_off(self) -> None:
        self.assertEqual("off", self.settings.current().state)
        server = self.mcp()
        self.assertEqual(mcp_probe.OK, self.probe(server).outcome)                                                  # (loopback, by address)
        self.resolutions["tools.example.test"] = ["127.0.0.1", "10.1.2.3"]
        result = self.prober().probe(self.entry(server.url(host="tools.example.test"), scope="project:acme/app"))      # (loopback and private, by name, in a project that has no grant)
        self.assertEqual((mcp_probe.OK, True), (result.outcome, result.local), result.words)
        self.assertEqual(6, len(server.requests))

    def test_a_host_that_resolves_to_private_and_public_addresses_is_cloud(self) -> None:
        server = self.mcp()
        self.mixed()
        result = self.prober().probe(self.entry(server.url(host="localhost")))
        self.assertEqual((mcp_probe.CLOUD_REFUSED, False), (result.outcome, result.local))
        self.assertEqual([], server.requests)

    def test_http_to_a_cloud_target_is_refused_even_when_the_cloud_is_allowed(self) -> None:
        server = self.mcp()
        self.mixed()
        self.set_cloud(**{CONNECTIONS: "on"})
        result = self.prober().probe(self.entry(server.url(host="localhost")))
        self.assertEqual(mcp_probe.CLOUD_REFUSED, result.outcome)
        self.assertIn("need https", result.words)
        self.assertEqual([], server.requests)

    def test_a_cloud_target_over_https_goes_through_when_the_cloud_policy_allows_it(self) -> None:
        server = self.mcp(tls=True)
        self.mixed()
        self.set_cloud(**{CONNECTIONS: "on"})
        url = server.url(host="localhost")
        deployment = self.prober(context=self.trusting()).probe(self.entry(url))
        self.assertEqual((mcp_probe.OK, False), (deployment.outcome, deployment.local), deployment.words)
        project = self.prober(context=self.trusting()).probe(self.entry(url, scope="project:acme/app"))
        self.assertEqual(mcp_probe.CLOUD_REFUSED, project.outcome)                                                  # (on, but the project is not granted)
        self.access.grant(["acme/app"], actor="Alex")
        self.assertEqual(mcp_probe.OK, self.prober(context=self.trusting()).probe(self.entry(url, scope="project:acme/app")).outcome)
        self.access.revoke(["acme/app"], actor="Alex")
        self.assertEqual(mcp_probe.CLOUD_REFUSED, self.prober(context=self.trusting()).probe(self.entry(url, scope="project:acme/app")).outcome)
        self.assertEqual(6, len(server.requests))          # (two successful probes of three messages; the refused ones sent nothing)

    def test_a_lock_turned_on_in_the_middle_stops_the_next_request(self) -> None:
        server = self.mcp(tls=True)
        self.mixed()
        self.set_cloud(**{CONNECTIONS: "on"})
        server.before_answer = lambda count: self.set_cloud(**{LOCK: True}) if count == 1 else None      # (before the first answer is sent: the lock is on before the client can make its second request, every run)
        result = self.prober(context=self.trusting()).probe(self.entry(server.url(host="localhost")))
        self.assertEqual(mcp_probe.CLOUD_REFUSED, result.outcome)
        self.assertIn(WORDS_LOCKED, result.words)
        self.assertIn("The check stopped there", result.words)
        self.assertEqual(["initialize"], server.methods())                                                         # (the first message went; the second never did)
        self.assertEqual(1, result.requests_sent)

    def test_the_connection_is_made_to_the_checked_address_and_the_name_is_not_looked_up_again(self) -> None:
        server = self.mcp()
        calls = []

        def once(host: str, port: int, timeout: float) -> list[str]:
            calls.append(host)
            return ["127.0.0.1"] if len(calls) == 1 else [PUBLIC]       # (a second answer would be a rebinding)
        result = McpProber(self.db, self.store, resolver=once, cloud=self.access).probe(self.entry(server.url(host="rebinding.example.test")))
        self.assertEqual(mcp_probe.OK, result.outcome, result.words)
        self.assertEqual(["rebinding.example.test"], calls)
        self.assertEqual(3, len(server.requests))

    def test_the_gate_reads_the_stored_settings_each_time_not_a_cache(self) -> None:
        server = self.mcp(tls=True)
        self.mixed()
        prober = self.prober(context=self.trusting())
        self.assertEqual(mcp_probe.CLOUD_REFUSED, prober.probe(self.entry(server.url(host="localhost"))).outcome)
        self.set_cloud(**{CONNECTIONS: "on"})
        self.assertEqual(mcp_probe.OK, prober.probe(self.entry(server.url(host="localhost"))).outcome)
        self.set_cloud(**{LOCK: True})
        self.assertEqual(mcp_probe.CLOUD_REFUSED, prober.probe(self.entry(server.url(host="localhost"))).outcome)


# ===================================================================================================== acceptance 4: credentials
class CredentialTests(ProbeWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_key()
        self.resolutions["localhost"] = ["127.0.0.1"]

    def test_the_bearer_header_reaches_the_server_only_for_the_bound_host_on_every_message(self) -> None:
        server = self.mcp(token=SEEDED)
        result = self.prober().probe(self.entry(server.url(host="localhost"), auth_key="tools-key"))
        self.assertEqual(mcp_probe.OK, result.outcome, result.words)
        self.assertEqual([f"Bearer {SEEDED}"] * 3, server.headers_seen("authorization"))

    def test_a_key_bound_to_another_host_is_refused_before_it_is_read_and_nothing_is_sent(self) -> None:
        self.add_key("other-key", host="other.example.test")
        server = self.mcp(token=SEEDED)
        with patch.object(KeyStore, "_read_encrypted", side_effect=AssertionError("the value must not be read")) as read:
            result = self.prober().probe(self.entry(server.url(host="localhost"), auth_key="other-key"))
        read.assert_not_called()
        self.assertEqual((mcp_probe.KEY_UNUSABLE, 0), (result.outcome, result.requests_sent), result.words)
        self.assertIn("could not be used for this address", result.words)
        self.assertIn("forgecommand secrets show other-key", result.words)
        self.assertEqual([], server.requests)
        missing = self.prober().probe(self.entry(server.url(host="localhost"), auth_key="no-such-key"))
        self.assertEqual(mcp_probe.KEY_UNUSABLE, missing.outcome)
        self.assertEqual([], server.requests)

    def test_the_wrong_key_value_is_refused_by_the_server_and_the_stored_key_is_not_marked_refused(self) -> None:
        self.add_key("wrong-key", value="sk-test-another-value-9999")
        server = self.mcp(token=SEEDED)
        with patch.object(KeyStore, "mark_refused") as marked:
            result = self.prober().probe(self.entry(server.url(host="localhost"), auth_key="wrong-key"))
        self.assertEqual(mcp_probe.AUTH_REFUSED, result.outcome)
        marked.assert_not_called()                      # (a tool server refusing says nothing about a key used elsewhere; probing never changes a key)

    def test_no_header_is_sent_for_a_connection_with_no_key_and_a_server_that_wants_one_is_authentication_refused(self) -> None:
        free = self.mcp()
        self.assertEqual(mcp_probe.OK, self.prober().probe(self.entry(free.url(host="localhost"))).outcome)
        self.assertEqual([None, None, None], free.headers_seen("authorization"))
        needs = self.mcp(token=SEEDED)
        result = self.prober().probe(self.entry(needs.url(host="localhost")))
        self.assertEqual(mcp_probe.AUTH_REFUSED, result.outcome)
        self.assertEqual([None], needs.headers_seen("authorization"))

    def test_a_key_is_never_sent_without_encryption_off_this_machine(self) -> None:
        server = self.mcp(token=SEEDED)
        self.resolutions["localhost"] = ["10.1.2.3"]            # (a private address: local, so no cloud gate, but plain http would cross the network)
        with patch.object(KeyStore, "_read_encrypted", side_effect=AssertionError("the value must not be read")):
            result = self.prober().probe(self.entry(server.url(host="localhost"), auth_key="tools-key"))
        self.assertEqual((mcp_probe.KEY_UNUSABLE, 0), (result.outcome, result.requests_sent), result.words)
        self.assertIn("not encrypted and not on this machine", result.words)
        self.assertEqual([], server.requests)

    def test_a_key_over_https_to_this_machine_works_and_the_value_is_nowhere(self) -> None:
        server = self.mcp(tls=True, token=SEEDED)
        result = self.prober(context=self.trusting()).probe(self.entry(server.url(host="localhost"), auth_key="tools-key"))
        self.assertEqual(mcp_probe.OK, result.outcome, result.words)
        self.assertEqual([f"Bearer {SEEDED}"] * 3, server.headers_seen("authorization"))
        recorded = ProbeResults(self.db).record("tools-one", result, actor="alex")
        for label, text in (("result", repr(result)), ("row", json.dumps(recorded)), ("database", everything(self.db)), ("logs", "\n".join(self.logs.text))):
            with self.subTest(label):
                self.assertNotIn(SEEDED, text)
                self.assertNotIn("SEEDED", text)

    def test_a_refused_key_leaves_no_value_in_the_result_or_the_logs(self) -> None:
        server = self.mcp(token="a-different-token-value")
        result = self.prober().probe(self.entry(server.url(host="localhost"), auth_key="tools-key"))
        self.assertEqual(mcp_probe.AUTH_REFUSED, result.outcome)
        for text in (repr(result), result.words, "\n".join(self.logs.text), everything(self.db)):
            self.assertNotIn(SEEDED, text)

    def test_the_key_is_read_again_for_every_message_so_a_rotation_takes_effect_at_once(self) -> None:
        server = self.mcp(token=SEEDED)
        reads = []
        real = KeyStore.resolve

        def counting(self_, *args, **kwargs):
            reads.append(args[0])
            return real(self_, *args, **kwargs)
        with patch.object(KeyStore, "resolve", counting):
            self.prober().probe(self.entry(server.url(host="localhost"), auth_key="tools-key"))
        self.assertEqual(["tools-key"] * 3, reads)


class RefusedAddressTests(ProbeWorld):
    """Link-local (cloud metadata services live there), unspecified, multicast, broadcast and reserved addresses are never contacted, under any setting: refused before any connection, and the key is
    never read.  Each case holds with cloud connections on and the project granted."""

    REFUSED = ("169.254.169.254", "169.254.0.1", "fe80::1", "::ffff:169.254.169.254", "0.0.0.0", "0.1.2.3", "::", "224.0.0.1", "239.255.255.250", "ff02::1", "255.255.255.255", "240.0.0.1")

    def setUp(self) -> None:
        super().setUp()
        self.add_key()
        self.set_cloud(**{CONNECTIONS: "on"})
        self.access.grant(["acme/app"], actor="Alex")

    def assert_refused(self, result, server: FakeMcpServer, words: str = mcp_probe.LINK_LOCAL_WORDS) -> None:
        self.assertEqual((mcp_probe.ADDRESS_REFUSED, 0), (result.outcome, result.requests_sent), result.words)
        self.assertTrue(result.words.startswith("refused: the address is "), result.words)
        self.assertEqual(words, result.words)
        self.assertEqual([], server.requests)

    def probe_with_key(self, url: str, scope: str):
        with patch.object(KeyStore, "resolve", side_effect=AssertionError("the key must not be read")), patch.object(KeyStore, "_read_encrypted", side_effect=AssertionError("the key must not be read")):
            return self.prober(context=self.trusting()).probe(self.entry(url, scope=scope, auth_key="tools-key"))

    def test_a_link_local_literal_is_refused_with_cloud_on_and_the_project_granted(self) -> None:
        server = self.mcp(tls=True)
        for scope in ("deployment", "project:acme/app"):
            for scheme in ("http", "https"):
                with self.subTest(scope=scope, scheme=scheme):
                    self.assert_refused(self.probe_with_key(f"{scheme}://169.254.169.254:{server.port}/latest/meta-data", scope), server)

    def test_a_host_name_that_resolves_to_a_link_local_address_is_refused(self) -> None:
        server = self.mcp(tls=True)
        self.resolutions["localhost"] = ["169.254.169.254"]
        self.assert_refused(self.probe_with_key(server.url(host="localhost"), "project:acme/app"), server)

    def test_a_mix_of_a_private_and_a_link_local_address_is_refused_even_when_the_first_is_the_server(self) -> None:
        server = self.mcp(tls=True)
        for answers in (["127.0.0.1", "169.254.169.254"], ["10.1.2.3", "127.0.0.1", "fe80::1"], ["169.254.169.254", "127.0.0.1"], ["127.0.0.1", "203.0.113.9", "169.254.1.1"]):
            with self.subTest(answers=answers):
                self.resolutions["localhost"] = answers
                self.assert_refused(self.probe_with_key(server.url(host="localhost"), "deployment"), server)

    def test_every_listed_address_is_refused_with_its_fixed_words_and_nothing_is_sent(self) -> None:
        server = self.mcp(tls=True)
        for address in self.REFUSED:
            with self.subTest(address=address):
                self.resolutions["localhost"] = [address]
                words = mcp_probe.LINK_LOCAL_WORDS if address in ("169.254.169.254", "169.254.0.1", "fe80::1", "::ffff:169.254.169.254") else mcp_probe.UNUSABLE_ADDRESS_WORDS
                self.assert_refused(self.probe_with_key(server.url(host="localhost"), "project:acme/app"), server, words)
                literal = f"[{address}]" if ":" in address and not address.startswith("::ffff") else address
                if not address.startswith("::ffff"):
                    self.assert_refused(self.probe_with_key(f"http://{literal}:{server.port}/mcp", "deployment"), server, words)

    def test_the_words_never_repeat_the_address_and_a_refusal_is_a_recorded_outcome(self) -> None:
        server = self.mcp(tls=True)
        self.resolutions["localhost"] = ["169.254.169.254"]
        result = self.probe_with_key(server.url(host="localhost"), "deployment")
        self.assertNotIn("169.254", result.words)
        recorded = ProbeResults(self.db).record("tools-one", result, actor="alex")
        self.assertEqual(("address_refused", 0, None), (recorded["outcome"], recorded["tool_count"], recorded["tools_digest"]))
        view = mcp_probe.health_view(self.entry(server.url(host="localhost")), ProbeResults(self.db))
        self.assertEqual(("failed", mcp_probe.LINK_LOCAL_WORDS), (view["state"], view["words"]))

    def test_the_other_private_ranges_are_still_local_and_reachable(self) -> None:
        import ipaddress
        for address in ("10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "100.127.255.254", "fc00::1", "fd00::1", "127.0.0.1", "::1", "8.8.8.8", "203.0.113.9"):
            with self.subTest(address=address):
                self.assertIsNone(mcp_probe.refused_address(ipaddress.ip_address(address)))
        server = self.mcp()
        self.resolutions["localhost"] = ["127.0.0.1", "10.1.2.3", "100.64.0.1"]
        result = self.prober().probe(self.entry(server.url(host="localhost")))
        self.assertEqual((mcp_probe.OK, True), (result.outcome, result.local), result.words)

    def test_a_refusal_is_the_same_with_cloud_off_and_before_the_cloud_decision_is_read(self) -> None:
        server = self.mcp(tls=True)
        self.set_cloud(**{CONNECTIONS: "off"})
        self.resolutions["localhost"] = ["127.0.0.1", "169.254.169.254"]
        self.assert_refused(self.probe_with_key(server.url(host="localhost"), "deployment"), server)


# ===================================================================================================== the kept rows and the health views
class HealthTests(ProbeWorld):
    def kept(self, server: FakeMcpServer, **over):
        entry = self.entry(server.url(), **over)
        result = self.prober().probe(entry)
        ProbeResults(self.db).record("tools-one", result, actor="alex")
        return entry, result

    def view(self, entry: dict) -> dict:
        return mcp_probe.health_view(entry, ProbeResults(self.db))

    def test_never_probed_and_started_servers(self) -> None:
        entry = self.entry("http://127.0.0.1:9/mcp")
        self.assertEqual(("not_checked", "not checked yet"), (lambda v: (v["state"], v["words"]))(self.view(entry)))
        stdio = self.entry(None, kind="managed-stdio", command=["server-program"])
        view = self.view(stdio)
        self.assertEqual(("not_checked", "not checked yet"), (view["state"], view["words"]))          # (a started connection is looked up by its command digest, like an address)
        nothing = self.entry(None, kind="managed-stdio", command=[])
        self.assertEqual(("not_checked", mcp_probe.NOT_CHECKED_STDIO), (lambda v: (v["state"], v["words"]))(self.view(nothing)))

    def test_a_success_none_declared_then_declared_then_changed_since_declared(self) -> None:
        server = self.mcp()
        entry, result = self.kept(server)
        view = self.view(entry)
        self.assertEqual(("ok", "reachable: it lists 3 tools; none are declared yet", 3), (view["state"], view["words"], view["tool_count"]))
        self.assertEqual(sorted(result.tool_names), view["tools"])
        declared = {**entry, "declared_tools": list(result.tool_names)}
        view = self.view(declared)
        self.assertEqual(("ok", "reachable: it lists 3 tools, as declared", False), (view["state"], view["words"], view["changed_since_declared"]))
        server.tools = [tool("read_file"), tool("a_new_tool")]
        self.kept(server)
        view = self.view(declared)
        self.assertEqual(("changed", True), (view["state"], view["changed_since_declared"]))
        self.assertTrue(view["words"].startswith("tool list changed since it was declared"), view["words"])
        self.assertIn("it now lists 2 tools and 3 were declared", view["words"])

    def test_the_order_of_the_declared_names_does_not_matter(self) -> None:
        entry, result = self.kept(self.mcp())
        self.assertEqual("ok", self.view({**entry, "declared_tools": list(reversed(result.tool_names))})["state"])

    def test_a_failure_is_shown_with_its_words_and_a_later_success_replaces_it(self) -> None:
        server = self.mcp(token="needed")
        entry, _ = self.kept(server)
        view = self.view(entry)
        self.assertEqual(("failed", "auth_refused"), (view["state"], view["outcome"]))
        self.assertTrue(view["words"].startswith("authentication refused"))
        server.token = None
        self.kept(server)
        self.assertEqual("ok", self.view(entry)["state"])

    def test_a_check_of_another_address_says_so(self) -> None:
        entry, _ = self.kept(self.mcp())
        moved = {**entry, "url": "http://127.0.0.1:9/elsewhere"}
        view = self.view(moved)
        self.assertEqual("not_checked", view["state"])
        self.assertIn("the last check was of an earlier address", view["words"])

    def test_rows_are_appended_and_the_latest_is_found_by_address_and_outcome(self) -> None:
        server = self.mcp()
        entry, good = self.kept(server)
        server.fault = "html"
        self.kept(server)
        results = ProbeResults(self.db)
        digest = mcp_probe.url_digest(entry["url"])
        self.assertEqual("not_a_tool_server", results.latest("tools-one", digest)["outcome"])
        self.assertEqual("ok", results.latest_ok("tools-one", digest)["outcome"])
        self.assertIsNone(results.latest_ok("tools-one", "0" * 64))
        self.assertEqual(["not_a_tool_server", "ok"], [row["outcome"] for row in results.recent("tools-one")])
        self.assertEqual(sorted(good.tool_names), results.latest_ok("tools-one", digest)["tool_names"])

    def test_a_failure_row_keeps_no_tools(self) -> None:
        server = self.mcp(fault="html")
        self.kept(server)
        row = ProbeResults(self.db).recent("tools-one")[0]
        self.assertEqual((0, [], None), (row["tool_count"], row["tool_names"], row["tools_digest"]))

    def test_rows_cannot_be_changed_or_removed(self) -> None:
        self.kept(self.mcp())
        with closing(sqlite3.connect(self.db.path)) as connection:
            for statement in ("UPDATE mcp_probe_results SET outcome='ok'", "DELETE FROM mcp_probe_results"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)

    def test_an_unreadable_table_is_reported_not_raised(self) -> None:
        class Broken:
            def latest(self, *args, **kwargs):
                raise sqlite3.OperationalError("no such table")
        self.assertEqual("unreadable", mcp_probe.health_view(self.entry("http://127.0.0.1:9/mcp"), Broken())["state"])       # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
