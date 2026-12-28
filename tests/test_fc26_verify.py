"""FC-26 verification pass (tester): adversarial checks beyond the implementer's tests.  Read-only against product code."""
from __future__ import annotations

import http.client
import json
import re
import socket
import urllib.parse
from contextlib import closing
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgecommand import oidc
from forgecommand import routes
from forgecommand.service import HUB_ONLY_WORDS
from tests import test_activity_route as tar
from tests.test_intent_transports import call

ROOT = Path(__file__).resolve().parents[1]
ROUTE = "/api/v1/activity"
SEEDED = (tar.SECRET_GOAL, "T1", "T2", "T5", "T6", "alex-phone", "hub-poller", "robot", tar.SECOND)
DOC_FILES = ("docs/activity-api.md", "docs/guides/identity-provider.md","docs/README.md", "docs/operations/README.md", "CHANGELOG.md",
             "docs/security-model/README.md", "docs/state/CURRENT.md", "docs/validation.md")


def setUpModule() -> None:
    tar.setUpModule()


def _literal_routes() -> list[str]:
    """Every concrete path of the route table (FC-37.5a3: the rows of routes.py, which dispatch reads), plus dynamic examples for parameterised routes."""
    found = {row.pattern for row in routes.ROUTES if row.regex is None and len(row.pattern) > 1}
    found |= {f"{routes.OIDC_START_PATH}?check=true", "/sign-in?code=x&state=y"}
    dynamic = ["/api/v1/attempts/att-x/activity", "/api/v1/attempts/att-x/activity?stream=1", "/api/v1/requests/R1", "/api/v1/requests/R1/review",
               "/api/v1/requests/R1/diff?task=T1", f"/api/v1/repositories/{tar.REPOSITORY}", "/api/v1/tasks/T1", "/api/v1/jobs/job-x", "/api/v1/jobs/job-x/files?commit=a&path=b",
               "/api/v1/admin/preview?type=task.cancel&target=T1", "/api/v1/timeline?limit=1", "/sign-in?code=x&state=y", "/api/v1/activity/", "/api/v1/nonexistent",
               "/api/v1/contract", "/api/v1/session", "/api/v1/account", "/api/v1/documents/doc-x", "/", "/dashboard", "/work", "/agent-map"]
    return sorted(found | set(dynamic))


class HubTokenIsolationTests(tar.ActivityWorld):
    def test_every_route_literal_in_the_service_is_refused_for_a_hub_token_except_health_and_activity(self) -> None:
        literals = _literal_routes()
        self.assertGreater(len(literals), 40, "the route table scan found too few routes")
        failures: list[str] = []
        for route in literals:
            status, _headers, raw = tar.call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", route, headers=self.bearer(self.hub_token))
            text = raw if isinstance(raw, bytes) else json.dumps(raw).encode()
            path = route.split("?", 1)[0].rstrip("/") or "/"
            if path in {"/health", "/api/v1/activity"}:
                if status != 200:
                    failures.append(f"{route} -> {status} (expected 200)")
                continue
            if status == 403 and isinstance(raw, dict) and raw.get("message") == HUB_ONLY_WORDS:
                continue
            if path == "/api/v1/sign-in/oidc/start" and status == 404:      # the sign-in starter is a no-sign-in route; it answers 404 while no provider is set up
                continue
            if status == 200 and (routes.needs_no_credential(path, "network") or path.startswith("/assets/") or path == "/manifest.webmanifest"):
                for name in (tar.SECRET_GOAL, tar.REPOSITORY, tar.SECOND, "hub-poller", "forge.example.test"):      # static text only: the shells hold no data
                    if name.encode() in text:
                        failures.append(f"{route} shell leaks {name}")
                continue
            failures.append(f"{route} -> {status} {str(raw)[:120]}")
        self.assertEqual([], failures)

    def test_write_methods_and_options_are_refused_for_a_hub_token_on_every_route(self) -> None:
        before = self.db.query("SELECT COUNT(*) FROM audit_events")[0][0]
        failures = []
        for route in _literal_routes():
            for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
                status, _headers, _body = call(connection, method, route, headers={**self.bearer(self.hub_token), "Content-Type": "application/json"}, body={})
                if status < 400:
                    failures.append(f"{method} {route} -> {status}")
        self.assertEqual([], failures)
        new_rows = self.db.query("SELECT event_type FROM audit_events ORDER BY audit_id DESC LIMIT ?", (self.db.query("SELECT COUNT(*) FROM audit_events")[0][0] - before,))
        # A SIGN_IN row is the sign-in door's own record of an unauthenticated sign-in POST (not a hub write); anything else would be a write caused by a refused call.
        self.assertEqual([], [r[0] for r in new_rows if r[0] != "SIGN_IN"], "audit rows written by refused hub calls")

    def test_head_on_activity_and_other_routes_does_not_widen(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("HEAD", "/api/v1/status", headers=self.bearer(self.hub_token))
        response = connection.getresponse()
        response.read()
        self.assertEqual(403, response.status)

    def test_a_token_with_hub_read_and_a_write_scope_cannot_read_beyond_activity(self) -> None:
        token, _principal = self.token_principal("hub-and-claim", "automation", "hub:read", "task:review")
        self.assertEqual(403, tar.call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/api/v1/tasks", headers=self.bearer(token))[0])
        self.assertEqual(200, tar.call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", ROUTE, headers=self.bearer(token))[0])

    def test_the_activity_answer_has_no_seeded_name_for_the_loopback_listener_or_a_read_token(self) -> None:
        for token in (self.hub_token, self.people["alex-phone"], self.people["team-phone"]):
            status, _headers, body = self.get(ROUTE, token)
            self.assertEqual(200, status)
            text = json.dumps(body)
            for name in SEEDED:
                self.assertIsNone(re.search(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", text), name)
        port = self.loopback(emergency=False)
        status, _headers, body = self.lo(port, "GET", ROUTE)
        self.assertEqual(200, status)
        text = json.dumps(body)
        for name in SEEDED:
            self.assertIsNone(re.search(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", text), name)


class RefusedAddressTests(TestCase):
    """Each class the planner named (A2).  Refused classes must be refused; loopback and private ranges must be accepted."""

    def test_named_refused_classes_are_refused(self) -> None:
        for address in ("169.254.169.254", "fe80::1", "fe80::1%eth0", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "240.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0"):
            with self.subTest(address):
                self.assertIsNotNone(oidc.refused_address(address))

    def test_nat64_and_translated_forms_of_a_refused_address_are_refused(self) -> None:
        # NAT64 (64:ff9b::/96) and the IPv4-compatible / translated forms carry an IPv4 address that a NAT64 gateway forwards.
        for address in ("64:ff9b::a9fe:a9fe", "::a9fe:a9fe", "::ffff:0:a9fe:a9fe", "64:ff9b::0.0.0.0"):
            with self.subTest(address):
                self.assertIsNotNone(oidc.refused_address(address))

    def test_loopback_and_private_ranges_are_allowed(self) -> None:
        for address in ("127.0.0.1", "::1", "10.1.2.3", "192.168.1.5", "172.16.0.9", "fd00::10", "::ffff:127.0.0.1", "100.64.0.1"):
            with self.subTest(address):
                self.assertIsNone(oidc.refused_address(address))


class ConnectionPinningTests(TestCase):
    def test_the_host_is_looked_up_once_and_the_refused_first_answer_stops_the_connection(self) -> None:
        deadline = oidc._Deadline(10)
        connection = oidc._plain_connection(deadline)("id.example.test", 443, timeout=5)
        refused = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
        safe = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 9))]
        with patch.object(oidc, "_resolve", side_effect=[refused, safe]) as resolve, patch.object(oidc.socket, "socket") as made:
            with self.assertRaises(oidc.OidcUnavailable):
                connection.connect()
        self.assertEqual(1, resolve.call_count)
        made.assert_not_called()

    def test_the_second_lookup_answer_is_never_used_for_the_connection(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        try:
            port = listener.getsockname()[1]
            deadline = oidc._Deadline(10)
            connection = oidc._plain_connection(deadline)("id.example.test", port, timeout=5)
            first = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            second = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
            with patch.object(oidc, "_resolve", side_effect=[first, second]) as resolve:
                connection.connect()
                connection.sock.close()
            self.assertEqual(1, resolve.call_count)
        finally:
            listener.close()


class Ipv6ParsingTests(TestCase):
    def test_bracketed_literal_hosts_parse_and_canonicalise(self) -> None:
        self.assertEqual("[fd00::10]:8443", oidc.hostport(urllib.parse.urlsplit("https://[FD00:0:0::10]:8443/")))
        self.assertEqual("[fd00::10]:443", oidc.hostport(urllib.parse.urlsplit("https://[fd00::10]/")))
        self.assertEqual(frozenset({"[fd00::10]:443"}), oidc.allowed_hosts({"issuer": "https://[fd00::10]/", "extra_hosts": []}))
        oidc.checked_url("https://[fd00::10]:8443/x", "t", allowed=frozenset({"[fd00::10]:8443"}))

    def test_bracket_and_port_mismatches_are_refused(self) -> None:
        for value in ("https://[fd00::10/", "https://fd00::10/", "https://[fd00::10]:/", "https://[fd00::10]:99999/", "https://[1.2.3.4]/"):
            with self.subTest(value):
                with self.assertRaises(Exception):
                    oidc.checked_url(value, "t")
                    oidc.hostport(urllib.parse.urlsplit(value))

    def test_zone_scoped_literal_is_not_accepted_as_an_extra_host(self) -> None:
        match = oidc._IPV6_HOST_RE.fullmatch("[fe80::1%eth0]")
        self.assertIsNone(match)
        self.assertIsNone(oidc._IPV6_HOST_RE.fullmatch("[fe80::1%25eth0]:443"))

    def test_zone_scoped_issuer_is_refused_by_address_rules(self) -> None:
        self.assertIsNotNone(oidc.refused_address("fe80::1%eth0"))


class DoctorFactsTests(TestCase):
    def test_doctor_facts_never_carries_a_secret_query_or_client_id(self) -> None:
        config = {"issuer": "https://id.example.test/tenant/path?token=SECRETQ", "client_id": "client-xyz", "client_secret_source": "systemd:forgecommand-oidc-secret",
                  "ca_file": None, "groups_claim": "groups", "scopes": ["openid"], "label": "Local", "admin_groups": [], "operator_groups": [], "extra_hosts": []}
        facts = oidc.doctor_facts(config, None, "2026-10-20T10:00:00+00:00")
        text = json.dumps(facts)
        self.assertNotIn("SECRETQ", text)
        self.assertNotIn("client-xyz", text)
        self.assertNotIn("tenant", text)
        self.assertNotIn("?", text)
        self.assertEqual("id.example.test", facts["issuer_host"])
        self.assertEqual("not checked", facts["discovery"])


class DocLinkTests(TestCase):
    def test_every_relative_link_in_the_changed_and_new_docs_resolves(self) -> None:
        broken = []
        for name in DOC_FILES:
            source = ROOT / name
            text = source.read_text(encoding="utf-8")
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                target = urllib.parse.unquote(target)
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                path = target.split("#", 1)[0]
                if not path:
                    continue
                if not (source.parent / path).resolve().exists():
                    broken.append(f"{name} -> {target}")
        self.assertEqual([], broken)
