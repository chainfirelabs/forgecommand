"""FC-26 (D-074): the provider sign-in as a shared local identity provider.

A1 the CA file is read once and that text alone is trusted; A2 the provider's address is looked up once, checked, and connected to as checked; A3 IPv6 literals; A4 ``forgecommand doctor``'s
``sign_in.oidc`` check (read-only, nothing secret); and the guide ``docs/guides/identity-provider.md`` (every command and refusal word in it is the real one).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import time
import types
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import doctor, oidc
from tests import fast_fixtures
from tests.oidc_world import CLIENT_SECRET, OidcWorld, certificates

ROOT = Path(__file__).resolve().parents[1]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CertificateAuthorityTests(OidcWorld):
    """A1: the file is read once, through the checks, and only that text is trusted."""

    def test_a_swap_of_the_file_after_the_check_has_no_effect(self) -> None:
        self.turn_on()
        config = self.service.oidc.config()
        real = ssl.create_default_context
        calls: list[dict] = []

        def swapping(*args, **kwargs):
            calls.append(dict(kwargs))
            shutil.copyfile(self.other_ca_file, self.ca_file)       # the file changes while the context is being made (after the check, before any later read)
            return real(*args, **kwargs)
        with patch.object(oidc.ssl, "create_default_context", swapping):
            context = self.service.oidc._context(config)
        self.assertEqual(1, len(calls))
        self.assertIsNone(calls[0].get("cafile"))               # nothing is loaded by path: the context is built from the text read once
        self.assertIn("-----BEGIN CERTIFICATE-----", calls[0]["cadata"])
        self.assertEqual(self.other_ca_file.read_bytes(), self.ca_file.read_bytes())      # (the swap really happened)
        status, document = oidc.fetch(self.provider.issuer + "/.well-known/openid-configuration", config, context=context)
        self.assertEqual((200, self.provider.issuer), (status, document["issuer"]))

    def test_the_check_and_the_context_use_the_same_open_file_and_read_it_once(self) -> None:
        opened: list[str] = []
        real = os.open

        def counting(path, *args, **kwargs):
            if str(path) == str(self.ca_file):
                opened.append(str(path))
            return real(path, *args, **kwargs)
        self.turn_on()
        config = self.service.oidc.config()
        with patch.object(oidc.os, "open", counting):
            self.service.oidc._context(config)
        self.assertEqual(1, len(opened))

    def test_only_the_configured_authority_is_trusted(self) -> None:
        self.turn_on()
        config = self.service.oidc.config()
        context = self.service.oidc._context(config)
        self.assertEqual(1, len(context.get_ca_certs()))        # the system's authorities are not added to a configured private one
        self.force_setting(ca_file=str(self.other_ca_file))
        other = self.service.oidc._context(self.service.oidc.config())
        self.assertEqual(1, len(other.get_ca_certs()))
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            oidc.fetch(self.provider.issuer + "/.well-known/openid-configuration", self.service.oidc.config(), context=other)
        self.assertIn("certificate was not accepted", str(raised.exception))

    def test_a_file_with_no_certificate_or_that_is_not_safe_is_refused(self) -> None:
        empty = self.secret_dir / "empty-ca.pem"
        empty.write_text("not a certificate\n")
        os.chmod(empty, 0o644)
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            oidc.read_ca_file(str(empty), self.secret_dir)
        self.assertIn("no PEM certificate", raised.exception.detail)
        os.chmod(self.ca_file, 0o666)
        with self.assertRaises(oidc.OidcUnavailable):
            oidc.read_ca_file(str(self.ca_file), self.secret_dir)
        os.chmod(self.ca_file, 0o644)
        self.assertTrue(oidc.read_ca_file(str(self.ca_file), self.secret_dir).startswith("-----BEGIN CERTIFICATE-----"))


def _fake_socket_module(lookups: list[list[tuple]]) -> types.SimpleNamespace:
    """The module ``oidc`` sees as ``socket``: each name lookup answers the next list; no connection can be made (so a refused address is proven to be refused before connecting)."""
    calls: list[tuple] = []

    def getaddrinfo(host, port, type=0):      # noqa: A002
        calls.append((host, port))
        return lookups[min(len(calls) - 1, len(lookups) - 1)]

    def boom(*args, **kwargs):
        raise AssertionError("a connection was attempted")
    return types.SimpleNamespace(getaddrinfo=getaddrinfo, socket=boom, SOCK_STREAM=socket.SOCK_STREAM, SHUT_RDWR=socket.SHUT_RDWR, calls=calls)


def _answer(address: str, port: int = 443) -> list[tuple]:
    if ":" in address:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, port, 0, 0))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]


class PinnedAddressTests(OidcWorld):
    """A2: look up once, check, connect to that address; some classes of address are never connected to."""

    def test_a_resolver_that_answers_differently_the_second_time_cannot_redirect_the_connection(self) -> None:
        self.turn_on()
        config = self.service.oidc.config()
        context = self.service.oidc._context(config)
        real = socket.getaddrinfo
        calls: list[str] = []

        def lookup(host, port, *args, **kwargs):
            calls.append(host)
            if len(calls) == 1:
                return real("127.0.0.1", port, *args, **kwargs)
            return _answer("169.254.169.254", port)
        with patch("socket.getaddrinfo", lookup):
            status, document = oidc.fetch(self.provider.issuer + "/.well-known/openid-configuration", config, context=context)
        self.assertEqual(200, status)
        self.assertEqual(1, len(calls))                 # one lookup for the request: the address that was checked is the address connected to
        self.assertEqual(self.provider.issuer, document["issuer"])
        self.assertEqual(["/.well-known/openid-configuration"], [item["path"] for item in self.provider.requests])

    def test_link_local_unspecified_multicast_and_reserved_addresses_are_refused_before_connecting(self) -> None:
        config = {"issuer": "https://id.example.test", "extra_hosts": []}
        for address in ("169.254.169.254", "169.254.0.1", "fe80::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "240.0.0.1", "255.255.255.255", "0.1.2.3", "::ffff:169.254.169.254"):
            fake = _fake_socket_module([_answer(address)])
            with self.subTest(address), patch.object(oidc, "socket", fake):
                with self.assertRaises(oidc.OidcUnavailable) as raised:
                    oidc.fetch("https://id.example.test/.well-known/openid-configuration", config)
                self.assertEqual(oidc.ADDRESS_REFUSED_WORDS, str(raised.exception))
                self.assertIn("does not connect to", raised.exception.detail)
                self.assertEqual(1, len(fake.calls))

    def test_one_refused_address_among_several_refuses_the_host(self) -> None:
        both = _answer("10.0.0.5") + _answer("169.254.169.254")
        with patch.object(oidc, "socket", _fake_socket_module([both])):
            with self.assertRaises(oidc.OidcUnavailable):
                oidc.fetch("https://id.example.test/x", {"issuer": "https://id.example.test", "extra_hosts": []})

    def test_loopback_and_private_ranges_are_allowed(self) -> None:
        for address in ("127.0.0.1", "::1", "10.1.2.3", "172.16.0.9", "192.168.1.20", "100.64.0.5", "fd00::10", "fc00::1", "::ffff:10.0.0.1"):
            with self.subTest(address):
                self.assertIsNone(oidc.refused_address(address))
        for address in ("169.254.1.1", "fe80::abcd", "0.0.0.0", "::", "224.0.0.251", "ff05::2", "240.0.0.1", "255.255.255.255", "::ffff:169.254.1.1"):
            with self.subTest(address):
                self.assertIsNotNone(oidc.refused_address(address))

    def test_an_address_literal_issuer_is_checked_without_a_lookup_that_could_differ(self) -> None:
        config = {"issuer": "https://169.254.169.254", "extra_hosts": []}
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            oidc.fetch("https://169.254.169.254/.well-known/openid-configuration", config)
        self.assertEqual(oidc.ADDRESS_REFUSED_WORDS, str(raised.exception))
        config = {"issuer": "https://[fe80::1]:8443", "extra_hosts": []}
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            oidc.fetch("https://[fe80::1]:8443/x", config)
        self.assertEqual(oidc.ADDRESS_REFUSED_WORDS, str(raised.exception))

    def test_the_issuer_stays_exempt_from_the_cloud_rules_and_the_time_limits_still_apply(self) -> None:
        # (D-028) a provider on the local network works with cloud access off: the stand-in sits on loopback, and the sign-in that passes the existing tests is unchanged.
        self.assertFalse(self.CLOUD_ALLOWED)
        self.turn_on()
        self.assertEqual(200, self.begin()[0])
        with patch.object(oidc, "TOTAL_TIMEOUT_SECONDS", 2.5):
            self.provider.drip = "headers"
            self.service.oidc._discovery_cache.clear()
            started = time.monotonic()
            status, _body = self.begin(ip="192.168.3.9")
            self.assertEqual(503, status)
            self.assertLess(time.monotonic() - started, 4.5)


class Ipv6LiteralTests(OidcWorld):
    """A3: an IPv6 address may be the issuer's host or an extra host, in brackets."""

    def test_extra_hosts_accept_bracketed_ipv6_literals_in_one_canonical_spelling(self) -> None:
        config = oidc.canonical_config({**self.config, "extra_hosts": ["[FD00:0:0:0:0:0:0:10]:8443", "[::1]", "login.example.test", "[fd00::10]:8443"]})
        self.assertEqual(["[::1]:443", "[fd00::10]:8443", "login.example.test:443"], config["extra_hosts"])

    def test_bad_ipv6_hosts_are_refused_in_plain_words(self) -> None:
        for bad in ("::1", "[::1", "[::1]:99999", "[not-an-address]", "[fd00::10]x", "[]", "[::1]:"):
            with self.subTest(bad), self.assertRaises(oidc.OidcConfigInvalid) as raised:
                oidc.canonical_config({**self.config, "extra_hosts": [bad]})
            self.assertIn("Nothing was changed", str(raised.exception))

    def test_an_ipv6_issuer_host_is_bracketed_and_allowed_and_matches_an_extra_host(self) -> None:
        config = oidc.canonical_config({**self.config, "issuer": "https://[FD00::0010]:8443/realm", "extra_hosts": ["[fd00::10]:9443"]})
        self.assertEqual({"[fd00::10]:8443", "[fd00::10]:9443"}, set(oidc.allowed_hosts(config)))
        oidc.checked_url("https://[fd00::10]:8443/realm/token", "The token endpoint", allowed=oidc.allowed_hosts(config))
        with self.assertRaises(oidc.OidcUnavailable):
            oidc.checked_url("https://[fd00::11]:8443/token", "The token endpoint", allowed=oidc.allowed_hosts(config))
        with self.assertRaises(oidc.OidcUnavailable):
            oidc.checked_url("https://[fd00::10]:7000/token", "The token endpoint", allowed=oidc.allowed_hosts(config))

    def test_a_literal_is_looked_up_without_the_network_and_an_ipv6_loopback_literal_connects_to_that_address(self) -> None:
        infos = oidc._checked_addresses("::1", 8443, 2.0)
        self.assertEqual(("::1", 8443), tuple(infos[0][4][:2]))
        self.assertEqual("fd00::10", oidc._checked_addresses("fd00::10", 443, 2.0)[0][4][0])


class DoctorSignInTests(OidcWorld):
    """A4: ``forgecommand doctor`` says whether the provider sign-in is set up, without secrets, without writing, and without contacting the provider."""

    def report(self) -> dict:
        return doctor.run_doctor_read_only(self.root)

    def check(self, report: dict) -> dict | None:
        return next((item for item in report["checks"] if item["check_id"] == "sign_in.oidc"), None)

    def recorded(self) -> tuple:
        with closing(self.db.connect()) as connection:
            return tuple(connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("audit_events", "controller_settings_versions", "oidc_identities", "controller_intents", "password_sessions"))

    def test_not_configured_says_so_and_nothing_more(self) -> None:
        item = self.check(self.report())
        self.assertEqual(("HEALTHY", {"configured": False}), (item["status"], item["evidence"]))
        self.assertIn("not set up", item["reason"])

    def test_configured_says_the_host_the_ca_the_last_sign_in_and_that_discovery_was_not_checked(self) -> None:
        self.turn_on()
        status, _headers, _body = self.sign_in_with_provider("team-sam")
        self.assertEqual(200, status)
        last = self.db.query("SELECT last_sign_in_at FROM oidc_identities")[0][0]
        before, requests = self.recorded(), len(self.provider.requests)
        report = self.report()
        item = self.check(report)
        self.assertEqual("HEALTHY", item["status"])
        self.assertEqual({"configured": True, "issuer_host": "localhost", "ca_file": "passes its checks", "ca_problem": None, "discovery": "not checked", "last_sign_in_at": last}, item["evidence"])
        self.assertIn("localhost", item["reason"])
        self.assertIn("the provider was not contacted", item["reason"])
        self.assertEqual(before, self.recorded())                    # read-only: no setting, audit row or session was written
        self.assertEqual(requests, len(self.provider.requests))      # and the provider was not contacted
        self.assertIn("sign_in.oidc", doctor.format_doctor(report))

    def test_nothing_secret_and_no_address_with_a_query_is_ever_shown(self) -> None:
        self.turn_on()
        report = self.report()
        text = json.dumps(self.check(report)) + "\n".join(line for line in doctor.format_doctor(report).splitlines() if "sign_in.oidc" in line)
        for secret in (CLIENT_SECRET, str(self.secret_file), "client-secret", "?", "https://", self.config["client_id"] + ":", self.ADMIN_GROUP, self.OPERATOR_GROUP):
            self.assertNotIn(secret, text, secret)

    def test_a_ca_file_that_fails_its_checks_is_reported_as_degraded_with_what_to_do(self) -> None:
        self.turn_on()
        os.chmod(self.ca_file, 0o666)
        item = self.check(self.report())
        self.assertEqual("DEGRADED", item["status"])
        self.assertEqual("refused", item["evidence"]["ca_file"])
        self.assertIn("nobody else can write", item["evidence"]["ca_problem"])
        self.assertIn("forgecommand sign-in oidc test", item["remediation"])

    def test_no_ca_file_is_reported_as_none_configured(self) -> None:
        self.turn_on()
        self.force_setting(ca_file=None)      # (stored as the workstation would once the authority is trusted system-wide)
        evidence = self.check(self.report())["evidence"]
        self.assertEqual(("none configured", None), (evidence["ca_file"], evidence["ca_problem"]))
