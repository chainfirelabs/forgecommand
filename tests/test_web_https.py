"""FC-WEB-HTTPS HTTPS-1: the ``own`` web TLS mode (backend only).

Covers the web authority's frozen profile (contract r1 S4) and its separation from the machine authority, name handling, renewal and the keep-the-old rule (invariant 4), the
``web_tls`` setting (default off, no migration; invariant 8), the host-install bind rule (S1, invariants 2 and 9), the TLS 1.3 listener, the server-side ``transport_tls`` fact and the
https-only same-origin (S3), and that no pair that fails to load ever becomes a plain listener.  Scratch roots and ephemeral loopback ports only; never the live controller or 8765/8766/8000.
The browser proof (Chromium and an NSS store) is ``tests/test_web_https_browser.py``.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

from forgecommand import backups
from forgecommand.config import ConfigurationError, Settings, WebTls
from forgecommand.intents import OperatorTokens, api_listener_status, write_api_listener_record
from forgecommand.machine_ca import MachineAuthority
from forgecommand.service import BackgroundServer, build_api_server, make_handler
from forgecommand.visibility import https_address, signed_in_address
from forgecommand.web_authority import MAX_NAMES, WebAuthority, WebAuthorityError, WebTlsState, _profile_problem, normalize_names
from forgecommand.workstation_setup import validate_api_listen
from tests import fast_fixtures
from tests.password_world import PasswordWorld

NAME = "forgecommand.example.test"
ADDRESS = "192.0.2.10"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def openssl(*arguments: str, data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["openssl", *arguments], input=data, capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"})


def certificate_text(path: Path) -> str:
    return openssl("x509", "-in", str(path), "-noout", "-text").stdout.decode()


def craft_leaf(authority: WebAuthority, work: Path, name: str, *, san: str, extensions: str, signer: tuple[Path, Path] | None = None, days: int = 30) -> Path:
    """What a thief of the authority key could sign: a combined PEM (certificate and key) with the given names and extensions, signed by ``signer`` (default: the web authority itself)."""
    key, request, signed, extra = work / f"{name}.key", work / f"{name}.csr", work / f"{name}.crt", work / f"{name}.ext"
    assert openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)).returncode == 0
    assert openssl("req", "-new", "-key", str(key), "-subj", "/CN=x", "-out", str(request), "-config", "/dev/null").returncode == 0
    extra.write_text(extensions + f"\nsubjectAltName={san}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    certificate, ca_key = signer or (authority.certificate_path, authority.key_path)
    made = openssl("x509", "-req", "-in", str(request), "-CA", str(certificate), "-CAkey", str(ca_key), "-set_serial", "0x" + os.urandom(8).hex(), "-days", str(days), "-sha256",
                   "-extfile", str(extra), "-out", str(signed))
    assert made.returncode == 0, made.stderr
    pair = work / f"{name}.pem"
    pair.write_bytes(signed.read_bytes() + key.read_bytes())
    return pair


def split_pair(data: bytes) -> tuple[bytes, bytes]:
    """The certificate part and the private-key part of a combined PEM."""
    marker = b"-----BEGIN PRIVATE KEY-----"
    return data[:data.index(marker)], data[data.index(marker):]


END_ENTITY = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth"


def certificate_text_for_profile(path: Path) -> str:
    """The same ``-ext`` text the authority check reads."""
    return openssl("x509", "-in", str(path), "-noout", "-ext", "basicConstraints,keyUsage,extendedKeyUsage,nameConstraints").stdout.decode()


class AuthorityProfile(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"
        self.state.mkdir()
        self.authority = WebAuthority(self.state)
        self.credentials = self.authority.server_credentials([NAME, ADDRESS])

    def test_the_authority_follows_the_frozen_profile(self) -> None:
        text = certificate_text(self.authority.certificate_path)
        self.assertRegex(text, r"Basic Constraints: critical\s+CA:TRUE, pathlen:0")
        self.assertRegex(text, r"Key Usage: critical\s+Certificate Sign, CRL Sign\n")
        self.assertRegex(text, r"Extended Key Usage:\s+TLS Web Server Authentication\n")
        self.assertRegex(text, r"Name Constraints: critical\s+Permitted:")
        self.assertIn(f"DNS:{NAME}", text)
        self.assertIn(f"IP:{ADDRESS}/255.255.255.255", text)
        self.assertIn("Excluded:", text)                       # the kind of address the admin did not give (IPv6) is excluded
        self.assertNotIn("*", text.split("Name Constraints")[1].split("Subject Key")[0])
        self.assertIn(self.authority.authority_days_left(), (729, 730))

    def test_the_leaf_follows_the_frozen_profile(self) -> None:
        text = certificate_text(self.credentials.path)
        self.assertRegex(text, r"Basic Constraints: critical\s+CA:FALSE")
        self.assertRegex(text, r"Key Usage: critical\s+Digital Signature\n")
        self.assertRegex(text, r"Extended Key Usage:\s+TLS Web Server Authentication\n")
        self.assertNotIn("Client Authentication", text)
        san = re.search(r"Subject Alternative Name:\s+(.+)\n", text).group(1)
        self.assertEqual({f"DNS:{NAME}", f"IP Address:{ADDRESS}"}, {item.strip() for item in san.split(",")})
        self.assertNotIn("*", san)
        lifetime = self.credentials.not_after - self.credentials.not_before
        self.assertLessEqual(lifetime, timedelta(days=90, seconds=5))
        self.assertGreater(lifetime, timedelta(days=89))

    def test_the_pair_is_one_private_file_and_the_folder_is_private(self) -> None:
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.authority.root).st_mode))
        for path in (self.authority.key_path, self.authority.pair_path):
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode), path.name)
        self.assertEqual(self.credentials.path, self.authority.pair_path)
        self.assertEqual({"authority.key", "authority.crt", "leaf.pem", ".lock"}, {item.name for item in self.authority.root.iterdir()})     # no scratch left behind

    def test_the_fingerprint_is_the_sha256_of_the_authority_certificate(self) -> None:
        der = openssl("x509", "-in", str(self.authority.certificate_path), "-outform", "DER").stdout
        import hashlib
        self.assertEqual(hashlib.sha256(der).hexdigest(), self.authority.fingerprint())
        self.assertEqual(64, len(self.authority.fingerprint()))

    def test_it_is_a_different_authority_with_a_different_key_and_folder_from_the_machine_authority(self) -> None:
        machine = MachineAuthority(self.state)
        machine.ensure()
        self.assertNotEqual(machine.root, self.authority.root)
        self.assertEqual("web-tls", self.authority.root.name)
        self.assertNotEqual(machine.fingerprint(), self.authority.fingerprint())
        self.assertNotEqual(machine.key_path.read_bytes(), self.authority.key_path.read_bytes())
        self.assertNotIn(b"PRIVATE KEY", self.authority.certificate_path.read_bytes())
        # neither authority vouches for the other's certificates
        trusted_by_web = openssl("verify", "-CAfile", str(machine.certificate_path), str(self.credentials.path))
        self.assertNotEqual(0, trusted_by_web.returncode)
        machine_leaf, _key = machine.server_credentials(["worker.example.test"])
        self.assertNotEqual(0, openssl("verify", "-CAfile", str(self.authority.certificate_path), str(machine_leaf)).returncode)

    def test_names_are_confirmed_names_only(self) -> None:
        self.assertEqual((ADDRESS, NAME), normalize_names([NAME.upper(), ADDRESS]))
        for bad in ("*.example.test", "a b", "", "example..test", "::ffff:192.0.2.10", "fe80::1%eth0", 5, None):
            with self.subTest(bad), self.assertRaises(WebAuthorityError):
                normalize_names([bad])
        for bad_list in ([], [NAME, NAME], "forgecommand.example.test", [f"h{n}.example.test" for n in range(MAX_NAMES + 1)]):
            with self.subTest(bad_list), self.assertRaises(WebAuthorityError):
                normalize_names(bad_list)

    def test_an_address_only_authority_cannot_speak_for_any_dns_name(self) -> None:
        other = WebAuthority(Path(self.temp.name) / "other-state")
        other.server_credentials([ADDRESS, "2001:db8::10"])
        text = certificate_text(other.certificate_path)
        self.assertIn("no-dns-name.invalid", text)
        work = Path(self.temp.name) / "work"
        work.mkdir()
        pair = craft_leaf(other, work, "dns", san=f"DNS:{NAME}", extensions=END_ENTITY)
        self.assertNotEqual(0, openssl("verify", "-CAfile", str(other.certificate_path), "-purpose", "sslserver", "-x509_strict", str(pair)).returncode)


class WhatTheAuthorityAdmits(unittest.TestCase):
    """The S4 proof with OpenSSL ``verify`` and Python ``ssl``: the authority trusted, one allowed leaf accepted, every other refused."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.work = Path(cls.temp.name)
        cls.authority = WebAuthority(cls.work / "state")
        cls.allowed = cls.authority.server_credentials([NAME, ADDRESS]).path
        # a thief of the authority key signs these (the constraints, not the signer's good will, are what refuses them)
        cls.cases: dict[str, tuple[Path, str]] = {
            "parent": (craft_leaf(cls.authority, cls.work, "parent", san="DNS:example.test", extensions=END_ENTITY), "example.test"),
            "sibling": (craft_leaf(cls.authority, cls.work, "sibling", san="DNS:other.example.test", extensions=END_ENTITY), "other.example.test"),
            "outside": (craft_leaf(cls.authority, cls.work, "outside", san="DNS:bank.example.org", extensions=END_ENTITY), "bank.example.org"),
            "other address": (craft_leaf(cls.authority, cls.work, "ip", san="IP:192.0.2.11", extensions=END_ENTITY), "192.0.2.11"),
            "client only": (craft_leaf(cls.authority, cls.work, "client", san=f"DNS:{NAME}",
                                       extensions="basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth"), NAME),
        }

    def verify(self, pair: Path, name: str) -> int:
        flag = "-verify_ip" if re.fullmatch(r"[0-9.]+", name) else "-verify_hostname"
        return openssl("verify", "-CAfile", str(self.authority.certificate_path), "-purpose", "sslserver", "-x509_strict", flag, name, str(pair)).returncode

    def handshake(self, pair: Path, name: str) -> str:
        """Serve ``pair`` on a loopback port and connect with the authority trusted and strict checking on; return "ok" or the refusal."""
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(str(pair))
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def accept() -> None:
            try:
                connection, _ = listener.accept()
                with server_context.wrap_socket(connection, server_side=True) as tls:
                    tls.recv(1)
            except (OSError, ssl.SSLError):
                pass
        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        client = ssl.create_default_context(cafile=str(self.authority.certificate_path))
        client.verify_flags |= ssl.VERIFY_X509_STRICT
        try:
            with socket.create_connection(listener.getsockname(), timeout=10) as raw, client.wrap_socket(raw, server_hostname=name) as tls:
                tls.sendall(b"x")
            return "ok"
        except ssl.SSLCertVerificationError as exc:
            return f"refused: {exc.verify_message}"
        except (ssl.SSLError, OSError) as exc:
            return f"refused: {type(exc).__name__}"
        finally:
            thread.join(5)
            listener.close()

    def test_openssl_accepts_the_allowed_leaf_and_names_under_it_and_refuses_the_rest(self) -> None:
        self.assertEqual(0, self.verify(self.allowed, NAME))
        self.assertEqual(0, self.verify(self.allowed, ADDRESS))
        self.assertNotEqual(0, self.verify(self.allowed, "example.test"))      # the right leaf, asked for the parent name
        for label, (pair, name) in self.cases.items():
            with self.subTest(label):
                self.assertNotEqual(0, self.verify(pair, name), label)

    def test_python_ssl_accepts_the_allowed_leaf_and_refuses_the_rest(self) -> None:
        self.assertEqual("ok", self.handshake(self.allowed, NAME))
        self.assertEqual("ok", self.handshake(self.allowed, ADDRESS))
        for label, (pair, name) in self.cases.items():
            with self.subTest(label):
                self.assertTrue(self.handshake(pair, name).startswith("refused"), label)
        # the authority certificate itself (the parent) is not a usable server certificate either: no key of its own is in the leaf slot
        parent = self.work / "parent-as-leaf.pem"
        parent.write_bytes(self.authority.certificate_path.read_bytes() + self.authority.key_path.read_bytes())
        self.assertTrue(self.handshake(parent, NAME).startswith("refused"))

    def test_a_ca_leaf_cannot_extend_the_chain(self) -> None:
        """A certificate the authority signs as a CA (the thief's best trick) cannot sign a server certificate: the authority's path length is 0."""
        ca_pair = craft_leaf(self.authority, self.work, "subca", san=f"DNS:{NAME}", extensions="basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,digitalSignature")
        ca_certificate = self.work / "subca.crt"
        ca_certificate.write_text(ca_pair.read_text().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")
        ca_key = self.work / "subca.key"
        ca_key.write_text("-----BEGIN" + ca_pair.read_text().split("-----BEGIN", 2)[2])
        below = craft_leaf(self.authority, self.work, "below", san=f"DNS:{NAME}", extensions=END_ENTITY, signer=(ca_certificate, ca_key))
        checked = openssl("verify", "-CAfile", str(self.authority.certificate_path), "-untrusted", str(ca_certificate), "-purpose", "sslserver", "-x509_strict", str(below))
        self.assertNotEqual(0, checked.returncode)
        self.assertIn(b"path length constraint exceeded", checked.stdout + checked.stderr)

    def test_a_ca_or_client_certificate_in_the_leaf_slot_is_never_served(self) -> None:
        for label, extensions in (("a CA", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,digitalSignature\nextendedKeyUsage=serverAuth"),
                                  ("both uses", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth")):
            with self.subTest(label):
                state = self.work / ("slot-" + label.replace(" ", "-"))
                authority = WebAuthority(state)
                authority.server_credentials([NAME])
                shutil_pair = craft_leaf(authority, self.work, "slot" + label[:2], san=f"DNS:{NAME}", extensions=extensions)
                authority.pair_path.write_bytes(shutil_pair.read_bytes())
                with self.assertRaises(WebAuthorityError):
                    authority.server_credentials([NAME])      # a damaged slot is refused, never served and never silently replaced


class RenewalAndKeepTheOld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"
        self.state.mkdir()
        self.now = datetime.now(UTC)
        self.signing_fails = False
        self.authority = WebAuthority(self.state, clock=lambda: self.now, runner=self.run_openssl)

    def run_openssl(self, argv, data):      # noqa: ANN001, ANN201 - real OpenSSL, except that the signing step can be made to fail
        if self.signing_fails and list(argv[1:3]) == ["x509", "-req"]:
            return subprocess.CompletedProcess(list(argv), 1, b"", b"signing refused")
        return subprocess.run(list(argv), input=data, capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"}, check=False)

    def test_a_leaf_is_kept_until_a_third_of_its_life_is_left_then_renewed(self) -> None:
        first = self.authority.server_credentials([NAME])
        self.now += timedelta(days=59)
        self.assertEqual(first.serial, self.authority.server_credentials([NAME]).serial)
        self.now += timedelta(days=2)                      # 61 days in: 29 of 90 left, under a third
        renewed = self.authority.server_credentials([NAME])
        self.assertNotEqual(first.serial, renewed.serial)
        self.assertEqual((NAME,), renewed.names)

    def test_a_changed_name_list_is_refused_because_the_authority_permits_exactly_the_names_it_was_made_for_and_the_old_leaf_is_kept(self) -> None:
        first = self.authority.server_credentials([NAME, ADDRESS])
        for configured in ([NAME], [NAME, "elsewhere.example.org"], [NAME, ADDRESS, "198.51.100.7"]):
            with self.subTest(configured=configured), self.assertRaisesRegex(WebAuthorityError, "other names than the configured ones"):
                self.authority.server_credentials(configured)
        self.assertEqual(first.serial, self.authority.credentials().serial)      # the earlier certificate stays
        self.assertEqual({"authority.key", "authority.crt", "leaf.pem", ".lock"}, {item.name for item in self.authority.root.iterdir()})

    def test_a_leaf_never_outlives_the_authority_and_an_ended_authority_signs_nothing(self) -> None:
        self.authority.server_credentials([NAME])
        self.now += timedelta(days=731)
        with self.assertRaisesRegex(WebAuthorityError, "has ended"):
            self.authority.server_credentials([NAME])
        self.assertIsNotNone(self.authority.credentials())      # the earlier certificate is untouched

    def test_a_failed_renewal_keeps_the_old_context_and_says_why_in_plain_words(self) -> None:
        state = WebTlsState(self.authority, [NAME])
        state.load()
        before_context = state.context()
        before = self.authority.credentials()
        self.now += timedelta(days=70)
        self.signing_fails = True
        self.assertFalse(state.refresh())
        self.assertIs(before_context, state.context())
        self.assertEqual(before.serial, self.authority.credentials().serial)
        self.assertIn("earlier one is still in use", state.warning)
        self.assertNotIn("PRIVATE KEY", state.warning)
        self.signing_fails = False
        self.assertTrue(state.refresh())                    # the next successful check replaces it and clears the warning
        self.assertIsNone(state.warning)
        self.assertIsNot(before_context, state.context())

    def test_a_replaced_pair_that_does_not_load_or_cover_the_names_never_replaces_the_context(self) -> None:
        state = WebTlsState(self.authority, [NAME])
        state.load()
        good = state.context()
        saved = self.authority.pair_path.read_bytes()
        other = WebAuthority(Path(self.temp.name) / "elsewhere")
        other.server_credentials([NAME])
        wrong_names = WebAuthority(Path(self.temp.name) / "narrow").server_credentials(["a.example.test"])
        mismatched = split_pair(saved)[0] + split_pair(other.pair_path.read_bytes())[1]      # this certificate with another pair's key
        for label, content in (("mismatched", mismatched), ("malformed", b"not a certificate\n"), ("other names", wrong_names.path.read_bytes())):
            with self.subTest(label):
                self.authority.pair_path.write_bytes(content)
                self.assertFalse(state.refresh())
                self.assertIs(good, state.context())
                self.assertIsNotNone(state.warning)
        self.authority.pair_path.write_bytes(saved)

    def test_an_authority_key_that_does_not_match_its_certificate_signs_nothing(self) -> None:
        self.authority.server_credentials([NAME])
        other = WebAuthority(Path(self.temp.name) / "elsewhere")
        other.ensure([NAME])
        self.authority.key_path.write_bytes(other.key_path.read_bytes())
        with self.assertRaisesRegex(WebAuthorityError, "not a matching pair"):
            self.authority.server_credentials([NAME], force=True)
        self.assertIsNotNone(self.authority.credentials())      # the earlier certificate stays

    def test_authority_expiry_is_readable_for_the_warnings_the_settings_slice_shows(self) -> None:
        self.authority.server_credentials([NAME])
        self.assertIn(self.authority.authority_days_left(), (729, 730))
        self.now += timedelta(days=650)
        self.assertLess(self.authority.authority_days_left(), 90)


class FailClosedAtStart(PasswordWorld):
    """Invariants 2 and 9 and S1: a pair that cannot be loaded means no authenticated listener, never a plain one."""

    def setUp(self) -> None:
        super().setUp()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.web_state = Path(self.temp.name) / "state"
        self.web_state.mkdir()

    def listener(self, port: int = 0, *, names: tuple[str, ...] = (NAME, "127.0.0.1")):
        return build_api_server(f"127.0.0.1:{port}", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db),
                                web_tls=WebTlsState(WebAuthority(self.web_state), names))

    @staticmethod
    def free_port() -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    def assert_nothing_listens(self, port: int) -> None:
        with socket.socket() as probe:
            probe.settimeout(2)
            self.assertNotEqual(0, probe.connect_ex(("127.0.0.1", port)), "something answers where no listener was allowed")

    def test_missing_malformed_and_mismatched_files_start_no_listener_at_all(self) -> None:
        first = self.listener()
        first.server_close()
        root = self.web_state / "web-tls"
        pristine = {name: (root / name).read_bytes() for name in ("authority.key", "authority.crt", "leaf.pem")}
        other_key = WebAuthority(Path(self.temp.name) / "other")
        other_key.server_credentials([NAME])
        mismatched_leaf = split_pair(pristine["leaf.pem"])[0] + split_pair(other_key.pair_path.read_bytes())[1]
        damage = {
            "malformed leaf": {"leaf.pem": b"garbage\n"},
            "mismatched leaf": {"leaf.pem": mismatched_leaf},
            "malformed authority certificate": {"authority.crt": b"garbage\n"},
            "authority key missing": {"authority.key": None},
            "authority gone, leaf left": {"authority.key": None, "authority.crt": None},
        }
        for label, changes in damage.items():
            with self.subTest(label):
                for name, content in pristine.items():
                    (root / name).write_bytes(content)
                for name, content in changes.items():
                    if content is None:
                        (root / name).unlink()
                    else:
                        (root / name).write_bytes(content)
                port = self.free_port()
                with self.assertRaises(WebAuthorityError) as caught:
                    self.listener(port)
                self.assertNotIn("PRIVATE KEY", str(caught.exception))
                self.assert_nothing_listens(port)

    def test_malformed_authority_text_is_a_plain_refusal_at_start_never_a_crash(self) -> None:
        first = self.listener()
        first.server_close()

        def runner(argv, data):      # noqa: ANN001, ANN202 - real OpenSSL, except that the extension listing comes back cut short
            done = subprocess.run(list(argv), input=data, capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"}, check=False)
            if "-ext" in argv:
                return subprocess.CompletedProcess(argv, 0, b"notBefore=Jan  1 00:00:00 2026 GMT\nnotAfter=Jan  1 00:00:00 2028 GMT\nX509v3 Basic Constraints: critical\n", b"")
            return done
        port = self.free_port()
        with self.assertRaises(WebAuthorityError) as caught:
            build_api_server(f"127.0.0.1:{port}", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db),
                             web_tls=WebTlsState(WebAuthority(self.web_state, runner=runner), (NAME, "127.0.0.1")))
        self.assertIn("profile", str(caught.exception))
        self.assert_nothing_listens(port)

    def test_a_missing_leaf_with_a_good_authority_is_issued_again_and_served_over_tls_only(self) -> None:
        first = self.listener()
        first.server_close()
        (self.web_state / "web-tls" / "leaf.pem").unlink()
        server = self.listener()
        self.addCleanup(BackgroundServer(server, "test-web-tls").start().stop)
        self.assertFalse(self.plain_probe(server.server_address[1]).startswith(b"HTTP/"))

    @staticmethod
    def plain_probe(port: int) -> bytes:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            raw.settimeout(10)
            try:
                raw.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                return raw.recv(4096)
            except (ConnectionError, socket.timeout):
                return b""

    def test_nothing_is_bound_when_the_pair_does_not_load_even_after_a_good_start_before(self) -> None:
        port = self.free_port()
        server = self.listener(port)
        server.server_close()
        (self.web_state / "web-tls" / "leaf.pem").write_bytes(b"x")
        with self.assertRaises(WebAuthorityError):
            self.listener(port)
        self.assert_nothing_listens(port)


class TlsListener(PasswordWorld):
    def setUp(self) -> None:
        super().setUp()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"
        self.state.mkdir()
        self.authority = WebAuthority(self.state)
        self.web = WebTlsState(self.authority, (NAME, "127.0.0.1"))
        self.server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db), web_tls=self.web)
        self.seen: list[bool] = []
        seen, base = self.seen, self.server.RequestHandlerClass

        class Spy(base):      # type: ignore[valid-type, misc]
            def handle_one_request(self) -> None:
                seen.append(self.transport_tls)
                super().handle_one_request()
        self.server.RequestHandlerClass = Spy
        self.tls_port = self.server.server_address[1]
        self.addCleanup(BackgroundServer(self.server, "test-web-tls").start().stop)

    def tls_call(self, method: str, path: str, *, name: str = NAME, headers: dict[str, str] | None = None, body: bytes | None = None,
                 maximum: ssl.TLSVersion | None = None) -> tuple[int, dict[str, str], bytes]:
        context = ssl.create_default_context(cafile=str(self.authority.certificate_path))
        if maximum is not None:
            context.maximum_version = maximum
        with socket.create_connection(("127.0.0.1", self.tls_port), timeout=10) as raw:
            sock = context.wrap_socket(raw, server_hostname=name)
            self.version = sock.version()
            connection = http.client.HTTPSConnection(name, self.tls_port, timeout=10)
            connection.sock = sock
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            data = response.read()
            connection.close()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, data

    def test_it_serves_tls_1_3_with_the_authority_trusted_and_refuses_older_versions(self) -> None:
        status, _headers, _body = self.tls_call("GET", "/api/v1/health")
        self.assertIn(status, (200, 401))
        self.assertEqual("TLSv1.3", self.version)
        with self.assertRaises(ssl.SSLError):
            self.tls_call("GET", "/api/v1/health", maximum=ssl.TLSVersion.TLSv1_2)
        # an unrelated authority is not trusted: the handshake is refused by the client
        stranger = WebAuthority(Path(self.temp.name) / "stranger")
        stranger.ensure([NAME])
        context = ssl.create_default_context(cafile=str(stranger.certificate_path))
        with socket.create_connection(("127.0.0.1", self.tls_port), timeout=10) as raw, self.assertRaises(ssl.SSLCertVerificationError):
            context.wrap_socket(raw, server_hostname=NAME)

    def test_a_plain_http_probe_of_the_tls_address_never_gets_an_http_answer(self) -> None:
        with socket.create_connection(("127.0.0.1", self.tls_port), timeout=10) as raw:
            raw.settimeout(10)
            raw.sendall(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            try:
                received = raw.recv(4096)
            except (ConnectionError, socket.timeout):
                received = b""
        self.assertFalse(received.startswith(b"HTTP/"))
        self.assertNotIn(b"200 OK", received)
        self.assertEqual([], self.seen)                      # no request ever reached the handler

    def test_a_silent_client_cannot_stall_other_connections(self) -> None:
        with socket.create_connection(("127.0.0.1", self.tls_port), timeout=10):
            status, _h, _b = self.tls_call("GET", "/api/v1/health")      # the accept loop is not held by the silent one
        self.assertIn(status, (200, 401))

    def test_silent_clients_beyond_the_handshake_cap_get_no_thread_and_a_valid_client_is_still_served(self) -> None:
        """Sol S2: a handshake slot is taken before the thread exists; over the cap the socket is closed at once, and the slots come back."""
        self.server._handshake_slots = threading.BoundedSemaphore(4)
        before = threading.active_count()
        silent: list[socket.socket] = []
        self.addCleanup(lambda: [item.close() for item in silent])
        for _ in range(3):
            silent.append(socket.create_connection(("127.0.0.1", self.tls_port), timeout=10))
        started = time.monotonic()
        status, _h, _b = self.tls_call("GET", "/api/v1/health")      # a slot is still free: served promptly
        self.assertIn(status, (200, 401))
        self.assertLess(time.monotonic() - started, 5)
        for _ in range(40):
            silent.append(socket.create_connection(("127.0.0.1", self.tls_port), timeout=10))
        time.sleep(1.0)
        self.assertLessEqual(threading.active_count() - before, 4 + 2)      # at most the cap of handshake threads (plus slack), not one per connection
        for item in silent:
            item.close()
        silent.clear()
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and self.server._handshake_slots._value < 4:
            time.sleep(0.1)
        self.assertEqual(4, self.server._handshake_slots._value)      # every slot was released
        status, _h, _b = self.tls_call("GET", "/api/v1/health")
        self.assertIn(status, (200, 401))

    def test_each_request_carries_the_server_side_tls_fact(self) -> None:
        self.tls_call("GET", "/api/v1/health")
        self.assertEqual([True], self.seen)
        # a header can never create the fact, and a plain listener never has it
        self.tls_call("GET", "/api/v1/health", headers={"X-Forwarded-Proto": "https", "X-Transport-TLS": "1"})
        self.assertEqual([True, True], self.seen)             # (both really were TLS; the fact is the socket's)
        plain = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db))
        plain_seen: list[object] = []
        base = plain.RequestHandlerClass

        class PlainSpy(base):      # type: ignore[valid-type, misc]
            def handle_one_request(self) -> None:
                plain_seen.append(self.transport_tls)
                super().handle_one_request()
        plain.RequestHandlerClass = PlainSpy
        self.addCleanup(BackgroundServer(plain, "test-plain").start().stop)
        connection = http.client.HTTPConnection("127.0.0.1", plain.server_address[1], timeout=10)
        connection.request("GET", "/api/v1/health", headers={"X-Forwarded-Proto": "https"})
        connection.getresponse().read()
        connection.close()
        self.assertEqual([False], plain_seen)

    def test_strict_transport_security_is_off_by_default_and_when_turned_on_is_sent_over_https_only(self) -> None:
        _status, headers, _body = self.tls_call("GET", "/api/v1/health")
        self.assertNotIn("strict-transport-security", headers)                                   # off unless an administrator turns it on
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db), web_tls=self.web,
                                  strict_transport_security=True)
        self.addCleanup(BackgroundServer(server, "test-web-hsts").start().stop)
        self.tls_port = server.server_address[1]
        _status, headers, _body = self.tls_call("GET", "/api/v1/health")
        self.assertEqual("max-age=31536000", headers.get("strict-transport-security"))           # no includeSubDomains, no preload
        plain = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db),
                                 strict_transport_security=True)
        self.addCleanup(BackgroundServer(plain, "test-plain-hsts").start().stop)
        connection = http.client.HTTPConnection("127.0.0.1", plain.server_address[1], timeout=10)
        connection.request("GET", "/api/v1/health")
        response = connection.getresponse()
        response.read()
        connection.close()
        self.assertIsNone(response.getheader("Strict-Transport-Security"))                       # never on plain http

    def test_a_tls_handler_fed_a_plain_socket_answers_nothing(self) -> None:
        """Q4: the handler built for a TLS listener closes any connection that is not a completed TLS one, so sharing it with a plain server cannot give plain HTTP."""
        handler = make_handler(str(self.db.path), resolve_principal=lambda request: None, intents=self.service, boundary="private-network", check_host=True, tls_listener=True)
        plain = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.addCleanup(BackgroundServer(plain, "test-shared").start().stop)
        with socket.create_connection(plain.server_address, timeout=10) as raw:
            raw.settimeout(10)
            raw.sendall(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            self.assertEqual(b"", raw.recv(4096))

    def test_on_the_tls_listener_same_origin_is_https_only(self) -> None:
        host = f"{NAME}:{self.tls_port}"
        path = "/api/v1/sign-in"
        body = json.dumps({"name": "Nobody", "password": "x"}).encode()
        base = {"Content-Type": "application/json"}
        status, _h, _b = self.tls_call("POST", path, headers={**base, "Origin": f"http://{host}"}, body=body)
        self.assertEqual(403, status)                         # the same host over http is not this listener's origin
        status, _h, _b = self.tls_call("POST", path, headers={**base, "Origin": f"https://{host}"}, body=body)
        self.assertNotEqual(403, status)
        status, _h, _b = self.tls_call("POST", path, headers={**base, "Origin": "https://evil.example.org"}, body=body)
        self.assertEqual(403, status)

    def test_the_listener_answers_for_the_confirmed_names_and_no_other_host(self) -> None:
        status, _h, _b = self.tls_call("GET", "/api/v1/health")                 # Host: NAME:port
        self.assertIn(status, (200, 401))
        context = ssl.create_default_context(cafile=str(self.authority.certificate_path))
        with socket.create_connection(("127.0.0.1", self.tls_port), timeout=10) as raw:
            sock = context.wrap_socket(raw, server_hostname=NAME)
            connection = http.client.HTTPSConnection(NAME, self.tls_port, timeout=10)
            connection.sock = sock
            connection.request("GET", "/api/v1/health", headers={"Host": f"intruder.example.org:{self.tls_port}"})
            self.assertEqual(400, connection.getresponse().status)

    def test_a_renewed_certificate_is_served_to_the_next_connection_without_a_restart(self) -> None:
        def served_serial() -> str:
            context = ssl.create_default_context(cafile=str(self.authority.certificate_path))
            with socket.create_connection(("127.0.0.1", self.tls_port), timeout=10) as raw, context.wrap_socket(raw, server_hostname=NAME) as tls:
                der = tls.getpeercert(binary_form=True)
            text = openssl("x509", "-inform", "DER", "-noout", "-serial", data=der).stdout.decode().strip().split("=")[1]
            return format(int(text, 16), "x")
        before = served_serial()
        self.assertEqual(before, self.authority.credentials().serial)
        self.authority.server_credentials([NAME, "127.0.0.1"], force=True)
        self.assertTrue(self.web.refresh())
        after = served_serial()
        self.assertNotEqual(before, after)
        self.assertEqual(after, self.authority.credentials().serial)


class UnspecifiedBindHostCheck(PasswordWorld):
    """Sol S3: on the TLS listener an unspecified bind (0.0.0.0 / ::) never accepts any Host; only the confirmed names, the bound names or --api-allow-host."""

    def probe(self, listen: str, connect: str, host_name: str, family: int) -> int:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        authority = WebAuthority(Path(temp.name))
        web = WebTlsState(authority, (NAME, "127.0.0.1"))
        try:
            server = build_api_server(listen, database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db), web_tls=web, allow_unspecified=True)
        except OSError:
            self.skipTest("this machine cannot bind that address family")
        port = server.server_address[1]
        self.addCleanup(BackgroundServer(server, "test-unspecified").start().stop)
        context = ssl.create_default_context(cafile=str(authority.certificate_path))
        with socket.create_connection((connect, port), timeout=10) as raw:
            sock = context.wrap_socket(raw, server_hostname=NAME)
            connection = http.client.HTTPSConnection(NAME, port, timeout=10)
            connection.sock = sock
            host = f"{host_name}:{port}"
            connection.request("GET", "/api/v1/health", headers={"Host": host, "Origin": f"https://{host}"})
            status = connection.getresponse().status
            connection.close()
        return status

    def test_ipv4_unspecified_bind_refuses_an_unconfirmed_host_and_accepts_a_confirmed_name(self) -> None:
        self.assertEqual(400, self.probe("0.0.0.0:0", "127.0.0.1", "evil.example.org", socket.AF_INET))
        self.assertIn(self.probe("0.0.0.0:0", "127.0.0.1", NAME, socket.AF_INET), (200, 401))

    def test_ipv6_unspecified_bind_refuses_an_unconfirmed_host_and_accepts_a_confirmed_name(self) -> None:
        self.assertEqual(400, self.probe("[::]:0", "::1", "evil.example.org", socket.AF_INET6))
        self.assertIn(self.probe("[::]:0", "::1", NAME, socket.AF_INET6), (200, 401))


class AuthorityLoadIsHardened(unittest.TestCase):
    """Sol S4-S6: an existing authority is read without following links, judged against the frozen profile, every decode/tool failure is a plain WebAuthorityError, and the rename is the commit."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"
        self.state.mkdir()
        self.now = datetime.now(UTC)
        self.fail_on: str | None = None
        self.authority = WebAuthority(self.state, clock=lambda: self.now, runner=self.run_openssl)
        self.authority.server_credentials([NAME])
        self.root = self.state / "web-tls"

    def run_openssl(self, argv, data):      # noqa: ANN001, ANN201 - real OpenSSL, except that one step can be made to raise
        if self.fail_on is not None and self.fail_on in argv[1:3]:
            raise OSError("injected")
        return subprocess.run(list(argv), input=data, capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"}, check=False)

    def snapshot(self) -> dict[str, bytes]:
        return {path.name: path.read_bytes() for path in self.root.iterdir() if path.is_file() and path.name != ".lock"}

    def test_a_matching_but_unconstrained_authority_is_refused(self) -> None:
        (self.root / "leaf.pem").unlink()
        key, certificate = self.root / "authority.key", self.root / "authority.crt"
        made = openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=loose", "-days", "700", "-keyout", str(key), "-out", str(certificate),
                       "-addext", "basicConstraints=critical,CA:TRUE")
        self.assertEqual(0, made.returncode)
        key.chmod(0o600)
        certificate.chmod(0o644)
        for call in (lambda: self.authority.server_credentials([NAME]), lambda: self.authority.ensure([NAME])):
            with self.assertRaises(WebAuthorityError) as caught:
                call()
            self.assertIn("profile", str(caught.exception))
        self.assertFalse((self.root / "leaf.pem").exists(), "nothing was signed with it")

    def swap_in_authority_for(self, names: list[str]) -> None:
        """Restore, over the live authority, one that was made (by the module's own ensure) for ``names``."""
        other = WebAuthority(Path(self.temp.name) / ("other-" + "-".join(names).replace(":", "_")))
        other.ensure(names)
        (self.root / "leaf.pem").unlink(missing_ok=True)
        for name in ("authority.key", "authority.crt"):
            data = (other.root / name).read_bytes()
            (self.root / name).write_bytes(data)
            (self.root / name).chmod(0o600 if name.endswith("key") else 0o644)

    def test_an_authority_made_for_other_names_is_refused_with_both_sets_listed(self) -> None:
        for made_for, configured in (([NAME, "other.example.test"], [NAME]), ([NAME], [NAME, "third.example.test"]), ([NAME, ADDRESS], [NAME]), ([NAME], [NAME, ADDRESS]),
                                     ([NAME, ADDRESS], [NAME, "2001:db8::10"]), ([ADDRESS], [NAME])):
            with self.subTest(made_for=made_for, configured=configured):
                self.swap_in_authority_for(made_for)
                before = self.snapshot()
                for call in (lambda: self.authority.server_credentials(configured), lambda: self.authority.ensure(configured)):
                    with self.assertRaises(WebAuthorityError) as caught:
                        call()
                    text = str(caught.exception)
                    self.assertIn("other names than the configured ones", text)
                    self.assertIn("It permits:", text)
                    self.assertIn("Configured:", text)
                    self.assertIn("remove authority.key, authority.crt and leaf.pem", text)
                self.assertEqual(before, self.snapshot(), "nothing was signed or changed")

    def test_exactly_the_configured_names_still_load_in_any_order_or_case(self) -> None:
        self.swap_in_authority_for([NAME, ADDRESS, "2001:db8::10"])
        for configured in ([NAME, ADDRESS, "2001:db8::10"], ["2001:DB8:0:0:0:0:0:10", NAME.upper(), ADDRESS], [ADDRESS, "2001:db8::10", NAME]):
            with self.subTest(configured=configured):
                self.assertEqual(64, len(self.authority.ensure(configured)))
                self.authority.server_credentials(configured)
        self.swap_in_authority_for([ADDRESS])      # an address-only authority carries the impossible-name sentinel and loads for exactly that address
        self.authority.server_credentials([ADDRESS])

    def test_every_section_parse_is_total(self) -> None:
        now = datetime.now(UTC)
        good = certificate_text_for_profile(self.root / "authority.crt")
        self.assertIsNone(_profile_problem(good, now, now + timedelta(days=730), [NAME]))
        for title in ("Basic Constraints", "Key Usage", "Extended Key Usage", "Name Constraints"):
            for shape in (f"X509v3 {title}: critical\n", f"X509v3 {title}: critical\n    \n", f"X509v3 {title}:\n", f"X509v3 {title}: critical\n    Permitted:\n    Excluded:\n    :/\n"):
                lines = [line for line in good.splitlines()]
                start = next(i for i, line in enumerate(lines) if line.startswith(f"X509v3 {title}"))
                end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith(("X509v3 ", "notBefore", "notAfter", "serial"))), len(lines))
                text = "\n".join(lines[:start] + shape.splitlines() + lines[end:]) + "\n"
                with self.subTest(title=title, shape=shape):
                    problem = _profile_problem(text, now, now + timedelta(days=730), [NAME])
                    self.assertIsInstance(problem, str)

    def test_a_symlinked_key_or_certificate_is_refused(self) -> None:
        for name in ("authority.key", "authority.crt"):
            with self.subTest(name):
                target = Path(self.temp.name) / ("moved-" + name)
                (self.root / name).rename(target)
                (self.root / name).symlink_to(target)
                try:
                    with self.assertRaises(WebAuthorityError) as caught:
                        self.authority.server_credentials([NAME])
                    self.assertIn("link", str(caught.exception))
                    with self.assertRaises(WebAuthorityError):
                        self.authority.certificate_pem() if name == "authority.crt" else self.authority.ensure([NAME])
                finally:
                    (self.root / name).unlink()
                    target.rename(self.root / name)

    def test_a_key_open_to_other_users_is_refused(self) -> None:
        (self.root / "authority.key").chmod(0o644)
        with self.assertRaises(WebAuthorityError) as caught:
            self.authority.server_credentials([NAME])
        self.assertIn("0644", str(caught.exception))
        self.assertIn("chmod 600", str(caught.exception))
        (self.root / "authority.key").chmod(0o600)
        (self.root / "leaf.pem").chmod(0o640)      # a pair open to the group is damaged too
        with self.assertRaises(WebAuthorityError):
            self.authority.server_credentials([NAME])

    def test_non_ascii_bytes_are_a_plain_refusal_everywhere_the_certificate_is_read(self) -> None:
        (self.root / "authority.crt").write_bytes("-----BEGIN CERTIFICATE-----\n\u00e9\n-----END CERTIFICATE-----\n".encode("utf-8"))
        for call in (self.authority.certificate_pem, self.authority.fingerprint, self.authority.authority_not_after, lambda: self.authority.server_credentials([NAME])):
            with self.assertRaises(WebAuthorityError):
                call()

    def test_non_ascii_bytes_at_renewal_keep_the_old_context(self) -> None:
        state = WebTlsState(self.authority, [NAME])
        state.load()
        before = state.context()
        (self.root / "authority.crt").write_bytes(b"-----BEGIN CERTIFICATE-----\n\xff\xfe\n-----END CERTIFICATE-----\n")
        self.now += timedelta(days=70)
        self.assertFalse(state.refresh())
        self.assertIs(before, state.context())
        self.assertIn("earlier one is still in use", state.warning)

    def test_the_openssl_tool_failing_to_run_is_a_plain_refusal_and_refresh_survives_anything(self) -> None:
        state = WebTlsState(self.authority, [NAME])
        state.load()
        before = state.context()
        self.fail_on = "x509"
        with self.assertRaises(WebAuthorityError) as caught:
            self.authority.server_credentials([NAME])
        self.assertIn("OpenSSL", str(caught.exception))
        self.assertFalse(state.refresh())
        self.assertIs(before, state.context())
        self.fail_on = None
        from unittest import mock
        with mock.patch.object(self.authority, "server_credentials", side_effect=RuntimeError("surprise")):
            self.assertFalse(state.refresh())
        self.assertIs(before, state.context())
        self.assertIn("earlier one is still in use", state.warning)

    def test_a_failure_at_the_rename_or_the_mode_change_leaves_the_old_pair_on_disk(self) -> None:
        from unittest import mock
        self.now += timedelta(days=70)      # a renewal is due
        before = self.snapshot()
        real_chmod = os.chmod
        with mock.patch("forgecommand.web_authority.os.replace", side_effect=OSError("injected replace")):
            with self.assertRaises(WebAuthorityError) as caught:
                self.authority.server_credentials([NAME])
        self.assertIn("earlier certificate was kept", str(caught.exception))
        self.assertEqual(before, self.snapshot())

        def chmod(path, mode, *args, **kwargs):      # noqa: ANN001, ANN202
            if Path(path).name == "leaf.pem":
                raise OSError("injected chmod")
            return real_chmod(path, mode, *args, **kwargs)
        with mock.patch("forgecommand.web_authority.os.chmod", side_effect=chmod):
            with self.assertRaises(WebAuthorityError) as caught:
                self.authority.server_credentials([NAME])
        self.assertIn("earlier certificate was kept", str(caught.exception))
        self.assertEqual(before, self.snapshot())
        self.assertEqual([], [path.name for path in self.root.iterdir() if path.name.startswith("work-")], "no scratch copy of a key is left behind")

    def test_a_failed_directory_flush_after_the_rename_is_logged_not_reported_as_a_kept_pair(self) -> None:
        from unittest import mock
        self.now += timedelta(days=70)
        old = self.authority.credentials().serial
        with mock.patch.object(WebAuthority, "_sync_directory", side_effect=OSError("injected sync")), self.assertLogs("forgecommand.web_authority", "WARNING") as logs:
            renewed = self.authority.server_credentials([NAME])
        self.assertNotEqual(old, renewed.serial)
        self.assertIn("new certificate is in use", logs.output[0])


def load_web_tls(value: object) -> WebTls:
    """``Settings.web_tls`` as the controller loads it from a controller.json that carries ``value`` (None: the key is absent)."""
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
        path = root / "config" / "controller.json"
        body = json.loads(path.read_text())
        if value is not None:
            body["web_tls"] = value
        path.write_text(json.dumps(body))
        return Settings.from_root(root).web_tls


class SettingAndBindRule(unittest.TestCase):
    def test_web_tls_is_off_by_default_and_an_existing_install_keeps_off(self) -> None:
        self.assertEqual(WebTls(), load_web_tls(None))
        self.assertEqual(("off", ()), (WebTls().mode, WebTls().names))
        self.assertEqual(WebTls(), load_web_tls({"mode": "off"}))
        self.assertEqual(WebTls("own", (ADDRESS, NAME)), load_web_tls({"mode": "own", "names": [NAME, ADDRESS]}))

    def test_a_bad_setting_stops_the_load_naming_the_key(self) -> None:
        for bad in ({"mode": "provided", "names": [NAME]}, {"mode": "own"}, {"mode": "own", "names": ["*.example.test"]}, {"mode": "off", "names": [NAME]}, {"mode": "own", "names": [NAME], "extra": 1}, "own", ["own"], 5):
            with self.subTest(bad), self.assertRaisesRegex(ConfigurationError, "web_tls"):
                load_web_tls(bad)

    def test_a_host_install_refuses_a_non_loopback_listener_unless_the_web_address_is_own(self) -> None:
        for address in ("192.0.2.10:8766", "10.0.0.5:8766", "0.0.0.0:8766", "[fd00::5]:8766"):
            with self.subTest(address), self.assertRaisesRegex(ConfigurationError, "bind this machine only"):
                validate_api_listen(address)
            with self.subTest(address, web_tls="off"), self.assertRaises(ConfigurationError):
                validate_api_listen(address, web_tls="off")
        self.assertEqual("127.0.0.1:8766", validate_api_listen("127.0.0.1:8766"))
        for address in ("192.168.100.32:8766", "10.0.0.5:9443", "[fd00::5]:8766", "169.254.1.2:8766", "[fe80::1]:8766", "127.0.0.1:8766"):
            with self.subTest(address, web_tls="own"):
                self.assertEqual(address, validate_api_listen(address, web_tls="own"))
        for address in ("0.0.0.0:8766", "[::]:8766", "8.8.8.8:8766", "[2001:4860::1]:8766", "224.0.0.1:8766", "192.168.100.32:8765", "192.168.100.32:0", "192.168.100.32:70000",
                        "[::ffff:192.168.1.1]:8766", "example.test:8766", "192.168.100.32", "", 5):
            with self.subTest(address, web_tls="own, still refused"), self.assertRaises(ConfigurationError):
                validate_api_listen(address, web_tls="own")

    def test_setup_reads_the_setting_and_records_it_only_when_it_is_on(self) -> None:
        from tests.test_private_access import _OMP, deployment_profile
        from forgecommand.workstation_setup import inspect, render_user_unit
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config"
            config.mkdir()
            kwargs = dict(**_OMP, repository_roots=[], env={"HOME": temp}, config_root=str(config))
            with self.assertRaises(ConfigurationError):
                inspect(deployment_profile(), api_listen="192.168.100.32:8766", **kwargs)
            (config / "controller.json").write_text(json.dumps({"web_tls": {"mode": "own", "names": [NAME]}}))
            inspection = inspect(deployment_profile(), api_listen="192.168.100.32:8766", **kwargs)
            self.assertEqual("own", inspection["payload"]["inputs"]["web_tls"])
            unit = render_user_unit(deployment_profile(), inspection["payload"]["inputs"])
            self.assertIn("--api-listen 192.168.100.32:8766", unit)
            # loopback needs nothing, and an install without the key records nothing new (digests keep)
            self.assertEqual("own", inspect(deployment_profile(), api_listen="127.0.0.1:8766", **kwargs)["payload"]["inputs"]["web_tls"])      # (recorded whenever a listener is asked for and the setting is on)
            self.assertNotIn("web_tls", inspect(deployment_profile(), **kwargs)["payload"]["inputs"])
            (config / "controller.json").write_text("{not json")
            with self.assertRaises(ConfigurationError):      # an unreadable file is "off", so the non-loopback address is refused
                inspect(deployment_profile(), api_listen="192.168.100.32:8766", **kwargs)

    def test_the_inspection_schema_accepts_the_tls_shape_and_still_refuses_a_bare_private_address(self) -> None:
        from jsonschema import Draft202012Validator
        schema = json.loads((Path(__file__).resolve().parents[1] / "src/forgecommand/schemas/workstation-setup-inspection-v1.schema.json").read_text())
        validator = Draft202012Validator(schema["properties"]["payload"]["properties"]["inputs"])
        from tests.test_private_access import _inspect
        base = _inspect("/home/fixture", api_listen="127.0.0.1:8766")["payload"]["inputs"]
        self.assertEqual([], list(validator.iter_errors(base)))
        self.assertEqual([], list(validator.iter_errors({**base, "api_listen": "192.168.100.32:8766", "web_tls": "own"})))
        self.assertNotEqual([], list(validator.iter_errors({**base, "api_listen": "192.168.100.32:8766"})))
        self.assertNotEqual([], list(validator.iter_errors({**base, "web_tls": "own", "api_listen": "127.0.0.1:8766", "extra": 1})))

    def test_web_tls_is_kept_beside_a_backup_and_never_in_one(self) -> None:
        paths = dict(backups.KEEP_BESIDE)
        self.assertIn(".runtime/state/web-tls", paths)
        self.assertIn("private key stays on this machine", paths[".runtime/state/web-tls"])
        self.assertEqual(len(backups.KEEP_BESIDE_PATHS), len(set(backups.KEEP_BESIDE_PATHS)))


class ServeRequireTls(PasswordWorld):
    """Invariant 9 at serve time: a unit made by setup for a private address carries --api-require-tls, and with it the listener is TLS or does not exist."""

    def setUp(self) -> None:
        super().setUp()
        import dataclasses
        from forgecommand import service
        from tests.test_controller_lock_health import make_root
        self.service_module = service
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.settings = Settings.from_root(make_root(Path(self.temp.name)))
        self.state = Path(self.settings.database).parent
        self.state.mkdir(parents=True, exist_ok=True)
        self.replace = dataclasses.replace
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]      # (a scratch port, free just now)
        self.address = f"127.0.0.1:{self.port}"

    def use_host(self, host: str) -> None:
        """127.0.0.2 is bindable on Linux but is NOT loopback for the TLS policy (exactly 127.0.0.1 or ::1), so it stands for a LAN address with a real socket."""
        self.host = host
        self.address = f"{host}:{self.port}"

    def run_serve(self, web_tls: WebTls, *, require: bool, during, allow_plain: bool = False, packaged: bool = False, expect_failure: bool = False,
                  pass_web_tls: bool = False, service_unit: bool = False) -> list[BaseException]:
        import types
        from unittest import mock
        service = self.service_module
        # pass_web_tls: the CLI's way (the ServeConfig hands serve the controller.json setting it read); the controller's own copy then says off and must not be used.
        settings = self.replace(self.settings, web_tls=WebTls() if pass_web_tls else web_tls)
        controller = types.SimpleNamespace(settings=settings, db=self.db, recover=lambda: {})
        extra = {"web_tls": web_tls} if pass_web_tls else {}
        handlers: dict[int, object] = {}
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            loopback_port = probe.getsockname()[1]
        failure: list[BaseException] = []

        def run() -> None:
            try:
                with mock.patch.object(service.signal, "signal", side_effect=lambda sig, handler: handlers.__setitem__(sig, handler)), \
                     mock.patch.object(service, "run_maintenance_cycle"):
                    service.serve(controller, "127.0.0.1", loopback_port, api_listen=self.address, api_require_tls=require, api_allow_plain_http=allow_plain,
                                  packaged_install=packaged, service_unit=service_unit, maintenance_interval_seconds=0.05, **extra)
            except BaseException as exc:  # noqa: BLE001
                failure.append(exc)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not (self.state / "api-listener.json").exists() and not failure:
                time.sleep(0.05)
            time.sleep(0.3)
            during(loopback_port)
        finally:
            while not handlers and thread.is_alive():
                time.sleep(0.05)
            if handlers:
                handlers[signal.SIGTERM](signal.SIGTERM, None)
            thread.join(20)
        if expect_failure:
            self.assertEqual(1, len(failure), failure)
        else:
            self.assertEqual([], failure)
        return failure

    def connects(self) -> bool:
        with socket.socket() as probe:
            probe.settimeout(2)
            return probe.connect_ex((getattr(self, "host", "127.0.0.1"), self.port)) == 0

    def record(self) -> dict:
        return api_listener_status(self.state)

    def test_the_unit_carries_the_flag_only_with_web_tls_own(self) -> None:
        from tests.test_private_access import _OMP, deployment_profile
        from forgecommand.workstation_setup import inspect, render_user_unit
        config = Path(self.temp.name) / "unitconfig"
        config.mkdir()
        kwargs = dict(**_OMP, repository_roots=[], env={"HOME": self.temp.name}, config_root=str(config))
        plain = render_user_unit(deployment_profile(), inspect(deployment_profile(), api_listen="127.0.0.1:8766", **kwargs)["payload"]["inputs"])
        self.assertIn("--api-listen 127.0.0.1:8766", plain)
        self.assertNotIn("--api-require-tls", plain)
        (config / "controller.json").write_text(json.dumps({"web_tls": {"mode": "own", "names": [NAME]}}))
        own = render_user_unit(deployment_profile(), inspect(deployment_profile(), api_listen="192.168.100.32:8766", **kwargs)["payload"]["inputs"])
        self.assertIn("--api-listen 192.168.100.32:8766 --api-require-tls", own)
        # ECO-D-115 S3: a unit with an authenticated listener is marked as a setup-written service; a unit without one is unchanged
        self.assertIn("\nEnvironment=FORGECOMMAND_SERVICE_UNIT=1\n", own)
        self.assertIn("\nEnvironment=FORGECOMMAND_SERVICE_UNIT=1\n", plain)
        bare = render_user_unit(deployment_profile(), inspect(deployment_profile(), **kwargs)["payload"]["inputs"])
        self.assertNotIn("FORGECOMMAND_SERVICE_UNIT", bare)

    def test_with_the_flag_and_web_tls_off_nothing_is_bound_and_the_record_says_why(self) -> None:
        seen: dict = {}

        def during(_port: int) -> None:
            seen["connects"] = self.connects()
            seen["record"] = self.record()
        self.run_serve(WebTls(), require=True, during=during, service_unit=True)      # the setup-written unit (ECO-D-115 S3); a hand-run: tests/test_tls_bind.py
        self.assertFalse(seen["connects"], "an authenticated listener must not exist when the unit requires https and web_tls is not own")
        problem = seen["record"].get("tls_problem") or ""
        self.assertIn("only over https", problem)
        self.assertIn(self.address, problem)
        self.assertIn("run `forgecommand setup wizard` again and keep the listener on the loopback address", problem)

    def test_with_the_flag_and_own_and_a_good_pair_the_tls_listener_serves(self) -> None:
        WebTlsState(WebAuthority(self.state), (NAME, "127.0.0.1"))      # (makes the authority and its pair, as setup does)
        authority = WebAuthority(self.state)
        seen: dict = {}

        def during(_port: int) -> None:
            context = ssl.create_default_context(cafile=str(authority.certificate_path))
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as raw, context.wrap_socket(raw, server_hostname=NAME) as sock:
                seen["version"] = sock.version()
            seen["record"] = self.record()
        self.run_serve(WebTls("own", (NAME, "127.0.0.1")), require=True, during=during)
        self.assertEqual("TLSv1.3", seen["version"])
        self.assertFalse(seen["record"].get("tls_problem"))

    def test_non_ascii_authority_bytes_at_start_leave_the_controller_running_with_the_problem_reported(self) -> None:
        WebAuthority(self.state).server_credentials((NAME, "127.0.0.1"))
        (self.state / "web-tls" / "authority.crt").write_bytes("-----BEGIN CERTIFICATE-----\n\u00e9\u00e8\n-----END CERTIFICATE-----\n".encode("utf-8"))
        seen: dict = {}

        def during(loopback_port: int) -> None:
            seen["connects"] = self.connects()
            seen["record"] = self.record()
            with socket.create_connection(("127.0.0.1", loopback_port), timeout=5):
                seen["loopback"] = True      # the loopback recovery listener still started
        self.run_serve(WebTls("own", (NAME, "127.0.0.1")), require=True, during=during)      # run_serve fails the test if serve raised
        self.assertFalse(seen["connects"])
        self.assertTrue(seen["loopback"])
        self.assertIn("web authority", seen["record"].get("tls_problem") or "")

    def test_without_the_flag_behaviour_is_unchanged(self) -> None:
        seen: dict = {}

        def during(_port: int) -> None:
            seen["connects"] = self.connects()
            seen["record"] = self.record()
        self.run_serve(WebTls(), require=False, during=during)
        self.assertTrue(seen["connects"], "a hand-run listener without the flag still binds as before")
        self.assertFalse(seen["record"].get("tls_problem"))


    # ECO-D-113: the TLS rule at the bind.  127.0.0.2 is a real, bindable address that the policy does not call loopback.
    def test_bind_time_refusal_of_a_hand_run_raises_and_binds_nothing(self) -> None:
        from forgecommand.service import ListenerPolicyError
        self.use_host("127.0.0.2")
        seen: dict = {}
        failure = self.run_serve(WebTls(), require=False, expect_failure=True, during=lambda _port: seen.update(connects=self.connects()))
        self.assertIsInstance(failure[0], ListenerPolicyError)
        for words in (self.address, "web_tls", "--api-allow-plain-http", "TLS-terminating"):
            self.assertIn(words, str(failure[0]))
        self.assertFalse(seen["connects"], "nothing may be bound")
        self.assertFalse(self.connects())

    def test_a_packaged_install_stays_alive_with_the_listener_closed_and_one_log_line_naming_both_fixes(self) -> None:
        self.use_host("127.0.0.2")
        seen: dict = {}

        def during(loopback_port: int) -> None:
            seen["connects"] = self.connects()
            seen["record"] = self.record()
            with socket.create_connection(("127.0.0.1", loopback_port), timeout=10):
                seen["loopback"] = True       # the controller and its loopback page keep running
        with self.assertLogs("forgecommand", level="INFO") as logs:
            self.run_serve(WebTls(), require=False, packaged=True, during=during)
        self.assertFalse(seen["connects"], "nothing may be bound")
        self.assertTrue(seen["loopback"])
        lines = [line for line in logs.output if "authenticated listener" in line and self.address in line]
        self.assertEqual(1, len(lines), logs.output)
        for words in ("use TLS", "web_tls own", "plain http on purpose", "--api-allow-plain-http", "FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1", "keep running"):
            self.assertIn(words, lines[0])
        self.assertIn("--api-allow-plain-http", seen["record"].get("tls_problem") or "")

    def test_the_plain_http_opt_in_binds_a_non_loopback_listener_in_either_mode(self) -> None:
        self.use_host("127.0.0.2")
        for packaged in (False, True):
            with self.subTest(packaged=packaged):
                seen: dict = {}
                self.run_serve(WebTls(), require=False, allow_plain=True, packaged=packaged, during=lambda _port: seen.update(connects=self.connects(), record=self.record()))
                self.assertTrue(seen["connects"])
                self.assertFalse(seen["record"].get("tls_problem"))
                (self.state / "api-listener.json").unlink(missing_ok=True)

    def test_a_refused_listener_stays_closed_when_a_sign_in_method_appears_later(self) -> None:
        import types
        from unittest import mock
        self.use_host("127.0.0.2")
        seen: dict = {}
        available = [False]

        def during(_port: int) -> None:
            seen["before"] = self.connects()
            available[0] = True
            time.sleep(0.6)       # several retry intervals
            seen["after"] = self.connects()
        with mock.patch.object(self.service_module, "API_LISTENER_TOKEN_CHECK_SECONDS", 0.05), \
             mock.patch.object(self.service_module.OperatorTokens, "sign_in_available", lambda _self: types.SimpleNamespace(any=available[0])):
            self.run_serve(WebTls(), require=False, packaged=True, during=during)
        self.assertEqual((False, False), (seen["before"], seen["after"]))

    def test_web_tls_own_from_the_resolved_config_serves_tls_on_a_non_loopback_address(self) -> None:
        self.use_host("127.0.0.2")
        WebTlsState(WebAuthority(self.state), (NAME, "127.0.0.2"))
        authority = WebAuthority(self.state)
        seen: dict = {}

        def during(_port: int) -> None:
            context = ssl.create_default_context(cafile=str(authority.certificate_path))
            with socket.create_connection(("127.0.0.2", self.port), timeout=10) as raw, context.wrap_socket(raw, server_hostname=NAME) as sock:
                seen["version"] = sock.version()
        self.run_serve(WebTls("own", (NAME, "127.0.0.2")), require=False, pass_web_tls=True, during=during)
        self.assertEqual("TLSv1.3", seen["version"])

    def test_loopback_plain_is_unchanged(self) -> None:
        for host in ("127.0.0.1",):
            self.use_host(host)
            seen: dict = {}
            self.run_serve(WebTls(), require=False, during=lambda _port: seen.update(connects=self.connects()))
            self.assertTrue(seen["connects"])

class Records(unittest.TestCase):
    def test_the_dashboard_address_is_https_when_the_listener_is_tls(self) -> None:
        self.assertEqual(f"https://{NAME}:8766", https_address("192.0.2.10:8766", [NAME]))
        self.assertEqual("https://192.0.2.10:8766", https_address("192.0.2.10:8766", []))
        self.assertEqual("https://[fd00::5]:8766", https_address("[fd00::5]:8766", ["fd00::5"]))
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            write_api_listener_record(state, address="192.0.2.10:8766", allowed_origins=(), allowed_hosts=(), tls=True, tls_names=(NAME,))
            self.assertEqual(f"https://{NAME}:8766", signed_in_address(state))
            write_api_listener_record(state, address="192.0.2.10:8766", allowed_origins=("http://old-proxy.example.test", "https://old-proxy.example.test"), allowed_hosts=(), tls=True, tls_names=(NAME,))
            self.assertEqual(f"https://{NAME}:8766", signed_in_address(state))      # Sol S8: retained origins never outrank the confirmed https address
            status = api_listener_status(state)
            self.assertEqual((True, [NAME], None), (status["tls"], status["tls_names"], status["tls_problem"]))
            write_api_listener_record(state, address="192.0.2.10:8766", allowed_origins=(), allowed_hosts=(), tls=True, tls_names=(NAME,), waiting=True,
                                      tls_problem="The web address's certificate is damaged.")
            self.assertIsNone(signed_in_address(state))                       # nothing is served, so no address is named
            self.assertFalse(api_listener_status(state)["waiting_for_token"])     # and it is not "waiting for a sign-in" either
            write_api_listener_record(state, address="127.0.0.1:8766", allowed_origins=(), allowed_hosts=())
            self.assertEqual("http://127.0.0.1:8766", signed_in_address(state))     # a plain listener is described as it always was
            self.assertFalse(api_listener_status(state)["tls"])


if __name__ == "__main__":
    unittest.main()
