"""SOL-MAX H-05 slice h05e1: ``setup endpoint add https://IP:PORT/v1`` pins a self-run server (contract T7, triage B2 and S1).

Real TLS servers on 127.0.0.1 (ephemeral ports) stand in for a model server at the private address 10.42.0.9; connections to that address are redirected, as
tests/test_inference_tls.py does.  Certificates come from small test authorities made with the ``cryptography`` package (tests only; the cert-making code is a
copy, not an import of that module's private names).  The servers record every byte they can read, so the discovery handshake is shown to send none.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import re
import shutil
import socket
import ssl
import stat
import tempfile
import threading
import unittest
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from forgecommand import model_change as mc
from forgecommand import setup_endpoint
from forgecommand.config import Settings
from forgecommand.inference_policy import checked_opener
from tests import fast_fixtures
from tests.test_setup_endpoint import World

ADDRESS = "10.42.0.9"
PORT = 8443
URL = f"https://{ADDRESS}:{PORT}/v1"
CATALOG = json.dumps({"data": [{"id": "example-model"}]}).encode()


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ------------------------------------------------------------------------------------------------ certificates
def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


@dataclass
class Leaf:
    certificate: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.certificate.public_bytes(serialization.Encoding.DER)).hexdigest()

    def write(self, directory: Path, stem: str) -> tuple[str, str]:
        certificate, key = directory / f"{stem}.crt", directory / f"{stem}.key"
        certificate.write_bytes(self.pem)
        key.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        return str(certificate), str(key)


def make_authority(name: str) -> Leaf:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(_now() - datetime.timedelta(days=30)).not_valid_after(_now() + datetime.timedelta(days=30))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                   .sign(key, hashes.SHA256()))
    return Leaf(certificate, key)


def make_leaf(name: str, *, authority: Leaf | None = None, ips: tuple[str, ...] = (ADDRESS,), expired: bool = False, future: bool = False) -> Leaf:
    """A server certificate: signed by ``authority``, or self-signed when none is given."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer = subject if authority is None else authority.certificate.subject
    before, after = _now() - datetime.timedelta(days=1), _now() + datetime.timedelta(days=5)
    if expired:
        before, after = _now() - datetime.timedelta(days=5), _now() - datetime.timedelta(days=1)
    if future:
        before, after = _now() + datetime.timedelta(days=2), _now() + datetime.timedelta(days=9)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(before).not_valid_after(after).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    if ips:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips]), critical=False)
    return Leaf(builder.sign(key if authority is None else authority.key, hashes.SHA256()), key)


# ------------------------------------------------------------------------------------------------ a server
class Server:
    """A TLS listener that records every byte it can read after the handshake and answers a model list to a complete request."""

    def __init__(self, directory: Path, leaf: Leaf) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(*leaf.write(directory, f"server-{id(self)}"))
        self.received: list[bytes] = []
        self.connections = 0
        self.served = 0
        self._threads: list[threading.Thread] = []
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self._listener.settimeout(0.2)
        self.port = self._listener.getsockname()[1]
        self._stop = threading.Event()
        self._acceptor = threading.Thread(target=self._accept, daemon=True)
        self._acceptor.start()

    def replace(self, directory: Path, leaf: Leaf) -> None:
        """The server now presents another certificate (a new context; connections already open keep theirs)."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*leaf.write(directory, f"server-{id(leaf)}"))
        self.context = context

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.connections += 1
            thread = threading.Thread(target=self._handle, args=(connection,), daemon=True)
            self._threads.append(thread)
            thread.start()

    def _handle(self, connection: socket.socket) -> None:
        connection.settimeout(1.0)
        try:
            connection = self.context.wrap_socket(connection, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = connection.recv(65536)
                if not chunk:
                    return
                data += chunk
                self.received.append(chunk)
            self.served += 1
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + str(len(CATALOG)).encode() + b"\r\n\r\n" + CATALOG)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def settle(self) -> None:
        for thread in list(self._threads):
            thread.join(timeout=3)

    def close(self) -> None:
        self._stop.set()
        self._listener.close()
        self._acceptor.join(timeout=2)


# ------------------------------------------------------------------------------------------------ the cases
class Pinning(World):
    def setUp(self) -> None:
        super().setUp()
        self.files = Path(tempfile.mkdtemp(prefix="fc-pin-test-"))
        self.addCleanup(shutil.rmtree, self.files, True)
        self.routes: dict[tuple[str, int], int] = {}
        self.servers: list[Server] = []
        real = socket.create_connection

        def redirect(address, timeout=None, *args, **kwargs):
            if address not in self.routes:
                raise OSError(f"{address} is not routed in this test")
            return real(("127.0.0.1", self.routes[address]), timeout) if timeout is not None else real(("127.0.0.1", self.routes[address]))

        patcher = patch("socket.create_connection", redirect)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.state = Path(Settings.from_root(self.root).database).parent

    def serve(self, leaf: Leaf) -> Server:
        server = Server(self.files, leaf)
        self.servers.append(server)
        self.addCleanup(server.close)
        self.routes[(ADDRESS, PORT)] = server.port
        return server

    def pem_file(self, leaf: Leaf, name: str) -> str:
        path = self.files / name
        path.write_bytes(leaf.pem)
        return str(path)

    def real_add(self, *extra: str) -> tuple[int, dict]:
        # The real model-list fetch (not a fake): it goes through the checked TLS connection to the redirected test server.
        return self.add("pinned-model", URL, *extra, fake=mc.Seams())

    def plan(self, *anchor: str) -> dict:
        status, plan = self.real_add(*anchor, "--plan")
        self.assertEqual(4, status, plan)
        return plan

    def confirm(self, plan: dict, *anchor: str) -> tuple[int, dict]:
        return self.real_add(*anchor, "--confirm", plan["digest"])

    def refuse(self, code: str, *anchor: str) -> dict:
        before = self.config.read_bytes()
        status, result = self.real_add(*anchor, "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        self.assertFalse((self.state / "inference-trust").exists())
        return result

    def trust_files(self) -> list[Path]:
        directory = self.state / "inference-trust"
        return sorted(directory.glob("*")) if directory.exists() else []

    def assert_pinned(self, entry: dict) -> None:
        policy = self.body()["inference_network_policy"]
        self.assertEqual([entry], policy["tls"])
        self.assertIn(ADDRESS, policy["private_targets"])
        self.assertNotIn("allow_plain_http", policy)
        self.assertNotIn("insecure_network", policy)
        loaded = Settings.from_root(self.root)
        self.assertEqual(URL, loaded.endpoint("pinned-model").url)
        assert loaded.inference_network_policy is not None
        # The pin really is the trust: the controller's own checked transport reads the server through it.
        opener = checked_opener(loaded.inference_network_policy.bound_to(self.state))
        with opener.open(URL + "/models", timeout=5) as response:
            self.assertEqual(200, response.status)


class Accepted(Pinning):
    def test_fingerprint_plans_shows_the_certificate_and_confirms_writing_the_pem_0600(self) -> None:
        leaf = make_leaf("model-server", ips=(ADDRESS, "10.42.0.10"))
        self.serve(leaf)
        before = self.config.read_bytes()
        plan = self.plan("--fingerprint", leaf.digest)
        self.assertEqual(before, self.config.read_bytes())                      # a plan changes nothing
        self.assertEqual([], self.trust_files())
        shown = plan["certificate"]
        self.assertEqual(leaf.digest, shown["sha256"])
        self.assertEqual(leaf.digest, shown["anchor_sha256"])
        self.assertIn("pin this certificate", shown["mode"])
        self.assertRegex(shown["subject"], r"CN ?= ?model-server")  # OpenSSL 3.0 prints "CN = x", 3.5 "CN=x"
        self.assertIn(f"IP:{ADDRESS}", shown["subject_alt_names"])
        self.assertRegex(shown["not_before"], r"^\d{4}-\d\d-\d\dT")
        self.assertRegex(shown["not_after"], r"^\d{4}-\d\d-\d\dT")
        self.assertIsNone(plan.get("network_notice"))
        entry = {"address": ADDRESS, "port": PORT, "mode": "pinned", "pin_sha256": leaf.digest}
        self.assertEqual(entry, plan["changes"]["inference_network_policy"]["after"]["tls"][0])
        status, done = self.confirm(plan, "--fingerprint", leaf.digest)
        self.assertEqual(0, status, done)
        self.assert_pinned(entry)
        (written,) = self.trust_files()
        self.assertEqual(f"{leaf.digest}.pem", written.name)
        self.assertEqual(0o600, stat.S_IMODE(written.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(written.parent.stat().st_mode))
        self.assertEqual(leaf.pem.decode().strip(), written.read_text().strip())
        self.assertTrue(Path(done["backup"]).is_file())

    def test_fingerprint_accepts_the_colon_form_a_console_prints(self) -> None:
        leaf = make_leaf("model-server")
        self.serve(leaf)
        spelled = ":".join(leaf.digest[index:index + 2] for index in range(0, 64, 2)).upper()
        plan = self.plan("--fingerprint", spelled)
        self.assertEqual(leaf.digest, plan["certificate"]["sha256"])

    def test_pem_file_pins_the_leaf(self) -> None:
        leaf = make_leaf("model-server")
        self.serve(leaf)
        given = self.pem_file(leaf, "leaf.pem")
        plan = self.plan("--pem", given)
        self.assertIn("the certificate file you gave", plan["certificate"]["anchored_by"])
        self.assertIn(f"--pem {given}", plan["next"][0])
        status, done = self.confirm(plan, "--pem", given)
        self.assertEqual(0, status, done)
        self.assert_pinned({"address": ADDRESS, "port": PORT, "mode": "pinned", "pin_sha256": leaf.digest})

    def test_ca_pem_makes_the_authority_the_only_anchor_and_a_rotated_leaf_still_passes_at_confirm(self) -> None:
        authority = make_authority("Test Authority")
        first = make_leaf("model-server", authority=authority)
        server = self.serve(first)
        given = self.pem_file(authority, "authority.pem")
        plan = self.plan("--ca-pem", given)
        shown = plan["certificate"]
        self.assertEqual(first.digest, shown["sha256"])
        self.assertEqual(authority.digest, shown["anchor_sha256"])
        self.assertIn("trust only this authority", shown["mode"])
        entry = {"address": ADDRESS, "port": PORT, "mode": "pinned", "ca_pem_sha256": authority.digest}
        self.assertEqual(entry, plan["changes"]["inference_network_policy"]["after"]["tls"][0])
        server.replace(self.files, make_leaf("model-server", authority=authority))       # renewed between plan and confirm
        status, done = self.confirm(plan, "--ca-pem", given)
        self.assertEqual(0, status, done)
        self.assert_pinned(entry)
        (written,) = self.trust_files()
        self.assertEqual(f"{authority.digest}.pem", written.name)

    def test_ca_pem_refuses_a_leaf_signed_by_another_authority(self) -> None:
        self.serve(make_leaf("model-server", authority=make_authority("Other Authority")))
        self.refuse("PIN_VERIFY", "--ca-pem", self.pem_file(make_authority("Pinned Authority"), "authority.pem"))

    def test_discover_without_accept_first_use_is_refused_with_a_plain_warning(self) -> None:
        server = self.serve(make_leaf("model-server"))
        result = self.refuse("PIN_FIRST_USE", "--discover")
        text = json.dumps(result)
        self.assertIn("unverified", text)
        self.assertIn("console", text)
        self.assertEqual(0, server.connections)                                # refused before anything connected

    def test_discover_with_accept_first_use_plans_with_a_warning_and_confirms(self) -> None:
        leaf = make_leaf("model-server")
        self.serve(leaf)
        plan = self.plan("--discover", "--accept-first-use")
        self.assertIn("UNVERIFIED", plan["network_notice"])
        self.assertIn("console", plan["network_notice"])
        self.assertIn("unverified", plan["certificate"]["anchored_by"])
        self.assertEqual(leaf.digest, plan["certificate"]["sha256"])
        self.assertIn("--discover --accept-first-use", plan["next"][0])
        status, done = self.confirm(plan, "--discover", "--accept-first-use")
        self.assertEqual(0, status, done)
        self.assert_pinned({"address": ADDRESS, "port": PORT, "mode": "pinned", "pin_sha256": leaf.digest})


class Refused(Pinning):
    def test_https_with_no_anchor_flag_is_refused_naming_the_flags(self) -> None:
        self.serve(make_leaf("model-server"))
        text = json.dumps(self.refuse("HTTPS"))
        for flag in ("--fingerprint", "--pem", "--ca-pem", "--discover"):
            self.assertIn(flag, text)
        self.assertEqual(0, self.servers[0].connections)

    def test_two_anchor_flags_are_refused_by_the_command_line(self) -> None:
        with self.assertRaises(SystemExit), patch("sys.stderr"):
            self.real_add("--fingerprint", "a" * 64, "--discover", "--plan")

    def test_accept_first_use_alone_and_a_bad_fingerprint_are_refused(self) -> None:
        self.serve(make_leaf("model-server"))
        self.refuse("PIN_ANCHOR", "--accept-first-use")
        self.refuse("PIN_ANCHOR", "--fingerprint", "not-a-fingerprint")

    def test_a_certificate_whose_alternative_names_lack_the_url_ip_is_refused(self) -> None:
        leaf = make_leaf("model-server", ips=("10.42.0.77",))
        self.serve(leaf)
        text = json.dumps(self.refuse("PIN_SAN", "--fingerprint", leaf.digest))
        self.assertIn(ADDRESS, text)
        self.assertIn("10.42.0.77", text)

    def test_a_certificate_with_no_alternative_names_is_refused(self) -> None:
        leaf = make_leaf("model-server", ips=())
        self.serve(leaf)
        self.refuse("PIN_SAN", "--fingerprint", leaf.digest)

    def test_an_expired_certificate_is_refused(self) -> None:
        leaf = make_leaf("model-server", expired=True)
        self.serve(leaf)
        self.refuse("PIN_EXPIRED", "--fingerprint", leaf.digest)

    def test_a_certificate_not_yet_valid_is_refused(self) -> None:
        leaf = make_leaf("model-server", future=True)
        self.serve(leaf)
        self.refuse("PIN_NOT_YET_VALID", "--fingerprint", leaf.digest)

    def test_a_fingerprint_that_differs_from_the_presented_certificate_is_refused_naming_both(self) -> None:
        leaf = make_leaf("model-server")
        self.serve(leaf)
        other = make_leaf("another-server")
        text = json.dumps(self.refuse("PIN_MISMATCH", "--fingerprint", other.digest))
        self.assertIn(leaf.digest, text)
        self.assertIn(other.digest, text)

    def test_a_pem_that_differs_from_the_presented_certificate_is_refused(self) -> None:
        self.serve(make_leaf("model-server"))
        self.refuse("PIN_MISMATCH", "--pem", self.pem_file(make_leaf("another-server"), "other.pem"))

    def test_a_pem_file_that_is_not_one_certificate_is_refused(self) -> None:
        self.serve(make_leaf("model-server"))
        both = self.files / "both.pem"
        both.write_bytes(make_leaf("a").pem + make_leaf("b").pem)
        self.refuse("PIN_FILE", "--pem", str(both))
        self.refuse("PIN_FILE", "--ca-pem", str(self.files / "missing.pem"))

    def test_a_server_that_does_not_speak_tls_is_refused(self) -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        self.routes[(ADDRESS, PORT)] = listener.getsockname()[1]
        self.refuse("PIN_CONNECT", "--discover", "--accept-first-use")

    def test_a_public_address_is_refused_before_anything_connects(self) -> None:
        status, result = self.add("m", "https://203.0.113.5:8443/v1", "--fingerprint", "a" * 64, "--plan", fake=mc.Seams())
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_ADDRESS", result["error"]["code"])

    def test_an_anchor_flag_on_http_or_beside_an_existing_entry_is_refused(self) -> None:
        status, result = self.add("m", f"http://{ADDRESS}:8000/v1", "--fingerprint", "a" * 64, "--plan", fake=mc.Seams())
        self.assertEqual("SETUP_ENDPOINT_PIN_NOT_NEEDED", result["error"]["code"], result)
        leaf = make_leaf("model-server")
        self.serve(leaf)
        plan = self.plan("--fingerprint", leaf.digest)
        self.assertEqual(0, self.confirm(plan, "--fingerprint", leaf.digest)[0])
        status, result = self.add("second", URL, "--fingerprint", leaf.digest, "--plan", fake=mc.Seams())
        self.assertEqual("SETUP_ENDPOINT_PIN_EXISTS", result["error"]["code"], result)

    def test_a_certificate_that_changed_between_plan_and_confirm_writes_nothing(self) -> None:
        leaf = make_leaf("model-server")
        server = self.serve(leaf)
        plan = self.plan("--discover", "--accept-first-use")
        before = self.config.read_bytes()
        replaced = make_leaf("model-server")
        server.replace(self.files, replaced)
        status, result = self.confirm(plan, "--discover", "--accept-first-use")
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_PLAN_STALE", result["error"]["code"], result)
        self.assertIn(replaced.digest, json.dumps(result))                    # names the certificate the server presents now
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.trust_files())
        self.assertFalse((self.state / "inference-trust").exists())
        self.assertFalse((Path(Settings.from_root(self.root).runtime_dir) / "endpoint-add").exists())

    def test_a_pinned_leaf_that_changed_after_the_plan_is_refused_at_confirm(self) -> None:
        leaf = make_leaf("model-server")
        server = self.serve(leaf)
        plan = self.plan("--fingerprint", leaf.digest)
        before = self.config.read_bytes()
        server.replace(self.files, make_leaf("model-server"))
        status, result = self.confirm(plan, "--fingerprint", leaf.digest)
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_PIN_MISMATCH", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.trust_files())


class Discovery(Pinning):
    def test_discovery_sends_no_application_bytes_and_closes(self) -> None:
        leaf = make_leaf("model-server")
        server = self.serve(leaf)
        der = setup_endpoint.discover_presented_certificate(ADDRESS, PORT)
        server.settle()
        self.assertEqual(leaf.digest, hashlib.sha256(der).hexdigest())
        self.assertEqual(1, server.connections)
        self.assertEqual([], server.received)
        self.assertEqual(0, server.served)

    def test_the_whole_plan_never_sends_the_model_list_request_to_an_unverified_server(self) -> None:
        # A server that is not the pinned one sees the discovery handshake only: no request byte arrives before a verified handshake succeeds.
        pinned, impostor = make_leaf("model-server"), make_leaf("model-server")
        server = self.serve(impostor)
        self.refuse("PIN_MISMATCH", "--fingerprint", pinned.digest)
        server.settle()
        self.assertEqual([], server.received)

    def test_the_plan_leaves_no_staged_certificate_behind(self) -> None:
        leaf = make_leaf("model-server")
        self.serve(leaf)
        created: list[str] = []
        real = tempfile.TemporaryDirectory

        def watch(*args, **kwargs):
            directory = real(*args, **kwargs)
            created.append(directory.name)
            return directory

        with patch.object(tempfile, "TemporaryDirectory", watch):
            self.plan("--fingerprint", leaf.digest)
        self.assertTrue(created)
        self.assertEqual([], [name for name in created if Path(name).exists()])
        self.assertEqual([], self.trust_files())

    def test_the_certificate_text_in_the_plan_is_public_only(self) -> None:
        leaf = make_leaf("model-server")
        self.serve(leaf)
        text = json.dumps(self.plan("--fingerprint", leaf.digest))
        self.assertIsNone(re.search(r"PRIVATE KEY", text))


if __name__ == "__main__":
    unittest.main()
