"""SOL-MAX H-05 slice h05a: verified TLS in the inference transport chokepoint.

Real TLS servers on 127.0.0.1 (ephemeral ports) stand in for model servers at the declared private address 10.42.0.9; the connection is redirected the
same way the plain-HTTP tests do.  Certificates come from small test authorities made with the ``cryptography`` package (tests only).  Every refusal is also
shown to have sent no request byte: the servers record every byte they can read, and a marker only the request carries must never appear.

The same cases run through ``checked_opener`` (urllib) and through the raw-socket ``InferenceForwarder`` relay.
"""
from __future__ import annotations

import datetime
import hashlib
import os
import re
import json
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from forgecommand import inference_policy
from forgecommand.errors import ConfigurationError
from forgecommand.inference_policy import CheckedHTTPConnection, InferenceNetworkPolicy, InferenceTargetRefused, active_grant_check, checked_opener
from forgecommand.machine_ca import machine_uri
from forgecommand.errors import PolicyBlocked
from forgecommand.runtime.acp import OMPACPLaunch, write_omp_acp_configuration
from forgecommand.runtime.acp_supervisor import _load_config, forwarder_policy
from forgecommand.runtime.inference_relay import BridgeError, InferenceForwarder
from tests import fast_fixtures
from tests import test_inference_network_policy as base

MARKER = b"prompt-marker-7f3a91"
SERVER = "10.42.0.9"
PORT = 8443
MACHINE = "model-host"
GRANT_ID = "grant-1"
SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ------------------------------------------------------------------------------------------------ certificates
def _utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def _der_digest(certificate: x509.Certificate) -> str:
    return hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()


@dataclass
class Leaf:
    certificate: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def digest(self) -> str:
        return _der_digest(self.certificate)

    def write(self, directory: Path, stem: str) -> tuple[str, str]:
        certificate, key = directory / f"{stem}.crt", directory / f"{stem}.key"
        certificate.write_bytes(_pem(self.certificate))
        key.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        key.chmod(0o600)
        return str(certificate), str(key)


class Authority(Leaf):
    def __init__(self, name: str) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                       .serial_number(x509.random_serial_number()).not_valid_before(_utc() - datetime.timedelta(days=30))
                       .not_valid_after(_utc() + datetime.timedelta(days=30))
                       .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                       .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                       .sign(key, hashes.SHA256()))
        super().__init__(certificate, key)

    def issue(self, name: str, *, ips: tuple[str, ...] = (), uris: tuple[str, ...] = (), usage: str = "server", expired: bool = False,
              self_signed: bool = False) -> Leaf:
        import ipaddress
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        issuer = subject if self_signed else self.certificate.subject
        before, after = (_utc() - datetime.timedelta(days=5), _utc() - datetime.timedelta(days=1)) if expired else (_utc() - datetime.timedelta(days=1), _utc() + datetime.timedelta(days=5))
        names: list[x509.GeneralName] = [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips] + [x509.UniformResourceIdentifier(uri) for uri in uris]
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(before).not_valid_after(after).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if usage == "server" else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
        return Leaf(builder.sign(key if self_signed else self.key, hashes.SHA256()), key)


# ------------------------------------------------------------------------------------------------ servers
class Server:
    """A TLS (or, with ``plain``, a plain HTTP) listener that records every byte it can read and answers a JSON 200 to a complete request."""

    def __init__(self, directory: Path, leaf: Leaf | None = None, *, client_ca: Authority | None = None, minimum: ssl.TLSVersion | None = None,
                 maximum: ssl.TLSVersion | None = None, plain: bool = False, body: bytes = b'{"ok": true}', hold: float = 0.0) -> None:
        self.body = body
        self.hold = hold
        self.context: ssl.SSLContext | None = None
        if not plain:
            assert leaf is not None
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            if minimum is not None:
                self.context.minimum_version = minimum
            if maximum is not None:
                self.context.maximum_version = maximum
            if minimum is not None and minimum < ssl.TLSVersion.TLSv1_2:
                self.context.set_ciphers("ALL:@SECLEVEL=0")
            certificate, key = leaf.write(directory, f"server-{id(self)}")
            self.context.load_cert_chain(certificate, key)
            if client_ca is not None:
                self.context.verify_mode = ssl.CERT_REQUIRED
                self.context.load_verify_locations(cadata=_pem(client_ca.certificate).decode())
        self.connections = 0
        self.served = 0
        self.received: list[bytes] = []
        self._threads: list[threading.Thread] = []
        self._plain = plain
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self._listener.settimeout(0.2)
        self.port = self._listener.getsockname()[1]
        self._stop = threading.Event()
        self._acceptor = threading.Thread(target=self._accept, daemon=True)
        self._acceptor.start()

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
            if self.context is not None:
                connection = self.context.wrap_socket(connection, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = connection.recv(65536)
                if not chunk:
                    return
                data += chunk
                self.received.append(chunk)
                if self._plain:
                    connection.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    return
            head, _, rest = data.partition(b"\r\n\r\n")
            match = re.search(rb"(?i)content-length:\s*(\d+)", head)
            wanted = int(match.group(1)) if match else 0
            while len(rest) < wanted:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                rest += chunk
                self.received.append(chunk)
            self.served += 1
            body = self.body
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            if self.hold:
                time.sleep(self.hold)      # keep the connection open, so only the bytes already in the TLS buffer are left to read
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
class Transport:
    """Cases shared by the urllib path and the raw relay path.  A subclass supplies ``request``."""

    def setUp(self) -> None:  # noqa: N802
        self.directory = Path(tempfile.mkdtemp(prefix="fc-tls-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.state = self.directory / "state"
        (self.state / "machine-ca").mkdir(parents=True)
        (self.state / "inference-trust").mkdir()
        self.machine_ca = Authority("Test Machine CA")
        (self.state / "machine-ca" / "authority.crt").write_bytes(_pem(self.machine_ca.certificate))
        (self.state / "machine-ca" / "authority.crt").chmod(0o644)
        self.client = self.machine_ca.issue("controller", uris=(f"forgecommand:controller:inference:{MACHINE}",), usage="client")
        self.client_files = self.client.write(self.directory, "client")
        self.routes: dict[tuple[str, int], int] = {}
        self.unrouted: list[tuple[str, int]] = []
        self.servers: list[Server] = []
        real = socket.create_connection

        def redirect(address, timeout=None, *args, **kwargs):
            if address not in self.routes:
                self.unrouted.append(address)
                raise OSError(f"{address} is not routed in this test")
            return real(("127.0.0.1", self.routes[address]), timeout) if timeout is not None else real(("127.0.0.1", self.routes[address]))

        patcher = patch.object(inference_policy.socket, "create_connection", redirect)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.grants: list[tuple[str, str, int]] = []

    # ---- building blocks
    def serve(self, leaf: Leaf | None = None, *, address: str = SERVER, port: int = PORT, **options) -> Server:
        server = Server(self.directory, leaf, **options)
        self.servers.append(server)
        self.addCleanup(server.close)
        self.routes[(address, port)] = server.port
        return server

    def machine_server_leaf(self, **changes) -> Leaf:
        arguments = {"ips": (SERVER,), "uris": (machine_uri(MACHINE),)}
        arguments.update(changes)
        leaf = self.machine_ca.issue("model-host", **arguments)
        self.record_front(leaf)
        return leaf

    def record_front(self, leaf: Leaf, *, grant_id: str = GRANT_ID, address: str = SERVER, port: int = PORT, keep: bool = False) -> None:
        """What the machine authority records when it signs a front certificate (h05d1a): the grant, the address and port, and the digest of each certificate kept."""
        path = self.state / "machine-ca" / "inference-fronts" / f"{MACHINE}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        kept = json.loads(path.read_text())["certificates"] if keep and path.exists() else []
        kept.append({"sha256": leaf.digest, "serial": "01", "public_key_sha256": "0" * 64, "not_after": "2030-01-01T00:00:00Z", "certificate_pem": _pem(leaf.certificate).decode()})
        path.write_text(json.dumps({"grant_id": grant_id, "address": address, "port": port, "certificates": kept}))
        path.chmod(0o600)

    # ---- the real grant seam, over a scratch copy of the grant table
    def grant_database(self, *, endpoint_id: str = "front", expires: datetime.timedelta = datetime.timedelta(days=30), ended: bool = False, machine_id: str = MACHINE) -> Path:
        path = self.directory / "controller.sqlite3"
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE IF NOT EXISTS machine_telemetry_grants (grant_id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, "
                           "granted_at TEXT NOT NULL, expires_at TEXT NOT NULL, ended_at TEXT)")
        stamp = lambda moment: moment.astimezone(datetime.timezone.utc).isoformat(timespec="seconds")  # noqa: E731
        connection.execute("INSERT INTO machine_telemetry_grants VALUES(?,?,?,?,?,?)",
                           (GRANT_ID, machine_id, endpoint_id, stamp(_utc() - datetime.timedelta(days=60)), stamp(_utc() + expires), stamp(_utc()) if ended else None))
        connection.commit()
        connection.close()
        return path

    def database_policy(self, database: Path, url: str = f"https://{SERVER}:{PORT}/v1", entry: dict | None = None) -> InferenceNetworkPolicy:
        return self.policy(entry or self.machine_entry(), grant="absent").with_grant_check(active_grant_check(database, {"front": url}))

    def pin(self, certificate: x509.Certificate) -> str:
        digest = _der_digest(certificate)
        path = self.state / "inference-trust" / f"{digest}.pem"
        path.write_bytes(_pem(certificate))
        path.chmod(0o600)
        return digest

    def machine_entry(self, *, client: bool = True, machine_id: str = MACHINE, port: int = PORT) -> dict:
        entry = {"address": SERVER, "port": port, "mode": "machine", "machine_id": machine_id}
        if client:
            entry.update(client_certificate=self.client_files[0], client_key=self.client_files[1])
        return entry

    def policy(self, *entries: dict, grant="allow") -> InferenceNetworkPolicy:
        """Declared private targets and TLS entries; deliberately no allow_plain_http and no acknowledgement (B5)."""
        policy = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "tls": list(entries)}).bound_to(self.state)
        self.assertFalse(policy.plain_http_acknowledged)
        if grant == "allow":
            policy = policy.with_grant_check(lambda machine, address, port: self.grants.append((machine, address, port)) or GRANT_ID)
        elif grant == "deny":
            policy = policy.with_grant_check(lambda machine, address, port: self.grants.append((machine, address, port)) or None)
        return policy

    def request(self, policy: InferenceNetworkPolicy, address: str = SERVER, port: int = PORT, scheme: str = "https") -> bytes:
        raise NotImplementedError

    def check_works(self, policy: InferenceNetworkPolicy, server: Server, **where) -> None:
        self.assertIn(b'"ok"', self.request(policy, **where))
        server.settle()
        self.assertEqual(1, server.served)
        self.assertTrue(any(MARKER in chunk for chunk in server.received))

    shows_reason = False        # the urllib path carries the refusal text; the relay only closes the connection

    def check_refused_nothing_sent(self, policy: InferenceNetworkPolicy, *servers: Server, reason: str | None = None, **where) -> None:
        with self.assertRaises(OSError) as caught:
            self.request(policy, **where)
        if reason is not None and self.shows_reason:
            self.assertRegex(str(caught.exception), reason)
        for server in servers:
            server.settle()
            self.assertEqual(0, server.served)
            self.assertFalse(any(MARKER in chunk for chunk in server.received), "a request byte reached the server")

    # ---- machine mode
    def test_machine_mode_right_ca_works_with_plain_http_off_and_no_acknowledgement(self):
        server = self.serve(self.machine_server_leaf(), client_ca=self.machine_ca, minimum=ssl.TLSVersion.TLSv1_3)
        self.check_works(self.policy(self.machine_entry()), server)
        self.assertEqual([(MACHINE, SERVER, PORT)], self.grants)

    def test_machine_mode_refuses_a_certificate_from_another_authority(self):
        other = Authority("Some Other CA").issue("model-host", ips=(SERVER,), uris=(machine_uri(MACHINE),))
        server = self.serve(other, client_ca=self.machine_ca)
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="certificate verify failed|local issuer")

    def test_machine_mode_refuses_the_wrong_ip_address(self):
        server = self.serve(self.machine_server_leaf(ips=("10.42.0.77",)))
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="IP address mismatch")

    def test_machine_mode_refuses_an_expired_certificate(self):
        server = self.serve(self.machine_server_leaf(expired=True))
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="expired")

    def test_machine_mode_refuses_another_machines_uri(self):
        """B4: right authority, right IP, but the certificate names a different enrolled machine."""
        server = self.serve(self.machine_server_leaf(uris=(machine_uri("other-host"),)))
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="is not the machine 'model-host'")

    def test_machine_mode_refuses_a_certificate_with_no_machine_uri(self):
        server = self.serve(self.machine_server_leaf(uris=()))
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="no machine")

    def test_machine_mode_refuses_a_client_certificate_used_as_a_server_certificate(self):
        server = self.serve(self.machine_server_leaf(usage="client"))
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server)

    def test_machine_mode_refuses_a_server_that_only_speaks_tls_1_2(self):
        server = self.serve(self.machine_server_leaf(), maximum=ssl.TLSVersion.TLSv1_2)
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="handshake")

    def test_machine_mode_refuses_a_different_self_signed_server_at_the_address(self):
        server = self.serve(self.machine_ca.issue("model-host", ips=(SERVER,), uris=(machine_uri(MACHINE),), self_signed=True))
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server)

    def test_machine_mode_needs_the_grant_seam_and_it_must_say_yes(self):
        server = self.serve(self.machine_server_leaf())
        for grant in ("deny", "absent"):
            with self.subTest(grant=grant):
                self.check_refused_nothing_sent(self.policy(self.machine_entry(), grant=grant), server, reason="machine telemetry-grant --machine-id")
                self.assertEqual(0, server.connections, "the grant is checked before the connection is opened")
        broken = self.policy(self.machine_entry(), grant="absent").with_grant_check(lambda *_: 1 / 0)
        self.check_refused_nothing_sent(broken, server)
        self.assertEqual(0, server.connections)

    def test_machine_mode_needs_a_grant_id_not_just_a_true(self):
        server = self.serve(self.machine_server_leaf())
        for answer in (True, "", 1):
            with self.subTest(answer=answer):
                self.check_refused_nothing_sent(self.policy(self.machine_entry(), grant="absent").with_grant_check(lambda *_: answer), server, reason="machine telemetry-grant --machine-id")
        self.assertEqual(0, server.connections)

    # ---- the front certificate must be one this controller signed for the active grant (h05d1b)
    def test_machine_mode_refuses_a_valid_machine_certificate_whose_digest_was_never_recorded(self):
        self.machine_server_leaf()      # one certificate is recorded ...
        server = self.serve(self.machine_ca.issue("model-host", ips=(SERVER,), uris=(machine_uri(MACHINE),)), client_ca=self.machine_ca)   # ... the server presents another: same CA, IP and URI
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="did not sign")

    def test_machine_mode_refuses_without_any_recorded_front(self):
        server = self.serve(self.machine_ca.issue("model-host", ips=(SERVER,), uris=(machine_uri(MACHINE),)))
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="did not sign")

    def test_machine_mode_refuses_a_record_for_another_grant_address_or_port(self):
        for changes in ({"grant_id": "grant-0"}, {"address": "10.42.0.8"}, {"port": PORT + 1}):
            with self.subTest(**changes):
                leaf = self.machine_ca.issue("model-host", ips=(SERVER,), uris=(machine_uri(MACHINE),))
                self.record_front(leaf, **changes)
                server = self.serve(leaf)
                self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, reason="did not sign")

    def test_machine_mode_accepts_either_of_the_kept_certificates(self):
        old = self.machine_server_leaf()
        new = self.machine_ca.issue("model-host", ips=(SERVER,), uris=(machine_uri(MACHINE),))
        self.record_front(new, keep=True)
        self.check_works(self.policy(self.machine_entry()), self.serve(old, client_ca=self.machine_ca))

    def test_machine_mode_works_end_to_end_under_the_real_active_grant(self):
        server = self.serve(self.machine_server_leaf(), client_ca=self.machine_ca, minimum=ssl.TLSVersion.TLSv1_3)
        self.check_works(self.database_policy(self.grant_database()), server)

    def test_machine_mode_refuses_a_withdrawn_grant_though_the_certificate_is_still_valid(self):
        server = self.serve(self.machine_server_leaf(), client_ca=self.machine_ca)
        self.check_refused_nothing_sent(self.database_policy(self.grant_database(ended=True)), server, reason="has expired or been ended.*machine telemetry-grant --machine-id")
        self.assertEqual(0, server.connections)

    def test_machine_mode_refuses_an_expired_grant_though_the_certificate_is_still_valid(self):
        server = self.serve(self.machine_server_leaf(), client_ca=self.machine_ca)
        self.check_refused_nothing_sent(self.database_policy(self.grant_database(expires=-datetime.timedelta(minutes=1))), server, reason="has expired or been ended.*machine telemetry-grant --machine-id")
        self.assertEqual(0, server.connections)

    def test_machine_mode_refuses_a_grant_for_an_endpoint_at_another_url(self):
        server = self.serve(self.machine_server_leaf(), client_ca=self.machine_ca)
        database = self.grant_database()
        for url in (f"http://{SERVER}:{PORT}/v1", f"https://10.42.0.77:{PORT}/v1", f"https://{SERVER}:{PORT + 1}/v1", f"https://model.example.test:{PORT}/v1", "not a url"):
            with self.subTest(url=url):
                self.check_refused_nothing_sent(self.database_policy(database, url), server, reason="not for the model server.*machine telemetry-grant --machine-id")
        self.assertEqual(0, server.connections)

    def test_machine_mode_refuses_a_grant_for_an_endpoint_that_is_not_configured_or_another_machine(self):
        server = self.serve(self.machine_server_leaf(), client_ca=self.machine_ca)
        self.check_refused_nothing_sent(self.database_policy(self.grant_database(endpoint_id="elsewhere")), server)
        self.check_refused_nothing_sent(self.database_policy(self.directory / "missing.sqlite3"), server)
        self.assertEqual(0, server.connections)

    def test_machine_mode_without_a_client_certificate_is_refused_before_connecting(self):
        server = self.serve(self.machine_server_leaf())
        self.check_refused_nothing_sent(self.policy(self.machine_entry(client=False)), server, reason="client certificate")
        self.assertEqual(0, server.connections)

    def test_machine_mode_without_the_machine_ca_file_is_refused(self):
        server = self.serve(self.machine_server_leaf())
        (self.state / "machine-ca" / "authority.crt").unlink()
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server)
        self.assertEqual(0, server.connections)

    # ---- pinned mode
    def pinned(self, certificate: x509.Certificate, **changes) -> dict:
        entry = {"address": SERVER, "port": PORT, "mode": "pinned", "pin_sha256": self.pin(certificate)}
        entry.update(changes)
        return entry

    def pinned_authority(self, authority: Authority) -> dict:
        return {"address": SERVER, "port": PORT, "mode": "pinned", "ca_pem_sha256": self.pin(authority.certificate)}

    def test_pinned_leaf_works_with_plain_http_off_and_no_acknowledgement(self):
        authority = Authority("Self Run CA")
        leaf = authority.issue("model", ips=(SERVER,))
        server = self.serve(leaf)
        self.check_works(self.policy(self.pinned(leaf.certificate)), server)

    def test_pinned_self_signed_leaf_works(self):
        leaf = Authority("unused").issue("model", ips=(SERVER,), self_signed=True)
        server = self.serve(leaf)
        self.check_works(self.policy(self.pinned(leaf.certificate)), server)

    def test_changed_leaf_under_a_leaf_pin_fails(self):
        authority = Authority("Self Run CA")
        pinned = authority.issue("model", ips=(SERVER,))
        replacement = authority.issue("model", ips=(SERVER,))
        server = self.serve(replacement)
        self.check_refused_nothing_sent(self.policy(self.pinned(pinned.certificate)), server, reason="certificate verify failed|local issuer")

    def test_leaf_rotated_under_a_pinned_authority_passes(self):
        authority = Authority("Self Run CA")
        policy = self.policy(self.pinned_authority(authority))
        for _ in range(2):
            server = self.serve(authority.issue("model", ips=(SERVER,)))
            self.check_works(policy, server)

    def test_pinned_authority_refuses_a_leaf_from_another_authority_and_a_wrong_ip(self):
        authority = Authority("Self Run CA")
        policy = self.policy(self.pinned_authority(authority))
        stranger = self.serve(Authority("Stranger").issue("model", ips=(SERVER,)))
        self.check_refused_nothing_sent(policy, stranger)
        wrong_ip = self.serve(authority.issue("model", ips=("10.42.0.77",)))
        self.check_refused_nothing_sent(policy, wrong_ip)

    def test_pinned_mode_refuses_wrong_ip_expired_and_different_self_signed(self):
        authority = Authority("Self Run CA")
        for label, leaf in (("wrong ip", authority.issue("model", ips=("10.42.0.77",))), ("expired", authority.issue("model", ips=(SERVER,), expired=True))):
            with self.subTest(label):
                server = self.serve(leaf)
                self.check_refused_nothing_sent(self.policy(self.pinned(leaf.certificate)), server)
        pinned = authority.issue("model", ips=(SERVER,))
        impostor = self.serve(Authority("x").issue("model", ips=(SERVER,), self_signed=True))
        self.check_refused_nothing_sent(self.policy(self.pinned(pinned.certificate)), impostor)

    def test_pinned_mode_accepts_tls_1_2_and_refuses_tls_1_1(self):
        leaf = Authority("Self Run CA").issue("model", ips=(SERVER,))
        policy = self.policy(self.pinned(leaf.certificate))
        self.check_works(policy, self.serve(leaf, maximum=ssl.TLSVersion.TLSv1_2))
        try:
            old = self.serve(leaf, minimum=ssl.TLSVersion.TLSv1, maximum=ssl.TLSVersion.TLSv1_1)
        except (ssl.SSLError, ValueError) as exc:
            self.skipTest(f"this OpenSSL cannot build a TLS 1.1 test server: {exc}")
        self.check_refused_nothing_sent(policy, old)

    def test_pinned_mode_refuses_a_pin_file_that_does_not_match_its_name_or_is_missing(self):
        authority = Authority("Self Run CA")
        leaf = authority.issue("model", ips=(SERVER,))
        server = self.serve(leaf)
        entry = self.pinned(leaf.certificate)
        other = authority.issue("model", ips=(SERVER,))
        (self.state / "inference-trust" / f"{entry['pin_sha256']}.pem").write_bytes(_pem(other.certificate))
        self.check_refused_nothing_sent(self.policy(entry), server)
        (self.state / "inference-trust" / f"{entry['pin_sha256']}.pem").unlink()
        self.check_refused_nothing_sent(self.policy(entry), server)
        self.assertEqual(0, server.connections)

    def test_pinned_mode_refuses_a_pin_file_two_certificates_long_or_writable_by_others(self):
        authority = Authority("Self Run CA")
        leaf = authority.issue("model", ips=(SERVER,))
        server = self.serve(leaf)
        entry = self.pinned(leaf.certificate)
        path = self.state / "inference-trust" / f"{entry['pin_sha256']}.pem"
        path.write_bytes(_pem(leaf.certificate) + _pem(authority.certificate))
        self.check_refused_nothing_sent(self.policy(entry), server)
        path.write_bytes(_pem(leaf.certificate))
        path.chmod(0o666)
        self.check_refused_nothing_sent(self.policy(entry), server)
        self.assertEqual(0, server.connections)

    # ---- downgrade and impostors
    def test_https_url_answered_by_plain_http_is_refused_without_falling_back(self):
        leaf = Authority("Self Run CA").issue("model", ips=(SERVER,))
        plain = self.serve(plain=True)
        self.check_refused_nothing_sent(self.policy(self.pinned(leaf.certificate)), plain)
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), plain)
        self.assertTrue(plain.connections >= 1)                  # it was tried once over TLS, and never retried in clear text
        for chunk in plain.received:
            self.assertNotIn(b"POST ", chunk)
            self.assertNotIn(b"GET ", chunk)

    def test_ca_trusted_only_by_the_process_default_store_is_rejected(self):
        """B4: SSL_CERT_FILE / SSL_CERT_DIR change what the system store trusts; the inference client must not look there."""
        injected = Authority("Injected CA")
        leaf = injected.issue("model", ips=(SERVER,), uris=(machine_uri(MACHINE),))
        server = self.serve(leaf)
        certificate_file = self.directory / "injected.pem"
        certificate_file.write_bytes(_pem(injected.certificate))
        certificate_dir = self.directory / "certs"
        certificate_dir.mkdir()
        environment = {"SSL_CERT_FILE": str(certificate_file), "SSL_CERT_DIR": str(certificate_dir)}
        openssl = shutil.which("openssl")
        if openssl is not None:
            name = subprocess.run([openssl, "x509", "-noout", "-subject_hash", "-in", str(certificate_file)], capture_output=True, text=True, check=True).stdout.strip()
            shutil.copy(certificate_file, certificate_dir / f"{name}.0")
        with patch.dict(os.environ, environment):
            control = ssl.create_default_context()           # the ordinary client: it does trust the injected authority
            with socket.socket() as raw:
                raw.settimeout(3)
                raw.connect(("127.0.0.1", server.port))
                with control.wrap_socket(raw, server_hostname=SERVER) as secured:
                    self.assertTrue(secured.version())
            stranger = Authority("Pinned Elsewhere").issue("model", ips=(SERVER,), self_signed=True)
            self.check_refused_nothing_sent(self.policy(self.pinned(stranger.certificate)), server)
            self.check_refused_nothing_sent(self.policy(self.machine_entry()), server)
            self.check_refused_nothing_sent(self.policy(self.pinned_authority(Authority("Elsewhere"))), server)

    # ---- cleartext authorization is separate from destination authorization (B5)
    def test_plain_http_off_host_is_still_refused_without_the_acknowledgement(self):
        server = self.serve(plain=True, address="10.42.0.10", port=8000)
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, address="10.42.0.10", port=8000, scheme="http")
        self.assertEqual(0, server.connections)

    def test_an_undeclared_address_with_a_tls_entry_is_still_refused(self):
        server = self.serve(self.machine_server_leaf(ips=("10.43.0.9",)), address="10.43.0.9")
        self.check_refused_nothing_sent(self.policy(self.machine_entry()), server, address="10.43.0.9")
        self.assertEqual(0, server.connections)


class OpenerTransportTests(Transport, unittest.TestCase):
    shows_reason = True

    def request(self, policy, address=SERVER, port=PORT, scheme="https"):
        request = urllib.request.Request(f"{scheme}://{address}:{port}/v1/chat?{MARKER.decode()}", data=b'{"prompt": "' + MARKER + b'"}', method="POST",
                                         headers={"Content-Type": "application/json"})
        with checked_opener(policy).open(request, timeout=4) as response:
            self.assertEqual(200, response.status)
            return response.read()

    def test_an_http_url_for_a_tls_address_is_refused_and_an_https_url_without_an_entry_is_refused(self):
        server = self.serve(self.machine_server_leaf())
        policy = self.policy(self.machine_entry())
        self.check_refused_nothing_sent(policy, server, scheme="http")
        self.assertEqual(0, server.connections)
        other = self.serve(self.machine_server_leaf(ips=("10.42.0.10",)), address="10.42.0.10", port=9443)
        self.check_refused_nothing_sent(policy, other, address="10.42.0.10", port=9443)
        self.assertEqual(0, other.connections)

    def test_the_checked_connection_classes_speak_tls_only_when_asked_or_declared(self):
        self.serve(self.machine_server_leaf())
        policy = self.policy(self.machine_entry())
        connection = CheckedHTTPConnection(SERVER, PORT, policy=policy, timeout=4)         # no scheme known: follows the entry
        try:
            connection.request("POST", "/v1/chat", body=b'{"prompt": "' + MARKER + b'"}', headers={"Content-Type": "application/json"})
            self.assertEqual(200, connection.getresponse().status)
        finally:
            connection.close()
        with self.assertRaises(InferenceTargetRefused):
            CheckedHTTPConnection(SERVER, PORT, policy=policy, timeout=4, tls=False).connect()


class RelayTransportTests(Transport, unittest.TestCase):
    def request(self, policy, address=SERVER, port=PORT, scheme="https"):
        raw = (b"POST /v1/chat HTTP/1.1\r\nHost: model\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
               + str(len(MARKER) + 14).encode() + b"\r\n\r\n" + b'{"prompt": "' + MARKER + b'"}')
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "f.sock")
            try:
                forwarder = InferenceForwarder(socket_path=path, upstream_host=address, upstream_port=port, policy=policy)
            except BridgeError as exc:                           # an undeclared address is refused when the relay is built
                raise OSError(str(exc)) from exc
            with forwarder:
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(6)
                try:
                    client.connect(path)
                    client.sendall(raw)
                    client.shutdown(socket.SHUT_WR)              # half-close: the TLS reply must still arrive intact
                    answer = b""
                    while True:
                        chunk = client.recv(65536)
                        if not chunk:
                            break
                        answer += chunk
                finally:
                    client.close()
        if not answer.startswith(b"HTTP/1.1 200"):
            raise OSError("the relay closed without an answer")
        return answer.partition(b"\r\n\r\n")[2]


    def test_a_large_reply_to_a_slow_reader_arrives_complete(self):
        from forgecommand.runtime import inference_relay
        # a copy buffer smaller than a TLS record (16 KiB) leaves decrypted bytes inside the SSL object, which select() cannot see
        # the reply ends on a full TLS record, so its last 16 KiB sit decrypted in the SSL object once the kernel socket is empty
        size = 16384 * 24
        while True:
            body = b'{"ok": true, "pad": "' + b"x" * (size - 24) + b'"}'
            head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
            if (len(head) + len(body)) % 16384 == 0:
                break
            size += 1
        self.serve(self.machine_server_leaf(), client_ca=self.machine_ca, minimum=ssl.TLSVersion.TLSv1_3, body=body, hold=3.0)
        policy = self.policy(self.machine_entry())
        raw = b"POST /v1/chat HTTP/1.1\r\nHost: model\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"
        with patch.object(inference_relay, "IDLE_TIMEOUT_SECONDS", 1.5), patch.object(inference_relay, "BUFFER_BYTES", 4096), tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "f.sock")
            with InferenceForwarder(socket_path=path, upstream_host=SERVER, upstream_port=PORT, policy=policy):
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(10)
                try:
                    client.connect(path)
                    client.sendall(raw)
                    client.shutdown(socket.SHUT_WR)
                    time.sleep(0.5)
                    answer = b""
                    while not answer.endswith(body):
                        chunk = client.recv(8192)
                        if not chunk:
                            break
                        answer += chunk
                        time.sleep(0.02)
                finally:
                    client.close()
        self.assertEqual(body, answer.partition(b"\r\n\r\n")[2])


class IsolatedBridgeTests(unittest.TestCase):
    """H-05 h05d2d1: an isolated worker's https target is spoken to over verified TLS by the host-side forwarder, under the live grant."""

    setUp = Transport.setUp                                  # the same scratch authority, routed fake network and grant table as the transport cases
    serve = Transport.serve
    machine_server_leaf = Transport.machine_server_leaf
    record_front = Transport.record_front
    grant_database = Transport.grant_database
    machine_entry = Transport.machine_entry
    URL = f"https://{SERVER}:{PORT}/v1"

    def bridge(self, database: Path, url: str | None = None) -> dict:
        shutil.copy(database, self.state / "controller.sqlite3")        # the supervisor reads the grant table from the controller's state folder
        policy = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "tls": [self.machine_entry()]}).bound_to(self.state)
        return OMPACPLaunch.inference_bridge(url or self.URL, self.directory / "f.sock", policy, {"front": self.URL})

    def roundtrip(self, forward: dict) -> bytes:
        forward = json.loads(json.dumps(forward))              # exactly what the supervisor reads back from its configuration file
        self.assertIs(True, forward["tls"])
        raw = (b"POST /v1/chat HTTP/1.1\r\nHost: model\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
               + str(len(MARKER) + 14).encode() + b"\r\n\r\n" + b'{"prompt": "' + MARKER + b'"}')
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "f.sock")
            with InferenceForwarder(socket_path=path, upstream_host=forward["upstream_host"], upstream_port=forward["upstream_port"],
                                    policy=forwarder_policy(forward), tls=True):
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(6)
                try:
                    client.connect(path)
                    client.sendall(raw)
                    client.shutdown(socket.SHUT_WR)
                    answer = b""
                    while chunk := client.recv(65536):
                        answer += chunk
                except ConnectionResetError:                     # a refused connect closes the relay's side without an answer
                    pass
                finally:
                    client.close()
        return answer

    def test_an_https_bridge_carries_tls_and_a_request_round_trips_under_the_active_grant(self):
        server = self.serve(self.machine_server_leaf(), client_ca=self.machine_ca, minimum=ssl.TLSVersion.TLSv1_3)
        answer = self.roundtrip(self.bridge(self.grant_database()))
        self.assertTrue(answer.startswith(b"HTTP/1.1 200"))
        server.settle()
        self.assertEqual(1, server.served)
        self.assertTrue(any(MARKER in chunk for chunk in server.received))

    def test_a_withdrawn_grant_refuses_and_no_byte_reaches_the_server(self):
        server = self.serve(self.machine_server_leaf(), client_ca=self.machine_ca)
        self.assertFalse(self.roundtrip(self.bridge(self.grant_database(ended=True))).startswith(b"HTTP/1.1 200"))
        server.settle()
        self.assertEqual(0, server.connections)
        self.assertEqual(0, server.served)
        self.assertFalse(any(MARKER in chunk for chunk in server.received))

    def test_the_forwarder_demands_tls_so_a_target_without_a_tls_entry_is_never_spoken_to_in_clear_text(self):
        server = self.serve(self.machine_server_leaf(ips=("10.42.0.10",)), address="10.42.0.10", port=9443, plain=True)
        policy = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "tls": [self.machine_entry()]}).bound_to(self.state)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "f.sock")
            with InferenceForwarder(socket_path=path, upstream_host="10.42.0.10", upstream_port=9443, policy=policy, tls=True):
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.settimeout(6)
                answer = b""
                try:
                    client.connect(path)
                    client.sendall(b"GET /v1/models HTTP/1.1\r\nHost: model\r\nConnection: close\r\n\r\n" + MARKER)
                    client.shutdown(socket.SHUT_WR)
                    while chunk := client.recv(65536):
                        answer += chunk
                except OSError:
                    pass                                         # a refused connect closes the relay socket: a reset with no answer
                finally:
                    client.close()
        self.assertFalse(answer.startswith(b"HTTP/1.1 200"))
        server.settle()
        self.assertEqual(0, server.connections)
        self.assertFalse(any(MARKER in chunk for chunk in server.received))

    def test_an_https_url_without_a_tls_entry_and_https_to_loopback_are_refused(self):
        policy = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "tls": [self.machine_entry()]}).bound_to(self.state)
        socket_path = self.directory / "f.sock"
        for url in ("https://10.42.0.10:9443/v1", f"https://{SERVER}:{PORT + 1}/v1", "https://127.0.0.1:8001/v1", "https://models.example.test:8443/v1"):
            with self.subTest(url=url):
                with self.assertRaises(PolicyBlocked) as caught:
                    OMPACPLaunch.inference_bridge(url, socket_path, policy)
                self.assertIn("tls entry", str(caught.exception))
                with self.assertRaises(PolicyBlocked):
                    self.write_configuration(url, policy)
        with self.assertRaises(PolicyBlocked):
            OMPACPLaunch.inference_bridge(self.URL, socket_path, None)
        with self.assertRaises(PolicyBlocked):                  # an https target needs the explicit port rule like any declared target
            OMPACPLaunch.inference_bridge(f"https://{SERVER}/v1", socket_path, policy)

    def write_configuration(self, url: str, policy: InferenceNetworkPolicy, **options) -> Path:
        return write_omp_acp_configuration(
            root=self.directory / f"config-{len(list(self.directory.glob('config-*')))}", model_identity="example-provider/example-model", inference_url=url,
            supports_developer_role=True, supports_multiple_system_messages=True, context_capacity=262144, max_output_tokens=16384, policy=policy, **options)

    def test_the_sandbox_provider_url_is_plain_http_on_the_loopback_alias_unless_direct(self):
        policy = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "tls": [self.machine_entry()]}).bound_to(self.state)
        isolated = (self.write_configuration(self.URL, policy) / "models.yml").read_text(encoding="utf-8")
        self.assertIn(f"baseUrl: http://127.0.0.1:{PORT}/v1", isolated)
        self.assertNotIn("https://", isolated)
        direct = (self.write_configuration(self.URL, policy, direct=True) / "models.yml").read_text(encoding="utf-8")
        self.assertIn(f"baseUrl: {self.URL}", direct)

    def test_an_http_bridge_is_unchanged_and_the_supervisor_accepts_only_a_true_tls_key(self):
        policy = InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "allow_plain_http": False, "tls": [self.machine_entry()]}).bound_to(self.state)
        self.assertNotIn("tls", OMPACPLaunch.inference_bridge("http://127.0.0.1:8001", self.directory / "f.sock", policy))
        forward = self.bridge(self.grant_database())
        self.assertEqual({"socket_path", "upstream_host", "upstream_port", "network_policy", "state_root", "endpoint_urls", "tls"}, set(forward))

        def load(value: object) -> dict:
            path = self.directory / "supervisor.json"
            body = {key: "x" for key in ("runner_id", "database", "token_path", "control_socket_path", "prompt", "worktree", "worker_identity",
                                         "model_identity", "omp_executable", "omp_version", "agent_tool_sha256")}
            body.update({"launch_arguments": ["a"], "launch_environment": {}, "task_packet": {}, "inference_forward": value})
            path.unlink(missing_ok=True)
            path.write_text(json.dumps(body))
            os.chmod(path, 0o600)
            return _load_config(path)

        self.assertEqual(forward, load(forward)["inference_forward"])
        for bad in ("yes", 1, False, None, "true"):
            with self.subTest(tls=bad), self.assertRaises(Exception) as caught:
                load({**forward, "tls": bad})
            self.assertIn("tls", str(caught.exception))


# ------------------------------------------------------------------------------------------------ configuration
class ConfigurationTests(base.ConfigCase):
    ENTRY = {"address": "10.42.1.5", "port": 8443, "mode": "pinned", "pin_sha256": "a" * 64}

    def policy_body(self, *entries, **changes):
        body = {"private_targets": ["10.42.0.0/16", "models.example.svc"], "tls": list(entries or [self.ENTRY])}
        body.update(changes)
        return body

    def test_an_https_endpoint_with_a_tls_entry_loads_without_any_plain_http_setting(self):
        settings = self.private_settings("https://10.42.1.5:8443/v1", self.policy_body())
        policy = settings.inference_network_policy
        self.assertFalse(policy.plain_http_acknowledged)
        self.assertEqual(settings.database.parent, policy.state_root)        # bound to the controller state folder
        self.assertEqual([self.ENTRY], policy.to_body()["tls"])
        self.assertEqual(policy, InferenceNetworkPolicy.from_body(policy.to_body()))

    def test_a_pinned_entry_with_both_a_leaf_pin_and_an_authority_pin_is_refused_in_plain_words(self):
        entry = {**self.ENTRY, "ca_pem_sha256": "b" * 64}
        with self.assertRaises(ConfigurationError) as caught:
            InferenceNetworkPolicy.from_body(self.policy_body(entry))
        self.assertIn("both pin_sha256 and ca_pem_sha256", str(caught.exception))
        self.assertIn("keep exactly one", str(caught.exception))
        InferenceNetworkPolicy.from_body(self.policy_body({**self.ENTRY, "pin_sha256": None, "ca_pem_sha256": "b" * 64}))   # one alone still loads

    def test_an_https_endpoint_without_a_matching_tls_entry_is_refused_at_load(self):
        cases = {"no tls at all": ("https://10.42.1.5:8443/v1", {"private_targets": ["10.42.0.0/16"]}),
                 "other port": ("https://10.42.1.5:9443/v1", self.policy_body()),
                 "other address": ("https://10.42.1.6:8443/v1", self.policy_body())}
        for label, (url, policy) in cases.items():
            with self.subTest(label), self.assertRaisesRegex(ConfigurationError, "HTTPS"):
                self.private_settings(url, policy)

    def test_https_needs_an_explicit_port_and_a_literal_ip(self):
        with self.assertRaisesRegex(ConfigurationError, "without a port"):
            self.private_settings("https://10.42.1.5/v1", self.policy_body())
        with self.assertRaisesRegex(ConfigurationError, "literal IP"):
            self.private_settings("https://models.example.svc:8443/v1", self.policy_body())

    def test_a_tls_entry_whose_url_is_http_is_refused_at_load(self):
        with self.assertRaisesRegex(ConfigurationError, "reached over TLS"):
            self.private_settings("http://10.42.1.5:8443/v1", self.policy_body(allow_plain_http=True, acknowledgement="c" * 64))

    def test_plain_http_to_an_address_without_a_tls_entry_needs_the_full_authorization(self):
        # h05b1: without it the file loads and the endpoint is disabled; the acknowledgement alone is not enough; all three enable it.
        for changes in ({}, {"allow_plain_http": True, "acknowledgement": "c" * 64}):
            with self.subTest(changes=changes):
                settings = self.private_settings("http://10.42.1.6:8000", self.policy_body(**changes))
                self.assertTrue(settings.disabled_endpoints)
                self.assertFalse(settings.inference_network_policy.plain_http_acknowledged)
        settings = self.private_settings("http://10.42.1.6:8000", self.policy_body(allow_plain_http=True, acknowledgement="c" * 64, insecure_network=True))
        self.assertEqual((), settings.disabled_endpoints)

    def test_malformed_tls_entries_are_refused_with_a_fix(self):
        good = dict(self.ENTRY)
        cases = {
            "not a list": ({"private_targets": ["10.42.0.0/16"], "tls": {}}, "must list"),
            "outside the targets": (self.policy_body(dict(good, address="10.99.0.1")), "not inside"),
            "a name instead of an address": (self.policy_body(dict(good, address="models.example.svc")), "literal IP"),
            "bad port": (self.policy_body(dict(good, port=0)), "port"),
            "bool port": (self.policy_body(dict(good, port=True)), "port"),
            "unknown mode": (self.policy_body(dict(good, mode="system")), "mode"),
            "unknown field": (self.policy_body(dict(good, verify=False)), "unknown field"),
            "pinned without a pin": (self.policy_body({k: v for k, v in good.items() if k != "pin_sha256"}), "pin_sha256"),
            "bad digest": (self.policy_body(dict(good, pin_sha256="XYZ")), "64 lowercase hex"),
            "machine without an id": (self.policy_body({"address": "10.42.1.5", "port": 8443, "mode": "machine"}), "machine_id"),
            "machine with a pin": (self.policy_body({"address": "10.42.1.5", "port": 8443, "mode": "machine", "machine_id": "model-host", "pin_sha256": "a" * 64}), "machine CA"),
            "relative client path": (self.policy_body({"address": "10.42.1.5", "port": 8443, "mode": "machine", "machine_id": "model-host", "client_key": "k.pem"}), "absolute"),
            "duplicate": (self.policy_body(good, good), "twice"),
        }
        for label, (body, message) in cases.items():
            with self.subTest(label), self.assertRaisesRegex(ConfigurationError, message):
                InferenceNetworkPolicy.from_body(body)

    def test_machine_entry_round_trips(self):
        entry = {"address": "10.42.1.5", "port": 8443, "mode": "machine", "machine_id": "model-host"}
        policy = InferenceNetworkPolicy.from_body(self.policy_body(entry))
        self.assertEqual([entry], policy.to_body()["tls"])
        self.assertIn("10.42.1.5:8443 (machine)", policy.describe())


# ------------------------------------------------------------------------------------------------ hygiene
class InferenceModuleHygieneTests(unittest.TestCase):
    FILES = ("inference_policy.py", "runtime/inference_relay.py", "answer_model.py", "qualification_run.py", "network.py", "endpoints.py", "environment_saga.py", "setup_endpoint.py")
    # The ONE function allowed to talk TLS with verification off (h05e1: it reads the certificate a server presents, sends nothing, and is never used elsewhere).
    DISCOVERY = ("setup_endpoint.py", "discover_presented_certificate")
    FORBIDDEN = (r"CERT_NONE", r"check_hostname\s*=\s*False", r"load_default_certs", r"set_default_verify_paths", r"_create_unverified_context",
                 r"_create_stdlib_context", r"verify_mode\s*=\s*ssl\.CERT_OPTIONAL", r"create_default_context\(\s*\)")

    def test_no_inference_module_builds_an_unverified_or_system_store_context(self):
        for name in self.FILES:
            text = (SOURCE / name).read_text()
            if name == self.DISCOVERY[0]:
                text, removed = re.subn(rf"^def {self.DISCOVERY[1]}\(.*?(?=^\S)", "", text, flags=re.S | re.M)
                self.assertEqual(1, removed, "the named discovery function was not found exactly once")
            for pattern in self.FORBIDDEN:
                self.assertIsNone(re.search(pattern, text), f"{name} contains {pattern}")
            for call in re.finditer(r"create_default_context\(([^)]*)\)", text):
                self.assertRegex(call.group(1), r"cafile|cadata", f"{name} builds a default-store context")

    def test_the_unverified_discovery_function_is_named_once_and_used_nowhere_else(self):
        users = [path.relative_to(SOURCE).as_posix() for path in sorted(SOURCE.rglob("*.py")) if self.DISCOVERY[1] in path.read_text()]
        self.assertEqual([self.DISCOVERY[0]], users)
        text = (SOURCE / self.DISCOVERY[0]).read_text()
        self.assertEqual(1, len(re.findall(r"CERT_NONE", text)))

    def test_the_inference_transport_never_hands_https_to_the_stock_handler(self):
        text = (SOURCE / "inference_policy.py").read_text()
        self.assertNotIn("HTTPSConnection(", text.replace("CheckedHTTPSConnection(", ""))
        self.assertIn("_CheckedHTTPSHandler(policy, resolver)", text)


if __name__ == "__main__":
    unittest.main()
