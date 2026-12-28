"""SOL-MAX H-05 slice h05c: the controller's inference client certificate for a model host, issued and renewed by the product's own authority.

A real ``MachineAuthority`` (OpenSSL) in a temporary state folder issues the certificate; the test model host's own certificate is signed with that authority's key.  The test
host's front does what the deployed front will: it requires a client certificate from the authority, accepts only the URI ``forgecommand:controller:inference:<its machine>`` and
only the serial it was last told is current, and reads no request byte from anyone else.  The servers, the routing patch and the certificate helpers are the ones of
``tests.test_inference_tls``.
"""
from __future__ import annotations

import datetime
import os
import shutil
import socket
import ssl
import stat
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from forgecommand import inference_policy
from forgecommand.inference_policy import checked_opener, connect_checked
from forgecommand.machine_ca import (CLIENT_LIFETIME_DAYS, INFERENCE_CLIENT_COMMON_NAME, MachineAuthority, MachineAuthorityError, inference_client_uri, machine_uri)
from tests import fast_fixtures
from tests.test_inference_tls import MACHINE, MARKER, PORT, SERVER, Authority, Leaf, Server, Transport


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StateAuthority(Authority):
    """The test authority signing with the real machine authority's own key and certificate, so the model host's certificate chains to it."""

    def __init__(self, machine_authority: MachineAuthority) -> None:
        Leaf.__init__(self, x509.load_pem_x509_certificate(machine_authority.certificate_path.read_bytes()),
                      serialization.load_pem_private_key(machine_authority.key_path.read_bytes(), None))


class FrontServer(Server):
    """A model host's front: the TLS handshake demands a client certificate from the authority; this then accepts only the controller URI of its own machine and the serial the
    test last told it is current.  Anything else is closed before a single request byte is read (``rejected`` says why)."""

    def __init__(self, directory: Path, leaf: Leaf, authority: Authority, machine: str, current_serial) -> None:
        super().__init__(directory, leaf, client_ca=authority, minimum=ssl.TLSVersion.TLSv1_3)
        self.tls, self.context = self.context, None
        self.machine, self.current_serial = machine, current_serial
        self.rejected: list[str] = []

    def _handle(self, connection: socket.socket) -> None:
        connection.settimeout(1.0)
        try:
            wrapped = self.tls.wrap_socket(connection, server_side=True)
        except (OSError, ssl.SSLError) as exc:
            self.rejected.append(f"handshake: {exc.__class__.__name__}")
            connection.close()
            return
        der = wrapped.getpeercert(binary_form=True)
        certificate = x509.load_der_x509_certificate(der) if der else None
        uris = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier) if certificate else []
        if certificate is None or uris != [inference_client_uri(self.machine)]:
            self.rejected.append(f"uri: {uris}")
            wrapped.close()
            return
        if format(certificate.serial_number, "x") != self.current_serial():
            self.rejected.append("serial: not the current one")
            wrapped.close()
            return
        super()._handle(wrapped)


class Fixture(unittest.TestCase):
    """The shared routing and certificate fixture of the TLS tests, with a real machine authority instead of the fake one."""

    shared_set_up = Transport.setUp
    serve = Transport.serve
    machine_server_leaf = Transport.machine_server_leaf
    record_front = Transport.record_front
    machine_entry = Transport.machine_entry
    policy = Transport.policy
    check_refused_nothing_sent = Transport.check_refused_nothing_sent
    shows_reason = True

    def setUp(self) -> None:
        self.shared_set_up()
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.clock_offset = datetime.timedelta(0)
        self.authority = MachineAuthority(self.state, clock=lambda: datetime.datetime.now(datetime.timezone.utc) + self.clock_offset)
        shutil.rmtree(self.state / "machine-ca")
        self.authority.ensure()
        self.machine_ca = StateAuthority(self.authority)
        patcher = patch.object(inference_policy, "_machine_authority", lambda root: MachineAuthority(root, clock=self.authority._clock))
        patcher.start()
        self.addCleanup(patcher.stop)

    def front(self, machine: str = MACHINE, *, address: str = SERVER) -> FrontServer:
        server = FrontServer(self.directory, self.machine_server_leaf(), self.machine_ca, machine, lambda: self.authority.inference_client_serial(machine))
        self.servers.append(server)
        self.addCleanup(server.close)
        self.routes[(address, PORT)] = server.port
        return server

    def request(self, policy, address=SERVER, port=PORT, scheme="https") -> bytes:
        request = urllib.request.Request(f"{scheme}://{address}:{port}/v1/chat?{MARKER.decode()}", data=b'{"prompt": "' + MARKER + b'"}', method="POST",
                                         headers={"Content-Type": "application/json"})
        with checked_opener(policy).open(request, timeout=4) as response:
            self.assertEqual(200, response.status)
            return response.read()

    def works(self, policy, server: FrontServer) -> None:
        self.assertIn(b'"ok"', self.request(policy))
        server.settle()
        self.assertEqual([], server.rejected)
        self.assertTrue(any(MARKER in chunk for chunk in server.received))

    def refused_by_the_server(self, policy, server: FrontServer) -> None:
        before, seen = server.served, len(server.received)
        server.rejected.clear()
        with self.assertRaises(OSError):
            self.request(policy)
        server.settle()
        self.assertTrue(server.rejected, "the server did not refuse")
        self.assertEqual(before, server.served)
        self.assertFalse(any(MARKER in chunk for chunk in server.received[seen:]), "a request byte reached the server application")

    def stored(self, machine: str = MACHINE) -> Path:
        return self.state / "machine-ca" / "inference-clients" / f"{machine}.pem"

    def certificate_of(self, machine: str = MACHINE) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.stored(machine).read_bytes())


class IssuingTests(Fixture):
    def test_the_certificate_has_exactly_the_contracted_shape(self):
        credentials = self.authority.inference_client_credentials(MACHINE)
        certificate = self.certificate_of()
        self.assertEqual(INFERENCE_CLIENT_COMMON_NAME, certificate.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value)
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(["forgecommand:controller:inference:model-host"], san.get_values_for_type(x509.UniformResourceIdentifier))
        self.assertEqual([], san.get_values_for_type(x509.DNSName) + san.get_values_for_type(x509.IPAddress))
        self.assertEqual([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH], list(certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value))
        basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        self.assertTrue(basic.critical)
        self.assertFalse(basic.value.ca)
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(usage.digital_signature)
        self.assertFalse(usage.key_cert_sign or usage.key_encipherment or usage.content_commitment)
        self.assertEqual(datetime.timedelta(days=CLIENT_LIFETIME_DAYS), certificate.not_valid_after - certificate.not_valid_before)
        self.assertEqual(format(certificate.serial_number, "x"), credentials.serial)
        self.assertEqual(credentials.serial, self.authority.inference_client_serial(MACHINE))
        self.assertEqual(certificate.not_valid_after.replace(tzinfo=datetime.timezone.utc), credentials.not_after)
        self.assertEqual(256, certificate.public_key().key_size)
        self.assertEqual(self.stored(), credentials.certificate)
        self.assertEqual(self.stored(), credentials.key)

    def test_the_key_file_is_private_and_the_folder_is_closed(self):
        self.authority.inference_client_credentials(MACHINE)
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.stored()).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.stored().parent).st_mode))
        self.assertEqual([f"{MACHINE}.pem"], sorted(name for name in os.listdir(self.stored().parent)))      # no stray staging file
        pem = self.stored().read_text()
        self.assertEqual(1, pem.count("BEGIN PRIVATE KEY"))
        self.assertEqual(1, pem.count("BEGIN CERTIFICATE"))

    def test_one_certificate_per_host_and_each_is_named_for_its_own_host(self):
        first, second = self.authority.inference_client_credentials(MACHINE), self.authority.inference_client_credentials("other-host")
        self.assertNotEqual(first.serial, second.serial)
        self.assertNotEqual(first.certificate, second.certificate)
        self.assertNotEqual(self.certificate_of(MACHINE).public_key().public_numbers(), self.certificate_of("other-host").public_key().public_numbers())
        self.assertEqual(["forgecommand:controller:inference:other-host"],
                         self.certificate_of("other-host").extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier))

    def test_a_good_certificate_is_kept_and_the_serial_is_readable(self):
        first = self.authority.inference_client_credentials(MACHINE)
        again = self.authority.inference_client_credentials(MACHINE)
        self.assertEqual(first, again)
        self.assertIsNone(self.authority.inference_client_serial("other-host"))

    def test_bad_machine_ids_are_refused_and_nothing_is_written(self):
        for bad in ("local", "UPPER", "../x", "a b", "", None, "x" * 64):
            with self.subTest(bad=bad), self.assertRaises(MachineAuthorityError):
                self.authority.inference_client_credentials(bad)
            with self.subTest(read=bad), self.assertRaises(MachineAuthorityError):
                self.authority.inference_client_serial(bad)
        self.assertFalse((self.state / "machine-ca" / "inference-clients").exists())

    def test_no_authority_means_no_certificate_and_none_is_created(self):
        shutil.rmtree(self.state / "machine-ca")
        with self.assertRaisesRegex(MachineAuthorityError, "no machine authority yet"):
            self.authority.inference_client_credentials(MACHINE)
        self.assertFalse((self.state / "machine-ca").exists())
        self.assertIsNone(self.authority.inference_client_serial(MACHINE))

    def test_a_symlink_in_the_way_is_never_followed(self):
        self.authority.inference_client_credentials(MACHINE)
        victim = self.directory / "victim"
        victim.write_text("keep me")
        directory = self.stored().parent
        (directory / f"{MACHINE}.pem.new").symlink_to(victim)
        self.stored().unlink()
        self.stored().symlink_to(victim)
        self.assertIsNone(self.authority.inference_client_serial(MACHINE))
        self.authority.inference_client_credentials(MACHINE)
        self.assertEqual("keep me", victim.read_text())
        self.assertFalse(self.stored().is_symlink())


class OutOfDateAuthorityTests(Fixture):
    """SOL-MAX H-05 R3a: nothing is issued under an authority that is out of date by the controller's clock, and the refusal comes before a key, request, certificate, file or row."""

    def setUp(self) -> None:
        super().setUp()
        self.request_pem = self.make_request()
        self.clock_offset = datetime.timedelta(days=4000)       # beyond the authority's 3650 days

    def make_request(self) -> str:
        from forgecommand.worker.identity import WorkerIdentity
        return WorkerIdentity(self.state / "requester").make_request()

    def listing(self) -> list[str]:
        return sorted(str(path.relative_to(self.state)) for path in (self.state / "machine-ca").rglob("*"))

    def test_every_signing_route_refuses_in_plain_words_and_writes_nothing(self):
        before = self.listing()
        for label, call in (("client", lambda: self.authority.sign_client(self.request_pem, MACHINE)),
                            ("job", lambda: self.authority.sign_job(self.request_pem, MACHINE, "job-1")),
                            ("front", lambda: self.authority.sign_front(self.request_pem, MACHINE, SERVER))):
            with self.subTest(label), self.assertRaisesRegex(MachineAuthorityError, "authority certificate is not valid now.*Check this machine's clock"):
                call()
        self.assertEqual(before, self.listing())

    def test_a_new_listener_certificate_is_refused_and_a_good_existing_pair_is_returned_unchanged(self):
        self.clock_offset = datetime.timedelta(0)
        pair = self.authority.server_credentials(["worker.example.test"])
        kept = [path.read_bytes() for path in pair]
        self.clock_offset = datetime.timedelta(days=4000)
        before = self.listing()
        with self.assertRaisesRegex(MachineAuthorityError, "listener certificate was issued.*Check this machine's clock"):
            self.authority.server_credentials(["other.example.test"])           # new names need a new certificate
        with self.assertRaisesRegex(MachineAuthorityError, "Check this machine's clock"):
            self.authority.server_credentials(["worker.example.test"], force=True)
        self.assertEqual(before, self.listing())
        self.assertEqual(kept, [path.read_bytes() for path in pair], "the old pair stays on disk untouched")
        self.clock_offset = datetime.timedelta(0)
        self.assertEqual(pair, self.authority.server_credentials(["worker.example.test"]))

    def test_ensure_keeps_the_existing_authority(self):
        before = self.authority.fingerprint()
        self.assertEqual(before, self.authority.ensure())


class RenewalTests(Fixture):
    def staged_at(self, offset: datetime.timedelta) -> bool:
        """Does the lazy path stage a renewal at this distance from the renew threshold?  The active certificate is returned unchanged either way."""
        first = self.authority.inference_client_credentials(MACHINE)
        self.clock_offset = first.not_after - datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=CLIENT_LIFETIME_DAYS // 3) + offset
        second = self.authority.inference_client_credentials(MACHINE)
        self.assertEqual(first.serial, second.serial)
        self.assertEqual(first.serial, self.authority.inference_client_serial(MACHINE))
        return self.staged().exists()

    def staged(self, machine: str = MACHINE) -> Path:
        return self.state / "machine-ca" / "inference-clients" / f"{machine}.pem.staged"

    def test_just_above_ten_days_left_the_certificate_is_kept_and_nothing_is_staged(self):
        self.assertFalse(self.staged_at(datetime.timedelta(minutes=-2)))

    def test_ten_days_left_and_below_it_a_renewal_is_staged_and_the_active_one_stays(self):
        self.assertTrue(self.staged_at(datetime.timedelta(minutes=2)))

    def test_expired_missing_unreadable_or_for_another_host_is_replaced(self):
        first = self.authority.inference_client_credentials(MACHINE)
        self.clock_offset = datetime.timedelta(days=CLIENT_LIFETIME_DAYS + 1)
        self.assertNotEqual(first.serial, self.authority.inference_client_credentials(MACHINE).serial)
        self.clock_offset = datetime.timedelta(0)
        for label, damage in {"missing": lambda: self.stored().unlink(),
                              "garbage": lambda: self.stored().write_text("not a certificate"),
                              "key only": lambda: self.stored().write_text(self.stored().read_text().split("-----BEGIN CERTIFICATE-----")[0]),
                              "empty": lambda: self.stored().write_text(""),
                              "another host's certificate": lambda: shutil.copy(self.authority.inference_client_credentials("other-host").certificate, self.stored())}.items():
            with self.subTest(label):
                before = self.authority.inference_client_serial(MACHINE)
                damage()
                after = self.authority.inference_client_credentials(MACHINE)
                self.assertNotEqual(before, after.serial)
                self.assertEqual(after.serial, self.authority.inference_client_serial(MACHINE))
                self.assertEqual(["forgecommand:controller:inference:model-host"],
                                 self.certificate_of().extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier))

    def test_a_certificate_the_authority_did_not_sign_is_replaced(self):
        first = self.authority.inference_client_credentials(MACHINE)
        other = Authority("Some Other CA").issue("controller", uris=(inference_client_uri(MACHINE),), usage="client")
        other.write(self.directory, "foreign")
        combined = (self.directory / "foreign.key").read_bytes() + (self.directory / "foreign.crt").read_bytes()
        self.stored().write_bytes(combined)
        self.stored().chmod(0o600)
        self.assertNotEqual(first.serial, self.authority.inference_client_credentials(MACHINE).serial)

    def test_each_issue_has_a_fresh_key(self):
        self.authority.inference_client_credentials(MACHINE)
        first = self.certificate_of().public_key().public_numbers()
        self.clock_offset = datetime.timedelta(days=CLIENT_LIFETIME_DAYS + 1)
        self.authority.inference_client_credentials(MACHINE)
        self.assertNotEqual(first, self.certificate_of().public_key().public_numbers())

    def test_the_key_and_certificate_are_always_one_matching_pair_in_one_file(self):
        self.authority.inference_client_credentials(MACHINE)
        for days in (CLIENT_LIFETIME_DAYS + 1, 0, CLIENT_LIFETIME_DAYS + 1):
            self.clock_offset = datetime.timedelta(days=days)
            credentials = self.authority.inference_client_credentials(MACHINE)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_cert_chain(credentials.certificate, credentials.key)          # raises unless the key matches the certificate


class ConnectionTests(Fixture):
    def test_the_defaults_present_the_right_certificate_end_to_end(self):
        server = self.front()
        policy = self.policy(self.machine_entry(client=False))
        self.works(policy, server)
        self.assertEqual([(MACHINE, SERVER, PORT)], self.grants)
        self.assertIsNotNone(self.authority.inference_client_serial(MACHINE))
        self.works(policy, server)          # the same certificate again: nothing was reissued
        self.assertEqual(self.authority.inference_client_serial(MACHINE), format(self.certificate_of().serial_number, "x"))

    def test_the_defaults_work_through_connect_checked_too(self):
        server = self.front()
        policy = self.policy(self.machine_entry(client=False))
        connection = connect_checked(SERVER, PORT, policy, 4, tls=True)
        try:
            body = b'{"prompt": "' + MARKER + b'"}'
            connection.sendall(b"POST /v1/chat HTTP/1.1\r\nHost: m\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            answer = b""
            while chunk := connection.recv(4096):
                answer += chunk
        finally:
            connection.close()
        self.assertIn(b'"ok"', answer)
        server.settle()
        self.assertEqual([], server.rejected)

    def test_another_hosts_certificate_is_refused_by_the_server_before_any_request_byte(self):
        server = self.front()
        other = self.authority.inference_client_credentials("other-host")
        entry = self.machine_entry(client=False)
        entry.update(client_certificate=str(other.certificate), client_key=str(other.key))       # explicit paths still win
        self.refused_by_the_server(self.policy(entry), server)
        self.assertIn("uri", server.rejected[0])
        self.assertEqual(0, server.served)

    def test_the_server_told_the_new_serial_refuses_the_old_certificate_after_an_expiry_renewal(self):
        server = self.front()
        policy = self.policy(self.machine_entry(client=False))
        self.works(policy, server)
        old = self.authority.inference_client_credentials(MACHINE)
        saved = self.directory / "old.pem"
        shutil.copy(old.certificate, saved)
        saved.chmod(0o600)
        self.clock_offset = old.not_after - datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)       # past the old certificate's end
        server.rejected.clear()
        self.works(policy, server)       # the controller reissued before connecting; the server reads the new serial from the store
        renewed = self.authority.inference_client_serial(MACHINE)
        self.assertNotEqual(old.serial, renewed)
        entry = self.machine_entry(client=False)
        entry.update(client_certificate=str(saved), client_key=str(saved))
        self.refused_by_the_server(self.policy(entry), server)      # the old certificate (still valid to TLS) is no longer the current serial
        self.assertIn("serial", server.rejected[-1])

    def test_no_authority_is_refused_before_connecting_and_nothing_is_sent(self):
        server = self.front()
        (self.state / "machine-ca" / "authority.key").unlink()
        self.check_refused_nothing_sent(self.policy(self.machine_entry(client=False)), server, reason="client certificate")
        self.assertEqual(0, server.connections)
        self.assertFalse((self.state / "machine-ca" / "inference-clients").exists())

    def test_an_issuing_failure_is_a_plain_refusal_before_connecting(self):
        server = self.front()
        with patch.object(MachineAuthority, "inference_client_credentials", side_effect=MachineAuthorityError("OpenSSL is not installed")):
            with self.assertRaisesRegex(OSError, "OpenSSL is not installed.*nothing was sent"):
                self.request(self.policy(self.machine_entry(client=False)))
        self.assertEqual(0, server.connections)

    def test_half_set_explicit_paths_are_refused(self):
        server = self.front()
        entry = self.machine_entry(client=False)
        entry["client_certificate"] = str(self.stored())
        self.check_refused_nothing_sent(self.policy(entry), server, reason="only one of")
        self.assertEqual(0, server.connections)

    def test_explicit_entry_paths_are_used_and_nothing_is_issued(self):
        server = self.front()
        client = self.machine_ca.issue("explicit", uris=(inference_client_uri(MACHINE),), usage="client")
        files = client.write(self.directory, "explicit")
        entry = self.machine_entry(client=False)
        entry.update(client_certificate=files[0], client_key=files[1])
        server.current_serial = lambda: format(client.certificate.serial_number, "x")
        self.works(self.policy(entry), server)
        self.assertFalse((self.state / "machine-ca" / "inference-clients").exists())

    def test_a_connection_runs_no_openssl_once_the_certificate_is_known(self):
        server = self.front()
        policy = self.policy(self.machine_entry(client=False))
        self.works(policy, server)
        calls: list[object] = []
        real = MachineAuthority._openssl
        with patch.object(MachineAuthority, "_openssl", lambda self, *args, **kwargs: calls.append(args) or real(self, *args, **kwargs)):
            self.works(policy, server)
            self.works(policy, server)
        self.assertEqual([], calls)


# ------------------------------------------------------------------------------------------------ SOL-MAX H-05 R2a: staging and activation
DAY = datetime.timedelta(days=1)
OTHER = "other-host"


class ClockedAuthority(MachineAuthority):
    """A machine authority whose client certificates are dated by its own (test) clock instead of the system clock, so a test can advance time and still have certificates whose lives
    match it.  Only the certificate's dates differ from the real thing; the name, key pair, usages and chain are the real ones."""

    issued = 0

    def _issue_pair(self, machine_id: str, destination: Path, temporary_name: str) -> None:
        ClockedAuthority.issued += 1
        now = self._clock()
        write_pair(self, destination, machine_id, now - datetime.timedelta(seconds=1), now - datetime.timedelta(seconds=1) + datetime.timedelta(days=CLIENT_LIFETIME_DAYS))
        self._sync_client_directory()


def write_pair(authority: MachineAuthority, path: Path, machine: str, before: datetime.datetime, after: datetime.datetime, *, uri: str | None = None, sign: bool = True) -> int:
    """A client key and certificate in one 0600 file, signed by the authority (unless ``sign`` is false) with exactly these dates; returns the serial."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    ca_certificate = x509.load_pem_x509_certificate(authority.certificate_path.read_bytes())
    ca_key = serialization.load_pem_private_key(authority.key_path.read_bytes(), None)
    subject = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, INFERENCE_CLIENT_COMMON_NAME)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_certificate.subject if sign else subject).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(before).not_valid_after(after)
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
               .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri or inference_client_uri(machine))]), critical=False))
    certificate = builder.sign(ca_key if sign else key, hashes.SHA256())
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".test")
    temporary.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                          + certificate.public_bytes(serialization.Encoding.PEM))
    temporary.chmod(0o600)
    os.replace(temporary, path)
    return certificate.serial_number


class StagingFixture(Fixture):
    """The real files and checks of the authority, with certificates dated by the test clock (``ClockedAuthority``)."""

    def setUp(self) -> None:
        super().setUp()
        self.authority = ClockedAuthority(self.state, clock=self.authority._clock)
        ClockedAuthority.issued = 0
        patcher = patch.object(inference_policy, "_machine_authority", lambda root: ClockedAuthority(root, clock=self.authority._clock))
        patcher.start()
        self.addCleanup(patcher.stop)

    def clock(self) -> datetime.datetime:
        return self.authority._clock()

    def staged(self, machine: str = MACHINE) -> Path:
        return self.stored(machine).with_name(f"{machine}.pem.staged")

    def journal(self, machine: str = MACHINE) -> Path:
        return self.stored(machine).with_name(f"{machine}.activation.json")

    def serial_in(self, path: Path) -> str:
        return format(x509.load_pem_x509_certificate(path.read_bytes()).serial_number, "x")

    def folder(self) -> list[str]:
        return sorted(os.listdir(self.stored().parent))

    def advance(self, days: float) -> None:
        self.clock_offset += datetime.timedelta(days=days)

    def issue_and_stage(self):
        first = self.authority.inference_client_credentials(MACHINE)
        return first, self.authority.stage_inference_client(MACHINE)

    def plant(self, path: Path, before: datetime.timedelta, after: datetime.timedelta, **options) -> str:
        """Write a certificate pair dated relative to the clock now."""
        now = self.clock()
        return format(write_pair(self.authority, path, MACHINE, now + before, now + after, **options), "x")


class StagingTests(StagingFixture):
    def test_the_first_issue_still_writes_straight_to_the_active_file(self):
        self.authority.inference_client_credentials(MACHINE)
        self.assertEqual([f"{MACHINE}.pem"], self.folder())

    def test_a_forced_renewal_with_the_real_tool_stages_and_the_active_certificate_stays(self):
        authority = MachineAuthority(self.state)          # real OpenSSL dates, system clock
        first = authority.inference_client_credentials(MACHINE)
        before = self.stored().read_bytes()
        staged = authority.renew_inference_client(MACHINE)
        self.assertEqual(before, self.stored().read_bytes())
        self.assertNotEqual(first.serial, staged.serial)
        self.assertEqual(staged.serial, self.serial_in(self.staged()))
        self.assertEqual(first.serial, authority.inference_client_serial(MACHINE))
        self.assertEqual(staged.serial, authority.inference_client_staged_serial(MACHINE))
        self.assertEqual([f"{MACHINE}.pem", f"{MACHINE}.pem.staged"], self.folder())
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.staged()).st_mode))
        pem = self.staged().read_text()
        self.assertEqual((1, 1), (pem.count("BEGIN PRIVATE KEY"), pem.count("BEGIN CERTIFICATE")))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_cert_chain(self.staged(), self.staged())          # the staged file is one matching pair
        self.assertEqual(first, authority.inference_client_credentials(MACHINE))      # the connection path still gets the active one

    def test_a_second_renewal_is_refused_in_plain_words_while_a_good_one_waits(self):
        first, staged = self.issue_and_stage()
        files = {name: (self.stored().parent / name).read_bytes() for name in self.folder()}
        with self.assertRaises(MachineAuthorityError) as caught:
            self.authority.renew_inference_client(MACHINE)
        words = str(caught.exception)
        for part in ("already waiting", staged.serial, "certificates list", "machine show"):
            self.assertIn(part, words)
        self.assertEqual(files, {name: (self.stored().parent / name).read_bytes() for name in self.folder()})
        self.assertEqual(2, ClockedAuthority.issued)

    def test_the_lazy_path_keeps_the_valid_active_one_stages_once_past_the_threshold_and_never_twice(self):
        first = self.authority.inference_client_credentials(MACHINE)
        self.advance(CLIENT_LIFETIME_DAYS - 10 - 0.001)
        self.assertEqual(first, self.authority.inference_client_credentials(MACHINE))          # just above a third left: nothing staged
        self.assertFalse(self.staged().exists())
        self.advance(0.002)
        self.assertEqual(first, self.authority.inference_client_credentials(MACHINE))
        waiting = self.staged().read_bytes()
        self.assertTrue(self.staged().exists())
        for _ in range(3):
            self.assertEqual(first, self.authority.inference_client_credentials(MACHINE))
        self.assertEqual(waiting, self.staged().read_bytes())          # idempotent: the same staged file, never re-staged
        self.assertEqual(2, ClockedAuthority.issued)
        self.assertEqual(self.serial_in(self.staged()), self.authority.inference_client_staged_serial(MACHINE))

    def test_a_bad_staged_file_is_replaced_by_the_lazy_path_and_by_a_forced_renewal(self):
        first = self.authority.inference_client_credentials(MACHINE)
        self.advance(21)
        damages = {
            "garbage": lambda: self.staged().write_text("not a certificate"),
            "empty": lambda: self.staged().write_text(""),
            "key only": lambda: self.staged().write_text(self.stored().read_text().split("-----BEGIN CERTIFICATE-----")[0]),
            "another host": lambda: self.plant(self.staged(), -DAY, 29 * DAY, uri=inference_client_uri(OTHER)),
            "expired": lambda: self.plant(self.staged(), -40 * DAY, -10 * DAY),
            "under a third of its life left": lambda: self.plant(self.staged(), -25 * DAY, 5 * DAY),          # S5
            "not this authority's": lambda: self.plant(self.staged(), -DAY, 29 * DAY, sign=False),
        }
        for label, damage in damages.items():
            for how in ("lazy", "forced"):
                with self.subTest(label, how=how):
                    damage()
                    self.assertIsNone(self.authority.inference_client_staged_serial(MACHINE))
                    if how == "lazy":
                        self.assertEqual(first, self.authority.inference_client_credentials(MACHINE))
                    else:
                        self.authority.renew_inference_client(MACHINE)
                    self.assertEqual(self.serial_in(self.staged()), self.authority.inference_client_staged_serial(MACHINE))
                    self.assertEqual(first.serial, self.authority.inference_client_serial(MACHINE))
                    self.staged().unlink()

    def test_listing_one_row_per_host_with_the_staged_renewal_as_a_property_of_it(self):
        self.issue_and_stage()
        entries = [item for item in self.authority.stored_certificates() if item.id.startswith("inference-client:")]
        self.assertEqual([f"inference-client:{MACHINE}"], [item.id for item in entries])
        self.assertIsNotNone(entries[0].staged_pem)
        self.assertIsNone(entries[0].staged_problem)
        self.staged().write_text("not a certificate")
        (entry,) = [item for item in self.authority.stored_certificates() if item.id.startswith("inference-client:")]
        self.assertIsNone(entry.staged_pem)
        self.assertIn("not usable", entry.staged_problem)


class ActivationTests(StagingFixture):
    def test_activation_makes_the_staged_certificate_active_with_the_journal_and_returns_old_and_new_facts(self):
        first, staged = self.issue_and_stage()
        old_bytes, new_bytes = self.stored().read_bytes(), self.staged().read_bytes()
        done = self.authority.activate_inference_client(MACHINE, staged.serial)
        self.assertEqual((first.serial, staged.serial), (done.old_serial, done.new_serial))
        self.assertEqual(staged.sha256, done.new_sha256)
        self.assertNotEqual(done.old_sha256, done.new_sha256)
        self.assertEqual("acknowledged by the front", done.reason)
        self.assertEqual(new_bytes, self.stored().read_bytes())
        self.assertFalse(self.staged().exists())
        self.assertEqual(staged.serial, self.authority.inference_client_serial(MACHINE))
        self.assertIsNone(self.authority.inference_client_staged_serial(MACHINE))
        pending = self.authority.pending_activation(MACHINE)
        self.assertEqual((first.serial, done.old_sha256, staged.serial, staged.sha256, True), (pending.old_serial, pending.old_sha256, pending.new_serial, pending.new_sha256, pending.applied))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.journal()).st_mode))
        self.assertEqual(sorted([f"{MACHINE}.pem", f"{MACHINE}.activation.json"]), self.folder())
        self.assertNotEqual(old_bytes, self.stored().read_bytes())
        self.assertTrue(self.authority.finish_activation(MACHINE))
        self.assertIsNone(self.authority.pending_activation(MACHINE))
        self.assertEqual([f"{MACHINE}.pem"], self.folder())
        self.assertFalse(self.authority.finish_activation(MACHINE))

    def test_a_serial_that_is_not_the_good_staged_ones_is_refused_and_nothing_changes(self):
        first, staged = self.issue_and_stage()
        before = {name: (self.stored().parent / name).read_bytes() for name in self.folder()}
        for label, serial in {"the active serial": first.serial, "another serial": "abc123", "empty": "", "not hex": "zz"}.items():
            with self.subTest(label), self.assertRaises(MachineAuthorityError):
                self.authority.activate_inference_client(MACHINE, serial)
        with self.assertRaises(MachineAuthorityError):
            self.authority.activate_inference_client(OTHER, staged.serial)         # another host has no such renewal
        self.assertEqual(before, {name: (self.stored().parent / name).read_bytes() for name in self.folder()})

    def test_finish_with_a_serial_never_removes_a_newer_activations_journal(self):
        _first, staged = self.issue_and_stage()
        self.authority.activate_inference_client(MACHINE, staged.serial)
        self.assertFalse(self.authority.finish_activation(MACHINE, "ffff"))
        self.assertIsNotNone(self.authority.pending_activation(MACHINE))
        self.assertTrue(self.authority.finish_activation(MACHINE, staged.serial))

    def test_a_journal_that_cannot_be_read_safely_is_reported_as_none(self):
        self.issue_and_stage()
        for text in ("", "not json", "[]", '{"machine_id": "model-host"}', '{"machine_id": "other-host", "new_serial": "ab", "new_sha256": "' + "a" * 64 + '", "reason": "x", "at": "y"}'):
            with self.subTest(text):
                self.journal().write_text(text)
                self.assertIsNone(self.authority.pending_activation(MACHINE))

    def crash(self, *, before_rename: bool = False, after_rename: bool = False, before_journal: bool = False):
        real = os.replace

        def faulty(source, destination, *args, **kwargs):
            name = os.path.basename(str(source))
            if before_journal and name.endswith(".activation.json.tmp"):
                raise OSError("injected: before the journal")
            if before_rename and name.endswith(".pem.staged"):
                raise OSError("injected: before the rename")
            result = real(source, destination, *args, **kwargs)
            if after_rename and name.endswith(".pem.staged"):
                raise OSError("injected: after the rename")
            return result
        return patch("forgecommand.machine_ca.os.replace", faulty)

    def test_a_crash_before_the_journal_changes_nothing(self):
        _first, staged = self.issue_and_stage()
        before = {name: (self.stored().parent / name).read_bytes() for name in self.folder()}
        with self.crash(before_journal=True), self.assertRaises(OSError):
            self.authority.activate_inference_client(MACHINE, staged.serial)
        self.assertEqual(before, {name: (self.stored().parent / name).read_bytes() for name in self.folder() if not name.endswith(".tmp")})
        self.assertIsNone(self.authority.pending_activation(MACHINE))

    def test_a_crash_before_the_rename_leaves_the_old_active_the_staged_file_and_a_journal_that_says_not_applied(self):
        first, staged = self.issue_and_stage()
        old_bytes, new_bytes = self.stored().read_bytes(), self.staged().read_bytes()
        with self.crash(before_rename=True), self.assertRaises(OSError):
            self.authority.activate_inference_client(MACHINE, staged.serial)
        self.assertEqual((old_bytes, new_bytes), (self.stored().read_bytes(), self.staged().read_bytes()))      # never a mix
        pending = self.authority.pending_activation(MACHINE)
        self.assertEqual((staged.serial, False), (pending.new_serial, pending.applied))
        self.assertEqual(first.serial, self.authority.inference_client_serial(MACHINE))
        done = self.authority.activate_inference_client(MACHINE, staged.serial)         # activation is simply retried
        self.assertEqual(staged.serial, done.new_serial)
        self.assertEqual((new_bytes, True), (self.stored().read_bytes(), self.authority.pending_activation(MACHINE).applied))

    def test_a_crash_after_the_rename_leaves_the_new_active_no_staged_file_and_a_journal_that_says_applied(self):
        first, staged = self.issue_and_stage()
        new_bytes = self.staged().read_bytes()
        with self.crash(after_rename=True), self.assertRaises(OSError):
            self.authority.activate_inference_client(MACHINE, staged.serial)
        self.assertEqual(new_bytes, self.stored().read_bytes())
        self.assertFalse(self.staged().exists())
        pending = self.authority.pending_activation(MACHINE)
        self.assertEqual((first.serial, staged.serial, True), (pending.old_serial, pending.new_serial, pending.applied))
        self.assertEqual(staged.serial, self.authority.inference_client_credentials(MACHINE).serial)

    def test_a_forced_renewal_right_after_issue_is_never_activated_with_days_left_and_the_old_expiry_activates_a_fresh_one(self):
        first, early = self.issue_and_stage()           # S5: both made now, so both reach their renew point together
        self.advance(21)
        with self.assertRaises(MachineAuthorityError):
            self.authority.activate_inference_client(MACHINE, early.serial)          # an acknowledgment now would switch to a certificate with 9 days left
        self.assertEqual(first.serial, self.authority.inference_client_serial(MACHINE))
        self.assertIsNone(self.authority.inference_client_staged_serial(MACHINE))
        self.assertEqual(first.serial, self.authority.inference_client_credentials(MACHINE).serial)     # lazy path: the under-threshold staged file is replaced, not activated
        fresh = self.authority.inference_client_staged_serial(MACHINE)
        self.assertNotIn(fresh, (None, early.serial))
        self.assertFalse(self.journal().exists())
        self.advance(10)                                  # the first certificate's end has passed; the fresh one has about 19 days left
        self.assertGreater(self.clock(), first.not_after)
        activated = self.authority.inference_client_credentials(MACHINE)
        self.assertEqual(fresh, activated.serial)
        self.assertFalse(self.staged().exists())
        pending = self.authority.pending_activation(MACHINE)
        self.assertEqual(("active certificate unusable", first.serial, fresh, True), (pending.reason, pending.old_serial, pending.new_serial, pending.applied))

    def test_fallback_activation_when_the_active_certificate_is_missing_garbage_or_for_another_host(self):
        for label, damage in {"missing": lambda: self.stored().unlink(), "garbage": lambda: self.stored().write_text("not a certificate"),
                              "another host": lambda: self.plant(self.stored(), -DAY, 29 * DAY, uri=inference_client_uri(OTHER))}.items():
            with self.subTest(label):
                if not self.stored().exists():
                    self.authority.inference_client_credentials(MACHINE)
                waiting = self.authority.stage_inference_client(MACHINE).serial
                damage()
                self.assertEqual(waiting, self.authority.inference_client_credentials(MACHINE).serial)
                self.assertFalse(self.staged().exists())
                self.assertEqual(waiting, self.authority.pending_activation(MACHINE).new_serial)
                self.assertTrue(self.authority.finish_activation(MACHINE))

    def test_with_nothing_good_staged_an_unusable_active_certificate_is_replaced_straight_as_before(self):
        first = self.authority.inference_client_credentials(MACHINE)
        self.advance(CLIENT_LIFETIME_DAYS + 1)
        second = self.authority.inference_client_credentials(MACHINE)
        self.assertNotEqual(first.serial, second.serial)
        self.assertEqual([f"{MACHINE}.pem"], self.folder())


class AuthorityAndDateTests(StagingFixture):
    """S6 (the authority's own dates, judged by the authority's clock) and S7 (a certificate that has not started yet is not good)."""

    def pair_with_wide_dates(self) -> tuple[str, str]:
        """An active and a staged certificate that are valid for the whole of the clock's range these tests use, so only the authority's own dates can make them unusable."""
        active = self.plant(self.stored(), -10 * DAY, 20 * DAY)
        staged = self.plant(self.staged(), -DAY, 29 * DAY)
        return active, staged

    def authority_window(self) -> tuple[datetime.datetime, datetime.datetime]:
        certificate = x509.load_pem_x509_certificate(self.authority.certificate_path.read_bytes())
        return certificate.not_valid_before.replace(tzinfo=datetime.timezone.utc), certificate.not_valid_after.replace(tzinfo=datetime.timezone.utc)

    def files(self) -> dict[str, bytes]:
        return {name: (self.stored().parent / name).read_bytes() for name in self.folder()}

    def check_refused(self, label: str) -> None:
        before = self.files()
        self.assertIsNone(self.authority.inference_client_staged_serial(MACHINE), label)
        with self.assertRaisesRegex(MachineAuthorityError, "not valid now"):
            self.authority.stage_inference_client(MACHINE)
        with self.assertRaises(MachineAuthorityError):
            self.authority.activate_inference_client(MACHINE, self.serial_in(self.staged()))
        with self.assertRaisesRegex(MachineAuthorityError, "not valid now"):
            self.authority.inference_client_credentials(MACHINE)
        self.assertEqual(before, self.files(), label)

    def test_an_authority_that_has_not_started_yet_means_no_staging_no_activation_and_no_issue(self):
        self.pair_with_wide_dates()
        self.assertEqual(self.serial_in(self.staged()), self.authority.inference_client_staged_serial(MACHINE))      # control: good now
        start, _end = self.authority_window()
        self.clock_offset = start - datetime.datetime.now(datetime.timezone.utc) - 5 * DAY
        self.check_refused("before the authority's start")
        self.clock_offset = datetime.timedelta(0)
        self.assertEqual(self.serial_in(self.staged()), self.authority.inference_client_staged_serial(MACHINE))

    def test_an_authority_past_its_end_means_no_staging_no_activation_and_no_issue(self):
        self.pair_with_wide_dates()
        _start, end = self.authority_window()
        self.clock_offset = end - datetime.datetime.now(datetime.timezone.utc) + 1 * DAY
        now = self.clock()
        write_pair(self.authority, self.stored(), MACHINE, now - 10 * DAY, now + 20 * DAY)          # leaves that are themselves in date at that clock
        write_pair(self.authority, self.staged(), MACHINE, now - DAY, now + 29 * DAY)
        self.check_refused("past the authority's end")

    def test_a_future_dated_staged_certificate_is_not_good_and_is_not_activated(self):
        first = self.authority.inference_client_credentials(MACHINE)
        self.plant(self.staged(), datetime.timedelta(hours=1), datetime.timedelta(hours=1) + 30 * DAY)
        self.assertIsNone(self.authority.inference_client_staged_serial(MACHINE))
        with self.assertRaises(MachineAuthorityError):
            self.authority.activate_inference_client(MACHINE, self.serial_in(self.staged()))
        self.assertEqual(first.serial, self.authority.inference_client_serial(MACHINE))
        self.advance(CLIENT_LIFETIME_DAYS - 10 + 0.01)
        self.assertEqual(first.serial, self.authority.inference_client_credentials(MACHINE).serial)
        self.assertNotEqual(self.serial_in(self.staged()), "")
        self.assertIsNotNone(self.authority.inference_client_staged_serial(MACHINE))       # the lazy path replaced the future-dated file with one that is good now

    def test_a_future_dated_staged_certificate_is_not_used_when_the_active_one_has_expired(self):
        first = self.authority.inference_client_credentials(MACHINE)
        self.advance(CLIENT_LIFETIME_DAYS + 1)
        future = self.plant(self.staged(), datetime.timedelta(hours=1), datetime.timedelta(hours=1) + 30 * DAY)
        again = self.authority.inference_client_credentials(MACHINE)
        self.assertNotIn(again.serial, (first.serial, future))          # issued afresh: the future-dated file was not activated
        self.assertEqual(future, self.serial_in(self.staged()))
        self.assertIsNone(self.authority.pending_activation(MACHINE))

    def test_a_future_dated_active_certificate_is_not_usable(self):
        self.plant(self.stored(), datetime.timedelta(hours=1), datetime.timedelta(hours=1) + 30 * DAY)
        serial_before = self.serial_in(self.stored())
        replaced = self.authority.inference_client_credentials(MACHINE)
        self.assertNotEqual(serial_before, replaced.serial)


class StagedConnectionTests(StagingFixture):
    def test_the_connection_keeps_presenting_the_active_certificate_while_a_renewal_waits(self):
        server = self.front()
        policy = self.policy(self.machine_entry(client=False))
        self.works(policy, server)
        active = self.authority.inference_client_serial(MACHINE)
        self.advance(CLIENT_LIFETIME_DAYS - 9)           # past the renew threshold, still valid
        self.works(policy, server)          # the front still names only the active serial: it is what is presented
        self.assertTrue(self.staged().exists())
        self.assertEqual(active, self.authority.inference_client_serial(MACHINE))
        waiting = self.staged().read_bytes()
        self.works(policy, server)
        self.assertEqual(waiting, self.staged().read_bytes())          # not staged again

    def test_a_connection_with_a_waiting_renewal_runs_no_openssl_once_everything_is_known(self):
        server = self.front()
        policy = self.policy(self.machine_entry(client=False))
        self.works(policy, server)
        self.advance(CLIENT_LIFETIME_DAYS - 9)
        self.works(policy, server)
        self.works(policy, server)
        calls: list[object] = []
        real = MachineAuthority._openssl
        with patch.object(MachineAuthority, "_openssl", lambda self, *args, **kwargs: calls.append(args) or real(self, *args, **kwargs)):
            self.works(policy, server)
        self.assertEqual([], calls)



if __name__ == "__main__":
    unittest.main()
