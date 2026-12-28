"""SOL-MAX H-05 slice h05d1a: the controller signs a model host's front (server) certificate over the report route.

A real ``MachineAuthority`` (OpenSSL) in a temporary state folder and real telemetry grants (the enrollment API) stand behind ``WorkerService.report``.

* A machine with an active grant, an ``https://`` endpoint with a literal IP, and a machine-mode TLS entry for that IP and port gets a certificate whose names, usage and life are exactly
  what the controller set (checked with OpenSSL's own reading), recorded by digest.
* Every other case (no grant, ended or expired grant, another address, plain http, another machine's or a pinned entry, any extra name in the request, a signature that does not verify)
  gets no certificate and one plain reason, and the report is still recorded.
* A second report gets the same certificate; a third of its life left, or a new key, gets a new one (the newest two stay recorded); a new grant starts the record again.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import unittest
from unittest import mock
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from forgecommand.inference_policy import InferenceNetworkPolicy
from forgecommand.machine_ca import MachineAuthority, MachineAuthorityError, RequestRefusal, fingerprint_of, machine_uri
from forgecommand.enrollment import Enrollment
from forgecommand.errors import ConfigurationError
from forgecommand.worker_protocol import validate
from forgecommand.worker_service import WorkerService
from tests.worker_world import AuthorityWorld, good_report

MACHINE, OTHER = "example-model-host", "other-model-host"
ADDRESS, PORT = "10.42.0.9", 8443
ENDPOINT = "local-model"
GRANT = {"endpoint_id": ENDPOINT, "actor": "admin", "admin": True, "reason": "serve a model through the machine's own front", "days": 120}
TLS = {"address": ADDRESS, "port": PORT, "mode": "machine", "machine_id": MACHINE}
LIFE = timedelta(days=30)


def policy(*entries: dict) -> InferenceNetworkPolicy:
    return InferenceNetworkPolicy.from_body({"private_targets": ["10.42.0.0/16"], "tls": list(entries)})


def endpoint(url: str = f"https://{ADDRESS}:{PORT}/v1"):
    return SimpleNamespace(endpoint_id=ENDPOINT, url=url, model_identity="example-provider/example-model", served_model_id="example-model", context_capacity=65536, max_output_tokens=8192)


class Settings:
    """What the report route asks of the controller's settings: one endpoint by id and the network policy."""

    def __init__(self, url: str = f"https://{ADDRESS}:{PORT}/v1", tls: tuple[dict, ...] = (TLS,)) -> None:
        self.item, self.inference_network_policy = endpoint(url), policy(*tls) if tls else None

    def endpoint(self, endpoint_id: str):
        if endpoint_id != ENDPOINT:
            raise ConfigurationError(f"unknown configured inference endpoint: {endpoint_id}")
        return self.item


def make_key(kind: str = "ec"):
    return rsa.generate_private_key(65537, 3072) if kind == "rsa" else ec.generate_private_key(ec.SECP256R1())


def make_request(key=None, *, names: tuple[x509.GeneralName, ...] = (), common_name: str = "whatever-the-host-calls-itself", tamper: bool = False) -> str:
    key = key or make_key()
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(list(names)), critical=False)
    request = builder.sign(key, hashes.SHA256())
    der = bytearray(request.public_bytes(serialization.Encoding.DER))
    if tamper:
        der[-1] ^= 0x01      # the last byte of the signature: still a well-formed request, no longer a valid proof
    body = base64.encodebytes(bytes(der)).decode("ascii")
    return f"-----BEGIN CERTIFICATE REQUEST-----\n{body}-----END CERTIFICATE REQUEST-----\n"


def ip_name(text: str = ADDRESS) -> x509.GeneralName:
    return x509.IPAddress(ipaddress.ip_address(text))


def uri_name(machine: str = MACHINE) -> x509.GeneralName:
    return x509.UniformResourceIdentifier(machine_uri(machine))


class FrontWorld(AuthorityWorld):
    def setUp(self) -> None:
        super().setUp()
        self.authority = MachineAuthority(self.state, clock=lambda: self.now)      # (the authority judges a certificate's life on the same clock the test moves)
        self.enrollment = Enrollment(self.db, self.authority, clock=lambda: self.now)
        self.who, self.other = self.machine(MACHINE), self.machine(OTHER)
        self.service = self.make_service(Settings())

    def machine(self, machine_id: str) -> dict:
        answer, _ = self.enroll(machine_id, name=machine_id)
        return self.enrollment.authenticate(fingerprint_of(answer["certificate_pem"]))

    def make_service(self, settings) -> WorkerService:
        return WorkerService(self.db, self.enrollment, self.state / "runtime", clock=lambda: self.now, settings=settings)

    def grant(self, machine: str = MACHINE) -> dict:
        return self.enrollment.grant_telemetry(machine, **GRANT)

    def report(self, request: str | None = None, *, who: dict | None = None, address: str = ADDRESS, service: WorkerService | None = None) -> dict:
        body = good_report()
        if request is not None:
            body["front_certificate_request"] = {"certificate_request": request, "address": address}
        return (service or self.service).report(who or self.who, body)

    def record_file(self, machine: str = MACHINE) -> Path:
        return self.state / "machine-ca" / "inference-fronts" / f"{machine}.json"

    def expect_refused(self, answer: dict, machine: str = MACHINE) -> str:
        self.assertTrue(answer["recorded"], "a refused certificate never fails the report")
        self.assertNotIn("front_certificate", answer)
        reason = answer["front_certificate_refused"]
        self.assertIsInstance(reason, str)
        self.assertTrue(reason.strip().endswith("."), reason)
        for word in (ADDRESS, "http", "10.42", "/v1", str(self.state)):
            self.assertNotIn(word, reason)
        self.assertFalse(self.record_file(machine).exists(), "a refusal records nothing")
        self.assertIsNone(self.authority.front_certificate_digests(machine))
        return reason

    def text(self, pem: str) -> str:
        return self.certificate_text(pem)

    def digests(self, machine: str = MACHINE):
        return self.authority.front_certificate_digests(machine)


class SigningTests(FrontWorld):
    def test_a_granted_model_host_gets_exactly_the_certificate_the_controller_sets(self) -> None:
        grant = self.grant()
        key = make_key()
        answer = self.report(make_request(key, names=(ip_name(), uri_name())))
        self.assertTrue(answer["recorded"])
        self.assertNotIn("front_certificate_refused", answer)
        item = answer["front_certificate"]
        self.assertEqual({"certificate_pem", "authority_pem", "serial", "sha256", "not_after"}, set(item))
        validate("frontCertificate", item)
        self.assertEqual(self.authority.certificate_pem(), item["authority_pem"])
        self.assertEqual(fingerprint_of(item["certificate_pem"]), item["sha256"])
        text = self.text(item["certificate_pem"])
        alt = re.search(r"X509v3 Subject Alternative Name:\s*\n\s*(.+)\n", text).group(1).strip()
        self.assertEqual(f"IP Address:{ADDRESS}, URI:{machine_uri(MACHINE)}", alt)
        usage = re.search(r"X509v3 Extended Key Usage:.*\n\s*(.+)\n", text).group(1).strip()
        self.assertEqual("TLS Web Server Authentication", usage)
        key_usage = re.search(r"X509v3 Key Usage:.*\n\s*(.+)\n", text).group(1).strip()
        self.assertEqual("Digital Signature", key_usage, "an elliptic-curve key needs no key encipherment")
        self.assertRegex(text, r"CA:FALSE")
        self.assertNotIn("CA:TRUE", text)
        self.assertEqual(f"CN={MACHINE}", re.sub(r" ?= ?", "=", re.search(r"Subject: (.+)\n", text).group(1).strip()), "the subject's name is the controller's, not the request's")
        dates = subprocess.run(["openssl", "x509", "-noout", "-startdate", "-enddate"], input=item["certificate_pem"].encode(), capture_output=True, check=True).stdout.decode().split()
        self.assertEqual(LIFE, self._date(dates, "notAfter") - self._date(dates, "notBefore"))
        self.assertEqual(self.now.date(), self._date(dates, "notBefore").date())
        self.assertEqual(format(int(item["serial"], 16), "x"), item["serial"])
        # the certificate belongs to the request's own key and chains to the authority for server use
        public = subprocess.run(["openssl", "x509", "-noout", "-pubkey"], input=item["certificate_pem"].encode(), capture_output=True, check=True).stdout
        self.assertEqual(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), public)
        checked = subprocess.run(["openssl", "verify", "-CAfile", str(self.authority.certificate_path), "-purpose", "sslserver", "-no_check_time", "/dev/stdin"],
                                 input=item["certificate_pem"].encode(), capture_output=True)
        self.assertEqual(0, checked.returncode, checked.stderr)
        # recorded: the digest, the grant, the address and port; the file is private
        self.assertEqual((grant["grant_id"], ADDRESS, PORT, frozenset({item["sha256"]})), self.digests())
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.record_file()).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.record_file().parent).st_mode))

    @staticmethod
    def _date(words: list[str], name: str) -> datetime:
        text = " ".join(words)
        match = re.search(name + r"=(\w+)\s+(\d+) (\d+:\d+:\d+) (\d+) GMT", text)
        return datetime.strptime(f"{match.group(1)} {match.group(2)} {match.group(3)} {match.group(4)}", "%b %d %H:%M:%S %Y").replace(tzinfo=UTC)

    def test_the_record_holds_serial_key_digest_and_end_for_each_certificate(self) -> None:
        self.grant()
        item = self.report(make_request())["front_certificate"]
        record = json.loads(self.record_file().read_text(encoding="utf-8"))
        self.assertEqual(1, len(record["certificates"]))
        entry = record["certificates"][0]
        self.assertEqual({"sha256", "serial", "public_key_sha256", "not_after", "certificate_pem"}, set(entry))
        self.assertEqual((item["sha256"], item["serial"], item["not_after"]), (entry["sha256"], entry["serial"], entry["not_after"]))
        self.assertRegex(entry["public_key_sha256"], r"^[0-9a-f]{64}$")

    def test_a_serial_whose_random_start_is_zero_is_stored_issued_and_read_in_one_form(self) -> None:
        """FC-M2-POLISH P1: a random serial that begins with 0 (about one time in sixteen) is stored without the leading zero, so the issued, recorded and read forms agree."""
        self.grant()
        real = secrets.token_hex
        with mock.patch("forgecommand.machine_ca.secrets.token_hex", side_effect=lambda n=None: "00" + "ab" * 14 if n == 15 else real(n)):
            item = self.report(make_request())["front_certificate"]
        self.assertEqual("ab" * 14, item["serial"])
        entry = json.loads(self.record_file().read_text(encoding="utf-8"))["certificates"][0]
        self.assertEqual(item["serial"], entry["serial"])
        read = subprocess.run(["openssl", "x509", "-noout", "-serial"], input=item["certificate_pem"].encode(), capture_output=True, check=True).stdout.decode()
        self.assertEqual(item["serial"], format(int(read.strip().split("=", 1)[1], 16), "x"))

    def test_an_rsa_key_also_gets_key_encipherment(self) -> None:
        self.grant()
        item = self.report(make_request(make_key("rsa")))["front_certificate"]
        key_usage = re.search(r"X509v3 Key Usage:.*\n\s*(.+)\n", self.text(item["certificate_pem"])).group(1).strip()
        self.assertEqual("Digital Signature, Key Encipherment", key_usage)

    def test_a_request_may_name_nothing_the_address_alone_or_the_uri_alone(self) -> None:
        self.grant()
        for names in ((), (ip_name(),), (uri_name(),), (uri_name(), ip_name())):
            answer = self.report(make_request(names=names))
            self.assertIn("front_certificate", answer, names)
            alt = re.search(r"X509v3 Subject Alternative Name:\s*\n\s*(.+)\n", self.text(answer["front_certificate"]["certificate_pem"])).group(1).strip()
            self.assertEqual(f"IP Address:{ADDRESS}, URI:{machine_uri(MACHINE)}", alt, "the controller sets both names whatever the request carried")

    def test_an_ipv4_mapped_request_address_is_judged_as_the_address_it_carries(self) -> None:
        self.grant()
        answer = self.report(make_request(), address=f"::ffff:{ADDRESS}")
        self.assertIn("front_certificate", answer)

    def test_a_report_without_the_request_gets_no_certificate_and_no_reason(self) -> None:
        self.grant()
        answer = self.report()
        self.assertTrue(answer["recorded"])
        self.assertNotIn("front_certificate", answer)
        self.assertNotIn("front_certificate_refused", answer)
        self.assertFalse(self.record_file().exists())


class RefusalTests(FrontWorld):
    def refused(self, request: str | None = None, **options) -> str:
        return self.expect_refused(self.report(request or make_request(), **options))

    def test_no_grant(self) -> None:
        reason = self.refused()
        self.assertIn("grant", reason)
        self.assertIn("administrator", reason)

    def test_another_machines_grant_does_not_help(self) -> None:
        self.grant(OTHER)
        self.refused()

    def test_a_revoked_grant(self) -> None:
        self.grant()
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        reason = self.refused()
        self.assertIn("ended", reason)
        self.assertIn("grant it again", reason)

    def test_an_expired_grant(self) -> None:
        self.enrollment.grant_telemetry(MACHINE, **{**GRANT, "days": 1})
        self.advance(days=2)
        reason = self.refused()
        self.assertIn("ended", reason)
        self.assertIn("grant it again", reason)

    def test_a_grant_that_ends_after_a_certificate_was_signed_gets_no_more(self) -> None:
        self.grant()
        self.assertIn("front_certificate", self.report(make_request()))
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        answer = self.report(make_request())
        self.assertTrue(answer["recorded"])
        self.assertNotIn("front_certificate", answer)
        self.assertIn("ended", answer["front_certificate_refused"])

    def test_a_wrong_address(self) -> None:
        self.grant()
        for address in ("10.42.0.10", "10.42.0.9.1", "not-an-address", "example.test", "::1", "10.42.0.9%eth0", "0" * 3):
            self.refused(address=address)

    def test_an_endpoint_that_is_not_https_or_has_no_literal_ip_or_port(self) -> None:
        self.grant()
        for url in (f"http://{ADDRESS}:{PORT}/v1", f"https://models.example.test:{PORT}/v1", f"https://{ADDRESS}/v1", "http://127.0.0.1:8791/v1"):
            self.refused(service=self.make_service(Settings(url)))

    def test_a_tls_entry_that_is_missing_names_another_machine_or_is_pinned(self) -> None:
        self.grant()
        pinned = {"address": ADDRESS, "port": PORT, "mode": "pinned", "pin_sha256": "a" * 64}
        for tls in ((), ({**TLS, "machine_id": OTHER},), (pinned,), ({**TLS, "port": PORT + 1},), ({**TLS, "address": "10.42.0.10"},)):
            self.refused(service=self.make_service(Settings(tls=tls)))

    def test_no_settings_at_all(self) -> None:
        self.grant()
        self.refused(service=self.make_service(None))

    def test_an_unknown_endpoint(self) -> None:
        self.enrollment.grant_telemetry(MACHINE, **{**GRANT, "endpoint_id": "no-such-endpoint"})
        self.refused()

    def test_a_request_that_asks_for_another_name(self) -> None:
        self.grant()
        for names in ((x509.DNSName("models.example.test"),), (ip_name(), x509.DNSName("models.example.test")), (ip_name("10.42.0.10"),), (ip_name(), ip_name("10.42.0.10")),
                      (uri_name(OTHER),), (x509.RFC822Name("someone@example.test"),), (x509.DNSName("localhost"), uri_name()), (ip_name("::1"),)):
            reason = self.refused(make_request(names=names))
            self.assertIn("asks for a name other than the model host's own address", reason)
            self.assertNotIn("models.example.test", reason)

    def test_a_request_whose_signature_does_not_verify(self) -> None:
        self.grant()
        reason = self.refused(make_request(tamper=True))
        self.assertIn("private key", reason)

    def test_a_request_that_is_not_a_request(self) -> None:
        self.grant()
        for text in ("-----BEGIN CERTIFICATE REQUEST-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END CERTIFICATE REQUEST-----\n", "x" * 64, make_request() + "x"):
            self.refused(text)

    def test_a_key_that_is_too_small_is_refused(self) -> None:
        self.grant()
        small = rsa.generate_private_key(65537, 2048)
        reason = self.refused(make_request(small))
        self.assertIn("too small", reason)

    def test_the_authority_itself_refuses_with_a_words_that_are_safe_to_send(self) -> None:
        with self.assertRaises(RequestRefusal):
            self.authority.ensure()
            self.authority.sign_front(make_request(names=(x509.DNSName("models.example.test"),)), MACHINE, ADDRESS)
        with self.assertRaises(MachineAuthorityError):
            self.authority.sign_front(make_request(), "local", ADDRESS)
        with self.assertRaises(RequestRefusal):
            self.authority.sign_front(make_request(), MACHINE, "models.example.test")

    def test_a_signing_failure_is_a_generic_reason_that_leaks_nothing(self) -> None:
        self.grant()
        from unittest.mock import patch
        with patch.object(MachineAuthority, "issue_front", side_effect=MachineAuthorityError(f"The certificate could not be signed (error in {self.state}/work). Nothing was recorded.")):
            reason = self.refused()
        self.assertIn("could not sign", reason)
        self.assertNotIn("work", reason)


class RenewalTests(FrontWorld):
    def test_a_second_report_gets_the_same_certificate_without_signing(self) -> None:
        self.grant()
        key = make_key()
        first = self.report(make_request(key))["front_certificate"]
        second = self.report(make_request(key))["front_certificate"]       # (a new request from the same key: the host regenerates its request each time)
        self.assertEqual(first, second)
        self.assertEqual(1, len(json.loads(self.record_file().read_text(encoding="utf-8"))["certificates"]))
        self.advance(days=19)
        third = self.report(make_request(key))["front_certificate"]
        self.assertEqual(first["serial"], third["serial"], "more than a third of its life is left")

    def test_a_re_delivery_still_checks_the_request(self) -> None:
        self.grant()
        key = make_key()
        self.assertIn("front_certificate", self.report(make_request(key)))
        for request in (make_request(key, names=(x509.DNSName("models.example.test"),)), make_request(key, tamper=True)):
            answer = self.report(request)
            self.assertTrue(answer["recorded"])
            self.assertNotIn("front_certificate", answer)
            self.assertIn("front_certificate_refused", answer)

    def test_a_third_of_the_life_left_signs_a_new_one_and_the_newest_two_are_kept(self) -> None:
        grant = self.grant()
        key = make_key()
        serials = [self.report(make_request(key))["front_certificate"]["serial"]]
        self.advance(days=21)       # 9 of 30 days left: at or under a third
        serials.append(self.report(make_request(key))["front_certificate"]["serial"])
        self.assertNotEqual(serials[0], serials[1])
        first_digest = self._digest_of(serials[0])
        grant_id, address, port, digests = self.digests()
        self.assertEqual((grant["grant_id"], ADDRESS, PORT, 2), (grant_id, address, port, len(digests)))
        self.assertIn(first_digest, digests, "the older certificate stays trusted while a connection may still use it")
        self.advance(days=21)
        serials.append(self.report(make_request(key))["front_certificate"]["serial"])
        self.assertEqual(3, len(set(serials)))
        _, _, _, digests = self.digests()
        self.assertEqual(2, len(digests))
        self.assertNotIn(first_digest, digests, "only the newest two are kept")

    def _digest_of(self, serial: str) -> str:
        for item in json.loads(self.record_file().read_text(encoding="utf-8"))["certificates"]:
            if item["serial"] == serial:
                return item["sha256"]
        raise AssertionError("no such certificate")

    def test_exactly_a_third_left_signs_a_new_one(self) -> None:
        self.grant()
        key = make_key()
        first = self.report(make_request(key))["front_certificate"]
        # not_after is the real clock plus 30 days; move the controller's clock to exactly 10 days before it
        self.now = datetime.fromisoformat(first["not_after"]) - timedelta(days=10)
        self.assertNotEqual(first["serial"], self.report(make_request(key))["front_certificate"]["serial"])

    def test_a_new_key_gets_a_new_certificate_at_once(self) -> None:
        self.grant()
        first = self.report(make_request())["front_certificate"]
        second = self.report(make_request())["front_certificate"]
        self.assertNotEqual(first["serial"], second["serial"])
        self.assertEqual({first["sha256"], second["sha256"]}, set(self.digests()[3]))

    def test_a_new_grant_drops_the_old_digests(self) -> None:
        first_grant = self.grant()
        key = make_key()
        old = self.report(make_request(key))["front_certificate"]
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        second_grant = self.grant()
        self.assertNotEqual(first_grant["grant_id"], second_grant["grant_id"])
        new = self.report(make_request(key))["front_certificate"]
        self.assertNotEqual(old["serial"], new["serial"], "a certificate signed for an ended grant is never handed out again")
        self.assertEqual((second_grant["grant_id"], ADDRESS, PORT, frozenset({new["sha256"]})), self.digests())

    def test_a_new_address_for_the_same_grant_starts_the_record_again(self) -> None:
        grant = self.grant()
        key = make_key()
        old = self.report(make_request(key))["front_certificate"]
        moved = ("10.42.0.20", PORT)
        service = self.make_service(Settings(f"https://{moved[0]}:{moved[1]}/v1", tls=({**TLS, "address": moved[0]},)))
        new = self.report(make_request(key), address=moved[0], service=service)["front_certificate"]
        self.assertNotEqual(old["serial"], new["serial"])
        self.assertEqual((grant["grant_id"], moved[0], moved[1], frozenset({new["sha256"]})), self.digests())
        self.assertIn(f"IP Address:{moved[0]}", self.text(new["certificate_pem"]))

    def test_a_new_port_for_the_same_address_keeps_the_certificate_and_updates_the_port(self) -> None:
        self.grant()
        key = make_key()
        first = self.report(make_request(key))["front_certificate"]
        service = self.make_service(Settings(f"https://{ADDRESS}:9443/v1", tls=({**TLS, "port": 9443},)))
        again = self.report(make_request(key), service=service)["front_certificate"]
        self.assertEqual(first["serial"], again["serial"])
        self.assertEqual(9443, self.digests()[2])

    def test_the_two_machines_have_records_of_their_own(self) -> None:
        self.grant()
        self.grant(OTHER)
        other_address = "10.42.0.30"
        other_service = self.make_service(Settings(f"https://{other_address}:{PORT}/v1", tls=(TLS, {"address": other_address, "port": PORT, "mode": "machine", "machine_id": OTHER})))
        mine = self.report(make_request())["front_certificate"]
        theirs = self.report(make_request(), who=self.other, address=other_address, service=other_service)["front_certificate"]
        self.assertEqual({mine["sha256"]}, set(self.digests(MACHINE)[3]))
        self.assertEqual({theirs["sha256"]}, set(self.digests(OTHER)[3]))
        self.assertIn(f"IP Address:{other_address}", self.text(theirs["certificate_pem"]))
        self.assertIn(machine_uri(OTHER), self.text(theirs["certificate_pem"]))

    def test_a_record_that_cannot_be_trusted_is_no_record(self) -> None:
        self.grant()
        key = make_key()
        first = self.report(make_request(key))["front_certificate"]
        self.record_file().write_text("{not json", encoding="utf-8")
        self.assertIsNone(self.digests())
        again = self.report(make_request(key))["front_certificate"]
        self.assertNotEqual(first["serial"], again["serial"])
        self.assertEqual({again["sha256"]}, set(self.digests()[3]))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.record_file()).st_mode))

    def test_a_record_that_is_a_link_is_never_written_through(self) -> None:
        self.grant()
        key = make_key()
        self.report(make_request(key))
        victim = self.state / "victim.txt"
        victim.write_text("keep", encoding="utf-8")
        self.record_file().unlink()
        self.record_file().symlink_to(victim)
        self.assertIsNone(self.digests(), "a link is no record")
        answer = self.report(make_request(key))
        self.assertIn("front_certificate", answer)
        self.assertEqual("keep", victim.read_text(encoding="utf-8"))
        self.assertFalse(self.record_file().is_symlink())
        self.assertEqual({answer["front_certificate"]["sha256"]}, set(self.digests()[3]))

    def test_nothing_is_returned_when_the_record_cannot_be_written(self) -> None:
        self.grant()
        from unittest.mock import patch
        with patch.object(MachineAuthority, "_write_front", side_effect=OSError("disk full")):
            answer = self.report(make_request())
        self.assertTrue(answer["recorded"])
        self.assertNotIn("front_certificate", answer)
        self.assertIn("front_certificate_refused", answer)
        self.assertNotIn("disk", answer["front_certificate_refused"])
        self.assertIsNone(self.digests())

    def test_the_accessor_reads_only(self) -> None:
        self.assertIsNone(self.digests())
        self.assertIsNone(self.digests("Not A Machine"))
        self.assertFalse((self.state / "machine-ca" / "inference-fronts").exists())


class ProtocolTests(FrontWorld):
    def test_the_report_schema_accepts_the_request_and_nothing_extra(self) -> None:
        body = good_report()
        body["front_certificate_request"] = {"certificate_request": make_request(), "address": ADDRESS}
        validate("report", body)
        for bad in ({"certificate_request": make_request()}, {"address": ADDRESS}, {"certificate_request": make_request(), "address": ADDRESS, "port": 1},
                    {"certificate_request": "short", "address": ADDRESS}, {"certificate_request": make_request(), "address": "x" * 46}, "text"):
            with self.assertRaises(Exception):
                validate("report", {**good_report(), "front_certificate_request": bad})

    def test_the_reply_item_is_strict(self) -> None:
        self.grant()
        item = self.report(make_request())["front_certificate"]
        validate("frontCertificate", item)
        for change in ({"extra": 1}, {"serial": "XYZ"}, {"sha256": "abc"}, {"certificate_pem": "short"}):
            with self.assertRaises(Exception):
                validate("frontCertificate", {**item, **change})
        for key in item:
            with self.assertRaises(Exception):
                validate("frontCertificate", {name: value for name, value in item.items() if name != key})

    def test_a_report_with_a_front_request_is_still_recorded_and_carries_the_other_facts(self) -> None:
        self.grant()
        answer = self.report(make_request())
        self.assertEqual({"schema_version", "state", "recorded", "telemetry_challenge", "grants", "front_certificate", "front_certificate_accepted", "process_group_optin"}, set(answer))      # (PX-R9 S1.1: the opt-in member is in every answer)


if __name__ == "__main__":
    unittest.main()
