"""SOL-MAX H-05 slice h05d2b1: the model host's front key, certificate request and kept certificate, and the front facts read from a report answer.

A real ``MachineAuthority`` (OpenSSL) and the real report route stand behind a ``FrontIdentity``; nothing listens on any port.

* The key is made once, privately; the request names nothing and is accepted by the controller's own ``issue_front`` end to end.
* A certificate is wanted when none is kept, the address changed, the key or the chain no longer fits, or a third of its life is left.
* A certificate that is not for this key, this address, this authority, or that has ended is refused whole and the one kept stays.
* A malformed item in a report answer is dropped on its own and never raises.
"""
from __future__ import annotations

import copy
import os
import stat
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand.errors import ConfigurationError
from forgecommand.machine_ca import MachineAuthority, fingerprint_of
from forgecommand.worker.front_identity import MAX_REFUSED_CHARACTERS, FrontIdentity, FrontReply, parse_front_reply
from forgecommand.worker_protocol import validate

from tests.test_front_certificate import ADDRESS, MACHINE, FrontWorld
from tests.worker_world import good_report

OTHER_ADDRESS = "10.42.0.10"


class FrontWorkerWorld(FrontWorld):
    def setUp(self) -> None:
        super().setUp()
        self.grant()
        self.identity = FrontIdentity(Path(self.temp.name) / "worker" / "front")

    def ask(self, identity: FrontIdentity | None = None, address: str = ADDRESS) -> tuple[dict, FrontReply]:
        request = (identity or self.identity).make_request(address)
        body = good_report()
        body["front_certificate_request"] = request
        answer = self.service.report(self.who, body)
        return answer, parse_front_reply(answer)

    def now_real(self, **delta: int) -> datetime:
        """This machine's clock for needs_certificate: certificates carry the system's dates, the controller's clock is the test's."""
        return datetime.now(UTC) + timedelta(**delta)

    def kept(self) -> tuple[bytes, bytes, bytes]:
        return tuple(path.read_bytes() for path in (self.identity.key_path, self.identity.certificate_path, self.identity.authority_path))     # type: ignore[return-value]

    def get_and_keep(self) -> dict:
        _, reply = self.ask()
        self.assertIsNotNone(reply.certificate)
        self.identity.store(reply.certificate, ADDRESS)
        return reply.certificate


class RequestTests(FrontWorkerWorld):
    def test_the_key_is_made_once_privately_and_kept(self) -> None:
        self.assertFalse(self.identity.key_path.exists())
        first = self.identity.make_request(ADDRESS)
        key = self.identity.key_path.read_bytes()
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.identity.key_path).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.identity.directory).st_mode))
        second = self.identity.make_request(ADDRESS)
        self.assertEqual(key, self.identity.key_path.read_bytes(), "the key is made once")
        self.assertEqual(self.public(first["certificate_request"]), self.public(second["certificate_request"]))
        self.assertEqual([], [name for name in os.listdir(self.identity.directory) if name.startswith(".")], "no scratch file is left behind")

    @staticmethod
    def public(request: str) -> bytes:
        return subprocess.run(["openssl", "req", "-noout", "-pubkey"], input=request.encode(), capture_output=True, check=True).stdout

    def test_the_request_fits_the_protocol_and_names_nothing(self) -> None:
        body = self.identity.make_request(ADDRESS)
        self.assertEqual({"certificate_request", "address"}, set(body))
        validate("frontCertificateRequest", body)
        self.assertEqual(ADDRESS, body["address"])
        text = subprocess.run(["openssl", "req", "-noout", "-text"], input=body["certificate_request"].encode(), capture_output=True, check=True).stdout.decode()
        self.assertNotIn("Subject Alternative Name", text)
        self.assertIn("ecdsa-with-SHA256", text)
        self.assertIn("prime256v1", text)
        self.assertNotIn("PRIVATE", body["certificate_request"])

    def test_the_address_is_written_as_the_controller_reads_it(self) -> None:
        self.assertEqual(ADDRESS, self.identity.make_request("::ffff:" + ADDRESS)["address"])
        self.assertEqual("fd00::9", self.identity.make_request("FD00:0:0:0:0:0:0:9")["address"])

    def test_an_address_that_is_not_a_literal_ip_is_refused_before_anything_is_made(self) -> None:
        for bad in ("example.test", "", "10.42.0.9%eth0", "10.42.0", 7, None):
            with self.assertRaises(ConfigurationError, msg=repr(bad)) as caught:
                self.identity.make_request(bad)    # type: ignore[arg-type]
            self.assertIn("literal IP address", str(caught.exception))
        self.assertFalse(self.identity.directory.exists())

    def test_the_controller_accepts_the_request_end_to_end(self) -> None:
        answer, reply = self.ask()
        self.assertTrue(answer["recorded"])
        self.assertNotIn("front_certificate_refused", answer)
        self.assertIsNotNone(reply.certificate)
        self.assertIsNone(reply.refused)
        self.assertEqual(fingerprint_of(reply.certificate["certificate_pem"]), reply.certificate["sha256"])
        # the certificate is for the key made here
        public = subprocess.run(["openssl", "x509", "-noout", "-pubkey"], input=reply.certificate["certificate_pem"].encode(), capture_output=True, check=True).stdout
        mine = subprocess.run(["openssl", "pkey", "-in", str(self.identity.key_path), "-pubout"], capture_output=True, check=True).stdout
        self.assertEqual(mine, public)

    def test_a_key_that_cannot_be_read_is_not_replaced(self) -> None:
        self.identity.make_request(ADDRESS)
        self.identity.key_path.write_text("not a key\n", encoding="ascii")
        with self.assertRaises(ConfigurationError) as caught:
            self.identity.make_request(ADDRESS)
        self.assertIn("cannot be read as a key", str(caught.exception))
        self.assertEqual("not a key\n", self.identity.key_path.read_text(encoding="ascii"))

    def test_a_linked_key_or_folder_is_refused(self) -> None:
        self.identity.make_request(ADDRESS)
        real = self.identity.key_path.with_name("real.key")
        os.rename(self.identity.key_path, real)
        os.symlink(real, self.identity.key_path)
        with self.assertRaises(ConfigurationError):
            self.identity.make_request(ADDRESS)
        linked = FrontIdentity(Path(self.temp.name) / "linked")
        os.symlink(self.identity.directory, linked.directory)
        with self.assertRaises(ConfigurationError) as caught:
            linked.make_request(ADDRESS)
        self.assertIn("real folder", str(caught.exception))


class KeepingTests(FrontWorkerWorld):
    def test_a_certificate_the_controller_signed_is_kept_with_its_authority(self) -> None:
        item = self.get_and_keep()
        self.assertEqual(item["certificate_pem"].strip(), self.identity.certificate_path.read_text(encoding="ascii").strip())
        self.assertEqual(item["authority_pem"].strip(), self.identity.authority_path.read_text(encoding="ascii").strip())
        self.assertEqual(self.authority.certificate_pem().strip(), self.identity.authority_path.read_text(encoding="ascii").strip())
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.identity.key_path).st_mode))
        self.assertEqual([], [name for name in os.listdir(self.identity.directory) if name.startswith(".")])

    def test_the_trusted_authority_fingerprint_is_checked_when_given(self) -> None:
        _, reply = self.ask()
        trusted = fingerprint_of(self.authority.certificate_pem())
        self.identity.store(reply.certificate, ADDRESS, authority_sha256=trusted)
        self.assertTrue(self.identity.certificate_path.is_file())

    def refuse(self, item, address: str = ADDRESS, *, word: str, **keywords) -> None:
        before = self.kept()
        with self.assertRaises(ConfigurationError) as caught:
            self.identity.store(item, address, **keywords)
        message = str(caught.exception)
        self.assertIn(word, message)
        self.assertIn("was not kept", message)
        self.assertNotIn("PRIVATE", message)
        self.assertEqual(before, self.kept(), "a refused certificate leaves the kept files as they were")

    def test_a_certificate_for_another_key_is_refused_and_the_old_one_kept(self) -> None:
        self.get_and_keep()
        stranger = FrontIdentity(Path(self.temp.name) / "stranger")
        _, reply = self.ask(stranger)
        self.assertIsNotNone(reply.certificate)
        self.refuse(reply.certificate, word="front key")

    def test_a_certificate_for_another_address_is_refused_and_the_old_one_kept(self) -> None:
        item = self.get_and_keep()
        self.advance(days=21)      # (a new certificate is signed for the same key)
        _, reply = self.ask()
        self.assertNotEqual(item["sha256"], reply.certificate["sha256"])
        self.refuse(reply.certificate, OTHER_ADDRESS, word="address")

    def test_a_certificate_from_another_authority_is_refused_when_the_trusted_one_is_known(self) -> None:
        self.get_and_keep()
        other = MachineAuthority(Path(self.temp.name) / "other-state")
        other.ensure()
        signed = other.sign_front(self.identity.make_request(ADDRESS)["certificate_request"], MACHINE, ADDRESS)
        item = {"certificate_pem": signed.pem, "authority_pem": other.certificate_pem(), "serial": signed.serial, "sha256": signed.sha256, "not_after": signed.not_after}
        self.refuse(item, word="authority", authority_sha256=fingerprint_of(self.authority.certificate_pem()))

    def test_a_certificate_that_does_not_chain_to_the_authority_it_came_with_is_refused(self) -> None:
        self.get_and_keep()
        other = MachineAuthority(Path(self.temp.name) / "other-state")
        other.ensure()
        signed = other.sign_front(self.identity.make_request(ADDRESS)["certificate_request"], MACHINE, ADDRESS)
        item = {"certificate_pem": signed.pem, "authority_pem": self.authority.certificate_pem(), "serial": signed.serial, "sha256": signed.sha256, "not_after": signed.not_after}
        self.refuse(item, word="signed by the authority")

    def test_a_certificate_that_is_not_for_server_use_is_refused(self) -> None:
        self.get_and_keep()
        request = self.identity.make_request(ADDRESS)["certificate_request"]
        signed = self.authority.sign_client(request, MACHINE)       # (a client certificate for the same key: no address, wrong usage)
        item = {"certificate_pem": signed.pem, "authority_pem": self.authority.certificate_pem(), "serial": signed.serial, "sha256": signed.sha256, "not_after": signed.not_after}
        self.refuse(item, word="address")

    def test_a_certificate_that_is_not_the_one_described_is_refused(self) -> None:
        self.get_and_keep()
        _, reply = self.ask()
        self.refuse({**reply.certificate, "sha256": "0" * 64}, word="not the one it described")
        self.refuse({**reply.certificate, "serial": "1"}, word="serial")

    def test_a_certificate_that_has_ended_is_refused(self) -> None:
        self.get_and_keep()
        _, reply = self.ask()
        self.refuse(reply.certificate, word="already ended", now=self.now_real(days=31))

    def test_text_that_is_not_one_certificate_is_refused(self) -> None:
        item = self.get_and_keep()
        self.refuse({**item, "certificate_pem": item["certificate_pem"] + item["certificate_pem"]}, word="single certificate")
        self.refuse({**item, "authority_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}, word="signed by the authority")

    def test_an_item_that_does_not_follow_the_protocol_is_refused(self) -> None:
        item = self.get_and_keep()
        for bad in ({**item, "extra": "x"}, {key: value for key, value in item.items() if key != "serial"}, {**item, "serial": "XYZ"}, {}):
            self.refuse(bad, word="does not follow the protocol")

    def test_no_key_means_nothing_is_kept(self) -> None:
        other = FrontIdentity(Path(self.temp.name) / "never-asked")
        _, reply = self.ask()
        with self.assertRaises(ConfigurationError) as caught:
            other.store(reply.certificate, ADDRESS)
        self.assertIn("no front key", str(caught.exception))
        self.assertFalse(other.certificate_path.exists())


class RenewalTests(FrontWorkerWorld):
    def test_a_certificate_is_wanted_until_one_is_kept(self) -> None:
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real()))
        self.identity.make_request(ADDRESS)
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real()), "a key alone is not a certificate")
        self.get_and_keep()
        self.assertFalse(self.identity.needs_certificate(ADDRESS, self.now_real()))

    def test_a_third_of_its_life_left_is_the_controllers_rule(self) -> None:
        self.get_and_keep()
        self.assertFalse(self.identity.needs_certificate(ADDRESS, self.now_real(days=19)))
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real(days=21)))
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real(days=31)), "an ended one is wanted again")

    def test_a_clock_without_a_zone_is_taken_as_utc(self) -> None:
        self.get_and_keep()
        self.assertFalse(self.identity.needs_certificate(ADDRESS, datetime.now(UTC).replace(tzinfo=None)))

    def test_a_changed_address_wants_a_new_certificate(self) -> None:
        self.get_and_keep()
        self.assertTrue(self.identity.needs_certificate(OTHER_ADDRESS, self.now_real()))
        self.assertFalse(self.identity.needs_certificate("::ffff:" + ADDRESS, self.now_real()), "the same address in another spelling")
        self.assertTrue(self.identity.needs_certificate("not an address", self.now_real()))

    def test_a_key_that_no_longer_matches_wants_a_new_certificate(self) -> None:
        self.get_and_keep()
        os.replace(self.identity.key_path, self.identity.key_path.with_name("old.key"))
        FrontIdentity(self.identity.directory).make_request(ADDRESS)       # (a new key)
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real()))

    def test_unreadable_or_missing_files_want_a_new_certificate(self) -> None:
        self.get_and_keep()
        self.identity.certificate_path.write_text("garbage\n", encoding="ascii")
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real()))
        self.get_and_keep()
        self.assertFalse(self.identity.needs_certificate(ADDRESS, self.now_real()))
        self.identity.authority_path.unlink()
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real()))
        self.get_and_keep()
        self.identity.key_path.write_text("garbage\n", encoding="ascii")
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real()))

    def test_an_authority_that_does_not_fit_the_certificate_wants_a_new_certificate(self) -> None:
        self.get_and_keep()
        other = MachineAuthority(Path(self.temp.name) / "other-state")
        other.ensure()
        self.identity.authority_path.write_text(other.certificate_pem(), encoding="ascii")
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real()))

    def test_a_renewal_keeps_the_key_and_the_new_certificate_replaces_the_old(self) -> None:
        old = self.get_and_keep()
        key = self.identity.key_path.read_bytes()
        self.advance(days=21)
        self.assertTrue(self.identity.needs_certificate(ADDRESS, self.now_real(days=21)))
        _, reply = self.ask(address=ADDRESS)
        self.assertNotEqual(old["sha256"], reply.certificate["sha256"])
        self.identity.store(reply.certificate, ADDRESS)
        self.assertEqual(key, self.identity.key_path.read_bytes())
        self.assertEqual(reply.certificate["sha256"], fingerprint_of(self.identity.certificate_path.read_text(encoding="ascii")))
        self.assertFalse(self.identity.needs_certificate(ADDRESS, self.now_real()), "(the new certificate carries the system's dates, so it is fresh now)")


class ReplyTests(unittest.TestCase):
    ITEM = {"certificate_pem": "-----BEGIN CERTIFICATE-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n-----END CERTIFICATE-----\n",
            "authority_pem": "-----BEGIN CERTIFICATE-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n-----END CERTIFICATE-----\n",
            "serial": "3fa9", "sha256": "a" * 64, "not_after": "2026-12-01T00:00:00+00:00"}

    def test_the_three_facts_are_read(self) -> None:
        reply = parse_front_reply({"front_certificate": self.ITEM, "front_certificate_refused": "Not now.", "inference_client_serial": "3FA9"})
        self.assertEqual(self.ITEM, reply.certificate)
        self.assertEqual("Not now.", reply.refused)
        self.assertEqual("3fa9", reply.client_serial)

    def test_the_staged_serial_is_read_and_a_bad_one_is_dropped_with_the_active_kept(self) -> None:
        reply = parse_front_reply({"inference_client_serial": "AA", "inference_client_staged_serial": "0x0BB"})
        self.assertEqual(("aa", "bb"), (reply.client_serial, reply.staged_serial))
        for bad in ("zz", "", 7, None, ["bb"], "1" * 90):
            reply = parse_front_reply({"inference_client_serial": "aa", "inference_client_staged_serial": bad})
            self.assertEqual(("aa", None), (reply.client_serial, reply.staged_serial), repr(bad))
        reply = parse_front_reply({"inference_client_serial": "aa", "inference_client_staged_serial": "00AA"})
        self.assertIsNone(reply.staged_serial, "a staged serial equal to the active one is dropped")

    def test_a_serial_is_normalised(self) -> None:
        self.assertEqual("3fa9", parse_front_reply({"inference_client_serial": "0x03FA9"}).client_serial)
        self.assertEqual("3fa9", parse_front_reply({"inference_client_serial": " 003fA9 "}).client_serial)

    def test_an_answer_without_front_facts_has_none(self) -> None:
        self.assertEqual(FrontReply(None, None, None), parse_front_reply({"state": "APPROVED", "recorded": True}))

    def test_malformed_answers_are_dropped_never_raised(self) -> None:
        for answer in (None, 7, "x", [], [self.ITEM], b"bytes"):
            self.assertEqual(FrontReply(None, None, None), parse_front_reply(answer), repr(answer))

    def test_each_malformed_item_is_dropped_on_its_own(self) -> None:
        good_serial = {"inference_client_serial": "ff"}
        for item in ("text", 7, [], {}, {**self.ITEM, "extra": 1}, {**self.ITEM, "serial": "ZZ"}, {**self.ITEM, "sha256": "short"}, {**self.ITEM, "serial": 5},
                     {key: value for key, value in self.ITEM.items() if key != "authority_pem"}, {**self.ITEM, "certificate_pem": "x" * 9000}):
            reply = parse_front_reply({"front_certificate": item, **good_serial})
            self.assertIsNone(reply.certificate, repr(item)[:80])
            self.assertEqual("ff", reply.client_serial, "a bad certificate does not take the serial with it")

    def test_a_bad_serial_is_dropped_and_the_certificate_kept(self) -> None:
        for serial in ("zz", "", "0", "0x", 5, None, ["ff"], "f" * 81, {"a": 1}):
            reply = parse_front_reply({"front_certificate": self.ITEM, "inference_client_serial": serial})
            self.assertIsNone(reply.client_serial, repr(serial))
            self.assertEqual(self.ITEM, reply.certificate)

    def test_the_refusal_is_text_only_and_length_capped(self) -> None:
        long = parse_front_reply({"front_certificate_refused": "word " * 1000}).refused
        self.assertLessEqual(len(long), MAX_REFUSED_CHARACTERS)
        self.assertTrue(long.startswith("word word"))
        shown = parse_front_reply({"front_certificate_refused": "one\x1b[31m\n\ttwo\x00"}).refused
        self.assertEqual("one [31m two", shown, "control characters become spaces")
        for bad in ("", "   ", "\x00\x01", 5, None, ["no"], {"a": 1}):
            self.assertIsNone(parse_front_reply({"front_certificate_refused": bad}).refused, repr(bad))

    def test_the_answer_is_not_changed(self) -> None:
        answer = {"front_certificate": dict(self.ITEM), "inference_client_serial": "ABC"}
        before = copy.deepcopy(answer)
        parse_front_reply(answer)
        self.assertEqual(before, answer)


if __name__ == "__main__":
    unittest.main()
