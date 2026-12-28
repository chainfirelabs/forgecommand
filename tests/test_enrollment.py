"""Stage 18a: enrolling a machine end to end with the real OpenSSL tool: codes, the authority, the signed certificate, quarantine, approval, refusal, revocation and renewal."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import sqlite3
import unittest
from pathlib import Path

from forgecommand.enrollment import (INVALID_CODE, EnrollmentError, MachineRefused, code_text, parse_code, self_test_refusal)
from forgecommand.machine_ca import MachineAuthority, MachineAuthorityError, fingerprint_of
from tests.worker_world import AuthorityWorld, check, good_report


class CodeTests(AuthorityWorld):
    def test_a_code_carries_the_authority_fingerprint_and_only_its_secrets_hash_is_stored(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        token, secret, fingerprint = parse_code(issued["code"])
        self.assertEqual(self.authority.fingerprint(), fingerprint)
        self.assertEqual(fingerprint, fingerprint_of(self.authority.certificate_pem()))
        self.assertEqual(3600, issued["valid_for_seconds"])
        row = self.db.query("SELECT * FROM enrollment_codes WHERE token_id=?", (token,))[0]
        self.assertEqual(hashlib.sha256(secret.encode()).hexdigest(), row["secret_sha256"])
        dump = json.dumps([dict(item) for item in self.db.query("SELECT * FROM enrollment_codes")]) + json.dumps([dict(item) for item in self.db.query("SELECT details_json FROM audit_events")])
        self.assertNotIn(secret, dump, "the secret is shown once and never stored or audited")
        self.assertEqual(f"fcw1.{token}.{secret}.{fingerprint}", issued["code"])
        self.assertEqual(code_text(token, secret, fingerprint), issued["code"])

    def test_the_authority_is_created_on_first_use_with_private_files(self) -> None:
        self.assertFalse(self.authority.exists())
        self.enrollment.create_code("example-machine", actor="admin")
        self.assertTrue(self.authority.exists())
        self.assertEqual(0o700, self.authority.root.stat().st_mode & 0o777)
        self.assertEqual(0o600, self.authority.key_path.stat().st_mode & 0o777)

    def test_codes_can_be_listed_revoked_and_are_per_machine(self) -> None:
        first = self.enrollment.create_code("example-machine", actor="admin")
        with self.assertRaisesRegex(EnrollmentError, "already an unused code"):
            self.enrollment.create_code("example-machine", actor="admin")
        listed = self.enrollment.list_codes()
        self.assertEqual(("ACTIVE", "example-machine"), (listed[0]["state"], listed[0]["machine_id"]))
        self.assertNotIn("secret", json.dumps(listed))
        self.enrollment.revoke_code(first["token_id"], actor="admin", reason="mistake")
        self.assertEqual("REVOKED", self.enrollment.list_codes()[0]["state"])
        with self.assertRaisesRegex(EnrollmentError, "already revoked"):
            self.enrollment.revoke_code(first["token_id"], actor="admin", reason="again")
        self.enrollment.create_code("example-machine", actor="admin")        # a fresh one is fine once the old one is revoked

    def test_the_lifetime_is_bounded_and_the_machine_id_is_checked(self) -> None:
        with self.assertRaisesRegex(EnrollmentError, "between 1 minute and 7 days"):
            self.enrollment.create_code("example-machine", actor="admin", ttl_seconds=5)
        with self.assertRaisesRegex(MachineAuthorityError, "reserved"):
            self.enrollment.create_code("local", actor="admin")
        with self.assertRaises(MachineAuthorityError):
            self.enrollment.create_code("Example Machine", actor="admin")

    def test_an_expired_code_is_listed_as_expired_and_refused(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin", ttl_seconds=120)
        self.advance(seconds=121)
        self.assertEqual("EXPIRED", self.enrollment.list_codes()[0]["state"])
        from tests.worker_world import request_for
        with self.assertRaisesRegex(EnrollmentError, "expired"):
            self.enrollment.enroll(issued["code"], request_for(self.worker_dir()), good_report())
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities"))

    def test_malformed_and_wrong_codes_get_the_same_plain_answer(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        token, secret, fingerprint = parse_code(issued["code"])
        from tests.worker_world import request_for
        request = request_for(self.worker_dir())
        for bad in ("nonsense", code_text(token, "z" * 16, fingerprint), code_text("zzzzzz", secret, fingerprint), 42):
            with self.assertRaises(EnrollmentError) as caught:
                self.enrollment.enroll(bad, request, good_report())
            self.assertEqual(INVALID_CODE, str(caught.exception))

    def test_a_code_made_for_another_authority_is_refused(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        token, secret, _ = parse_code(issued["code"])
        from tests.worker_world import request_for
        with self.assertRaisesRegex(EnrollmentError, "different machine authority"):
            self.enrollment.enroll(code_text(token, secret, "e" * 64), request_for(self.worker_dir()), good_report())


class EnrollTests(AuthorityWorld):
    def test_enrollment_end_to_end_ends_quarantined_with_a_controller_stamped_certificate(self) -> None:
        answer, identity = self.enroll()
        self.assertEqual(("example-machine", "QUARANTINED"), (answer["machine_id"], answer["state"]))
        self.assertTrue(identity.has_certificate())
        self.assertEqual(0o600, identity.key_path.stat().st_mode & 0o777, "the machine's key is private to its user")
        text = self.certificate_text(answer["certificate_pem"])
        self.assertRegex(text, r"Subject: CN ?= ?example-machine")
        self.assertIn("URI:forgecommand://machine/example-machine", text)
        self.assertIn("TLS Web Client Authentication", text)
        self.assertNotIn("TLS Web Server Authentication", text)
        self.assertIn("CA:FALSE", text)
        row = self.db.query("SELECT * FROM machine_identities")[0]
        self.assertEqual(("QUARANTINED", "NONE", None), (row["state"], row["qualification"], row["approval_json"]))
        self.assertEqual("example-model", json.loads(row["endpoints_json"])[0]["served_model_id"])
        certificate = self.db.query("SELECT * FROM machine_certificates")[0]
        self.assertEqual(fingerprint_of(answer["certificate_pem"]), certificate["cert_sha256"])
        self.assertEqual("CURRENT", certificate["state"])
        used = self.db.query("SELECT state FROM enrollment_codes")[0]["state"]
        self.assertEqual("USED", used)
        events = [item["event_type"] for item in self.db.query("SELECT event_type FROM machine_identity_events")]
        self.assertEqual(["ENROLLED"], events)
        self.assertTrue(self.db.query("SELECT 1 FROM audit_events WHERE event_type='MACHINE_ENROLLED'"))

    def test_the_machine_key_never_leaves_the_machine(self) -> None:
        _, identity = self.enroll()
        secret_bytes = identity.key_path.read_bytes()
        marker = base64.b64decode(b"".join(secret_bytes.splitlines()[1:-1]))[:24]
        dump = b"".join(bytes(str(tuple(item)), "utf-8") for table in ("machine_identities", "machine_certificates", "machine_identity_events", "audit_events")
                        for item in self.db.query(f"SELECT * FROM {table}"))
        self.assertNotIn(marker, dump)
        self.assertNotIn(b"PRIVATE KEY", dump)

    def test_a_request_that_carries_its_own_subject_and_usages_gets_only_the_controllers(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        work = Path(self.temp.name) / "evil"
        work.mkdir()
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(work / "k")], check=True, capture_output=True)
        asked = subprocess.run(
            ["openssl", "req", "-new", "-key", str(work / "k"), "-subj", "/CN=another-machine/O=administrators", "-addext", "extendedKeyUsage=serverAuth,codeSigning",
             "-addext", "subjectAltName=DNS:evil.example,URI:forgecommand://machine/another-machine", "-addext", "basicConstraints=critical,CA:TRUE"],
            check=True, capture_output=True).stdout.decode()
        answer = self.enrollment.enroll(issued["code"], asked, good_report())
        text = self.certificate_text(answer["certificate_pem"])
        self.assertRegex(text, r"Subject: CN ?= ?example-machine")
        for forbidden in ("another-machine", "administrators", "evil.example", "Code Signing", "TLS Web Server Authentication", "CA:TRUE"):
            self.assertNotIn(forbidden, text)
        self.assertIn("URI:forgecommand://machine/example-machine", text)
        self.assertIn("TLS Web Client Authentication", text)

    def test_a_request_that_does_not_prove_its_key_is_refused(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        from tests.worker_world import request_for
        request = request_for(self.worker_dir())
        der = bytearray(base64.b64decode("".join(request.splitlines()[1:-1])))
        der[-3] ^= 0xFF                                           # damage the signature at the end of the request
        lines = base64.b64encode(bytes(der)).decode()
        tampered = "-----BEGIN CERTIFICATE REQUEST-----\n" + "\n".join(lines[i:i + 64] for i in range(0, len(lines), 64)) + "\n-----END CERTIFICATE REQUEST-----\n"
        with self.assertRaisesRegex(MachineAuthorityError, "does not prove"):
            self.enrollment.enroll(issued["code"], tampered, good_report())
        self.assertEqual("ACTIVE", self.db.query("SELECT state FROM enrollment_codes")[0]["state"], "a refused request does not use the code up")
        with self.assertRaises(MachineAuthorityError):
            self.enrollment.enroll(issued["code"], "not a request", good_report())

    def test_a_code_works_once(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        from tests.worker_world import request_for
        request = request_for(self.worker_dir())
        self.enrollment.enroll(issued["code"], request, good_report())
        with self.assertRaisesRegex(EnrollmentError, "already been used"):
            self.enrollment.enroll(issued["code"], request, good_report())
        self.assertEqual(1, len(self.db.query("SELECT * FROM machine_identities")))

    def test_a_revoked_code_is_refused(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        self.enrollment.revoke_code(issued["token_id"], actor="admin", reason="wrong machine")
        from tests.worker_world import request_for
        with self.assertRaisesRegex(EnrollmentError, "was revoked"):
            self.enrollment.enroll(issued["code"], request_for(self.worker_dir()), good_report())

    def test_a_machine_without_the_sandbox_is_refused_with_a_plain_reason_and_may_try_again(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        from tests.worker_world import request_for
        request = request_for(self.worker_dir())
        for missing, words in (("sandbox", "sandbox"), ("network", "network restriction"), ("read_only_root", "read-only")):
            report = good_report()
            report["self_test"][missing] = check(False, "user namespaces are disabled")
            with self.assertRaises(EnrollmentError) as caught:
                self.enrollment.enroll(issued["code"], request, report)
            self.assertIn(words, str(caught.exception))
            self.assertIn("user namespaces are disabled", str(caught.exception))
            self.assertIn("self-test", str(caught.exception), "the message says what to do next")
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities"))
        self.assertEqual("ACTIVE", self.db.query("SELECT state FROM enrollment_codes")[0]["state"])
        self.assertEqual(3, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='MACHINE_ENROLLMENT_REFUSED'")))
        self.enrollment.enroll(issued["code"], request, good_report())     # fixed, and the same code works
        self.assertIsNone(self_test_refusal(good_report()["self_test"]))

    def test_an_old_openssl_is_refused_plainly_and_nothing_is_created(self) -> None:
        def old(argv, data):
            return subprocess.CompletedProcess(list(argv), 0, b"OpenSSL 1.1.1w  11 Sep 2023\n", b"")
        authority = MachineAuthority(self.state / "old", runner=old)
        with self.assertRaises(MachineAuthorityError) as caught:
            authority.ensure()
        self.assertIn("3.0 or later", str(caught.exception))
        self.assertIn("1.1.1", str(caught.exception))
        self.assertFalse(authority.exists())

    def test_a_report_that_does_not_fit_the_protocol_is_refused(self) -> None:
        issued = self.enrollment.create_code("example-machine", actor="admin")
        from forgecommand.worker_protocol import ProtocolError
        from tests.worker_world import request_for
        report = good_report()
        report["facts"]["unexpected"] = "x"
        with self.assertRaises(ProtocolError):
            self.enrollment.enroll(issued["code"], request_for(self.worker_dir()), report)


    def test_an_out_of_date_authority_is_a_plain_refusal_and_the_code_is_not_used(self) -> None:
        from datetime import timedelta
        from tests.worker_world import request_for
        issued = self.enrollment.create_code("example-machine", actor="admin")
        real = self.authority._clock
        self.authority._clock = lambda: real() + timedelta(days=4000)
        with self.assertRaisesRegex(MachineAuthorityError, "Check this machine's clock"):
            self.enrollment.enroll(issued["code"], request_for(self.worker_dir()), good_report())
        self.assertEqual("ACTIVE", self.db.query("SELECT state FROM enrollment_codes")[0]["state"])
        self.assertEqual([], self.db.query("SELECT * FROM machine_identities"))
        self.assertEqual([], self.db.query("SELECT * FROM machine_certificates"))
        self.authority._clock = real                                          # the same code still works once the clock is right
        answer = self.enrollment.enroll(issued["code"], request_for(self.worker_dir()), good_report())
        self.assertEqual("QUARANTINED", answer["state"])


class AuthenticationTests(AuthorityWorld):
    def test_a_known_certificate_is_accepted_and_contact_is_recorded(self) -> None:
        answer, _ = self.enroll()
        fingerprint = fingerprint_of(answer["certificate_pem"])
        who = self.enrollment.authenticate(fingerprint)
        self.assertEqual(("example-machine", "QUARANTINED", False), (who["machine_id"], who["state"], who["approval_pending"]))
        self.assertIsNotNone(self.db.query("SELECT last_contact_at FROM machine_identities")[0]["last_contact_at"])

    def test_an_unknown_or_missing_certificate_is_refused(self) -> None:
        self.enroll()
        for value in (None, "", "f" * 64):
            with self.assertRaises(MachineRefused):
                self.enrollment.authenticate(value)

    def test_an_expired_certificate_is_refused_on_the_controllers_clock(self) -> None:
        answer, _ = self.enroll()
        fingerprint = fingerprint_of(answer["certificate_pem"])
        self.enrollment.authenticate(fingerprint)
        self.advance(days=29)
        self.enrollment.authenticate(fingerprint)          # still inside its 30 days
        self.advance(days=2)
        with self.assertRaises(MachineRefused) as caught:
            self.enrollment.authenticate(fingerprint)
        self.assertEqual("expired", caught.exception.reason)

    def test_a_revoked_machine_is_refused_on_its_next_request(self) -> None:
        answer, _ = self.enroll()
        fingerprint = fingerprint_of(answer["certificate_pem"])
        self.enrollment.authenticate(fingerprint)
        result = self.enrollment.revoke("example-machine", actor="admin", reason="lost the laptop")
        self.assertEqual("REVOKED", result["state"])
        with self.assertRaises(MachineRefused) as caught:
            self.enrollment.authenticate(fingerprint)
        self.assertEqual("revoked", caught.exception.reason)
        with self.assertRaisesRegex(EnrollmentError, "already revoked"):
            self.enrollment.revoke("example-machine", actor="admin", reason="again")
        self.assertEqual(["REVOKED"], [item["state"] for item in self.db.query("SELECT state FROM machine_certificates")])

    def test_a_refused_machine_is_refused_everywhere(self) -> None:
        answer, _ = self.enroll()
        self.enrollment.refuse("example-machine", actor="operator", reason="not ours")
        with self.assertRaises(MachineRefused) as caught:
            self.enrollment.authenticate(fingerprint_of(answer["certificate_pem"]))
        self.assertEqual("machine_refused", caught.exception.reason)
        with self.assertRaisesRegex(EnrollmentError, "cannot be approved"):
            self.enrollment.approve("example-machine", actor="operator", admin=False, trust_zone="restricted", repositories=["acme/app"], concurrency=1)

    def test_renewal_over_a_valid_certificate_supersedes_the_old_one_when_the_new_one_is_used(self) -> None:
        answer, identity = self.enroll()
        old = fingerprint_of(answer["certificate_pem"])
        renewal = identity.make_request(renewal=True)
        renewed = self.enrollment.renew("example-machine", renewal)
        new = fingerprint_of(renewed["certificate_pem"])
        self.assertNotEqual(old, new)
        identity.store_certificate(renewed["certificate_pem"], renewed=True)
        self.assertEqual("example-machine", self.enrollment.authenticate(old)["machine_id"], "the old one still works until the new one is first used")
        self.advance(seconds=10)
        self.enrollment.authenticate(new)
        with self.assertRaises(MachineRefused) as caught:
            self.enrollment.authenticate(old)
        self.assertEqual("superseded", caught.exception.reason)
        self.assertEqual(["CERTIFICATE_RENEWED", "ENROLLED"], sorted(item["event_type"] for item in self.db.query("SELECT event_type FROM machine_identity_events")))


class LostRenewalTests(AuthorityWorld):
    def test_two_lost_renewal_answers_do_not_lock_the_machine_out(self) -> None:
        answer, identity = self.enroll()
        first = fingerprint_of(answer["certificate_pem"])
        self.enrollment.authenticate(first)
        for _ in range(3):          # the answers are lost: the machine never gets or uses them; the third would exceed the limit without the fix
            self.advance(seconds=10)
            self.enrollment.renew("example-machine", identity.make_request(renewal=True), self.serial_of(first))
        current = self.db.query("SELECT COUNT(*) n FROM machine_certificates WHERE state='CURRENT'")[0]["n"]
        self.assertEqual(2, current)
        self.assertEqual(2, self.db.query("SELECT COUNT(*) n FROM machine_certificates WHERE state='SUPERSEDED'")[0]["n"])
        audits = self.db.query("SELECT details_json FROM audit_events WHERE event_type='MACHINE_CERTIFICATES_SUPERSEDED_UNUSED'")
        self.assertTrue(audits and json.loads(audits[-1]["details_json"])["superseded"])

    def test_a_renewal_from_an_older_superseded_certificate_is_still_refused_when_the_limit_is_reached(self) -> None:
        answer, identity = self.enroll()
        old = fingerprint_of(answer["certificate_pem"])
        renewed = self.enrollment.renew("example-machine", identity.make_request(renewal=True), self.serial_of(old))
        new = fingerprint_of(renewed["certificate_pem"])
        self.advance(seconds=10)
        self.enrollment.authenticate(new)               # the old certificate is superseded now
        self.enrollment.renew("example-machine", identity.make_request(renewal=True), self.serial_of(new))
        self.enrollment.renew("example-machine", identity.make_request(renewal=True), None)    # (no presenting certificate supersedes nothing)
        with self.assertRaisesRegex(EnrollmentError, "waiting to be used"):
            self.enrollment.renew("example-machine", identity.make_request(renewal=True), self.serial_of(old))

    def serial_of(self, fingerprint: str) -> str:
        return str(self.db.query("SELECT serial FROM machine_certificates WHERE cert_sha256=?", (fingerprint,))[0]["serial"])


class ApprovalTests(AuthorityWorld):
    def approve(self, machine_id: str = "example-machine", **changes: object) -> dict:
        values = {"actor": "operator", "admin": False, "trust_zone": "restricted", "repositories": ["acme/app"], "concurrency": 2}
        values.update(changes)
        return self.enrollment.approve(machine_id, **values)

    def test_approval_is_recorded_and_waits_for_the_test_job(self) -> None:
        self.enroll()
        result = self.approve()
        self.assertEqual(("QUARANTINED", "PENDING"), (result["state"], result["qualification"]))
        row = self.db.query("SELECT * FROM machine_identities")[0]
        self.assertEqual("QUARANTINED", row["state"])
        approval = json.loads(row["approval_json"])
        self.assertEqual(("restricted", ["acme/app"], 2, "operator"), (approval["trust_zone"], approval["repositories"], approval["concurrency"], approval["approved_by"]))
        listed = self.enrollment.machines()[0]
        self.assertEqual("waiting for its test job", listed["status"])
        with self.assertRaisesRegex(EnrollmentError, "test job has not finished"):
            self.approve()

    def test_only_an_administrator_can_mark_a_machine_managed(self) -> None:
        self.enroll()
        with self.assertRaisesRegex(EnrollmentError, "Only an administrator can mark a machine as managed"):
            self.approve(trust_zone="managed")
        self.assertEqual("waiting for approval", self.enrollment.machines()[0]["status"])
        self.approve(trust_zone="managed", admin=True, actor="admin")
        self.assertEqual("managed", json.loads(self.db.query("SELECT approval_json FROM machine_identities")[0][0])["trust_zone"])

    def test_approval_checks_what_it_is_given(self) -> None:
        self.enroll()
        for changes, words in (({"repositories": []}, "at least one repository"), ({"concurrency": 0}, "between 1 and 64"), ({"trust_zone": "friendly"}, "managed .* or restricted"),
                               ({"network_zone": "moon"}, "network zone"), ({"repositories": ["acme/app", "acme/app"]}, "at least one repository")):
            with self.assertRaisesRegex(EnrollmentError, words):
                self.approve(**changes)
        with self.assertRaisesRegex(EnrollmentError, "does not know the repository"):
            self.approve(known_repositories=lambda _: False)
        with self.assertRaisesRegex(EnrollmentError, "No machine called"):
            self.approve(machine_id="never-enrolled")
        self.assertEqual("waiting for approval", self.enrollment.machines()[0]["status"])

    def test_the_summary_and_detail_views_carry_what_a_person_needs_and_no_secret(self) -> None:
        self.enroll()
        detail = self.enrollment.machine("example-machine")
        self.assertEqual("waiting for approval", detail["status"])
        self.assertEqual("example-model", detail["endpoints"][0]["served_model_id"])
        self.assertTrue(detail["self_test"]["sandbox"]["ok"])
        self.assertEqual("CURRENT", detail["certificates"][0]["state"])
        self.assertEqual("ENROLLED", detail["events"][0]["event_type"])
        text = json.dumps(detail)
        self.assertNotIn("PRIVATE", text)
        self.assertNotIn("BEGIN CERTIFICATE", text)
        self.assertEqual(["example-machine"], [item["machine_id"] for item in self.enrollment.pending()])

    def test_revoking_withdraws_offered_work_and_names_what_was_running(self) -> None:
        self.enroll()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('mt-1','MACHINE_TEST','example-machine','mt-1','r-1','OFFERED','m',?,?,'t')", ("a" * 40, "b" * 64))
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,offered_at) VALUES('mt-2','MACHINE_TEST','example-machine','mt-2','r-2','ACCEPTED','m',?,?,'t')", ("a" * 40, "b" * 64))
        result = self.enrollment.revoke("example-machine", actor="admin", reason="gone")
        self.assertEqual(["mt-1"], result["withdrawn"])
        self.assertEqual(["mt-2"], [item["job_id"] for item in result["running"]])
        states = {item["job_id"]: item["state"] for item in self.db.query("SELECT job_id,state FROM worker_jobs")}
        self.assertEqual({"mt-1": "WITHDRAWN", "mt-2": "ACCEPTED"}, states)


if __name__ == "__main__":
    unittest.main()
