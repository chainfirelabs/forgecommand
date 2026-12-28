"""SOL-MAX H-05 h05g2a: the Admin intent ``admin.certificates.renew``.

A preview of ``listener`` shows the plan and a digest; confirming with that digest renews (a new fingerprint in ``list_certificates``, an audit record); a digest that no longer matches
is refused; ``machine-ca``, ``front:`` and ``pin:`` targets are blocked with the command's own words; with no controller in this process the preview is blocked; an operator is refused.
Real OpenSSL in a temporary controller root.  Each test names the mutant it fails under.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import certificates_cli
from forgecommand.config import Settings
from forgecommand.machine_ca import MachineAuthority, fingerprint_of
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_certificates_cli import CONFIG, HOST
from tests.test_front_certificate import ADDRESS, make_request


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RenewFromTheAdminPage(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "controller.json").write_text(json.dumps(CONFIG))
        self.settings = Settings.from_root(self.root)
        state = Path(self.settings.database).parent
        authority = MachineAuthority(state)
        authority.ensure()
        authority.server_credentials(["worker.example.test"])
        authority.inference_client_credentials(HOST)
        authority.issue_front(make_request(), HOST, ADDRESS, 8443, "grant-1")
        trust = state / "inference-trust"
        trust.mkdir()
        (trust / f"{fingerprint_of(authority.certificate_pem())}.pem").write_text(authority.certificate_pem())
        stub = SimpleNamespace(settings=self.settings)
        self.service.admin.machine_controller = lambda: stub
        self.assertEqual(200, self.start_session()[0])

    def fingerprints(self) -> dict[str, str]:
        listed = certificates_cli.list_certificates(self.settings)
        return {row["id"]: row["sha256"] for row in listed["certificates"]}

    def confirm(self, device: str, target: str, digest: str, key: str = "renew-1") -> tuple[int, dict]:
        envelope = self.service.new_envelope("admin.certificates.renew", target, {}, idempotency_key=key, precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_the_preview_shows_the_plan_and_a_digest(self) -> None:
        before = self.fingerprints()["listener"]
        status, shown = self.preview("alex-phone", "admin.certificates.renew", "listener")
        self.assertEqual(200, status, shown)
        preview = shown["preview"]
        self.assertIsNone(preview["blocked"])
        self.assertEqual("Renew the certificate", preview["confirm_label"])
        self.assertIn(before[:16], preview["changes"][0])           # mutant: leave the fingerprint out of the first change -> missing
        self.assertIn("a new certificate", preview["changes"][0])
        self.assertIn("90 days", " ".join(preview["changes"]))      # mutant: drop plan["what_changes"] from the preview -> missing
        self.assertRegex(shown["precondition_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(before, self.fingerprints()["listener"])    # a preview changes nothing

    def test_confirming_with_the_previewed_digest_renews_and_records_it(self) -> None:
        before = self.fingerprints()
        status, shown = self.preview("alex-phone", "admin.certificates.renew", "listener")
        self.assertEqual(200, status, shown)
        status, body = self.confirm("alex-phone", "listener", shown["precondition_digest"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        after = self.fingerprints()
        self.assertNotEqual(before["listener"], after["listener"])                 # mutant: execute returns without calling confirm_renewal -> same fingerprint
        self.assertEqual(after["listener"], body["result"]["new_sha256"])
        self.assertEqual(before["machine-ca"], after["machine-ca"])                # nothing else is touched
        records = list(Path(self.settings.runtime_dir).rglob("record.json"))
        self.assertEqual(1, len(records))
        record = json.loads(records[0].read_text())
        self.assertEqual(("completed", "listener"), (record["status"], record["id"]))
        self.assertTrue(record["actor"])                                          # mutant: actor passed as an empty name -> refused before renewing

    def test_a_digest_made_before_the_certificate_changed_is_refused(self) -> None:
        status, shown = self.preview("alex-phone", "admin.certificates.renew", "listener")
        self.assertEqual(200, status, shown)
        MachineAuthority(Path(self.settings.database).parent).renew_listener()      # someone else renews first
        changed = self.fingerprints()["listener"]
        status, body = self.confirm("alex-phone", "listener", shown["precondition_digest"])
        self.assertNotEqual(200, status, body)                                       # mutant: facts without plan_digest (a constant) -> the stale digest is accepted
        self.assertEqual(changed, self.fingerprints()["listener"])

    def test_a_certificate_that_is_not_renewed_here_is_blocked_with_the_commands_words(self) -> None:
        for target, words in (("machine-ca", "not renewed from here"), (f"front:{HOST}", "model host's own certificate"), ("pin:" + "0" * 64, "not one it issued")):
            with self.subTest(target=target):
                status, shown = self.preview("alex-phone", "admin.certificates.renew", target)
                self.assertEqual(200, status, shown)
                self.assertIn(words, shown["preview"]["blocked"])                    # mutant: _certificate_plan returns no problem sentence -> blocked is empty
                status, body = self.confirm("alex-phone", target, shown["precondition_digest"], key="renew-" + target[:8])
                self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)

    def test_a_target_that_is_not_a_certificate_id_is_refused(self) -> None:
        for target in ("everything", "inference-client:bad id!"):
            with self.subTest(target=target):
                status, body = self.preview("alex-phone", "admin.certificates.renew", target)
                self.assertEqual(400, status, body)                                  # mutant: _v_certificate accepts any target -> 200

    def test_with_no_controller_in_this_process_the_preview_is_blocked_in_words(self) -> None:
        self.service.admin.machine_controller = lambda: None
        status, shown = self.preview("alex-phone", "admin.certificates.renew", "listener")
        self.assertEqual(200, status, shown)
        self.assertIn("not running in this process", shown["preview"]["blocked"])    # mutant: facts/preview raise on settings None -> 500 instead
        status, body = self.confirm("alex-phone", "listener", shown["precondition_digest"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)

    def test_an_operator_is_refused_the_preview_and_the_change(self) -> None:
        self.assertEqual(403, self.preview("team-phone", "admin.certificates.renew", "listener")[0])      # mutant: register the intent outside the admin-change list -> not 403
        before = self.fingerprints()["listener"]
        status, shown = self.preview("alex-phone", "admin.certificates.renew", "listener")
        status, _body = self.confirm("team-phone", "listener", shown["precondition_digest"], key="renew-op")
        self.assertEqual(403, status)
        self.assertEqual(before, self.fingerprints()["listener"])


if __name__ == "__main__":
    unittest.main()
