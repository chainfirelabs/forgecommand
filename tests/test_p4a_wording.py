"""Row 11e P4a: backup and restore digests in full, the emergency address from the real port, the sign-in return address before sign-in is on, and the missing dashboard address named first."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from forgecommand import intents, render
from tests import fast_fixtures
from tests.oidc_world import OidcWorld

FULL = "0123456789abcdef" * 4


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FullDigests(unittest.TestCase):
    def test_backup_create_and_verify_print_the_full_digests_in_words(self) -> None:
        created = render.render(("backup",), {"backup": "/x/forgecommand-backup_1", "name": "forgecommand-backup_1", "schema_version": 3, "config_included": True,
                                              "database_sha256": FULL, "manifest_sha256": FULL[::-1]})
        self.assertIn(f"Database digest in full: {FULL}", created)
        self.assertIn(f"Manifest digest in full: {FULL[::-1]}", created)
        verified = render.render(("backup",), {"verified": True, "backup": "b", "schema_version": 3, "file_count": 2, "config_included": False, "database_sha256": FULL, "manifest_sha256": FULL})
        self.assertIn(f"Database digest in full: {FULL}", verified)

    def test_restore_plan_and_apply_print_the_full_plan_digest(self) -> None:
        plan = render.render(("restore", "plan"), {"plan_digest": FULL, "database_sha256": FULL, "next": []})
        self.assertIn(f"Plan digest in full: {FULL}", plan)
        applied = render.render(("restore", "apply"), {"restored_into": "/r", "plan_digest": FULL, "next": []})
        self.assertIn(f"Plan digest in full: {FULL}", applied)


class EmergencyAddress(unittest.TestCase):
    def test_the_address_uses_the_recorded_port_and_a_neutral_fallback_when_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            self.assertIsNone(intents.emergency_address(folder))
            intents.write_loopback_record(folder, port=9123)
            self.assertEqual("http://127.0.0.1:9123/admin", intents.emergency_address(folder))
            record = Path(folder) / intents.LOOPBACK_RECORD
            record.write_text(json.dumps({"port": 9124, "pid": 2 ** 22 + 12345}))      # a dead process's record is not believed
            self.assertIsNone(intents.emergency_address(folder))
            intents.write_loopback_record(folder, port=9125)
            intents.clear_loopback_record(folder)
            self.assertFalse(record.exists())
        self.assertNotEqual(os.getpid(), 0)

    def test_init_text_names_the_given_address(self) -> None:
        text = render.render(("admin", "emergency", "init"), {"status": "CREATED", "passphrase": "x y z", "address": "http://127.0.0.1:9123/admin"})
        self.assertIn("http://127.0.0.1:9123/admin", text)
        self.assertNotIn("8765", text)


class OidcShowOff(unittest.TestCase):
    def test_show_while_off_gives_the_return_address_or_says_how_to_set_a_dashboard_address(self) -> None:
        known = render.render(("sign-in", "oidc", "show"), {"configured": False, "redirect_addresses": ["https://dash.example.test/sign-in"]})
        self.assertIn("https://dash.example.test/sign-in", known)
        unknown = render.render(("sign-in", "oidc", "show"), {"configured": False, "redirect_addresses": []})
        self.assertIn("--api-allow-origin", unknown)
        self.assertIn("no dashboard address is allowed", unknown)


class MissingDashboardAddress(OidcWorld):
    def test_a_test_without_a_dashboard_address_names_that_first_and_sends_no_token_request(self) -> None:
        report = self.service.oidc.test(self.config, origin=None)
        self.assertFalse(report["ok"])
        failed = [step for step in report["steps"] if not step["ok"]]
        self.assertEqual(["Dashboard address"], [step["name"] for step in failed])
        self.assertIn("--api-allow-origin", failed[0]["message"])
        self.assertNotIn("invalid_client", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
