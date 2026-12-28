"""HO-INST-02: ``doctor`` on unqualified storage says so first, with the one action that helps, not advice that cannot work there."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import config_seed, doctor
from tests import fast_fixtures

CONFIG = Path(__file__).resolve().parents[1] / "config"


class DoctorStorageTests(unittest.TestCase):
    def run_on_overlay(self) -> dict:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "state"
            fast_fixtures.copy_config(CONFIG, root / "config")      # configuration written, no database yet: the half-installed shape
            refusal = config_seed.UnsupportedStorage(filesystem="overlayfs")
            with mock.patch.object(config_seed, "check_storage", side_effect=refusal):
                return doctor.run_doctor_read_only(root)

    def test_unqualified_storage_is_the_first_blocked_line(self) -> None:
        report = self.run_on_overlay()
        first = report["checks"][0]
        self.assertEqual("storage.filesystem", first["check_id"])
        self.assertEqual("BLOCKED", first["status"])
        self.assertIn("overlayfs", first["reason"])
        self.assertIn("ext4", first["reason"])
        self.assertIn("forgecommand setup reset --plan", first["remediation"])
        self.assertEqual("BLOCKED", report["status"])

    def test_no_later_line_sends_the_person_to_a_command_that_cannot_work_on_that_storage(self) -> None:
        report = self.run_on_overlay()
        for check in report["checks"][1:]:
            if check["status"] == "BLOCKED":
                self.assertNotIn("upgrade plan", check["remediation"] or "", check["check_id"])
                self.assertNotIn("Create ", check["remediation"] or "", check["check_id"])

    def test_qualified_storage_adds_no_line(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            fast_fixtures.copy_config(CONFIG, Path(raw) / "config")
            with mock.patch.object(config_seed, "check_storage", return_value=None):
                report = doctor.run_doctor_read_only(Path(raw))
        self.assertNotIn("storage.filesystem", [check["check_id"] for check in report["checks"]])


if __name__ == "__main__":
    unittest.main()
