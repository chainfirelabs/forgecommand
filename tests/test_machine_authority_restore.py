"""B-O1: a restore that leaves the machine authority behind must not quietly make a new one (every enrolled machine pinned the old one).

The authority is never part of a backup.  While the database records a current certificate the controller refuses to create a replacement and says which folder to copy; with the
authority present, or with no certificate ever issued, nothing changes.
"""
from __future__ import annotations

import shutil
import unittest
from pathlib import Path

from forgecommand.machine_ca import AUTHORITY_DIRECTORY, MachineAuthorityError
from tests import fast_fixtures
from tests.test_machine_admin import MachineWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class MachineAuthorityRestoreTests(MachineWorld):
    def authority_dir(self) -> Path:
        return Path(self.controller.settings.database).parent / AUTHORITY_DIRECTORY

    def test_a_missing_authority_is_refused_while_certificates_are_recorded_and_nothing_is_created(self) -> None:
        self.enrolled()
        self.assertTrue((self.authority_dir() / "authority.key").is_file())
        shutil.rmtree(self.authority_dir())                          # what a restore into a fresh folder leaves
        with self.assertRaises(MachineAuthorityError) as caught:
            self.controller.create_enrollment_code("second-machine", actor="test-admin")
        message = str(caught.exception)
        self.assertIn("machine authority", message)
        self.assertIn(f"Copy the {AUTHORITY_DIRECTORY}/ folder", message)
        self.assertIn("enrolled again", message)
        self.assertFalse((self.authority_dir() / "authority.key").exists(), "no replacement authority was made")

    def test_the_listener_certificate_is_refused_the_same_way(self) -> None:
        self.enrolled()
        shutil.rmtree(self.authority_dir())
        with self.assertRaises(MachineAuthorityError):
            self.controller.enrollment.authority.server_credentials(["worker.example.test"])
        self.assertFalse(self.authority_dir().exists() and (self.authority_dir() / "authority.key").exists())

    def test_with_the_authority_present_everything_works_as_before(self) -> None:
        self.enrolled()
        issued = self.controller.create_enrollment_code("second-machine", actor="test-admin")
        self.assertTrue(issued["code"])

    def test_a_database_that_never_issued_a_certificate_still_creates_the_authority_on_first_use(self) -> None:
        self.assertFalse(self.authority_dir().exists())
        issued = self.controller.create_enrollment_code("first-machine", actor="test-admin")
        self.assertTrue(issued["code"])
        self.assertTrue((self.authority_dir() / "authority.key").is_file())


if __name__ == "__main__":
    unittest.main()
