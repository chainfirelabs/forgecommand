"""tests/ssh_world.py finds sshd from FORGECOMMAND_SSHD_PATH first, then /usr/sbin/sshd, then PATH."""
from __future__ import annotations

import os
import shutil
import unittest
from unittest import mock

from tests import ssh_world


class SshdPathTests(unittest.TestCase):
    def test_the_variable_wins_over_the_default_locations(self) -> None:
        self.assertEqual("/srv/example/bin/sshd", ssh_world.sshd_path({"FORGECOMMAND_SSHD_PATH": "/srv/example/bin/sshd"}))

    def test_without_the_variable_the_default_is_kept(self) -> None:
        expected = "/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else shutil.which("sshd")
        self.assertEqual(expected, ssh_world.sshd_path({}))
        self.assertEqual(expected, ssh_world.sshd_path({"FORGECOMMAND_SSHD_PATH": ""}))

    def test_with_no_default_location_sshd_comes_from_path(self) -> None:
        with mock.patch.object(os.path, "exists", return_value=False), mock.patch.object(shutil, "which", return_value="/srv/example/path/sshd"):
            self.assertEqual("/srv/example/path/sshd", ssh_world.sshd_path({}))


if __name__ == "__main__":
    unittest.main()
