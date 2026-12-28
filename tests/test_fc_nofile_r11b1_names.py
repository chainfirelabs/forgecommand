"""FC-NOFILE / R4-11 R11b1 (contract N1, N4, N5, N9): the person-facing names ``<word>_YYYY-MM-DD_HH-MM-SS[.ext]`` at the backup, database backup, set-aside and
change-record sites.  The clock is the ``current_moment`` seam; every test runs in a scratch folder."""
from __future__ import annotations

import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand import backups, file_names, setup_reset
from forgecommand.config import Settings
from tests import fast_fixtures
from tests.intent_world import IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


MOMENT = datetime(2026, 11, 11, 14, 5, 9).astimezone()


class HelperTests(unittest.TestCase):
    def test_free_person_path_skips_taken_names_and_does_not_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = file_names.free_person_path(tmp, "thing", MOMENT, "sqlite3")
            self.assertEqual("thing_2026-11-11_14-05-09.sqlite3", first.name)
            self.assertFalse(first.exists())
            first.write_text("x")
            self.assertEqual("thing_2026-11-11_14-05-09_2.sqlite3", file_names.free_person_path(tmp, "thing", MOMENT, "sqlite3").name)

    def test_free_person_path_refuses_in_a_sentence_after_99(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stem = "thing_2026-11-11_14-05-09"
            (Path(tmp) / stem).mkdir()
            for number in range(2, 100):
                (Path(tmp) / f"{stem}_{number}").mkdir()
            with self.assertRaisesRegex(file_names.FileNameError, "already 99 items"):
                file_names.free_person_path(tmp, "thing", MOMENT)

    def test_set_aside_names_old_and_new(self) -> None:
        for name in ("forgecommand.removed-2026-11-10-2035", "forgecommand-removed_2026-11-11_14-05-09", "forgecommand-removed_2026-11-11_14-05-09_2"):
            self.assertTrue(file_names.is_set_aside_name(name), name)
        for name in ("forgecommand.removed-2026-11-10", "forgecommand-removed_2026-11-11", "forgecommand", "x-removed_2026-11-11_14-05-09_100"):
            self.assertFalse(file_names.is_set_aside_name(name), name)

    def test_set_aside_name_is_slug_removed_stamp_beside_the_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "My Data.dir"
            root.mkdir()
            with patch.object(setup_reset, "_now", lambda: datetime(2026, 11, 11, 14, 5, 9)):
                target = setup_reset._set_aside_name(root)
                self.assertEqual(("my-data-dir-removed_2026-11-11_14-05-09", root.parent), (target.name, target.parent))
                target.mkdir()
                self.assertEqual("my-data-dir-removed_2026-11-11_14-05-09_2", setup_reset._set_aside_name(root).name)


class BackupNameTests(IntentWorld):
    def test_a_backup_folder_is_forgecommand_backup_with_the_local_time_and_a_second_one_takes_2(self) -> None:
        settings = Settings.from_root(self.root)
        with patch.object(file_names, "current_moment", return_value=MOMENT), patch.object(backups, "current_moment", return_value=MOMENT):
            first = backups.create_backup(settings, include_config=True)
            second = backups.create_backup(settings, include_config=True)
        self.assertEqual("forgecommand-backup_2026-11-11_14-05-09", first["name"])
        self.assertEqual("forgecommand-backup_2026-11-11_14-05-09_2", second["name"])
        self.assertTrue((Path(first["backup"]) / backups.MANIFEST_NAME).is_file())


if __name__ == "__main__":
    unittest.main()
