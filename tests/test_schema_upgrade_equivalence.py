"""Fresh-vs-upgrade schema equivalence for every historical version (finding F-011)."""
from __future__ import annotations

import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import database as database_module
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database


def _normalize_sql(sql: str | None) -> str | None:
    if sql is None:
        return None
    sql = re.sub(r"--[^\n]*", "", sql)
    sql = re.sub(r"\s+", " ", sql).strip().rstrip(";")
    sql = re.sub(r"\s*([(),])\s*", r"\1", sql)
    return sql.lower()


def _snapshot(path: Path) -> dict[tuple[str, str], tuple[str, str | None]]:
    with sqlite3.connect(path) as connection:
        return {
            (kind, name): (table, _normalize_sql(sql))
            for kind, name, table, sql in connection.execute(
                "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
        }


def _migrate_to(path: Path, version: int) -> None:
    """Run the real ``Database.migrate`` over the first ``version`` scripts only."""
    real = database_module._migration_scripts()
    with patch.object(database_module, "_migration_scripts", lambda: [item for item in real if item[0] <= version]), \
            patch.object(database_module, "CURRENT_SCHEMA_VERSION", version):
        Database(path).migrate()


class SchemaUpgradeEquivalenceTests(unittest.TestCase):
    def test_every_historical_version_upgrades_to_the_fresh_schema(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fresh_path = root / "fresh.sqlite3"
            Database(fresh_path).migrate()
            fresh = _snapshot(fresh_path)
            self.assertGreater(len(fresh), 100)
            for version in range(1, CURRENT_SCHEMA_VERSION):
                with self.subTest(from_version=version):
                    path = root / f"upgrade-{version}.sqlite3"
                    _migrate_to(path, version)
                    with sqlite3.connect(path) as connection:
                        self.assertEqual(version, connection.execute("PRAGMA user_version").fetchone()[0])
                    Database(path).migrate()
                    with sqlite3.connect(path) as connection:
                        self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                        self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
                        self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
                    upgraded = _snapshot(path)
                    self.assertEqual(sorted(set(fresh) - set(upgraded)), [], "objects missing after upgrade")
                    self.assertEqual(sorted(set(upgraded) - set(fresh)), [], "unexpected objects after upgrade")
                    self.assertEqual(
                        [key for key in fresh if fresh[key] != upgraded[key]], [],
                        "objects whose normalized definition differs from a fresh database")


if __name__ == "__main__":
    unittest.main()
