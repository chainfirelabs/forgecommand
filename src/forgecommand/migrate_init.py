"""Explicit migrate-with-backup step for container and Kubernetes init containers.

``python -m forgecommand.migrate_init --root ROOT`` takes the controller lock,
then runs the ordinary migration runner, which writes a verified
``controller.sqlite3.pre-v<N>-*.sqlite`` backup before changing an existing
database.  It starts no controller and exits 0 only when the database is at
the schema this release expects.

Slice 12C replaces this with ``forgecommand upgrade apply --confirm`` (plan
digest, quiesce check, application backup, upgrade record); until then the
Helm chart's init container runs this module.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config import Settings
from .controller_lock import ControllerLockHeld, acquire_controller_lock
from .database import CURRENT_SCHEMA_VERSION, Database
from .errors import ConductorError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="forgecommand.migrate_init", description=__doc__.splitlines()[0])
    parser.add_argument("--root", required=True)
    args = parser.parse_args(argv)
    try:
        settings = Settings.from_root(args.root)
        database_path = Path(settings.database)
        with acquire_controller_lock(database_path.parent, purpose="migrate"):
            database = Database(database_path)
            database.migrate()
        backups = sorted(database_path.parent.glob(f"{database_path.name}.pre-v*"))
        print(f"database is at schema {CURRENT_SCHEMA_VERSION}; pre-migration backups kept: {len(backups)}")
        return 0
    except ControllerLockHeld as exc:
        print(f"forgecommand migrate: {exc}", file=sys.stderr)
        return 3
    except (ConductorError, OSError) as exc:
        # The database may be partly upgraded: the message above says which schema it is at, whether it is safe to retry,
        # and how to put the backup back. Do not shorten it below the guidance the database layer wrote.
        print(f"forgecommand migrate failed: {str(exc)[:2400]} The database may be partly upgraded; "
              "the message above says which schema it is at and how to go back.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
