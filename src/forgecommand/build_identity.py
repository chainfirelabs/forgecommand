"""The running controller's release identity (D-013).

One digest over the installed ``forgecommand`` package: every ``*.py``, ``*.sql``, ``*.json`` and ``*.in`` file (sorted
by package-relative path, ``__pycache__`` excluded) contributes its path and its own SHA-256.  Any code, migration, schema,
template or contract change therefore changes the build, so a qualification bound to one build is stale after a release change.
Computed once per process: the installed package does not change under a running controller.
"""
from __future__ import annotations

import hashlib
import sqlite3
import sys
from functools import lru_cache
from importlib import metadata
from pathlib import Path
from typing import Any

from . import __version__

BUILD_SUFFIXES = (".py", ".sql", ".json", ".in")


def compute_build_digest() -> str:
    """SHA-256 over the sorted (relative path, per-file SHA-256) listing of the installed package."""
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for path in sorted((item for item in root.rglob("*") if item.is_file() and item.suffix in BUILD_SUFFIXES and "__pycache__" not in item.parts),
                       key=lambda item: item.relative_to(root).as_posix()):
        digest.update(f"{path.relative_to(root).as_posix()}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode("utf-8"))
    return digest.hexdigest()


@lru_cache(maxsize=1)
def controller_build() -> str:
    """The running build, computed once per process.  Tests fix it by patching ``compute_build_digest`` and clearing this cache."""
    return compute_build_digest()


NOT_RECORDED = "not recorded"
NOT_INSTALLED = "not installed"
# The run-time distributions named in deploy/wheelhouse/runtime.lock (a test keeps the two lists equal).
RUNTIME_DISTRIBUTIONS = ("attrs", "jsonschema", "pyrsistent")


def release_record(prefix: str | None = None) -> tuple[str, str]:
    """The release id and source commit the install wrote, as (release id, source commit).

    ``install.sh`` puts the environment at ``<release folder>/venv`` and writes ``<release folder>/INSTALLED`` once the install is finished: a source install
    records ``release_id`` and ``source_commit`` there, a bundle install records ``release_id`` only (the commit is not recorded), and a container image has
    no such file.  Whatever is missing is reported as "not recorded".
    """
    record: dict[str, str] = {}
    try:
        text = (Path(prefix or sys.prefix).parent / "INSTALLED").read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        text = ""
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            record.setdefault(key.strip(), value.strip())
    release_id = record.get("release_id") or NOT_RECORDED
    commit = record.get("source_commit") or NOT_RECORDED
    return release_id, (NOT_RECORDED if commit == "none" else commit)


def distribution_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for name in RUNTIME_DISTRIBUTIONS:
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = NOT_INSTALLED
    return versions


def build_identity() -> dict[str, Any]:
    """The read-only document ``forgecommand qualification build-identity`` prints for an operator binding a new record.

    ``controller_build`` and ``version`` are the contract a qualification record binds to; the other fields say what the install holds.
    """
    release_id, source_commit = release_record()
    return {"controller_build": controller_build(), "version": __version__, "release_id": release_id, "source_commit": source_commit,
            "distributions": distribution_versions(), "python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version}
