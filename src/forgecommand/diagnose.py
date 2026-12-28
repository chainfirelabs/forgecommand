"""Bounded, redacted diagnostic bundle (Stage 12C): ``forgecommand diagnose bundle --out bundle.json``.

The bundle is an uncompressed tar of small JSON documents: versions and schema, the read-only
doctor report, status with the operator rollup, configuration summaries (key names and SHA-256
only, never values), the operations ledgers, and the last audit events.  Every document passes
through ``evidence.bounded_redacted``.  It never selects prompts, transcripts, task packets,
result packets, diffs, tokens, or credentials, and audit rows contribute metadata only (their
free-text reason and details are reduced to a length and key names).  The home folder is shown as ``~`` and the
operating-system login as ``<your-name>`` in every member, so the bundle can be shared.  The whole archive is capped at 5 MB.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import re
import sqlite3
import sys
import tarfile
from contextlib import closing
from pathlib import Path
from typing import Any

from . import __version__
from .backups import CONFIG_FILES
from .config import Settings
from .database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, read_only_connection
from .errors import ConductorError, ConfigurationError
from .evidence import bounded_redacted
from .operator_commands import ACTOR_PLACEHOLDER, os_actor, suggestion_actor_placeholder

MAX_BUNDLE_BYTES = 5 * 1024 * 1024
AUDIT_EVENTS = 200
LEDGER_ROWS = 50


def _document(value: Any) -> bytes:
    return (json.dumps(bounded_redacted(value, maximum_depth=6, maximum_items=200, maximum_string=300), indent=2, sort_keys=True, default=str) + "\n").encode("utf-8")


def _scrub(value: Any, home: str, actor: re.Pattern[str] | None) -> Any:
    """HO-RUN-07: the bundle is meant to be shared, so a string shows the home folder as ``~`` and the operating-system login as
    ``<your-name>``.  Values only: key names are the program's own words."""
    if isinstance(value, str):
        if home:
            value = re.sub(re.escape(home) + r"(?=/|$|[^A-Za-z0-9._-])", "~", value)
        return actor.sub(ACTOR_PLACEHOLDER, value) if actor is not None else value
    if isinstance(value, dict):
        return {key: _scrub(item, home, actor) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item, home, actor) for item in value]
    return value


def _shareable(documents: dict[str, bytes]) -> dict[str, bytes]:
    """Every member of the bundle, with the home folder and the login replaced (see ``_scrub``)."""
    home = os.environ.get("HOME", "").rstrip("/")
    home = home if len(home) > 1 else ""
    login = os_actor()
    actor = re.compile(r"(?<![A-Za-z0-9._-])" + re.escape(login) + r"(?![A-Za-z0-9._-])") if login != "operator" else None
    shared: dict[str, bytes] = {}
    for name, data in documents.items():
        body = _scrub(json.loads(data), home, actor)
        shared[name] = (json.dumps(body, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return shared


def _config_summaries(config_dir: Path) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for name in CONFIG_FILES:
        path = config_dir / name
        if not path.is_file():
            continue
        data = path.read_bytes()
        try:
            body = json.loads(data)
            keys = sorted(str(key) for key in body) if isinstance(body, dict) else []
        except ValueError:
            keys = []
        summary[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "top_level_keys": keys}
    return summary


def _ledgers(connection: sqlite3.Connection) -> dict[str, Any]:
    result: dict[str, Any] = {"migrations": [{"version": v, "sha256": d} for v, d in sorted(MIGRATION_DIGESTS.items())]}
    for table, columns in (
        ("upgrade_records", "upgrade_id,from_version,to_version,plan_digest,controller_version,backup_name,backup_database_sha256,outcome,recorded_at,recorded_by"),
        ("backup_records", "backup_name,kind,schema_version,database_sha256,manifest_sha256,config_included,recorded_at,recorded_by"),
        ("cleanup_ledger", "cleanup_id,plan_digest,class,subject_digest,task_id,outcome,reason,recorded_at,recorded_by"),
    ):
        try:
            rows = connection.execute(f"SELECT {columns} FROM {table} ORDER BY sequence_id DESC LIMIT {LEDGER_ROWS}").fetchall()
            count = int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            result[table] = {"count": count, "latest": [dict(zip(columns.split(","), tuple(row))) for row in rows]}
        except sqlite3.Error:
            result[table] = {"count": None, "latest": []}
    return result


def _audit(connection: sqlite3.Connection, limit: int) -> list[dict[str, Any]]:
    events = []
    try:
        rows = connection.execute(
            "SELECT audit_id,occurred_at,actor,event_type,repository_id,task_id,attempt_id,reason,details_json FROM audit_events ORDER BY audit_id DESC LIMIT ?", (limit,)).fetchall()
    except sqlite3.Error:
        return []
    for row in rows:
        try:
            parsed = json.loads(row["details_json"])
            keys = sorted(parsed) if isinstance(parsed, dict) else []
        except ValueError:
            keys = []
        events.append({"audit_id": row["audit_id"], "occurred_at": row["occurred_at"], "actor": row["actor"], "event_type": row["event_type"],
                       "repository_id": row["repository_id"], "task_id": row["task_id"], "attempt_id": row["attempt_id"],
                       "reason_chars": len(str(row["reason"])), "detail_keys": keys[:30]})
    return events


def collect(root: str | Path, *, audit_events: int = AUDIT_EVENTS) -> dict[str, bytes]:
    settings = Settings.from_root(root)
    documents: dict[str, bytes] = {}
    database = Path(settings.database)
    observed: int | None = None
    if database.is_file():
        try:
            with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=5)) as peek:
                observed = int(peek.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error:
            observed = None
    documents["versions.json"] = _document({
        "controller_version": __version__, "supported_schema": CURRENT_SCHEMA_VERSION, "database_schema": observed,
        "python": sys.version.split()[0], "platform": platform.platform(), "rollout_mode": settings.rollout_mode,
        "schema_upgrade": settings.schema_upgrade})
    try:
        from .doctor import run_doctor_read_only
        documents["doctor.json"] = _document(run_doctor_read_only(root))
    except Exception as exc:  # the bundle must still be produced when the doctor cannot run
        documents["doctor.json"] = _document({"error": type(exc).__name__})
    documents["config-summary.json"] = _document(_config_summaries(Path(settings.root) / "config"))
    status: dict[str, Any] = {"available": False}
    ledgers: dict[str, Any] = {}
    audit: list[dict[str, Any]] = []
    if observed == CURRENT_SCHEMA_VERSION:
        try:
            with read_only_connection(database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
                from . import visibility
                from .operator_state import operator_view, rollup
                items, tasks_truncated = operator_view(connection, settings=settings, names=False)      # (ECO-D-224: the bundle leaves this machine, so it carries no task names)
                status = {
                    "available": True,
                    "tasks": {row["state"]: row["count"] for row in connection.execute("SELECT state,COUNT(*) count FROM tasks GROUP BY state")},
                    "switches": {row["key"]: row["value"] == "true" for row in connection.execute("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')")},
                    "operator": visibility.anonymise_operator({**rollup(items, tasks_truncated=tasks_truncated), "items": [item for item in items if item["state"] != "HEALTHY"][:50]}, visibility.FULL),
                }
                ledgers = _ledgers(connection)
                audit = _audit(connection, audit_events)
        except (ConductorError, sqlite3.Error):
            status = {"available": False, "reason": "database could not be read read-only"}
    documents["status.json"] = _document(status)
    documents["ledgers.json"] = _document(ledgers)
    documents["audit-events.json"] = _document(audit)
    backups = Path(settings.runtime_dir) / "backups"
    state_dir = database.parent
    documents["files.json"] = _document({
        "backups": sorted(p.name for p in backups.iterdir())[:100] if backups.is_dir() else [],
        "pre_migration_backups": sorted(p.name for p in state_dir.glob("*.pre-v*"))[:100] if state_dir.is_dir() else []})
    return documents


def build_bundle(root: str | Path, out: str | Path) -> dict[str, Any]:
    target = Path(out).expanduser().resolve()
    audit_events = AUDIT_EVENTS
    while True:
        with suggestion_actor_placeholder():     # suggested commands in the doctor and status documents name <your-name>, not the login
            documents = _shareable(collect(root, audit_events=audit_events))
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, data in sorted(documents.items()):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime, info.uname, info.gname = len(data), 0o600, 0, "", ""
                archive.addfile(info, io.BytesIO(data))
        if buffer.tell() <= MAX_BUNDLE_BYTES or audit_events == 0:
            break
        audit_events //= 2
    if buffer.tell() > MAX_BUNDLE_BYTES:
        raise ConfigurationError("the diagnostic bundle exceeds its 5 MB bound even without audit events")
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise ConfigurationError(f"{target} already exists; the bundle never overwrites a file") from exc
    except OSError as exc:
        raise ConfigurationError(f"cannot write {target} ({exc.strerror})") from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(buffer.getvalue())
    return {"bundle": str(target), "bytes": buffer.tell(), "members": sorted(documents), "audit_events": audit_events,
            "sha256": hashlib.sha256(buffer.getvalue()).hexdigest()}
