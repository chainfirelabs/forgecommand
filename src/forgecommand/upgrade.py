"""Explicit, backed-up schema upgrade (Stage 12C): ``upgrade plan`` and ``upgrade apply``.

``plan_upgrade`` is read-only.  ``apply_upgrade`` takes the controller lock (so a running
``serve`` blocks it), requires a quiesced controller (paused and drained, or ``--force-quiesce``),
writes a verified application backup, runs the ordinary migration runner, verifies the result,
and appends an immutable upgrade record.  Re-applying an already-upgraded database is a no-op.
"""
from __future__ import annotations

import hashlib
import hmac
import shutil
import sqlite3
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

from . import __version__
from . import operator_commands as oc
from .backups import canonical_bytes, create_backup
from .config import Settings
from .policy_store import PolicyStoreError, live_policies_body
from .controller_lock import acquire_controller_lock, lock_is_held, read_lock_owner
from .database import (
    CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database, _migration_scripts, utc_now,
)
from .errors import ConductorError, ConfigurationError, ConfirmationRequired, PolicyBlocked
from .health import probe

ROLLBACK_STATEMENT = (
    "After this upgrade the previous release cannot read the database. Do not roll the image back (or run `helm rollback`) over it. "
    "To go back, restore the application backup into a fresh root or volume with `forgecommand restore apply`."
)


def _observed_version(path: Path) -> int:
    sidecars = Path(f"{path}-wal").exists() or Path(f"{path}-shm").exists()
    uri = f"{path.as_uri()}?mode=ro" + ("" if sidecars else "&immutable=1")
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as connection:
        return int(connection.execute("PRAGMA user_version").fetchone()[0])


def _database_identity(path: Path, user_version: int) -> dict[str, Any]:
    """Which database a plan was made for, from facts inside the database (FR-26).

    The plan digest covers this, so a plan made for one database cannot be confirmed against a different database that happens to be at the
    same schema version, nor against the same database after its schema changed underneath it.  Only facts that survive a re-mount are
    used: the two SQLite version counters, a digest of the schema's own text, and the first audit row (a database's birth record).  The file's
    device and inode numbers are deliberately left out of the digest: they are assigned per mount, so a plan made in one pod would never match
    the init container of the next (observed on Kubernetes).  They are reported beside the digest for the operator to read.
    """
    sidecars = Path(f"{path}-wal").exists() or Path(f"{path}-shm").exists()
    uri = f"{path.as_uri()}?mode=ro" + ("" if sidecars else "&immutable=1")
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as connection:
        schema = hashlib.sha256(canonical_bytes([list(row) for row in connection.execute(
            "SELECT type,name,tbl_name,COALESCE(sql,'') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name")])).hexdigest()
        try:
            first = connection.execute("SELECT audit_id,occurred_at,event_type FROM audit_events ORDER BY audit_id LIMIT 1").fetchone()
        except sqlite3.Error:
            first = None
        return {"user_version": int(user_version), "sqlite_schema_version": int(connection.execute("PRAGMA schema_version").fetchone()[0]),
                "schema_sha256": schema, "first_audit": None if first is None else list(first)}


def _switches(path: Path) -> dict[str, bool]:
    sidecars = Path(f"{path}-wal").exists() or Path(f"{path}-shm").exists()
    uri = f"{path.as_uri()}?mode=ro" + ("" if sidecars else "&immutable=1")
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as connection:
            rows = connection.execute("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')").fetchall()
    except sqlite3.Error:
        rows = []
    return {key: value == "true" for key, value in rows}


def _backup_units(settings: Settings, target: Any) -> list[dict[str, Any]]:
    """USE-11: the scheduled-backup units for this root that still run another release's program (read only; none when they cannot be read)."""
    from . import backup_schedule
    try:
        return backup_schedule.release_units(Path(settings.root), target=target)
    except (ConductorError, OSError):
        return []


def plan_upgrade(settings: Settings, *, backup_target: Any = None) -> dict[str, Any]:
    """Read-only upgrade plan; never creates, opens for write, or migrates anything.

    It also lists each scheduled-backup unit for this root that still runs another release's program (``backup_units``); the confirmed change
    rewrites those still exactly as ``backup schedule apply`` wrote them.  The key, and so the digest, is unchanged when there is none.
    """
    database = Path(settings.database)
    state_dir = database.parent
    held = lock_is_held(state_dir)
    lock = {"held": held, "owner": read_lock_owner(state_dir),
            "meaning": {True: "a controller holds the lock", False: "no controller holds the lock"}.get(held, "not known: whether a controller holds the lock could not be told on this system, so treat it as running")}
    destination = Path(settings.runtime_dir) / "backups"
    if not database.is_file():
        plan: dict[str, Any] = {"status": "FRESH_INSTALL", "current_schema": None, "target_schema": CURRENT_SCHEMA_VERSION,
                                "pending_migrations": [], "non_atomic_steps": [], "controller_version": __version__}
        plan["plan_digest"] = hashlib.sha256(canonical_bytes(plan)).hexdigest()
        plan.update({"serve_lock": lock, "backup_destination": str(destination),
                     "message": "No database exists yet; the first start (or `upgrade apply`) creates schema "
                                f"{CURRENT_SCHEMA_VERSION}. Nothing to back up."})
        return plan
    try:
        current = _observed_version(database)
        identity = _database_identity(database, current)
    except (sqlite3.Error, OSError) as exc:
        raise ConfigurationError(f"the controller database cannot be read ({exc}); plan changed nothing") from exc
    if current > CURRENT_SCHEMA_VERSION:
        raise ConfigurationError(f"the database is at schema {current}, newer than this release ({CURRENT_SCHEMA_VERSION}). "
                                 "Use the release that created it. If you are going back on purpose, restore a backup made by this release: "
                                 "see Go back to the earlier release in the install guide.")
    names = {number: str(resource.name) for number, resource, _data in _migration_scripts()}
    pending = [{"version": v, "script": names[v], "sha256": MIGRATION_DIGESTS[v], "atomic": MIGRATION_STEPS[v].atomic}
               for v in range(current + 1, CURRENT_SCHEMA_VERSION + 1)]
    plan = {"status": "UP_TO_DATE" if not pending else "UPGRADE_REQUIRED", "current_schema": current, "target_schema": CURRENT_SCHEMA_VERSION,
            "pending_migrations": pending, "non_atomic_steps": [item["version"] for item in pending if not item["atomic"]],
            "controller_version": __version__, "database_identity": identity}
    units = _backup_units(settings, backup_target)
    if units:
        plan["backup_units"] = units
    plan["plan_digest"] = hashlib.sha256(canonical_bytes(plan)).hexdigest()
    usage = shutil.disk_usage(state_dir)
    needed = 2 * database.stat().st_size + 64 * 1024 * 1024
    switches = _switches(database)
    info = database.stat()
    plan.update({
        "database_file": {"st_dev": int(info.st_dev), "st_ino": int(info.st_ino), "note": "per-mount numbers, shown for reading only; not part of plan_digest"},
        "free_bytes": usage.free, "required_bytes_estimate": needed, "disk_space_sufficient": usage.free >= needed,
        "backup_destination": str(destination), "serve_lock": lock,
        "paused": switches.get("paused", False), "workers_drain": switches.get("workers_drain", False),
        "quiesced": bool(switches.get("paused") and switches.get("workers_drain")),
        "rollback_safety": ROLLBACK_STATEMENT,
    })
    if plan["non_atomic_steps"]:
        plan["warning"] = ("Migration steps " + ", ".join(f"{v:03d}" for v in plan["non_atomic_steps"]) +
                           " are not atomic; a failure there cannot roll back, which is why the application backup is mandatory.")
    plan["next"] = ([] if not pending else [
        "Pause and drain the controller (forgecommand pause; forgecommand workers drain), or pass --force-quiesce.",
        f"forgecommand upgrade apply --confirm {plan['plan_digest']}"])
    if not pending and _rewrites(plan):
        plan["next"] = [f"forgecommand upgrade apply --confirm {plan['plan_digest']}"]
    return plan


def _rewrites(plan: dict[str, Any]) -> bool:
    return any(item.get("action") == "REWRITE" for item in plan.get("backup_units") or [])


def _confirmed(plan: dict[str, Any], confirm: str | None) -> None:
    if not confirm or not hmac.compare_digest(confirm, plan["plan_digest"]):
        raise ConfirmationRequired(
            "Confirmation is required. Review the plan, then re-run with --confirm "
            f"{plan['plan_digest']} (the digest changes if the database or release changes). Nothing was changed.")


def _rewrite_units(settings: Settings, plan: dict[str, Any], target: Any, result: dict[str, Any]) -> dict[str, Any]:
    """The backup-unit part of the confirmed change; added to ``result`` only when the plan listed backup units."""
    if plan.get("backup_units"):
        from . import backup_schedule
        done = backup_schedule.rewrite_release_units(Path(settings.root), plan["backup_units"], target=target)
        result["backup_units_rewritten"] = done["rewritten"]
        if done["problems"]:
            result["backup_unit_problems"] = done["problems"]
    return result


def _up_to_date(settings: Settings, plan: dict[str, Any], confirm: str | None, target: Any) -> dict[str, Any]:
    result = {"status": "UP_TO_DATE", "schema_version": plan["current_schema"], "message": "The database is already at the supported schema; nothing was changed."}
    if not _rewrites(plan):
        return _rewrite_units(settings, plan, target, result)
    _confirmed(plan, confirm)
    result["message"] = "The database is already at the supported schema and was not changed; only the backup units the plan listed were rewritten."
    return _rewrite_units(settings, plan, target, result)


def _migrate(database: Database) -> None:  # seam: tests interrupt here
    database.migrate()


def automatic_deployment_refusal(settings: Settings) -> str | None:
    """FR-05 ``automatic_self_deployment``: why an unattended (automatic) upgrade is refused, else None.

    An upgrade replaces the controller itself, so it is not scoped to one repository: an automatic one needs EVERY configured policy
    profile to set the flag to true.  No profiles, an unreadable policy file, or one profile that does not set it all refuse.
    """
    try:
        profiles = live_policies_body(settings).get("profiles")
    except (ConfigurationError, PolicyStoreError) as exc:
        return f"the controller's policy cannot be read ({exc})"
    if not isinstance(profiles, dict) or not profiles:
        return "no policy profile is defined, so none permits automatic self-deployment"
    blocked = sorted(name for name, body in profiles.items() if not (isinstance(body, dict) and body.get("automatic_self_deployment") is True))
    if blocked:
        return f"policy profile(s) {', '.join(blocked)} do not set automatic_self_deployment to true"
    return None


def apply_upgrade(settings: Settings, *, confirm: str | None, force_quiesce: bool = False, actor: str = "operator", automatic: bool = False,
                  backup_target: Any = None) -> dict[str, Any]:
    if automatic:
        refusal = automatic_deployment_refusal(settings)
        if refusal:
            raise PolicyBlocked(
                f"An automatic upgrade is refused: {refusal}. Run `forgecommand upgrade apply --confirm {confirm or "the plan digest printed by forgecommand upgrade plan"}` yourself, or set automatic_self_deployment "
                "to true on every policy profile (forgecommand policy set flag example-profile automatic_self_deployment true). Nothing was changed.")
    state_dir = Path(settings.database).parent
    if not automatic and Path(settings.database).is_file():
        # A current database with only backup units to rewrite needs no lock: the database is not opened for writing, so a running controller is left alone.
        try:
            early = plan_upgrade(settings, backup_target=backup_target)
        except (ConductorError, OSError):
            early = None          # the locked path below reports it as before
        if early is not None and early["status"] == "UP_TO_DATE" and early.get("backup_units"):
            return _up_to_date(settings, early, confirm, backup_target)
    with acquire_controller_lock(state_dir, purpose="upgrade"):
        plan = plan_upgrade(settings, backup_target=backup_target)
        if plan["status"] == "FRESH_INSTALL":
            Database(settings.database).migrate()
            return {"status": "INITIALIZED", "schema_version": CURRENT_SCHEMA_VERSION, "next": ["Start the controller: forgecommand serve"]}
        if plan["status"] == "UP_TO_DATE":
            return _up_to_date(settings, plan, confirm, backup_target)
        _confirmed(plan, confirm)
        if not plan["disk_space_sufficient"]:
            raise ConfigurationError(f"Not enough free space for the backup and upgrade ({plan['free_bytes']} bytes free, about {plan['required_bytes_estimate']} needed). Nothing was changed.")
        if not plan["quiesced"] and not force_quiesce:
            raise ConfigurationError("The controller is not quiesced. Pause and drain it first (forgecommand pause; forgecommand workers drain), "
                                     "or pass --force-quiesce if you know no work is in flight. Nothing was changed.")
        backup = create_backup(settings, include_config=True, kind="PRE_UPGRADE", actor=actor, record=False)
        database = Database(settings.database)
        try:
            _migrate(database)
            verification_connection = database.connect()
            verification_connection.close()
        except ConductorError as exc:
            raise ConfigurationError(f"{exc} The application backup {backup['backup']} was written before the upgrade; restore it with `forgecommand restore apply` if needed.") from exc
        healthy, message = probe(settings.root)
        if not healthy:
            raise ConfigurationError(f"The upgrade ran but the post-upgrade check failed: {message}. Restore the application backup {backup['backup']}.")
        upgrade_id = f"upgrade-{uuid.uuid4().hex}"
        details = {"pending": [item["version"] for item in plan["pending_migrations"]], "non_atomic_steps": plan["non_atomic_steps"],
                   "forced_quiesce": bool(force_quiesce and not plan["quiesced"]), "post_check": message}
        import json
        with database.transaction() as connection:
            connection.execute(
                "INSERT INTO upgrade_records(upgrade_id,from_version,to_version,plan_digest,controller_version,backup_name,backup_database_sha256,outcome,recorded_at,recorded_by,details_json) "
                "VALUES(?,?,?,?,?,?,?,'APPLIED',?,?,?)",
                (upgrade_id, plan["current_schema"], CURRENT_SCHEMA_VERSION, plan["plan_digest"], __version__, backup["name"], backup["database_sha256"],
                 utc_now(), actor, json.dumps(details, sort_keys=True)))
            connection.execute(
                "INSERT OR IGNORE INTO backup_records(backup_name,kind,schema_version,database_sha256,manifest_sha256,config_included,recorded_at,recorded_by) VALUES(?,?,?,?,?,?,?,?)",
                (backup["name"], "PRE_UPGRADE", backup["schema_version"], backup["database_sha256"], backup["manifest_sha256"],
                 1 if backup["config_included"] else 0, utc_now(), actor))
            database.audit(connection, actor=actor, event_type="UPGRADE_APPLIED", reason="explicit schema upgrade applied with an application backup",
                           controller_version=__version__, policy_version="upgrade",
                           details={"upgrade_id": upgrade_id, **{k: v for k, v in details.items() if k != "post_check"}})
        result = {"status": "APPLIED", "upgrade_id": upgrade_id, "from_schema": plan["current_schema"], "to_schema": CURRENT_SCHEMA_VERSION,
                  "backup": backup["backup"], "rollback_safety": ROLLBACK_STATEMENT,
                  "next": ["Start the controller: forgecommand serve (or let the pod restart).",
                           "Review forgecommand doctor, then forgecommand resume and forgecommand workers resume when ready."]}
        return _rewrite_units(settings, plan, backup_target, result)
