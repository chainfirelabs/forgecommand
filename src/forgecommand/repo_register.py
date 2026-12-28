"""``forgecommand repo add``: register a repository without editing ``config/repositories.json`` by hand.

* Plain ``repo add PATH`` only proposes an entry (``repositories.discover_repository``); it writes nothing.
* ``--plan`` prints the entry, the registry as it is and as it would be, and a digest bound to the registry file's bytes and to every input.
* ``--confirm DIGEST`` recomputes everything from the file and the checkout as they are now and refuses on any difference, then writes the
  registry atomically (temporary file in the same directory, fsync, rename), keeping the file's mode, and checks that it loads.
* Defaults: ``policy_profile`` is the controller's ``workspace_policy_profile`` (it must exist in the policies file) and ``credential_profile``
  is ``none`` (no credential is attached).  Both can be named with flags.
* The running controller reads the registry once when it starts, so the command refuses while a controller holds its lock.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import logging
import os
import re
import shlex
import sqlite3
import stat
import subprocess
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import checkout_layout
from . import model_change as mc
from . import policy_store
from .config import Settings
from .controller_lock import ControllerLock, ControllerLockHeld, acquire_controller_lock
from .errors import ConductorError
from .file_names import create_person_path
from .gitops import GitCoordinator
from .repositories import SUPPORTED_PROVIDERS, RepositoryRegistry, discover_repository

DIGEST = re.compile(r"[0-9a-f]{64}")
REPOSITORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}")
PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
DEFAULT_CREDENTIAL_PROFILE = "none"
VISIBILITIES = ("public", "private", "internal")
LOG = logging.getLogger(__name__)
RECORD_DIRECTORY = "repo-add"
TOP_KEYS = {"schema_version", "version", "repositories"}
ENTRY_KEYS = {"provider", "owner_or_namespace", "remote_url", "authoritative_remote", "local_checkout", "default_branch", "visibility",
              "network_requirement", "credential_profile", "policy_profile", "integration_strategy", "publication_targets"}


FOLDER_CHANGED_AFTER = "the folder changed while the registry was written; the registry was put back; "      # PX1h-2b F3r15: the abandon reason's opening, so the journal adds an Admin notice
FOLDER_CHANGED_BEFORE_WRITE = "the folder changed before the registry was written; the registry was not changed; "      # PX1h-2b-R3 S4: the in-write refusal's opening, so the journal adds an Admin notice too


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(code, what, why, nxt)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _render(body: dict[str, Any]) -> bytes:
    return (json.dumps(body, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def _owner_and_name(remote_url: str, checkout: Path) -> tuple[str, str]:
    """Owner (namespace) and project name read from the remote's path; ``local`` and the folder name when the remote has no usable path."""
    text = remote_url.strip()
    path = text.split("://", 1)[1].split("/", 1)[1] if "://" in text and "/" in text.split("://", 1)[1] else text.split(":", 1)[1] if ":" in text else ""
    parts = [part for part in path.strip("/").removesuffix(".git").split("/") if part]
    if len(parts) >= 2:
        return "/".join(parts[:-1]), parts[-1]
    return "local", checkout.name


def check_registry_form(path: Path, body: Any) -> None:
    """The form this command knows: schema_version 1.0, only the known top-level keys and entry fields.  Refuses anything else (also used to judge a saved copy)."""
    if not isinstance(body, dict) or set(body) - TOP_KEYS or body.get("schema_version") != "1.0" or not isinstance(body.get("repositories"), dict):
        raise _no("REGISTRY_UNKNOWN_FORM", f"The repository registry {path} is not in the form this command knows (schema_version 1.0 with only version and repositories).",
                  "Rewriting it could drop fields it does not understand.", "run: forgecommand setup restore repositories (it shows the saved copy it would put back and writes nothing until you confirm), then run this again.")
    for key, value in body["repositories"].items():
        if not isinstance(value, dict) or set(value) - ENTRY_KEYS:
            unknown = sorted(set(value) - ENTRY_KEYS) if isinstance(value, dict) else ["(not an object)"]
            raise _no("REGISTRY_UNKNOWN_FIELDS", f"The registered repository {key!r} has fields this command does not know: {', '.join(unknown)}.",
                      "Rewriting the file could drop them.", "run: forgecommand setup restore repositories (it shows the saved copy it would put back and writes nothing until you confirm), then run this again.")


def read_registry(path: Path) -> tuple[bytes | None, dict[str, Any], os.stat_result | None]:
    """The registry file's bytes and parsed body; a missing file is an empty registry.  Refuses a link, an unparsable file and unknown fields."""
    try:
        status = path.lstat()
    except FileNotFoundError:
        return None, {"schema_version": "1.0", "version": "unregistered", "repositories": {}}, None
    except OSError as exc:
        raise _no("REGISTRY_UNREADABLE", f"The repository registry {path} could not be read.", f"{exc.strerror or type(exc).__name__}.", "check --root and the file's permissions.") from exc
    if not stat.S_ISREG(status.st_mode):
        raise _no("REGISTRY_NOT_REGULAR", f"{path} is not a regular file.", "Replacing it atomically would break a link and leave its target stale.", "replace the link with the file it points to, then run again.")
    try:
        data = path.read_bytes()
        body = json.loads(data.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise _no("REGISTRY_UNREADABLE", f"The repository registry {path} does not parse.", f"{type(exc).__name__}. Nothing was changed so a damaged file is never made worse.", "run: forgecommand setup restore repositories (it shows the saved copy it would put back and writes nothing until you confirm), then run this again.") from exc
    check_registry_form(path, body)
    return data, body, status


def check_id_never_used(settings: Settings, repository_id: str) -> None:
    """S1: an id that has any cloud-access event or profile assignment in the controller's database is refused, although no registry entry exists.

    Both ledgers are keyed by id and outlive the registry entry, so a re-added id would silently get the old cloud grant and the old profile back.  The database is read
    through its own read-only connection, the same way when the controller runs and when it is stopped; no database yet means no history; any other failure to read it refuses.
    """
    database = Path(settings.database)
    if not database.exists():
        return
    found: list[str] = []
    try:
        connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=5)
        try:
            for table, label in (("repository_cloud_events", "a cloud-access grant or revoke"), ("repository_profile_assignments", "a policy profile assignment")):
                try:
                    if connection.execute(f"SELECT 1 FROM {table} WHERE repository_id=? LIMIT 1", (repository_id,)).fetchone() is not None:  # noqa: S608 - the table names are the two constants above
                        found.append(label)
                except sqlite3.OperationalError as exc:
                    if "no such table" not in str(exc):
                        raise
        finally:
            connection.close()
    except sqlite3.Error:
        raise _no("REUSED_ID", f"The controller's history for the id {repository_id!r} could not be read.", "An old cloud grant or profile for an id would silently apply again, so an id is only used once its history is known to be empty.",
                  "check that the controller's database is readable, then run this again.") from None
    if found:
        raise _no("REUSED_ID", f"The id {repository_id!r} was used before: the controller holds {' and '.join(found)} for it.",
                  "An old cloud grant or a weaker profile would silently apply again to whatever is registered under that id.",
                  "choose a new id (--id) for this checkout.")


def no_git_refusal(path: str, root: str | None = None) -> mc.ModelChangeRefusal:
    """H5 for the command line: the question, Option A in the words that fit here, and Option B's exact commands and warning (``project_add`` owns the strings).
    With ``root`` (the command line) Option A names the exact command; without it (the running controller's Add a project page) it names the page."""
    from . import project_add as pa
    offer = pa.init_offer(path)
    commands = "; ".join(offer["option_b"]["commands"])
    if root is None:
        option_a = "ForgeCommand can set it up for you from the Add a project page"
    else:
        command = shlex.join(["forgecommand", "--root", str(root), "repo", "add", str(path), "--init", "--plan", "--visibility", "private"])
        option_a = f"ForgeCommand can set it up for you: run `{command}`, read the plan, then run the command it prints"
    return _no("NO_GIT", pa.H5_QUESTION, "Only a folder with its own Git history can be added, and this one has none yet.",
               f"Option A, ForgeCommand sets it up for you: {option_a}. Option B, you set it up yourself: {commands}. {offer['option_b']['warning']}")


def require_git(checkout: Path, root: str | None = None) -> None:
    """Refuse with the H5 offer when the folder has no ``.git`` at all (a link or a file named ``.git`` is left to the layout check).  Runs no Git."""
    if not os.path.lexists(checkout / ".git"):
        raise no_git_refusal(str(checkout), root)


def require_git_at(path: str, root: str | None = None) -> None:
    """The plain ``repo add PATH`` form: the same H5 offer for an existing folder that has no ``.git`` (a missing path is left to Git's own reading)."""
    checkout = Path(path).expanduser().resolve()
    if checkout.is_dir():
        require_git(checkout, root)


def plain_proposal(path: str, root: str) -> dict[str, Any]:
    """The plain ``repo add PATH`` form (no flag, writes nothing).  A checkout with Git and no remote is proposed as a local-only project with the exact ``--plan`` command;
    remotes without ``origin`` are refused with the NO_ORIGIN words; anything else is the ordinary discovery.  No path gives the old "no remote named origin" message."""
    checkout = Path(path).expanduser().resolve()
    if checkout.is_dir():
        require_git(checkout, root)
        layout = checkout_layout.check_checkout(checkout)
        checkout_layout.check_remote_urls(checkout)
        if not _has_remotes(checkout):
            proposal = _local_only_proposal(checkout, {})
            checkout_layout.confirm_unchanged(checkout, layout)
            return {**proposal, "next": ["Nothing was changed. This checkout has Git but no remote, so it will be added as a local-only project (no remote address, work stays on this machine).",
                                         "To see exactly what would be registered run: "
                                         + shlex.join(["forgecommand", "--root", str(root), "repo", "add", str(checkout), "--plan", "--visibility", "private"])]}
    return discover_repository(path)


def _git(checkout: Path, *args: str) -> str:
    return GitCoordinator()._git(checkout, *args)       # the hardened controller Git: no hooks, no system or global configuration, no prompts


def _has_remotes(checkout: Path) -> bool:
    """False when the checkout has no remote at all (a local-only project).  Remotes that exist but include no ``origin`` are refused: the entry would follow a remote it does not name."""
    try:
        names = [line for line in _git(checkout, "remote").splitlines() if line.strip()]
    except subprocess.CalledProcessError:
        raise _no("GIT_FAILED", f"Git could not list the remotes of {checkout}.", "ForgeCommand reads whether the checkout has a remote before it registers it.", "check that the folder is a working Git repository (git -C FOLDER status), then run this again.") from None
    if names and "origin" not in names:
        raise _no("NO_ORIGIN", "That repository has remotes but none is named origin.", "ForgeCommand follows the remote named origin as the project's source of truth.", "name the project's main remote origin (git remote rename), then add it again.")
    return bool(names)


def _local_only_proposal(checkout: Path, body: dict[str, Any]) -> dict[str, Any]:
    """The entry for a checkout with Git and no remote: the shape ``project_add`` gives a local-only project, with the checkout's own current branch as its default branch."""
    from . import project_add as pa
    try:
        branch = _git(checkout, "symbolic-ref", "--quiet", "--short", "HEAD")
    except subprocess.CalledProcessError:
        raise _no("NO_BRANCH", f"The checkout {checkout} is not on a branch (its HEAD is detached).", "A project with no remote takes the branch it is on as its main line.", f"switch to the branch to build on (git -C {checkout} switch BRANCH), then run this again.") from None
    try:
        _git(checkout, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    except subprocess.CalledProcessError:
        raise _no("NO_COMMITS", f"The checkout {checkout} has no commits yet (its branch {branch!r} is empty).", "A project needs a first commit to build on.",
                  f"make a first commit in the folder: run git -C {shlex.quote(str(checkout))} add -A, then git -C {shlex.quote(str(checkout))} commit -m \"First commit\". "
                  f"If the folder is empty, run git -C {shlex.quote(str(checkout))} commit --allow-empty -m \"First commit\" instead. Then try again.") from None
    return {"provider": pa._local_provider(body), "remote_url": pa.LOCAL_ONLY_REMOTE, "authoritative_remote": "origin", "local_checkout": str(checkout), "default_branch": branch,
            "network_requirement": "none", "integration_strategy": "change_request"}


def build(settings: Settings, *, path: str, repository_id: str | None, policy_profile: str | None, credential_profile: str | None, provider: str | None, visibility: str | None, live: bool = False) -> dict[str, Any]:
    registry_path = Path(settings.registry)
    if not registry_path.parent.is_dir():
        raise _no("NO_CONFIG_DIRECTORY", f"{registry_path.parent} does not exist.", "The registry belongs in the controller root's config directory.", "check --root.")
    # S3 / S7: the checkout's layout and Git settings are judged in Python BEFORE any Git runs; what was read is bound into the digest.
    # P12-05: the path checks (D5) apply in every mode (command line with the controller stopped, bundle import, running controller) to the very path discovery will read, before any Git.
    # ``live`` is kept for callers and no longer changes what is checked.
    check_live_path(settings, path)
    if os.path.normpath(path) != str(Path(path).resolve()):
        raise _no("PATH_NOT_ALLOWED", f"The path {path[:200]!r} is not the checkout's real path.", "A link can be pointed somewhere else after it was checked.", "give the real path of the checkout, with no link in any part of it.")
    checkout_path = Path(path).expanduser().resolve()
    require_git(checkout_path, None if live else str(settings.root))      # PX1h-3b-iv: a folder with no Git gets the H5 offer, before the layout check and before any Git
    layout = checkout_layout.check_checkout(checkout_path)
    checkout_layout.check_remote_urls(checkout_path)      # S3: every remote address is judged from the file, in Python, before any Git runs
    registry_read: tuple[bytes | None, dict[str, Any], os.stat_result | None] | None = None
    local_only = not _has_remotes(checkout_path)
    if local_only:
        registry_read = read_registry(registry_path)      # the same read the digest binds below (the local provider is taken from it)
        proposal = _local_only_proposal(checkout_path, registry_read[1])
    else:
        proposal = discover_repository(path)
    checkout_layout.confirm_unchanged(checkout_path, layout)
    if not local_only:
        checkout_layout.check_remote_scheme(proposal["remote_url"])
    return _assemble(settings, proposal, local_only=local_only, registry_read=registry_read, repository_id=repository_id, policy_profile=policy_profile, credential_profile=credential_profile,
                     provider=provider, visibility=visibility, binding=layout.binding())


def _assemble(settings: Settings, proposal: dict[str, Any], *, local_only: bool, registry_read: tuple[bytes | None, dict[str, Any], os.stat_result | None] | None, repository_id: str | None,
              policy_profile: str | None, credential_profile: str | None, provider: str | None, visibility: str | None, binding: dict[str, Any]) -> dict[str, Any]:
    """The entry, the registry before and after, and the digest, from a proposal (a discovery, a local-only entry, or the entry an init will produce); ``binding`` is what was read of the checkout."""
    registry_path = Path(settings.registry)
    entry = {key: proposal[key] for key in ("provider", "remote_url", "authoritative_remote", "local_checkout", "default_branch", "network_requirement", "integration_strategy")}
    if visibility not in VISIBILITIES:
        raise _no("VISIBILITY", "Say whether the repository is public, private or internal (--visibility).", "The remote cannot tell ForgeCommand, and a guess could let work be published where it should not be.", "run again with --visibility private (or public, or internal).")
    entry["visibility"] = visibility
    checkout = Path(entry["local_checkout"])
    owner, name = ("local", checkout.name) if local_only else _owner_and_name(entry["remote_url"], checkout)
    if provider is not None:
        entry["provider"] = provider
    if entry["provider"] not in SUPPORTED_PROVIDERS:
        raise _no("PROVIDER", f"The remote {entry['remote_url']!r} is not on a provider ForgeCommand knows ({', '.join(SUPPORTED_PROVIDERS)}).", "Its entry would not load, and ForgeCommand cannot guess a provider it does not support.",
                  f"if the remote is on one of those providers under its own address, add {' or '.join('--provider ' + name for name in SUPPORTED_PROVIDERS)}; ForgeCommand supports only these two providers ({', '.join(SUPPORTED_PROVIDERS)}), so other hosts are not supported yet.")
    profile = policy_profile or settings.workspace_policy_profile
    policies = policy_store.read_current(settings, policy_store.POLICIES)
    if profile not in (policies.document.get("profiles") or {}):
        raise _no("POLICY_PROFILE", f"The policy profile {profile!r} is not defined in the controller's policies.", "Work in this repository would have no rules to follow.", "name a profile the controller's policies define with --policy-profile.")
    credential = credential_profile or DEFAULT_CREDENTIAL_PROFILE
    if not PROFILE_NAME.fullmatch(credential):
        raise _no("CREDENTIAL_PROFILE", f"{credential!r} is not a usable credential profile name.", "It is written into the registry.", "use letters, digits, dots, dashes and underscores.")
    entry.update({"owner_or_namespace": owner, "credential_profile": credential, "policy_profile": profile, "publication_targets": []})
    chosen = repository_id or f"{owner}/{name}"
    if not REPOSITORY_ID.fullmatch(chosen) or ".." in chosen or chosen.endswith("/"):
        raise _no("REPOSITORY_ID", f"{chosen!r} is not a usable repository id.", "It is the name used in every command and record.", "give one with --id (letters, digits, dots, dashes, underscores and slashes).")
    before, body, _status = registry_read or read_registry(registry_path)
    repositories = dict(body["repositories"])
    if chosen in repositories:
        raise _no("DUPLICATE_ID", f"A repository with the id {chosen!r} is already registered.", "A registered repository is never replaced.", "give a different --id, or use the existing one (forgecommand repo list).")
    for key, value in repositories.items():
        if str(Path(str(value.get("local_checkout", ""))).expanduser().resolve()) == entry["local_checkout"]:
            raise _no("DUPLICATE_PATH", f"The checkout {entry['local_checkout']} is already registered as {key!r}.", "Two entries for one checkout would bypass each other's pauses and limits.", "use the existing entry (forgecommand repo list).")
    check_id_never_used(settings, chosen)
    repositories[chosen] = entry
    new_body = {"schema_version": "1.0", "version": f"repo-add.{len(repositories)}-{chosen.rsplit('/', 1)[-1]}"[:64], "repositories": repositories}
    after = _render(new_body)
    before_sha = _sha(before) if before is not None else "absent"
    inputs = {"repository_id": chosen, "entry": entry}
    binding = {**binding, "policies_sha256": policies.digest}
    digest = _sha(_canonical({"before_sha256": before_sha, "after_sha256": _sha(after), "inputs": inputs, "registry": str(registry_path), "checkout_binding": binding}))
    return {"repository_id": chosen, "entry": entry, "registry_file": str(registry_path), "file_exists": before is not None,
            "before": {"sha256": before_sha, "repository_ids": sorted(body["repositories"])}, "after": {"sha256": _sha(after), "repository_ids": sorted(repositories), "adds": {chosen: entry}},
            "inputs": inputs, "checkout_binding": binding, "digest": digest, "_before": before, "_after": after, "_mode": 0o600}


def public(plan: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in plan.items() if not key.startswith("_")}


def _hold_controller_lock(settings: Settings, purpose: str = "repo add") -> ControllerLock:
    """Take the controller's own exclusive lock for the whole confirmed change (outside review M-03).

    A check that a controller is not running, followed by a write without the lock, lets a controller start in
    between and read a registry that is about to change.  Holding the lock over the final re-plan, the backup, the
    write, the read-back and any rollback means exactly one side wins: the controller refuses to start while this
    holds it, and this refuses while a controller holds it.  Before a first start the lock file is created here.
    """
    try:
        return acquire_controller_lock(Path(settings.database).parent, purpose=purpose)
    except ControllerLockHeld as exc:
        owner = exc.owner or {}
        who = f"process {owner['pid']}" if isinstance(owner.get("pid"), int) and not isinstance(owner.get("pid"), bool) else "another ForgeCommand process"
        if isinstance(owner.get("purpose"), str):
            who += f" ({owner['purpose'][:60]})"
        refusal = _no("CONTROLLER_RUNNING", f"A ForgeCommand controller or another command holds this controller's lock: {who}.",
                      "A running controller reads the repository registry once, when it starts, and a registry changed under it has been seen to fail with DATABASE_ERROR.",
                      "stop the controller, run this again, then start it. Before the first start no stop is needed.")
        refusal.holder_purpose = owner.get("purpose") if isinstance(owner.get("purpose"), str) else None  # type: ignore[attr-defined]
        raise refusal from None


def _write(path: Path, data: bytes, mode: int) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


_ATOMIC_WRITE = _write      # (the record's state changes use this, not the name the registry write goes through)


def write_records(settings: Settings, plan: dict[str, Any], *, actor: str, now: datetime | None = None) -> tuple[Path, Path | None, bytes | None, os.stat_result | None]:
    """The CHANGED sha check, the backup and ``record.json`` (shared by the CLI's ``apply`` and the running controller's live writer).

    Returns the record directory, the backup path (``None`` for a first registry), the bytes read and the file's status; the registry itself is not written here.
    """
    path = Path(settings.registry)
    current, _body, status = read_registry(path)
    if (_sha(current) if current is not None else "absent") != plan["before"]["sha256"]:
        raise _no("CHANGED", "config/repositories.json changed while this was being applied.", "The plan is bound to the file as it was.", "make a new plan with --plan.")
    moment = now or datetime.now(UTC)
    mc.make_private_directory(Path(settings.runtime_dir) / RECORD_DIRECTORY)
    directory = create_person_path(Path(settings.runtime_dir) / RECORD_DIRECTORY, "repo-add", moment.astimezone(), folder=True)      # repo-add_YYYY-MM-DD_HH-MM-SS; the digest is inside record.json
    backup = None
    if current is not None:
        backup = directory / "repositories.json.before"
        mc.write_new_file(backup, current)
    record = {"action": "repo add", "state": "planned", "at": moment.isoformat(timespec="seconds"), "actor": actor, "plan_digest": plan["digest"], "inputs": plan["inputs"],
              "before_sha256": plan["before"]["sha256"], "after_sha256": plan["after"]["sha256"], "backup": str(backup) if backup else None}
    mc.write_new_file(directory / "record.json", (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return directory, backup, current, status


def mark_record(directory: Path, state: str) -> None:
    """Move ``record.json`` through planned -> written -> published, or to rolled_back.  Best effort: a record that cannot be updated never hides the real outcome."""
    target = directory / "record.json"
    try:
        body = json.loads(target.read_text())
        body["state"] = state
        _ATOMIC_WRITE(target, (json.dumps(body, indent=2, sort_keys=True) + "\n").encode("utf-8"), 0o600)
    except (OSError, ValueError):
        pass


def reconcile_files(settings: Settings) -> list[tuple[Path, str]]:
    """At controller start: settle the registry file for every ``repo add`` record a crash left in ``planned`` or ``written``.

    Runs before the registry is read.  For each such record the file's sha256 is compared with the record's ``before`` and ``after``:
    the planned entry is in the file and reads back -> the record is returned for the controller to finish (row and audit, then ``published``);
    the file is still the earlier one -> nothing was written, the record becomes ``rolled_back``; the file is our write but does not read back -> the backup
    is put back (a file that did not exist before is removed) and the record becomes ``rolled_back``.  Anything else (a record or backup that cannot be read, a file
    that is neither version) is left exactly as it is and logged: the backup is never deleted and nothing is guessed.
    """
    pending: list[tuple[Path, str]] = []
    path = Path(settings.registry)
    for target in sorted((Path(settings.runtime_dir) / RECORD_DIRECTORY).glob("*/record.json")):
        directory = target.parent
        try:
            record = json.loads(target.read_text())
            state, repository_id = record["state"], record["inputs"]["repository_id"]
            before, after = record["before_sha256"], record["after_sha256"]
            backup = Path(record["backup"]) if record.get("backup") else None
        except (OSError, ValueError, KeyError, TypeError):
            LOG.warning("The repository-add record %s could not be read, so it was left as it is. Open it and the registry by hand if the repository is missing.", directory)
            continue
        if state not in ("planned", "written"):
            continue
        try:
            current = path.read_bytes() if path.exists() else None
        except OSError:
            LOG.warning("The registry could not be read while checking the unfinished repository add %s, so the record was left as it is.", directory)
            continue
        found = _sha(current) if current is not None else "absent"
        if found == before:
            mark_record(directory, "rolled_back")
            LOG.warning("The unfinished repository add %s never changed the registry file, so the file was left alone and the record is now rolled_back.", directory)
            continue
        if found != after:
            LOG.warning("The registry file is neither the one before nor the one after the unfinished repository add %s, so nothing was changed. Check the file and the record by hand.", directory)
            continue
        try:
            readable = repository_id in RepositoryRegistry(path).repositories
        except Exception:  # noqa: BLE001 - any failure to read means it does not read back
            readable = False
        if readable:
            LOG.warning("The repository add %s was written to the registry before the controller stopped, so its database row and audit entry are being completed.", directory)
            pending.append((directory, repository_id))
            continue
        try:
            if backup is not None:
                saved = backup.read_bytes()
                if _sha(saved) != before:
                    raise OSError("the backup is not the earlier file")
                _write(path, saved, stat.S_IMODE(path.stat().st_mode))
            elif before == "absent":  # there was no registry before this add: removing the new file restores that
                path.unlink()
            else:
                raise OSError("the record names no backup of the earlier file")
        except OSError as exc:
            LOG.warning("The registry written by the unfinished repository add %s does not read back and could not be restored (%s), so the record and backup were left as they are. Restore the backup by hand.", directory, exc)
            continue
        mark_record(directory, "rolled_back")
        LOG.warning("The registry written by the unfinished repository add %s did not read back, so the earlier registry was put back and the record is now rolled_back.", directory)
    return pending


def write_and_check(path: Path, plan: dict[str, Any], current: bytes | None, status: os.stat_result | None, directory: Path) -> None:
    """Write the planned registry atomically, keeping the file's mode, read the new entry back, and put the previous file back (or remove a new one) when it does not load."""
    _write(path, plan["_after"], stat.S_IMODE(status.st_mode) if status is not None else plan["_mode"])
    try:
        if plan["repository_id"] not in RepositoryRegistry(path).repositories:
            raise ConductorError("the new entry was not read back")
    except ConductorError as exc:
        if current is not None and status is not None:
            _write(path, current, stat.S_IMODE(status.st_mode))
        else:
            path.unlink()
        mark_record(directory, "rolled_back")
        raise _no("WRITE_CHECK", "The written registry did not load, so the previous file was put back.", str(exc)[:300], f"the record is {directory}.") from None
    mark_record(directory, "published")


def apply(settings: Settings, plan: dict[str, Any], *, actor: str, now: datetime | None = None) -> dict[str, Any]:
    path = Path(settings.registry)
    directory, backup, current, status = write_records(settings, plan, actor=actor, now=now)
    write_and_check(path, plan, current, status, directory)
    return {"registry_file": str(path), "backup": str(backup) if backup else None, "record": str(directory / "record.json")}


# ------------------------------------------------------------------------------------------- the running controller's route (FC-REPO-ADD-LIVE)
def _related(a: Path, b: Path) -> bool:
    return a == b or a in b.parents or b in a.parents


OVERLAP_WORDS = ("That folder is, or overlaps, a project that is already registered here. Choose a folder that no project uses, or ask an administrator. Nothing was changed.")


def overlap_refusal() -> mc.ModelChangeRefusal:
    """H7r15: the one refusal a person adding a project through the controller gets for any overlap with a registered project (the same folder, one inside or above it, a managed folder).  It names no project id and no path: another account's layout is not for this caller to probe."""
    return mc.ModelChangeRefusal("PATH_OVERLAP", OVERLAP_WORDS)


def check_live_path(settings: Settings, path: str, *, private_overlap: bool = False) -> Path:
    """D5: the checks that run before Git touches the folder, for every principal.  Each reason is worded separately under ``PATH_NOT_ALLOWED``.  ``private_overlap`` (the ``project.add`` route and its plan
    read, H7r15) makes every overlap with a registered project the single ``PATH_OVERLAP`` refusal that names no other project; the workstation command keeps the detailed words."""
    def no(what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
        return _no("PATH_NOT_ALLOWED", what, why, nxt)
    raw = str(path)
    if not raw or "\0" in raw or not os.path.isabs(raw):
        raise no(f"The path {raw[:200]!r} is not an absolute path.", "A relative path means something different depending on where the controller was started.", "give the full path of the checkout, starting with /.")
    if os.path.normpath(raw) == "/":
        raise no("The path is the root of the file system.", "Registering it would put the whole machine in scope for work.", "give the folder of one checkout.")
    walked = Path("/")
    for part in Path(os.path.normpath(raw)).parts[1:]:
        walked = walked / part
        try:
            status = walked.lstat()
        except OSError as exc:
            raise no(f"The path {raw[:200]} could not be read ({exc.strerror or type(exc).__name__}).", "Only an existing folder can be registered.", "check the path and the controller's access to it.") from None
        if stat.S_ISLNK(status.st_mode):
            raise no(f"{walked} is a symbolic link.", "A link can be pointed somewhere else after it was checked.", "give the real path of the checkout, with no link in any part of it.")
    checkout = Path(os.path.normpath(raw))
    final = checkout.lstat()
    if not stat.S_ISDIR(final.st_mode):
        raise no(f"{checkout} is not a folder.", "A repository is registered by its checkout folder.", "give the folder that holds the checkout.")
    if final.st_uid != os.geteuid():
        raise no(f"{checkout} is not owned by the account the controller runs as.", "Git refuses such a folder, and work run there would not be the controller's own.", "register a checkout the controller's account owns.")
    for label, guarded in (("the controller's root folder", Path(settings.root)), ("the controller's runtime folder", Path(settings.runtime_dir))):
        if _related(checkout, guarded.expanduser().resolve()):
            raise no(f"{checkout} is, or holds, {label}.", "The controller's own state would become part of a repository that work can change.", "register a checkout outside the controller's folders.")
    for grant in settings.directory_grant_roots:
        if checkout == Path(grant).expanduser().resolve():
            raise no(f"{checkout} is a shared directory root of this controller.", "That folder is shared as a directory, not as a repository.", "register a checkout of its own.")
    registered = read_registry(Path(settings.registry))[1]["repositories"]
    for key, value in registered.items():
        other = Path(str(value.get("local_checkout", ""))).expanduser().resolve()
        if str(key).startswith("local/folder-") and _related(checkout, other):
            if private_overlap:
                raise overlap_refusal()
            raise no(f"{checkout} is, or lies in, the managed folder {key!r}.", "ForgeCommand manages that folder's repository itself.", "use the existing entry (forgecommand repo list).")
        if checkout != other and _related(checkout, other):
            if private_overlap:
                raise overlap_refusal()
            side = "inside" if other in checkout.parents else "above"
            raise no(f"{checkout} is {side} the registered checkout of {key!r} ({other}).", "Nested checkouts would bypass each other's pauses and limits.", "register a checkout that does not overlap another (forgecommand repo list).")
    return checkout


def build_live(settings: Settings, params: dict[str, Any]) -> dict[str, Any]:
    """The plan for the running controller: the D5 path checks, then the same ``build`` the command line uses (so the digest is the same value)."""
    checkout = check_live_path(settings, str(params.get("path", "")))
    return build(settings, path=str(checkout), repository_id=params.get("repository_id"), policy_profile=params.get("policy_profile"),
                 credential_profile=params.get("credential_profile"), provider=params.get("provider"), visibility=params.get("visibility"), live=True)


def add_arguments(add: argparse.ArgumentParser) -> None:
    mode = add.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="show the registry entry, the registry before and after, and a digest; exits 4 and writes nothing")
    mode.add_argument("--confirm", metavar="DIGEST", help="write the entry the plan showed; refused if the registry, the checkout or an input differs from the plan")
    add.add_argument("--id", dest="repository_id", metavar="ID", help="the repository id (default: owner/name read from the remote, for example example/project)")
    add.add_argument("--policy-profile", metavar="NAME", help="the policy profile that governs work here (default: the controller's workspace_policy_profile; it must be defined in the policies file)")
    add.add_argument("--credential-profile", metavar="NAME", help=f"the credential profile (default: {DEFAULT_CREDENTIAL_PROFILE}, meaning no credential is attached)")
    add.add_argument("--visibility", choices=VISIBILITIES, help="who can see the repository (required with --plan and --confirm: it is not guessed, because the database and the publication checks rely on it)")
    add.add_argument("--provider", choices=SUPPORTED_PROVIDERS, help="the remote's provider, when it cannot be read from the remote address")
    add.add_argument("--init", action="store_true", help="for a folder with no Git: ForgeCommand sets up Git in it (a main branch and a first commit; only .git is written), then registers it as a local-only project; use with --plan or --confirm")
    add.add_argument("--include-secret-looking", dest="include_secret", action="append", default=[], metavar="NAME", help="with --init: commit this secret-looking file, which is left out otherwise; NAME is one the plan lists (repeatable)")


ADDED_LIVE = "The running controller uses it from the next dispatch cycle."
STOPPED_ROUTE = "stop the controller, run this command again with --confirm, then start the controller"
CONTAINER_ROUTE = ("run this command inside the running controller's own container, so it can use the controller's control socket and no stop is needed "
                   "(for example `docker compose exec SERVICE forgecommand repo add ...` or `kubectl exec POD -- forgecommand repo add ...`; a new `run` container or pod cannot see it)")


def _in_container() -> bool:
    """True inside the product's container image (it sets FORGECOMMAND_CONTAINER=1); the workstation wording is unchanged elsewhere."""
    return os.environ.get("FORGECOMMAND_CONTAINER") == "1"


def _socket_call(path: str, method: str, url: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    """One JSON request to the running controller's control socket; (HTTP status, the JSON answer).  Anything not understood is a refusal in words."""
    import http.client
    import socket as _socket

    class Connection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            self.sock.settimeout(120)
            self.sock.connect(path)
    connection = Connection("localhost", timeout=120)
    try:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json", "Content-Length": str(len(body))} if body is not None else {}
        connection.request(method, url, body=body, headers=headers)
        response = connection.getresponse()
        answer = json.loads(response.read().decode("utf-8"))
        status = response.status
    except (OSError, ValueError, http.client.HTTPException):
        raise _no("CONTROLLER_UNREACHABLE", "The running controller's control socket did not answer.", "Nothing was changed, so the repository is not registered.",
                  f"check that the controller is running, then run this again; or {STOPPED_ROUTE}.") from None
    finally:
        connection.close()
    if not isinstance(answer, dict):
        raise _no("CONTROLLER_UNREACHABLE", "The running controller did not answer in words.", "Nothing was changed.", f"run this again, or {STOPPED_ROUTE}.")
    return status, answer


def _refusal_text(answer: dict[str, Any]) -> tuple[str, str]:
    """(code, words) of a controller refusal: a pre-check error body, or a failed outcome's stored error."""
    error = answer.get("error")
    if isinstance(error, dict):
        words = str(error.get("message") or "The running controller refused the request.")
        code = str(error.get("code") or "")
    else:
        words = str(answer.get("message") or "The running controller refused the request.")
        code = ""
    match = re.match(r"^([A-Z][A-Z0-9_]{3,40}): ", words)
    if match and not code:
        code = match.group(1)
        words = words[match.end():]
    return code or "CONTROLLER_REFUSED", words


def add_through_controller(socket_path: str, plan: dict[str, Any], confirm: str) -> dict[str, Any]:
    """Submit ``admin.repos.add`` through the running controller's control socket: the precondition is read there, the digest is the one the plan printed."""
    from urllib.parse import urlencode
    repository_id, entry = plan["repository_id"], plan["entry"]
    named = {"path": entry["local_checkout"], "visibility": entry["visibility"]}
    for key in ("policy_profile", "credential_profile", "provider"):
        if entry.get(key):
            named[key] = entry[key]
    status, read = _socket_call(socket_path, "GET", "/api/v1/intents/precondition?" + urlencode({"type": "admin.repos.add", "target": repository_id, **named}))
    if status != 200 or "precondition_digest" not in read:
        code, words = _refusal_text(read)
        raise _no(code, f"The running controller would not read the plan: {words}", "Nothing was changed.", "fix that, or " + STOPPED_ROUTE + ".")
    return _send_confirmed(socket_path, repository_id, named, confirm, plan, read["precondition_digest"])


UNKNOWN_WORDS = ("The reply from the running controller did not arrive or could not be understood, so it is not known whether the repository was registered. "
                 "outcome unknown: run `forgecommand repo list` to see whether it is there; if it is not, run this command again with the same --confirm digest (it is safe to repeat).")


def _unknown(detail: str = "") -> mc.ModelChangeRefusal:
    return mc.ModelChangeRefusal("OUTCOME_UNKNOWN", UNKNOWN_WORDS + (f" ({detail})" if detail else ""))


def idempotency_key(plan: dict[str, Any]) -> str:
    """The same plan always sends the same key, so a repeat of a send whose reply was lost gets the stored answer instead of a second change."""
    return "cli-repo-add-" + _sha(_canonical({"intent": "admin.repos.add", "plan_digest": plan["digest"], "repository_id": plan["repository_id"]}))[:40]


def _send_confirmed(socket_path: str, repository_id: str, named: dict[str, Any], confirm: str, plan: dict[str, Any], precondition: str) -> dict[str, Any]:
    from .intents import digest_of
    now = datetime.now(UTC)
    key = idempotency_key(plan)

    def envelope(bound: str) -> dict[str, Any]:
        return {"schema_version": "1.0", "intent_type": "admin.repos.add", "target": repository_id, "params": {**named, "plan_digest": confirm}, "idempotency_key": key,
                "issued_at": now.isoformat(timespec="seconds"), "expires_at": (now + timedelta(seconds=300)).isoformat(timespec="seconds"), "precondition_digest": bound}
    answer: dict[str, Any] = {}
    status = 0
    # The second pass is a repeat of a send that already reached the controller: the plan's own precondition is what that first send carried, so the stored answer is replayed.
    for bound in (precondition, digest_of({"intent_type": "admin.repos.add", **public(plan)})):
        try:
            status, answer = _socket_call(socket_path, "POST", "/api/v1/intents", envelope(bound))
        except mc.ModelChangeRefusal:
            raise _unknown() from None          # the request may have been carried out before the reply was lost
        if status == 409 and bound == precondition:      # "this key was used by a different request": the earlier send of this very plan
            continue
        break
    if status == 200 and answer.get("outcome") == "SUCCEEDED" and isinstance(answer.get("result"), dict):
        return answer["result"]
    definite = (status == 200 and answer.get("outcome") == "FAILED") or (400 <= status < 500 and status not in (408, 409))
    if not definite:
        raise _unknown(f"status {status}")
    code, words = _refusal_text(answer)
    if "needs a human decision" in words:
        words += f" The registry was not changed. To register it now, {STOPPED_ROUTE}."
    else:
        words += " The registry was not changed."
    raise mc.ModelChangeRefusal(code, words)


def control_socket_or_refuse(settings: Settings, refusal: mc.ModelChangeRefusal) -> str:
    """The running controller's control socket, or the refusal that says how to get one (nothing was changed)."""
    from .service import read_control_socket_record
    socket_path = read_control_socket_record(Path(settings.database).parent)
    if socket_path is None:
        if _in_container():
            raise mc.ModelChangeRefusal("NO_CONTROL_SOCKET", f"{refusal} No control socket of a running controller is visible from here, so nothing was changed: {CONTAINER_ROUTE}. If the controller was started with FORGECOMMAND_CONTROL_SOCKET=off, unset it and restart once.")
        raise mc.ModelChangeRefusal("NO_CONTROL_SOCKET", f"{refusal} This controller has no control socket to register through, so nothing was changed: stop it as above, or start the controller with --control-socket and run this again.")
    return socket_path


def _through_running_controller(settings: Settings, args: argparse.Namespace, confirm: str, refusal: mc.ModelChangeRefusal) -> int:
    """The controller holds the lock as ``serve``: use its control socket when it has one, otherwise keep the refusal and say how to get one."""
    from . import cli
    socket_path = control_socket_or_refuse(settings, refusal)
    plan = build(settings, path=_absolute(args.path), repository_id=args.repository_id, policy_profile=args.policy_profile, credential_profile=args.credential_profile, provider=args.provider, visibility=args.visibility)
    if confirm != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not this change's digest.", "The registry, the checkout or an input is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
    done = add_through_controller(socket_path, plan, confirm)
    cli.emit({"status": "ADDED", **public(plan), "registry_file": done.get("registry_file", str(settings.registry)), "backup": done.get("backup"), "record": done.get("record"),
              "next": [ADDED_LIVE, "Check it with: forgecommand repo list"]})
    return cli.EXIT_OK


def _absolute(path: str) -> str:
    """The path as the command line was given it, made absolute (``~`` and a relative path), without following links: a link is still refused with the plain wording."""
    raw = str(path)
    return raw if not raw or "\0" in raw else os.path.abspath(os.path.expanduser(raw))


def run(args: argparse.Namespace) -> int:
    from . import cli
    if args.init or args.include_secret:
        from . import repo_add_init
        return repo_add_init.run(args)
    try:
        settings = Settings.from_root(cli._root(args.root))
        confirm = args.confirm.strip().lower() if args.confirm else None
        path = _absolute(args.path)
        if confirm is not None and not DIGEST.fullmatch(confirm):
            raise _no("DIGEST", "--confirm needs the 64-character digest that --plan printed.", "It binds the change to what you read.", "run the same command with --plan and copy the digest.")
        # A confirmed change holds the controller lock from the final re-plan to the read-back (SOL-MAX M-03).
        with _hold_controller_lock(settings) if confirm is not None else contextlib.nullcontext():
            plan = build(settings, path=path, repository_id=args.repository_id, policy_profile=args.policy_profile, credential_profile=args.credential_profile, provider=args.provider, visibility=args.visibility)
            shown = public(plan)
            restart = "The controller reads the registry once when it starts: do this before its first start, or stop it first and start it again afterward."
            if _in_container():
                restart += f" In a container, once the controller is running, {CONTAINER_ROUTE}."
            if confirm is None:
                words = ["forgecommand", "--root", str(cli._root(args.root)), "repo", "add", str(path)]
                for flag, value in (("--id", args.repository_id), ("--policy-profile", args.policy_profile), ("--credential-profile", args.credential_profile), ("--provider", args.provider), ("--visibility", args.visibility)):
                    if value:
                        words += [flag, str(value)]
                from .service import read_control_socket_record
                live = ("The running controller will register it through its control socket: no stop or start is needed, and it uses it from the next dispatch cycle."
                        if read_control_socket_record(Path(settings.database).parent) is not None else restart)
                cli.emit({"status": "PLAN", **shown, "next": [f"Nothing was changed. To register it run: {shlex.join([*words, '--confirm', plan['digest']])}", live]})
                return cli.EXIT_CONFIRMATION_REQUIRED
            if confirm != plan["digest"]:
                raise _no("PLAN_STALE", "That digest is not this change's digest.", "The registry, the checkout or an input is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
            from .intents import recorded_local_actor
            done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent))
        cli.emit({"status": "ADDED", **shown, **done, "next": [restart, "Check it with: forgecommand repo list"]})
        return cli.EXIT_OK
    except mc.ModelChangeRefusal as exc:
        if exc.code == "CONTROLLER_RUNNING" and getattr(exc, "holder_purpose", None) == "serve" and confirm is not None:
            try:
                return _through_running_controller(settings, args, confirm, exc)
            except mc.ModelChangeRefusal as inner:
                return cli._refuse(inner.code, inner)
            except (ConductorError, OSError, ValueError) as inner:
                return cli._refuse(cli._error_code(inner), str(inner))
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))
