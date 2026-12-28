"""Application backups and restore (Stage 12C).

A backup is a directory holding a verified single-file copy of the controller database
(online backup API, mode 0600, DELETE journal), optionally the controller configuration files,
and ``manifest.json``.  The manifest records versions, the schema, a SHA-256 for every file
(paths are relative, so a backup is host-neutral), and the *names* of credential profiles the
configuration refers to.  No secret is included in plain text: configuration files whose content looks
like a secret are left out and listed in the manifest.  The database copy is whole, so it holds what the database
holds: password hashes, digests of sign-in tokens and setup codes, the sealed (encrypted) stored keys and authenticator
seeds, and the work's text (requests, messages, the audit record, the output of failed checks).  The key that unseals
the stored keys (``credential-key``) is never in a backup.  ``database_contents_facts`` is what the manifest says.
The backup also holds the runtime folders in ``BACKUP_RUNTIME_FOLDERS`` (request records, files attached to requests, skills) under
``runtime/``, one SHA-256 per file; the keys and certificates beside the database (``SECRET_KEEP_BESIDE``) never travel in one.

Restore targets a fresh, empty root only, refuses a backup from a newer schema, copies, migrates
through the ordinary migration runner, verifies, and leaves the controller emergency-stopped.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Any

from . import __version__
from . import docs_sync, user_docs
from . import operator_commands as oc
from .config import DEFAULT_RUNTIME_DIR, Settings
from .controller_lock import acquire_controller_lock
from .database import CURRENT_SCHEMA_VERSION, Database, utc_now, write_verified_database_copy
from .errors import ConductorError, ConfigurationError, ConfirmationRequired
from .file_names import FileNameError, create_person_path, current_moment
from .security import PATTERNS, SECRET_VALUE_PATTERNS

BACKUP_FORMAT = "forgecommand-backup/1"
MANIFEST_NAME = "manifest.json"
DATABASE_NAME = "controller.sqlite3"
CONFIG_FILES = ("controller.json", "repositories.json", "policies.json", "retry-policy.json", "adapters.json",
                "capacity-policy.json", "retention-policy.json")
PROFILE_FOLDER = "deployment-profiles"      # config/deployment-profiles/*.json: the execution policy a restored root needs
KINDS = ("MANUAL", "PRE_UPGRADE", "SCHEDULED")
_MAX_MANIFEST_BYTES = 1_000_000
_SECRET_LIKE = list(PATTERNS.values()) + list(SECRET_VALUE_PATTERNS) + [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY"),
]
# FR-13: a configuration key that names a secret, holding a non-empty string, keeps the whole file out of the backup.
_SECRET_KEY = re.compile(r"(?i)(secret|token|password|passwd|api[_-]?key|private[_-]?key|credential|passphrase|signing[_-]?key|ssh[_-]?key|hmac[_-]?key|encryption[_-]?key)")
# ... unless the key only *names* a secret held elsewhere (``credential_profile``, ``token_env``, ``secret_ref``).
_REFERENCE_KEY = re.compile(r"(?i)(?:^|[_-])(?:profile|profiles|ref|refs|id|ids|env|env_var|name|names|file|path|digest|sha256|hash|policy|mode|scheme|kind|version)$")

KEY_FILE_NAME = "backup-hmac.key"
HMAC_SCHEME = "HMAC-SHA256"
HMAC_NAME = "manifest.hmac"  # sidecar: the MAC covers the exact bytes of manifest.json, which already lists every file's SHA-256


def secret_looking_key(document: Any, trail: str = "") -> str | None:
    """The first JSON key (dotted path) that names a secret and holds a non-empty string, else None."""
    if isinstance(document, dict):
        for name, value in document.items():
            here = f"{trail}.{name}" if trail else str(name)
            if isinstance(value, str) and value.strip() and _SECRET_KEY.search(str(name)) and not _REFERENCE_KEY.search(str(name)):
                return here
            found = secret_looking_key(value, here)
            if found:
                return found
    elif isinstance(document, list):
        for index, value in enumerate(document):
            found = secret_looking_key(value, f"{trail}[{index}]")
            if found:
                return found
    return None


def _backup_key_path(state_dir: str | Path) -> Path:
    return Path(state_dir) / KEY_FILE_NAME


def load_backup_key(state_dir: str | Path, *, create: bool = False) -> bytes | None:
    """The controller-held backup authentication key (FR-15), or None when this host has none.

    The key lives next to the database, outside every backup (a backup never copies the state folder's keys and
    certificates), mode 0600, owned by this user, and never a symlink.  ``create`` makes it on the first
    backup; reading never creates it.
    """
    path = _backup_key_path(state_dir)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if not create:
            return None
        return _create_backup_key(path)
    except OSError as exc:
        raise ConfigurationError(f"the backup authentication key {path} cannot be inspected ({exc.strerror}); no backup was made or verified") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or not 0 < info.st_size <= 256:
        raise ConfigurationError(
            f"the backup authentication key {path} must be a regular file owned by you with mode 0600. Fix its permissions, or move it aside "
            "to start a new key (backups made with the old key will then need an operator-supplied SHA-256 at restore)."
        )
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            raw = os.read(descriptor, 512)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise ConfigurationError(f"the backup authentication key {path} cannot be read ({exc.strerror})") from exc
    key = raw.strip()
    if len(key) < 32:
        raise ConfigurationError(f"the backup authentication key {path} is too short to trust; move it aside to start a new key")
    return key


def _create_backup_key(path: Path) -> bytes:
    import secrets
    key = secrets.token_hex(32).encode("ascii")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.write(descriptor, key + b"\n")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        try:
            os.link(temporary, path)  # atomic and create-only: a racing creator wins, and both read the same key
        except FileExistsError:
            pass
    except OSError as exc:
        raise ConfigurationError(f"the backup authentication key {path} cannot be created ({exc.strerror}); no backup was made") from exc
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass
    loaded = load_backup_key(path.parent, create=False)
    if loaded is None:
        raise ConfigurationError(f"the backup authentication key {path} disappeared while it was being created; no backup was made")
    return loaded


def local_backup_key(root: str | Path | None) -> bytes | None:
    """The key of the controller at ``root`` for restore and verify, or None when that controller cannot be loaded or has no key."""
    if root is None:
        return None
    try:
        return load_backup_key(Path(Settings.from_root(root).database).parent)
    except ConductorError:
        return None


def _key_id(key: bytes) -> str:
    return hmac.new(key, b"forgecommand-backup-key-id", hashlib.sha256).hexdigest()[:16]


def _manifest_mac(key: bytes, manifest_bytes: bytes) -> str:
    return hmac.new(key, b"forgecommand-backup-manifest\n" + manifest_bytes, hashlib.sha256).hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_new(path: Path, data: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _config_facts(config_dir: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Credential-profile names and repository paths from the configuration (names only, never values)."""
    profiles: set[str] = set()
    repositories: list[dict[str, str]] = []
    try:
        body = json.loads((config_dir / "repositories.json").read_text(encoding="utf-8"))
        for repository_id, item in sorted(dict(body.get("repositories", {})).items()):
            if isinstance(item, dict):
                if isinstance(item.get("credential_profile"), str) and item["credential_profile"]:
                    profiles.add(item["credential_profile"])
                if isinstance(item.get("local_checkout"), str):
                    repositories.append({"repository_id": str(repository_id), "local_checkout": item["local_checkout"]})
    except (OSError, ValueError, AttributeError):
        pass
    return sorted(profiles), repositories


# What a backup never holds but a restored install needs, one list for every restore path (paths relative to the old state root, whose runtime directory has the default name).
# `restore plan` prints it, `deploy/compose/restore.sh` (CARRY_ITEMS) and the Kubernetes copy step in docs/guides/install-kubernetes.md carry the same paths, and tests pin them equal.
KEEP_BESIDE: tuple[tuple[str, str], ...] = (
    (".runtime/state/machine-ca", "the machine authority; without it every enrolled machine must be enrolled again, and the controller refuses to make a new one while it records issued certificates"),
    (".runtime/state/web-tls", "the web authority and the web address's certificate (its private key stays on this machine, never in a backup); without it the web address needs a new authority, and every browser that trusted the old one must trust the new one"),
    (".runtime/state/credential-key", "decrypts the stored keys (hosted APIs, SSH) and the sign-in secrets; without it they stop working"),
    (".runtime/state/oidc", "the identity provider's client secret file and private CA file, when sign-in through an identity provider uses them; without them that sign-in stops working"),
    (".runtime/state/keys", "the private certificate authority files that a secured model-server or secret-store address trusts; without them that address is refused"),
    (".runtime/state/backup-hmac.key", "the backup key that proves the backups this controller made are unchanged; without it they can no longer be authenticated, and the next backup starts a new key"),
    (".runtime/documents", "the files attached to requests"),
    (".runtime/skills", "the skill instruction packages that registered skills name by digest; without them a registered skill has nothing to load and its entry fails its check"),
    (".runtime/requests", "the request records and their history"),
    (".runtime/folder-copies", ("the saved copies of the old versions of the files that a write to a person's own folder replaced or deleted; without them a restore of such a write cannot put those files back "
                                 "(it names each one and leaves it as it is) and the old versions are gone. It holds people's own files, so it stays private (folders 0700, files 0600)")),
    (".runtime/backups", "the earlier backups this install made; they stay only on the old volume, and are lost with it"),
    (".runtime/setting-change", "the saved copies of controller.json from setting changes, which `setup restore controller` puts back"),
    (".runtime/endpoint-add", "the saved copies of controller.json from adding a model server, which `setup restore controller` puts back"),
    (".runtime/endpoint-telemetry", "the saved copies of controller.json from endpoint telemetry changes, which `setup restore controller` puts back"),
    (".runtime/endpoint-upgrade", "the saved copies of controller.json from model-server entry upgrades, which `setup restore controller` puts back"),
    (".runtime/endpoint-remove", "the saved copies of controller.json from retiring a model server, which `setup restore controller` puts back"),
    (".runtime/model-change", "the saved copies of controller.json from model changes, which `setup restore controller` puts back"),
    (".runtime/repo-add", "the saved copies of repositories.json from adding a repository, which `setup restore repositories` puts back"),
    ("agent-program", "Kubernetes only: the agent program the restored controller.json points at (<state root>/agent-program/agent); without it the restored controller has no agent to start"),
)
KEEP_BESIDE_PATHS = tuple(path for path, _ in KEEP_BESIDE)
# USE-09 / FUN-13 (ECO-D-517): the runtime folders a backup now holds (relative to the runtime directory), each file with its SHA-256 under
# ``runtime/<folder>/`` in the backup.  KEEP_BESIDE keeps them for the restore scripts (which never copy over a path the restore wrote); the restore
# plan drops them from its copy-by-hand list only when the backup's manifest says it holds them.
BACKUP_RUNTIME_FOLDERS = ("requests", "documents", "skills")
RUNTIME_FOLDERS_KEY = "runtime_folders"      # manifest: {folder: files copied}; absent in a backup made before this change, which holds none of them
_RUNTIME_PREFIX = "runtime/"
# The keys and certificates beside the database: never in a backup, whatever else changes.
SECRET_KEEP_BESIDE = (".runtime/state/machine-ca", ".runtime/state/web-tls", ".runtime/state/credential-key", ".runtime/state/oidc",
                      ".runtime/state/keys", ".runtime/state/backup-hmac.key")
OLDER_BACKUP_LACKS = ("This backup was made by an older release: it does not hold the request records, the files attached to requests or the skills. "
                      "Copy requests/, documents/ and skills/ from the old runtime directory yourself.")
# Config files left out of a backup are listed in plain words by `backup create`, `backup verify` and `restore plan`.
CONFIG_LEFT_OUT_NEXT = ("Left-out files are not in the backup. A restore onto a new volume or folder brings none of them, so copy them from the old install by hand "
                        "(the container restore command carries config/ from the old volume when the backup has none), or remove the secret from the file and make a new backup.")


def left_out_files(excluded: Any) -> list[dict[str, str]]:
    """The manifest's left-out entries as plain ``{path, reason}`` pairs (a damaged entry is skipped)."""
    return [{"path": str(item["path"]), "reason": str(item.get("reason", ""))} for item in (excluded if isinstance(excluded, list) else [])
            if isinstance(item, dict) and isinstance(item.get("path"), str)]


def held_runtime_folders(manifest: dict[str, Any]) -> list[str]:
    """The runtime folders this backup holds, by its manifest (an absent or damaged field means none: an older backup)."""
    held = manifest.get(RUNTIME_FOLDERS_KEY)
    return [name for name in BACKUP_RUNTIME_FOLDERS if isinstance(held, dict) and name in held]


def not_in_backup(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """What this backup does not hold that a restore on another machine needs, in KEEP_BESIDE order, each marked secret or not."""
    held = {f".runtime/{name}" for name in held_runtime_folders(manifest)}
    items = [{"path": path, "secret": path in SECRET_KEEP_BESIDE, "why": why} for path, why in KEEP_BESIDE if path not in held]
    if not manifest.get("config_included"):
        items.append({"path": "config", "secret": False, "why": "the controller configuration; the backup was made without --include-config"})
    return items


def _runtime_folder_files(runtime_dir: Path, folder: str, skip: Path) -> tuple[list[tuple[str, Path]], list[dict[str, str]]]:
    """Every regular file under ``runtime_dir/folder`` (relative paths), never through a link; links and special files are named and left out."""
    found: list[tuple[str, Path]] = []
    left: list[dict[str, str]] = []
    top = runtime_dir / folder

    def walk(directory: Path, relative: str) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            left.append({"path": f"{_RUNTIME_PREFIX}{relative}", "reason": f"cannot be read ({exc.strerror or exc})"})
            return
        for entry in entries:
            here = f"{relative}/{entry.name}"
            if entry.is_symlink():
                left.append({"path": f"{_RUNTIME_PREFIX}{here}", "reason": "a link, not followed"})
            elif entry.is_dir(follow_symlinks=False):
                if Path(entry.path).resolve() != skip:
                    walk(Path(entry.path), here)
            elif entry.is_file(follow_symlinks=False):
                found.append((here, Path(entry.path)))
            else:
                left.append({"path": f"{_RUNTIME_PREFIX}{here}", "reason": "not a regular file (a device, socket or pipe)"})

    if top.is_symlink():
        left.append({"path": f"{_RUNTIME_PREFIX}{folder}", "reason": "a link, not followed"})
    elif top.is_dir():
        walk(top, folder)
    return found, left


def _read_no_follow(path: Path) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as handle:
        return handle.read()


def _runtime_paths(manifest: dict[str, Any]) -> list[str]:
    """The backed-up runtime files; a path outside the folders the manifest says it holds refuses the backup."""
    held = held_runtime_folders(manifest)
    paths = [str(item["path"]) for item in manifest.get("files", []) if isinstance(item, dict) and str(item.get("path")).startswith(_RUNTIME_PREFIX)]
    for path in paths:
        parts = Path(path).parts
        if len(parts) < 3 or parts[1] not in held or ".." in parts or "\x00" in path:
            raise ConfigurationError(
                f"the backup lists a runtime file at {path!r}, outside the request records, attached files and skills it says it holds. "
                "Nothing was restored; do not use this backup.")
    return sorted(paths)


def database_contents_facts() -> dict[str, Any]:
    """What a backup's database copy holds, as its manifest states it.  A backup is as sensitive as the database itself."""
    return {
        "plaintext_secrets_included": False,     # no password, token, key or seed in readable form; credential-key is never copied
        "credential_hashes_included": True,      # password hashes and digests of tokens, sessions and setup codes (open to offline guessing)
        "sealed_keys_included": True,            # stored API keys, SSH keys and authenticator seeds, encrypted under credential-key
        "work_text_included": True,              # requests, project messages, the audit record and the output of failed checks
        "protect_as": "the controller database",
    }


def create_backup(settings: Settings, *, dest_dir: str | Path | None = None, include_config: bool = False,
                  kind: str = "MANUAL", actor: str = "operator", record: bool = True) -> dict[str, Any]:
    if kind not in KINDS:
        raise ConfigurationError("unknown backup kind")
    source = Path(settings.database)
    if not source.is_file():
        raise ConfigurationError(f"No controller database exists at {source}, so there is nothing to back up. Check --root.")
    key = load_backup_key(source.parent, create=True)
    parent = Path(dest_dir).expanduser().resolve() if dest_dir else Path(settings.runtime_dir) / "backups"
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    moment = current_moment()
    try:
        target = create_person_path(parent, "forgecommand-backup", moment, folder=True)     # forgecommand-backup_YYYY-MM-DD_HH-MM-SS, exclusive (FC-NOFILE N1)
    except FileNameError as exc:
        raise ConfigurationError(str(exc)) from exc
    except OSError as exc:
        raise ConfigurationError(f"cannot create the backup directory in {parent} ({exc.strerror}); check free space and permissions") from exc
    name = target.name
    try:
        database_copy = write_verified_database_copy(source, target / DATABASE_NAME)
        with closing(sqlite3.connect(f"{database_copy.as_uri()}?mode=ro", uri=True)) as check:
            schema_version = int(check.execute("PRAGMA user_version").fetchone()[0])
            try:      # Stage 17b.2: the names of the stored API keys (never a value; an encrypted key's ciphertext is in the copy but the controller key that decrypts it never is)
                key_names = [str(row[0]) for row in check.execute("SELECT name FROM api_keys ORDER BY name")]
                has_ciphertext = check.execute("SELECT 1 FROM api_key_versions WHERE ciphertext_hex IS NOT NULL LIMIT 1").fetchone() is not None
            except sqlite3.Error:
                key_names, has_ciphertext = [], False
        files = [{"path": DATABASE_NAME, "sha256": sha256_file(database_copy), "size": database_copy.stat().st_size}]
        config_dir = Path(settings.root) / "config"
        excluded: list[dict[str, str]] = []
        if include_config:
            (target / "config").mkdir(mode=0o700)
            names = [(name, config_dir / name) for name in CONFIG_FILES]
            profile_dir = config_dir / PROFILE_FOLDER
            if profile_dir.is_dir() and not profile_dir.is_symlink():
                names += [(f"{PROFILE_FOLDER}/{item.name}", item) for item in sorted(profile_dir.glob("*.json"))]
            for file_name, candidate in names:
                if not candidate.is_file() or candidate.is_symlink():
                    continue
                data = candidate.read_bytes()
                text = data.decode("utf-8", "replace")
                if any(pattern.search(text) for pattern in _SECRET_LIKE):
                    excluded.append({"path": f"config/{file_name}", "reason": "content looks like a secret"})
                    continue
                try:
                    named = secret_looking_key(json.loads(text))
                except ValueError:
                    named = None
                if named:
                    excluded.append({"path": f"config/{file_name}", "reason": f"key {named.rsplit('.', 1)[-1]!r} names a secret and holds a value"})
                    continue
                if "/" in file_name:
                    (target / "config" / file_name.split("/")[0]).mkdir(mode=0o700, exist_ok=True)
                _write_new(target / "config" / file_name, data)
                files.append({"path": f"config/{file_name}", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
        documents, skipped = docs_sync.read_folder(source.parent / "docs")
        excluded += [{"path": f"docs/{item['path']}".rstrip("/"), "reason": item["reason"]} for item in skipped]
        docs_included = 0
        for relative, data in documents:
            if any(item["rule"] == user_docs.RULE_SECRET for item in user_docs.lint_bytes(relative, data)[1]):
                excluded.append({"path": f"docs/{relative}", "reason": "content looks like a secret"})
                continue
            (target / "docs").mkdir(mode=0o700, exist_ok=True)
            if "/" in relative:
                (target / "docs" / relative.split("/")[0]).mkdir(mode=0o700, exist_ok=True)
            _write_new(target / "docs" / relative, data)
            files.append({"path": f"docs/{relative}", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
            docs_included += 1
        runtime_counts: dict[str, int] = {}
        for folder in BACKUP_RUNTIME_FOLDERS:
            found, skipped_here = _runtime_folder_files(Path(settings.runtime_dir), folder, target.resolve())
            excluded += skipped_here
            runtime_counts[folder] = 0
            for relative, candidate in found:
                try:
                    data = _read_no_follow(candidate)
                except OSError as exc:       # (removed or replaced by a link between the listing and the read)
                    excluded.append({"path": f"{_RUNTIME_PREFIX}{relative}", "reason": f"cannot be read ({exc.strerror or exc})"})
                    continue
                destination = target / _RUNTIME_PREFIX / relative
                for parent in [*reversed(destination.parents)]:
                    if parent == target or target in parent.parents:
                        parent.mkdir(mode=0o700, exist_ok=True)
                _write_new(destination, data)
                files.append({"path": f"{_RUNTIME_PREFIX}{relative}", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
                runtime_counts[folder] += 1
        profiles, repositories = _config_facts(config_dir)
        profiles = sorted({*profiles, *key_names})
        manifest: dict[str, Any] = {
            "format": BACKUP_FORMAT, "created_at": utc_now(), "kind": kind, "controller_version": __version__,
            "schema_version": schema_version,
            "database": {"file": DATABASE_NAME, "schema_version": schema_version, "integrity": "ok", "foreign_key_violations": 0},
            "files": files, "config_included": include_config and any(item["path"].startswith("config/") for item in files),
            "docs_included": docs_included, RUNTIME_FOLDERS_KEY: runtime_counts,
            "excluded_files": excluded, "excluded_secret_refs": profiles, "repositories": repositories,
            **database_contents_facts(),
            "encrypted_key_ciphertext": has_ciphertext,      # the database copy holds encrypted API key values; the controller key that decrypts them is never in a backup
        }
        manifest["manifest_digest"] = hashlib.sha256(canonical_bytes(manifest)).hexdigest()
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_new(target / MANIFEST_NAME, manifest_bytes)
        _write_new(target / HMAC_NAME, (json.dumps({"scheme": HMAC_SCHEME, "key_id": _key_id(key), "hmac": _manifest_mac(key, manifest_bytes)}, sort_keys=True) + "\n").encode("utf-8"))
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise
    result = {"backup": str(target), "name": name, "kind": kind, "schema_version": schema_version, "config_included": manifest["config_included"],
              "database_sha256": files[0]["sha256"], "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
              "excluded_secret_refs": profiles, "excluded_files": left_out_files(excluded), "runtime_folders": runtime_counts,
              "not_in_backup": not_in_backup(manifest), "recorded": False}
    if record and schema_version == CURRENT_SCHEMA_VERSION:
        # The ledger lives in the database, so only a current-schema database can record it.
        try:
            record_backup(settings, result, actor=actor)
            result["recorded"] = True
        except (sqlite3.Error, ConductorError):
            result["recorded"] = False
    return result


def prune_scheduled(parent: str | Path, keep: int, *, just_written: str | Path, key: bytes | None = None) -> dict[str, Any]:
    """Remove older SCHEDULED backups in ``parent`` beyond the ``keep`` newest that verify.

    Only a plain (not linked) backup folder directly inside ``parent`` whose manifest says SCHEDULED and which verifies completely is ever a candidate.
    MANUAL and PRE_UPGRADE backups, folders that do not verify (they may be the only copy), the backup just written, and anything else are kept.
    """
    if not 1 <= int(keep) <= 365:
        raise ConfigurationError("--keep must be a whole number from 1 to 365")
    folder = Path(parent).expanduser().resolve()
    newest = Path(just_written).resolve()
    scheduled: list[tuple[str, str, Path]] = []
    kept: list[dict[str, str]] = []
    removed: list[dict[str, str]] = []
    for entry in sorted(folder.iterdir()) if folder.is_dir() else []:
        if entry.is_symlink() or not entry.is_dir() or not (entry / MANIFEST_NAME).is_file() or not entry.name.startswith("forgecommand-backup_"):
            continue
        if entry.resolve() == newest:
            continue
        try:
            manifest = verify_backup(entry, key=key)["manifest"]
        except ConductorError:
            kept.append({"backup": str(entry), "why": "does not verify, so it is kept: it may be the only copy"})
            continue
        if manifest.get("kind") != "SCHEDULED":
            kept.append({"backup": str(entry), "why": f"a {str(manifest.get('kind')).lower().replace('_', '-')} backup is never removed by the schedule"})
            continue
        scheduled.append((str(manifest.get("created_at")), entry.name, entry))
    kept.append({"backup": str(newest), "why": "the backup just written"})
    room = int(keep) - 1       # the one just written is one of the newest N
    for index, (_stamp, _name, entry) in enumerate(sorted(scheduled, reverse=True)):
        if index < room:
            kept.append({"backup": str(entry), "why": f"one of the newest {keep} scheduled backups"})
            continue
        try:
            if entry.resolve().parent != folder or entry.is_symlink():
                kept.append({"backup": str(entry), "why": "not directly inside the backup folder, so left alone"})
                continue
            shutil.rmtree(entry)
            removed.append({"backup": str(entry), "why": f"older than the newest {keep} scheduled backups"})
        except OSError as exc:
            kept.append({"backup": str(entry), "why": f"could not be removed ({exc.strerror or exc}); left in place"})
    return {"keep": int(keep), "folder": str(folder), "removed": removed, "kept": kept}


def record_backup(settings: Settings, result: dict[str, Any], *, actor: str) -> None:
    with Database(settings.database).transaction() as connection:
        connection.execute(
            "INSERT OR IGNORE INTO backup_records(backup_name,kind,schema_version,database_sha256,manifest_sha256,config_included,recorded_at,recorded_by) VALUES(?,?,?,?,?,?,?,?)",
            (result["name"], result["kind"], result["schema_version"], result["database_sha256"], result["manifest_sha256"],
             1 if result["config_included"] else 0, utc_now(), actor),
        )


def verify_backup(path: str | Path, *, key: bytes | None = None) -> dict[str, Any]:
    """Verify a backup directory completely; raises ConfigurationError naming the first problem.

    The manifest digest and file hashes prove the backup is internally consistent, not that it is the one this
    controller made.  ``authentication`` in the report says whether the manifest HMAC also verifies with ``key``
    (the local controller's backup key); anything else is reported as unauthenticated (FR-15).
    """
    directory = Path(path).expanduser()
    if directory.name == MANIFEST_NAME:
        directory = directory.parent
    directory = directory.resolve()
    if not directory.is_dir():
        raise ConfigurationError(f"{directory} is not a backup directory")
    manifest_path = directory / MANIFEST_NAME
    try:
        if manifest_path.is_symlink() or manifest_path.stat().st_size > _MAX_MANIFEST_BYTES:
            raise ConfigurationError("the backup manifest is missing, a link, or too large")
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"the backup manifest cannot be read ({exc.__class__.__name__}); refusing to use this backup") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != BACKUP_FORMAT:
        raise ConfigurationError("this is not a ForgeCommand backup (unknown manifest format)")
    stated = manifest.get("manifest_digest")
    body = {name: value for name, value in manifest.items() if name != "manifest_digest"}
    if not isinstance(stated, str) or not hmac.compare_digest(stated, hashlib.sha256(canonical_bytes(body)).hexdigest()):
        raise ConfigurationError("the backup manifest was changed after it was written (digest mismatch); refusing to use this backup")
    listed = manifest.get("files")
    if not isinstance(listed, list) or not listed:
        raise ConfigurationError("the backup manifest lists no files")
    if RUNTIME_FOLDERS_KEY in manifest and not isinstance(manifest[RUNTIME_FOLDERS_KEY], dict):
        raise ConfigurationError("the backup manifest's list of runtime folders is damaged; refusing to use this backup")
    _runtime_paths(manifest)
    expected: set[str] = {MANIFEST_NAME}
    if (directory / HMAC_NAME).exists() or (directory / HMAC_NAME).is_symlink():
        expected.add(HMAC_NAME)
    for item in listed:
        relative = item.get("path") if isinstance(item, dict) else None
        if not isinstance(relative, str) or relative.startswith("/") or ".." in Path(relative).parts:
            raise ConfigurationError("the backup manifest lists an unsafe path")
        candidate = directory / relative
        if candidate.is_symlink() or not candidate.is_file():
            raise ConfigurationError(f"backup file {relative} is missing or is not a regular file")
        if candidate.stat().st_size != item.get("size") or sha256_file(candidate) != item.get("sha256"):
            raise ConfigurationError(f"backup file {relative} does not match its recorded SHA-256; the backup is damaged or was changed")
        expected.add(relative)
    present = {str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file() or p.is_symlink()}
    if present != expected:
        raise ConfigurationError(f"the backup directory holds unlisted files ({', '.join(sorted(present - expected)) or 'none'}) or lacks listed ones")
    database = directory / DATABASE_NAME
    try:
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=30)) as connection:
            if str(connection.execute("PRAGMA integrity_check").fetchone()[0]) != "ok":
                raise ConfigurationError("the backup database failed the SQLite integrity check")
            if list(connection.execute("PRAGMA foreign_key_check")):
                raise ConfigurationError("the backup database has foreign-key violations")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
    except sqlite3.Error as exc:
        raise ConfigurationError(f"the backup database cannot be opened ({exc})") from exc
    if version != manifest.get("schema_version") or version != manifest.get("database", {}).get("schema_version"):
        raise ConfigurationError("the backup manifest schema version does not match the database")
    return {"backup": str(directory), "name": directory.name, "schema_version": version, "manifest": manifest,
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(), "database_sha256": sha256_file(database),
            "config_included": bool(manifest.get("config_included")), "excluded_files": left_out_files(manifest.get("excluded_files")),
            "file_count": len(listed), "verified": True,
            "runtime_folders_included": RUNTIME_FOLDERS_KEY in manifest, "not_in_backup": not_in_backup(manifest),
            "authentication": _authenticate(directory, manifest_bytes, key)}


def _authenticate(directory: Path, manifest_bytes: bytes, key: bytes | None) -> dict[str, Any]:
    """Judge the manifest HMAC sidecar against the local key.  Raises only for a proven forgery, never for "cannot tell"."""
    sidecar = directory / HMAC_NAME
    claimed: dict[str, Any] = {}
    try:
        if not sidecar.is_symlink() and sidecar.is_file() and sidecar.stat().st_size <= 4096:
            loaded = json.loads(sidecar.read_text(encoding="utf-8"))
            claimed = loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError):
        claimed = {}
    stated, key_id = claimed.get("hmac"), claimed.get("key_id")
    if claimed.get("scheme") != HMAC_SCHEME or not isinstance(stated, str) or not stated:
        return {"authenticated": False, "state": "NO_HMAC", "reason": "this backup carries no authentication code (it predates it, or the code was removed)"}
    if key is None:
        return {"authenticated": False, "state": "NO_LOCAL_KEY", "key_id": key_id,
                "reason": "this host holds no backup key for the controller that is checking, so the authentication code cannot be checked"}
    if hmac.compare_digest(stated, _manifest_mac(key, manifest_bytes)):
        return {"authenticated": True, "state": "HMAC_VERIFIED", "key_id": key_id}
    if isinstance(key_id, str) and hmac.compare_digest(key_id, _key_id(key)):
        raise ConfigurationError(
            "the backup names this controller's own backup key but its authentication code does not verify; "
            "the backup was changed after it was made. Do not restore it."
        )
    return {"authenticated": False, "state": "KEY_MISMATCH", "key_id": key_id,
            "reason": "the backup was made with a different backup key (another host or controller), so its authentication code cannot be checked here"}


def _target_state(target: Path) -> None:
    if target.exists():
        if not target.is_dir() or target.is_symlink():
            raise ConfigurationError(f"{target} is not a directory; restore needs a fresh, empty directory")
        leftovers = [p.name for p in target.iterdir() if p.name != "lost+found"]
        if leftovers:
            raise ConfigurationError(
                f"{target} is not empty ({', '.join(sorted(leftovers)[:5])}). Restore never writes over existing state; use a fresh, empty directory or volume."
            )


def _planned_runtime_state(source_dir: Path, target: Path, config_included: bool, controller_bytes: bytes | None = None) -> Path:
    """Where the restored database will live, proven to be inside ``target`` before anything is written (FR-14).

    The backup's own controller.json decides the runtime directory, so a hostile or damaged backup could name
    ``../elsewhere``.  The same containment rules as ``Settings`` apply, evaluated against the *target* root.
    """
    runtime_state = target / DEFAULT_RUNTIME_DIR / "state"
    config_file = source_dir / "config" / "controller.json"
    if config_included and (controller_bytes is not None or (config_file.is_file() and not config_file.is_symlink())):
        try:
            body = json.loads(controller_bytes if controller_bytes is not None else config_file.read_bytes())
        except (OSError, ValueError) as exc:
            raise ConfigurationError(f"the backup's controller.json cannot be read ({exc.__class__.__name__}); refusing to restore it") from exc
        settings = Settings.from_body(target, body)  # raises ConfigurationError for a path that leaves the root
        runtime_state = Path(settings.database).parent
    resolved = runtime_state.resolve()
    if not resolved.is_relative_to(target) or resolved == target or resolved.is_relative_to((target / "config").resolve()):
        raise ConfigurationError(
            f"the backup's configuration would place the restored database at {resolved}, which is not a state directory of its own inside {target}. "
            "Nothing was written."
        )
    if resolved.exists() and (not resolved.is_dir() or any(resolved.iterdir())):
        raise ConfigurationError(f"the restored state directory {resolved} already exists and is not empty. Restore never writes over existing state.")
    return runtime_state


_DOCUMENT_PATH = re.compile(r"docs/(?:[^/\\\x00]+/)?[^/\\\x00]+\.md")


def _document_paths(manifest: dict[str, Any]) -> list[str]:
    """The backed-up documents (``docs/<name>.md`` or ``docs/<dir>/<name>.md``); any other path under ``docs/`` refuses the restore."""
    paths = [str(item["path"]) for item in manifest.get("files", []) if str(item["path"]).startswith("docs/")]
    for path in paths:
        if not _DOCUMENT_PATH.fullmatch(path) or ".." in Path(path).parts:
            raise ConfigurationError(
                f"the backup lists a document at {path!r}, which is not a Markdown file directly in the documents folder or one folder below it. "
                "Nothing was restored; do not use this backup.")
    return sorted(paths)


_SETTING_WORDS = ("executable", "command", "program", "url", "endpoint", "host", "path", "root")


def _program_and_endpoint_settings(data: bytes) -> list[dict[str, str]]:
    """The settings in a controller.json that name a program the controller starts or a place it sends data to, for the person to check."""
    try:
        body = json.loads(data)
    except ValueError:
        return [{"setting": "(controller.json)", "value": "cannot be read as JSON"}]
    found: list[dict[str, str]] = []

    def walk(value: Any, where: str) -> None:
        if len(found) >= 25:
            return
        if isinstance(value, dict):
            for name, item in value.items():
                walk(item, f"{where}.{name}" if where else str(name))
        elif isinstance(value, list):
            for index, item in enumerate(value[:25]):
                walk(item, f"{where}[{index}]")
        elif isinstance(value, str) and any(word in where.rsplit(".", 1)[-1].lower() for word in _SETTING_WORDS):
            found.append({"setting": where, "value": value[:300]})

    walk(body, "")
    return found


def _unverified_files(source_dir: Path, manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """The configuration and documents a database-only hash does not prove, with the program and endpoint settings controller.json would set."""
    listed: list[dict[str, Any]] = []
    for item in manifest.get("files", []):
        path = str(item.get("path"))
        if not path.startswith(("config/", "docs/", _RUNTIME_PREFIX)):
            continue
        entry: dict[str, Any] = {"path": path, "sha256": item.get("sha256"), "size": item.get("size")}
        if path == "config/controller.json":
            try:
                entry["program_and_endpoint_settings"] = _program_and_endpoint_settings((source_dir / path).read_bytes())
            except OSError:
                entry["program_and_endpoint_settings"] = []
        listed.append(entry)
    return listed


def restore_plan(backup: str | Path, into: str | Path, *, local_root: str | Path | None = None,
                 expected_sha256: str | None = None) -> dict[str, Any]:
    """Plan a restore.  ``local_root`` is the controller whose backup key authenticates the backup (FR-15)."""
    return _restore_plan(backup, into, local_root=local_root, expected_sha256=expected_sha256)[0]


def _restore_plan(backup: str | Path, into: str | Path, *, local_root: str | Path | None,
                  expected_sha256: str | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The plan, and the verification report it rests on (whose manifest is the one restore apply copies against)."""
    expected = _expected_sha256(expected_sha256)
    report = verify_backup(backup, key=local_backup_key(local_root))
    manifest = report["manifest"]
    if report["schema_version"] > CURRENT_SCHEMA_VERSION:
        raise ConfigurationError(
            f"the backup is at schema {report['schema_version']}, newer than this release ({CURRENT_SCHEMA_VERSION}). "
            "Restore it with the release that created it, or a newer one."
        )
    # The operator's value proves the whole backup when it is the manifest SHA-256 (the manifest lists the SHA-256 of every file), and only the
    # database when it is the database SHA-256.
    proves = None if expected is None else "manifest" if expected == report["manifest_sha256"] else "database" if expected == report["database_sha256"] else ""
    if proves == "":
        raise ConfigurationError(
            "this backup's manifest or database does not match the SHA-256 you supplied. Either this is not the backup you meant, or it was changed; do not restore it."
        )
    target = Path(into).expanduser().resolve()
    _target_state(target)
    _planned_runtime_state(report_dir(backup), target, report["config_included"])
    documents = _document_paths(manifest)
    runtime_files = _runtime_paths(manifest)
    missing_paths = [item for item in manifest.get("repositories", []) if not Path(item["local_checkout"]).exists()]
    plan: dict[str, Any] = {
        "plan_version": "1", "backup_name": report["name"], "manifest_sha256": report["manifest_sha256"],
        "database_sha256": report["database_sha256"], "from_schema": report["schema_version"], "to_schema": CURRENT_SCHEMA_VERSION,
        "controller_version": __version__, "target": str(target), "config_included": report["config_included"],
        "documents_included": len(documents), "runtime_folders_included": report["runtime_folders_included"], "runtime_files_included": len(runtime_files),
        "excluded_files": left_out_files(manifest.get("excluded_files")),
        "will_migrate": report["schema_version"] < CURRENT_SCHEMA_VERSION, "starts_emergency_stopped": True,
        "missing_secret_refs": list(manifest.get("excluded_secret_refs", [])),
        "missing_repository_paths": [{"repository_id": item["repository_id"], "local_checkout": item["local_checkout"]} for item in missing_paths],
        "authentication": report["authentication"],
        # The configuration and documents an unauthenticated backup carries: only the manifest SHA-256 proves them, so they are listed for the
        # person to check before confirming (part of the confirmed plan; empty for an authenticated backup).
        "unverified_files": [] if report["authentication"]["authenticated"] else _unverified_files(report_dir(backup), manifest),
        # B-O1: these live beside the database, never in a backup (keys are not backed up; the rest is not part of the database).  A restore into a fresh folder does not bring them.
        # USE-09: the request records, attached files and skills leave this list only when the backup holds them (an older backup does not).
        "copy_by_hand_from_the_old_runtime_directory": [
            {"path": path[len(".runtime/"):] + ("" if path.endswith(".key") or path.endswith("credential-key") else "/"), "why": why}
            for path, why in KEEP_BESIDE if path.startswith(".runtime/") and path[len(".runtime/"):] not in held_runtime_folders(manifest)],
        "copy_by_hand_from_the_old_state_root": [{"path": f"{path}/", "why": why} for path, why in KEEP_BESIDE if not path.startswith(".runtime/")],
    }
    plan["plan_digest"] = hashlib.sha256(canonical_bytes(plan)).hexdigest()
    plan["expected_sha256_proves"] = proves      # (after the digest: the same plan is confirmed with or without --expected-sha256)
    flags = ""
    if not report["authentication"]["authenticated"]:
        plan["authentication_warning"] = (
            "This backup could not be authenticated: " + str(report["authentication"].get("reason")) + ". A tampered backup would replace the controller's "
            "state, so restore apply refuses it unless you give --expected-sha256 <the manifest SHA-256 you recorded when the backup was made> "
            "(it proves every file; plan shows manifest_sha256 for comparison), or --accept-unauthenticated after verifying the backup another way. "
            "The database SHA-256 proves only the database: with it, restore apply also needs --accept-unverified-config before it restores the "
            "configuration and documents listed in unverified_files (read them first: controller.json names the programs the controller starts)."
        )
        plan["expected_sha256_matches"] = None if expected is None else True
        flags = " --expected-sha256 <MANIFEST_SHA256>" if expected is None else f" --expected-sha256 {expected}"
    plan["next"] = [f"forgecommand restore apply --from {backup} --into {target} --confirm {plan['plan_digest']}{flags}"]
    return plan, report


def _expected_sha256(value: str | None) -> str | None:
    if value is None:
        return None
    candidate = value.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", candidate):
        raise ConfigurationError("--expected-sha256 must be the 64-character hexadecimal SHA-256 of the backup's manifest.json or controller.sqlite3")
    return candidate


def restore_apply(backup: str | Path, into: str | Path, *, confirm: str, actor: str = "operator", local_root: str | Path | None = None,
                  expected_sha256: str | None = None, accept_unauthenticated: bool = False, accept_unverified_config: bool = False) -> dict[str, Any]:
    plan, report = _restore_plan(backup, into, local_root=local_root, expected_sha256=expected_sha256)
    if not isinstance(confirm, str) or not hmac.compare_digest(confirm, plan["plan_digest"]):
        raise ConfirmationRequired("the confirmation digest does not match this restore plan. Run `forgecommand restore plan` again and confirm the digest it prints.")
    if plan["authentication"]["authenticated"]:
        assurance = "HMAC_VERIFIED"
    elif plan["expected_sha256_proves"] == "manifest":
        assurance = "OPERATOR_MANIFEST_SHA256"  # the plan proved the manifest, and every file is checked against it as it is copied
    elif plan["expected_sha256_proves"] == "database" and not plan["unverified_files"]:
        assurance = "OPERATOR_SHA256"  # the backup holds only the database, which the plan proved
    elif plan["expected_sha256_proves"] == "database":
        if not accept_unverified_config:
            raise ConfirmationRequired(
                "The SHA-256 you gave proves only the database; nothing proves this backup's configuration and documents ("
                + ", ".join(item["path"] for item in plan["unverified_files"][:8]) + "), so nothing was restored. A changed controller.json could name another "
                "program for the controller to start. Give --expected-sha256 <the manifest SHA-256 you recorded> instead, or read unverified_files in "
                "`restore plan` and run restore apply again with --accept-unverified-config.")
        assurance = "OPERATOR_SHA256_DATABASE_ONLY"
    elif accept_unauthenticated:
        assurance = "ACCEPTED_UNAUTHENTICATED"
    else:
        raise ConfirmationRequired(
            "This backup is not authenticated (" + str(plan["authentication"].get("reason")) + "), so nothing was restored. "
            "Run restore apply again with --expected-sha256 <the database SHA-256 you recorded when the backup was made>, or with "
            "--accept-unauthenticated if you have verified the backup another way. Restoring a tampered backup would replace the controller's state."
        )
    source_dir = Path(report_dir(backup))
    manifest = report["manifest"]   # the verified manifest, never a second read of the file
    recorded = {item["path"]: item["sha256"] for item in manifest["files"]}
    plan_documents = _document_paths(manifest)
    changed = "changed while it was being restored; nothing was kept"
    # Every byte restored is checked against the verified manifest as it is read: a backup folder changed after verification is refused.
    config_data: dict[str, bytes] = {}
    if plan["config_included"]:
        listed_config = sorted(path for path in recorded if path.startswith("config/"))
        config_root = source_dir / "config"
        entries = sorted(config_root.rglob("*"))
        # A folder is allowed only as the parent of a listed file (config/deployment-profiles/); a link anywhere is refused.
        listed_folders = {str(Path(path).parent.relative_to("config").as_posix()) for path in listed_config} - {"."}
        present = sorted(f"config/{item.relative_to(config_root).as_posix()}" for item in entries if not item.is_dir() or item.is_symlink())
        folders = {item.relative_to(config_root).as_posix() for item in entries if item.is_dir() and not item.is_symlink()}
        if present != listed_config or not folders <= listed_folders:
            raise ConfigurationError(f"the backup's configuration folder {changed}")
        for path in listed_config:
            data = (source_dir / path).read_bytes()
            if (source_dir / path).is_symlink() or hashlib.sha256(data).hexdigest() != recorded[path]:
                raise ConfigurationError(f"the backup file {path} {changed}")
            config_data[path.split("/", 1)[1]] = data
    target = Path(plan["target"])
    existed = target.exists()
    before = {p.name for p in target.iterdir()} if existed else set()
    try:
        runtime_state = _planned_runtime_state(source_dir, target, plan["config_included"], config_data.get("controller.json"))
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        config_dir = target / "config"
        if plan["config_included"]:
            config_dir.mkdir(mode=0o700)
            for name, data in config_data.items():
                if "/" in name:
                    (config_dir / name).parent.mkdir(mode=0o700, exist_ok=True)
                _write_new(config_dir / name, data)
            if (config_dir / "controller.json").is_file() and Path(Settings.from_root(target).database).parent != runtime_state:
                raise ConfigurationError("the restored configuration disagrees with the planned state directory; nothing was kept")
        database_path = runtime_state / DATABASE_NAME
        # Every folder the restore creates is private, the runtime parents included (mkdir(parents=True) gives them the default mode).
        for folder in [*reversed(runtime_state.parents), runtime_state]:
            if folder == target or target in folder.parents:
                folder.mkdir(exist_ok=True, mode=0o700)
        for path in plan_documents:
            destination = runtime_state / path
            destination.parent.parent.mkdir(mode=0o700, exist_ok=True)
            destination.parent.mkdir(mode=0o700, exist_ok=True)
            data = (source_dir / path).read_bytes()
            if hashlib.sha256(data).hexdigest() != recorded[path]:
                raise ConfigurationError(f"the backup document {path} {changed}")
            _write_new(destination, data)
        # USE-09: the request records, attached files and skills go back into the new root's runtime directory, each checked as it is read.
        runtime_dir = runtime_state.parent
        if not runtime_dir.resolve().is_relative_to(target):
            raise ConfigurationError("the restored runtime directory would be outside the restore folder; nothing was kept")
        for path in _runtime_paths(manifest):
            source = source_dir / path
            try:
                data = _read_no_follow(source)
            except OSError as exc:
                raise ConfigurationError(f"the backup file {path} {changed}") from exc
            if hashlib.sha256(data).hexdigest() != recorded[path]:
                raise ConfigurationError(f"the backup file {path} {changed}")
            destination = runtime_dir / path[len(_RUNTIME_PREFIX):]
            for folder in reversed(destination.parents):
                if folder == runtime_dir or runtime_dir in folder.parents:
                    folder.mkdir(mode=0o700, exist_ok=True)
            _write_new(destination, data)
        with acquire_controller_lock(runtime_state, purpose="restore"):
            # Copy the backup database once into a private staging file, hashing as it goes, and restore from that copy only.
            staging = runtime_state / ".restore-source.sqlite3"
            digest = hashlib.sha256()
            descriptor = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(descriptor, "wb") as out, (source_dir / DATABASE_NAME).open("rb") as source:
                    for chunk in iter(lambda: source.read(1 << 20), b""):
                        digest.update(chunk)
                        out.write(chunk)
                if digest.hexdigest() != recorded[DATABASE_NAME] or (plan["expected_sha256_proves"] == "database" and digest.hexdigest() != plan["database_sha256"]):
                    raise ConfigurationError(f"the backup database {changed}")
                write_verified_database_copy(staging, database_path)
            finally:
                staging.unlink(missing_ok=True)
            # FR-34: stop first, migrate second.  controller_metadata exists since schema 1, so the stop is
            # durable on the copy before any migration step can commit; a crash between the two can therefore
            # never leave a migrated, startable restore without its emergency stop.
            with closing(sqlite3.connect(database_path, timeout=30)) as stop_first:
                stop_first.execute(
                    "INSERT INTO controller_metadata(key,value,updated_at) VALUES('emergency_stop','true',?) "
                    "ON CONFLICT(key) DO UPDATE SET value='true',updated_at=excluded.updated_at", (utc_now(),))
                stop_first.commit()
            database = Database(database_path)
            database.migrate()
            with closing(database.connect()) as connection:
                if str(connection.execute("PRAGMA integrity_check").fetchone()[0]) != "ok":
                    raise ConfigurationError("the restored database failed its integrity check")
            with database.transaction() as connection:
                connection.execute(
                    "INSERT INTO controller_metadata(key,value,updated_at) VALUES('emergency_stop','true',?) "
                    "ON CONFLICT(key) DO UPDATE SET value='true',updated_at=excluded.updated_at", (utc_now(),))
                database.audit(connection, actor=actor, event_type="RESTORE_APPLIED", reason="restored from a verified backup; started emergency-stopped",
                               controller_version=__version__, policy_version="restore",
                               details={"plan_digest": plan["plan_digest"], "from_schema": plan["from_schema"], "to_schema": plan["to_schema"],
                                        "backup_name": plan["backup_name"], "manifest_sha256": plan["manifest_sha256"],
                                        "authentication": assurance})
    except BaseException:
        # Only entries this restore created are removed; the backup itself is never touched.
        for path in sorted(target.iterdir()) if target.exists() else []:
            if path.name not in before:
                shutil.rmtree(path, ignore_errors=True) if path.is_dir() and not path.is_symlink() else path.unlink(missing_ok=True)
        if not existed:
            try:
                target.rmdir()
            except OSError:
                pass
        raise
    steps = [("Set up these credentials again on this machine (a backup never holds secrets): " + ", ".join(str(name) for name in plan["missing_secret_refs"]) + ".")] \
        if plan["missing_secret_refs"] else []
    if not plan["runtime_folders_included"]:
        steps.append(OLDER_BACKUP_LACKS)
    if not plan["config_included"]:
        steps.append("The backup carried no configuration: copy the old install's config/ directory (controller.json, repositories.json and the other files) under the restored root before starting; "
                     "without controller.json a container start would write the image's default configuration, with no model servers and no repositories.")
    if plan.get("excluded_files"):
        steps.append("Files left out of the backup (secret-looking content, links and special files) are not restored: " + ", ".join(item["path"] for item in plan["excluded_files"][:8]) + ". " + CONFIG_LEFT_OUT_NEXT)
    steps += [f"Run `forgecommand --root {target} doctor`.",
              f"Start the controller; it begins emergency-stopped. After review run `forgecommand --root {target} clear-emergency-stop {oc.reason_argument('clear')}`."]
    return {"restored_into": str(target), "schema_version": CURRENT_SCHEMA_VERSION, "emergency_stop": True, "migrated": plan["will_migrate"],
            "missing_secret_refs": plan["missing_secret_refs"], "missing_repository_paths": plan["missing_repository_paths"],
            "config_included": plan["config_included"], "excluded_files": plan.get("excluded_files", []), "plan_digest": plan["plan_digest"],
            "runtime_folders_included": plan["runtime_folders_included"], "not_in_backup": not_in_backup(manifest),
            "authentication": assurance, "next": steps}


def report_dir(backup: str | Path) -> Path:
    path = Path(backup).expanduser()
    return (path.parent if path.name == MANIFEST_NAME else path).resolve()
