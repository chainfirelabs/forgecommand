"""``forgecommand repo import-bundle``: bring a repository onto the controller's storage from a ``git bundle`` read on standard input (FC-41.4a2, r1-S4/S5).

The bundle is made elsewhere, from a clean checkout.  This command never clones from a network, never copies a checkout and never holds a credential.

Phases, each followed by a fault checkpoint so tests can interrupt it: ``stream`` (stdin to a staging file, size-capped, SHA-256 compared), ``verify``
(``git bundle verify`` and ``list-heads``), ``clone`` (clone from the file, HEAD must be the expected commit, no submodules, no LFS), ``origin`` (the
sanitised URL becomes ``origin``), ``rename`` (the finished checkout moves to its final name in one atomic rename), ``plan`` (the existing ``repo add --plan``).

The controller lock is held from the clean-up of old staging folders to the rename, so no controller starts and no other import runs meanwhile.  The
registry is never written here: registering stays ``repo add PATH --confirm DIGEST``.  The staging folder is removed on every exit.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urlsplit

from . import model_change as mc
from .config import Settings
from .controller_lock import ControllerLock, ControllerLockHeld, acquire_controller_lock
from .errors import ConductorError

STAGING_NAME = ".import-staging"
DEFAULT_MAX_BYTES = 4 * 1024 ** 3
_COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_SCP_LIKE = re.compile(r"(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+:(?!/)[A-Za-z0-9._~/-]+")
_HOST = re.compile(r"[A-Za-z0-9.:-]+")
_GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
            "GIT_ATTR_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_ALLOW_PROTOCOL": "file", "GIT_NO_LAZY_FETCH": "1", "LC_ALL": "C"}
_GIT_CONFIG = ("core.hooksPath=/dev/null", "core.fsmonitor=false", "core.attributesFile=/dev/null", "protocol.allow=never", "protocol.ext.allow=never", "protocol.file.allow=always",
               "gc.auto=0", "core.autocrlf=false")
_ATTRIBUTE_READ_LIMIT = 1_048_576


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(code, what, why, nxt)


def _checkpoint(phase: str) -> None:
    """A fault-injection point after each phase; does nothing in production."""


def sanitised_origin(url: str) -> str:
    """The origin URL when it holds no credential, query or fragment and is https, ssh or scp-like; else a refusal."""
    text = url.strip()
    bad = _no("ORIGIN_URL", "The origin address cannot be used.",
              "It must be an https or ssh address, or the short form user@host:path, with no password, token, query or fragment: it is stored in the checkout and shown in records.",
              "give the plain address without credentials (later fetches use a credential profile).")
    if not text or text != url or text.startswith("-") or any(ord(char) < 33 or ord(char) == 127 for char in text) or "?" in text or "#" in text or "\\" in text:
        raise bad
    if "://" in text:
        try:
            parts = urlsplit(text)
            parts.port  # noqa: B018 - a malformed port raises ValueError
        except ValueError:
            raise bad from None
        host_ok = bool(parts.hostname) and _HOST.fullmatch(parts.hostname) is not None
        if parts.scheme not in {"https", "ssh"} or not host_ok or parts.password is not None or (parts.username is not None and parts.scheme == "https") or not parts.path.strip("/"):
            raise bad
        return text
    if not _SCP_LIKE.fullmatch(text):
        raise bad
    return text


def _default_name(origin: str) -> str:
    tail = origin.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1].removesuffix(".git")
    return tail


def _git(directory: Path | None, *args: str, timeout: float = 600) -> str:
    command = ["git", *(["-C", str(directory)] if directory is not None else []), *sum((["-c", item] for item in _GIT_CONFIG), []), *args]
    try:
        done = subprocess.run(command, capture_output=True, env=dict(_GIT_ENV), timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ConductorError(f"git could not run: {type(exc).__name__}") from None
    if done.returncode != 0:
        detail = done.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise ConductorError((detail[-1] if detail else f"git exited with {done.returncode}")[:300])
    return done.stdout.decode("utf-8", errors="replace")


def _hold_lock(settings: Settings) -> ControllerLock:
    try:
        return acquire_controller_lock(Path(settings.database).parent, purpose="repository import")
    except ControllerLockHeld as exc:
        owner = exc.owner or {}
        who = f"process {owner['pid']}" if isinstance(owner.get("pid"), int) and not isinstance(owner.get("pid"), bool) else "another ForgeCommand process"
        if isinstance(owner.get("purpose"), str):
            who += f" ({owner['purpose'][:60]})"
        raise _no("CONTROLLER_RUNNING", f"A ForgeCommand controller or another command holds this controller's lock: {who}.",
                  "Importing while a controller runs could leave a half-made checkout where the controller looks, and a running controller reads its registry only once.",
                  "stop the controller (or wait for the other command), then run this again. Nothing was changed.") from None


def _stream(source: BinaryIO, target: Path, *, max_bytes: int, expected_sha256: str) -> None:
    digest = hashlib.sha256()
    total = 0
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        while chunk := source.read(1024 * 1024):
            total += len(chunk)
            if total > max_bytes:
                raise _no("BUNDLE_TOO_LARGE", f"The bundle is larger than the {max_bytes} bytes this import accepts.",
                          "An unbounded stream could fill the controller's storage.", "make a smaller bundle (for example a shallower history), or raise --max-bytes. Nothing was changed.")
            digest.update(chunk)
            handle.write(chunk)
        handle.flush()
        os.fsync(handle.fileno())
    if total == 0:
        raise _no("BUNDLE_EMPTY", "Nothing arrived on standard input.", "There is no bundle to import.", "send the bundle file on standard input. Nothing was changed.")
    if digest.hexdigest() != expected_sha256:
        raise _no("BUNDLE_SHA256", "The bundle's SHA-256 is not the one that was given.",
                  "The bundle was damaged or replaced on the way, and importing it would put unexpected content in the repository.", "make the bundle again, compute its SHA-256 on that machine, and send both. Nothing was changed.")


def _verify(bundle: Path, scratch: Path) -> None:
    scratch.mkdir(mode=0o700)
    try:
        _git(scratch, "init", "-q", "--bare")
        _git(scratch, "bundle", "verify", str(bundle))
        heads = _git(None, "bundle", "list-heads", str(bundle)).strip()
    except ConductorError as exc:
        raise _no("BUNDLE_INVALID", "git does not accept this bundle.", f"{exc}. A bundle with missing history or damage cannot give a complete checkout.",
                  "make a complete bundle from a clean checkout (for example git bundle create FILE --all) and send it again. Nothing was changed.") from None
    if not heads:
        raise _no("BUNDLE_INVALID", "The bundle holds no branch.", "There is nothing to check out.", "make the bundle from a checkout that has commits (git bundle create FILE --all). Nothing was changed.")
    shutil.rmtree(scratch)


def _tree_refusals(checkout: Path) -> None:
    listing = _git(checkout, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
    attribute_files: list[str] = []
    for record in filter(None, listing.split("\0")):
        meta, _, path = record.partition("\t")
        mode, kind = meta.split(" ")[0], meta.split(" ")[1] if " " in meta else ""
        name = path.rsplit("/", 1)[-1]
        if mode == "160000" or kind == "commit" or name == ".gitmodules":
            raise _no("BUNDLE_SUBMODULES", "The repository uses submodules.", "A submodule points at another repository that this import cannot fetch or vouch for.",
                      "register a repository without submodules, or import each one separately. Nothing was changed.")
        if name == ".lfsconfig":
            raise _lfs()
        if name == ".gitattributes":
            attribute_files.append(path)
    for path in attribute_files:
        text = _git(checkout, "show", f"HEAD:{path}")[:_ATTRIBUTE_READ_LIMIT]
        if re.search(r"(?:^|\s)filter\s*=\s*lfs(?:\s|$)", text, re.MULTILINE):
            raise _lfs()


def _lfs() -> mc.ModelChangeRefusal:
    return _no("BUNDLE_LFS", "The repository uses Git LFS.", "Large files would arrive as pointers without their content, which looks like a working checkout and is not.",
               "import a repository that does not use LFS. Nothing was changed.")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _existing_matches(final: Path, expected_commit: str, origin: str) -> bool:
    try:
        head = _git(final, "rev-parse", "HEAD").strip()
        remote = _git(final, "remote", "get-url", "origin").strip()
        dirty = _git(final, "status", "--porcelain", "--untracked-files=all").strip()
    except ConductorError:
        return False
    return head == expected_commit and remote == origin and not dirty


def _private_staging(root: Path) -> None:
    """Create the staging folder 0700, or check the one that is there: a link, a file, another user's folder or one others can open is refused and left as it is,
    because the import clears what an earlier run left in it (the same checks as the runner folders, runner_dirs.check_private_directory)."""
    try:
        os.mkdir(root, 0o700)
        os.chmod(root, 0o700)      # (the umask can only remove bits)
    except FileExistsError:
        pass
    info = os.lstat(root)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        problem = "is a link or not a folder"
    elif info.st_uid != os.geteuid():
        problem = f"belongs to another user (uid {info.st_uid})"
    elif stat.S_IMODE(info.st_mode) != 0o700:
        problem = f"has mode {stat.S_IMODE(info.st_mode):04o}, not 0700, so others can open it"
    else:
        return
    raise _no("IMPORT_STAGING", f"The import's staging folder {root} {problem}.", "The import clears what an earlier run left there, so it uses only its own private folder.",
              "look at what it is, move it away yourself, and run the import again. Nothing was changed.")


def _clear_old_staging(root: Path) -> None:
    for leftover in root.iterdir() if root.is_dir() else ():
        shutil.rmtree(leftover, ignore_errors=True)


def import_bundle(settings: Settings, source: BinaryIO, *, expected_commit: str, origin: str, expected_sha256: str, name: str | None, max_bytes: int = DEFAULT_MAX_BYTES) -> Path:
    """Import the bundle on ``source`` and return the finished checkout's path.  Raises a refusal with nothing registered."""
    if not _COMMIT.fullmatch(expected_commit):
        raise _no("EXPECTED_COMMIT", "--expected-commit must be the full 40- or 64-character commit id.", "A short or moving name could match a different commit.", "pass the full id from git rev-parse HEAD on the source checkout.")
    if not _SHA256.fullmatch(expected_sha256):
        raise _no("BUNDLE_SHA256", "--sha256 must be the 64-character SHA-256 of the bundle file.", "It is how a damaged or swapped bundle is noticed.", "compute it on the machine that made the bundle.")
    clean_origin = sanitised_origin(origin)
    chosen = name or _default_name(clean_origin)
    if not _NAME.fullmatch(chosen) or ".." in chosen:
        raise _no("IMPORT_NAME", f"{chosen!r} is not a usable folder name.", "It becomes the checkout's folder name.", "give one with --name (letters, digits, dots, dashes, underscores).")
    workspace = settings.workspace_directory()
    final = workspace / chosen
    staging_root = workspace / STAGING_NAME
    lock = _hold_lock(settings)
    staging: Path | None = None
    try:
        workspace.mkdir(parents=True, exist_ok=True)
        _private_staging(staging_root)
        _clear_old_staging(staging_root)
        staging = staging_root / secrets.token_hex(8)
        staging.mkdir(mode=0o700)
        if final.exists() or final.is_symlink():
            if final.is_dir() and not final.is_symlink() and _existing_matches(final, expected_commit, clean_origin):
                return final
            raise _no("IMPORT_PATH_EXISTS", f"{final} already exists and is not this repository at this commit with this origin and no changes.",
                      "Replacing it could destroy work that exists nowhere else.", "choose another --name, or move that folder away yourself. Nothing was changed.")
        bundle = staging / "bundle"
        _stream(source, bundle, max_bytes=max_bytes, expected_sha256=expected_sha256)
        _checkpoint("stream")
        _verify(bundle, staging / "scratch")
        _checkpoint("verify")
        checkout = staging / "checkout"
        try:
            _git(None, "clone", "-q", "--no-checkout", "--template=", str(bundle), str(checkout))
            if _git(checkout, "rev-parse", "HEAD").strip() != expected_commit:
                raise _no("BUNDLE_COMMIT", "The bundle's HEAD is not the expected commit.", "It would put different content in the repository than was approved.",
                          "make the bundle from the commit you named, with that commit checked out. Nothing was changed.")
            _tree_refusals(checkout)
            _git(checkout, "reset", "-q", "--hard")
        except ConductorError as exc:
            if isinstance(exc, mc.ModelChangeRefusal):
                raise
            raise _no("BUNDLE_CLONE", "The bundle could not be turned into a checkout.", f"{exc}.", "check that the bundle is complete (git bundle create FILE --all) and send it again. Nothing was changed.") from None
        _checkpoint("clone")
        _git(checkout, "remote", "set-url", "origin", clean_origin)
        _checkpoint("origin")
        if final.exists():
            raise _no("IMPORT_PATH_EXISTS", f"{final} appeared while importing.", "It is not replaced.", "run this again.")
        os.rename(checkout, final)
        _fsync_directory(workspace)
        _checkpoint("rename")
        return final
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
        lock.release()


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--plan", action="store_true", required=True, help="import the bundle (read on standard input, or from --from FILE), then print the `repo add` plan for it (registering stays `repo add PATH --confirm DIGEST`)")
    parser.add_argument("--from", dest="source_file", metavar="FILE", help="read the bundle from this plain file (not a link) instead of standard input; the same size limit and checks apply")
    parser.add_argument("--expected-commit", required=True, metavar="COMMIT", help="the full commit id the bundle's HEAD must be")
    parser.add_argument("--origin", required=True, metavar="URL", help="the repository's address (https, ssh or user@host:path; no credentials)")
    parser.add_argument("--sha256", required=True, metavar="HEX", help="the bundle file's SHA-256")
    parser.add_argument("--name", metavar="NAME", help="the checkout's folder name in the projects folder (default: the last part of the origin)")
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, metavar="N", help=f"refuse a larger bundle (default {DEFAULT_MAX_BYTES})")
    parser.add_argument("--id", dest="repository_id", metavar="ID", help="the repository id for the plan")
    parser.add_argument("--policy-profile", metavar="NAME", help="the policy profile for the plan")
    parser.add_argument("--credential-profile", metavar="NAME", help="the credential profile for the plan")
    parser.add_argument("--visibility", required=True, choices=("public", "private", "internal"), help="who can see the repository (needed for the plan)")
    parser.add_argument("--provider", help="the remote's provider, when it cannot be read from the address")


def run(args: argparse.Namespace, stream: BinaryIO | None = None) -> int:
    import sys

    from . import cli
    try:
        settings = Settings.from_root(cli._root(args.root))
        if stream is None and getattr(args, "source_file", None):
            with _open_plain_file(args.source_file, args.max_bytes) as handle:
                return _import_and_plan(args, settings, handle)
        if stream is None:
            stream = sys.stdin.buffer
        return _import_and_plan(args, settings, stream)
    except mc.ModelChangeRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def _open_plain_file(name: str, max_bytes: int) -> BinaryIO:
    """Open ``--from FILE``: a plain file, never a link; the size limit is also enforced while reading."""
    path = Path(name)
    try:
        if path.is_symlink() or not path.is_file():
            raise OSError
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        raise _no("BUNDLE_FILE", f"--from {name!r} is not a plain file ForgeCommand can read.", "A link or a special file could point somewhere other than the bundle you made.",
                  "give the path of the bundle file itself (not a link), or leave --from out and send the bundle on standard input. Nothing was changed.") from None
    handle = os.fdopen(descriptor, "rb")
    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
        handle.close()
        raise _no("BUNDLE_FILE", f"--from {name!r} is not a plain file.", "A special file could point somewhere other than the bundle you made.", "give the path of the bundle file itself. Nothing was changed.")
    return handle


def _import_and_plan(args: argparse.Namespace, settings: Settings, stream: BinaryIO) -> int:
    from . import cli, repo_register
    checkout = import_bundle(settings, stream, expected_commit=args.expected_commit.strip().lower(), origin=args.origin, expected_sha256=args.sha256.strip().lower(),
                             name=args.name, max_bytes=args.max_bytes)
    _checkpoint("plan")
    plan = repo_register.build(settings, path=str(checkout), repository_id=args.repository_id, policy_profile=args.policy_profile,
                               credential_profile=args.credential_profile, provider=args.provider, visibility=args.visibility)
    words = ["forgecommand", "--root", str(cli._root(args.root)), "repo", "add", str(checkout)]
    for flag, value in (("--id", args.repository_id), ("--policy-profile", args.policy_profile), ("--credential-profile", args.credential_profile), ("--provider", args.provider), ("--visibility", args.visibility)):
        if value:
            words += [flag, str(value)]
    command = shlex.join([*words, "--confirm", plan["digest"]])      # (quoted, so a root or folder with a space pastes back whole)
    cli.emit({"status": "PLAN", "checkout": str(checkout), **repo_register.public(plan), "confirm_command": command,
              "next": [f"The checkout is in place and nothing is registered. To register it run: {command}"]})
    return cli.EXIT_CONFIRMATION_REQUIRED
