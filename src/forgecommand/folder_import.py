"""Importing a person's own folder, with or without Git in it, into a repository the controller manages (FC-37.13b and b2, D-131).

The agents never touch the person's folder.  The controller reads it once, file by file, and builds a commit from what it read in a repository of its own, ``local/folder-<16 hex of the path>``, under the
workspace root.  A later request on the same folder imports it again as one more commit on that repository's ``main``, when the folder differs.  Nothing here writes to the folder.

* **Reading is by descriptor.**  The folder is opened one component at a time without following any link; every step down is ``O_NOFOLLOW``; every file is opened ``O_NOFOLLOW | O_NONBLOCK`` (so a pipe swapped in
  cannot hang the walk), checked with ``fstat`` to be a regular file, and read only from that descriptor.  Links, special files, names that are not valid UTF-8, names that often hold secrets (a fixed list,
  matched without regard to case, that is a help and not a proof) and any subfolder that holds a ``.git`` of any kind (its whole tree, named once) are left out and listed.  A file that vanishes or changes kind
  while the walk goes on is left out, not a failure.  Over 20,000 files or 512 MiB the import is refused, in plain words.
* **The commit is exact.**  It is built with Git's plumbing and no filters: the bytes of each file go straight into the object store (``git fast-import``, which has no attributes, filters or line-ending
  conversion), the modes are only 100644 and 100755, the identity is fixed and the time is the plan's.  So the same folder gives the same commit, and an imported ``.gitattributes`` or ``.gitignore`` changes
  nothing.  The controller then lists the commit's tree and compares it with what it read, so a byte that differs stops the import.  The managed repository carries its own ``info/attributes`` that switches
  conversion off, so a checkout of it (here and in the agents' worktrees) keeps the same bytes.
* **Plan, then confirm.**  ``plan_import`` does everything in a scratch folder and registers nothing.  ``confirm_import`` reads the folder again and must reach the same commit, otherwise it refuses ("the folder
  changed since the plan").  A first import is built whole in a scratch folder next to the workspace and moved into place in one step; a later import fetches the new commit into the managed repository and
  moves its working tree with ``read-tree -m -u``, which refuses when anything in that working tree was edited, then moves ``main``.  The working tree of the managed checkout therefore always matches ``main``.
* **One binding row** (``folder_bindings``, never changed or removed) ties the repository id to the path, the folder's device and inode and the one account it belongs to.  A folder replaced by another with the
  same name is refused.  The binding is written just before the repository is registered, so a failure between the two leaves a binding that the next confirmation resumes from: a managed folder left
  behind by a first import that was killed after the move and before the registration is adopted when it is exactly the planned commit and clean, and removed (this call alone makes that path while the folder
  is bound and not registered) and built again otherwise; with no binding an existing folder is always refused.  A later import killed between moving the working tree and moving ``main`` is finished by the
  next confirmation, and a missing ``FOLDER_IMPORTED`` row for a commit that ``main`` already is gets written once.
* **It stays one person's.**  ``is_folder_repository`` recognises the id by its shape, so a share, an assigned owner or a group can never be put on it, even before the folder is bound.

* **A folder with a ``.git`` directory (FC-37.13b2).**  No Git command ever runs with the person's repository as its repository, because Git loads a repository's own configuration (hooks, ``core.sshCommand``, filters,
  ``core.fsmonitor``, ``uploadpack.packObjectsHook`` and more).  So the controller copies an allow-list of ``.git`` by descriptor into its scratch folder (``HEAD``, ``packed-refs``, ``refs/`` and ``objects/``: never
  ``config``, ``hooks``, ``info`` or anything else), refuses a repository that lives elsewhere (``commondir``, ``gitdir``, alternates), is partial (``shallow``) or uses reftable, and writes a configuration of its own into the
  copy.  It then fetches ``HEAD``'s history from the copy into its own repository: the commit is the person's own, never rebuilt, and nothing of their other branches comes across.  What is committed is imported; what is
  not (changed files, files Git does not track, submodules) is named as left out, found by a walk of the folder that runs no Git; files with secret-like names that are committed are named too.  A later import must
  descend from the managed ``main``, otherwise it is refused and nothing is changed.

No Git command ever runs with the person's folder, or its ``.git``, as its repository, current directory or argument.  This module names no model, provider or product.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from . import __version__
from . import directory_grants as dg
from . import new_projects as np
from . import writable_folders as wf
from .errors import ConductorError
from .gitops import GitCoordinator

POLICY = "folder-import-1"
MAX_FILES = 20_000
MAX_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 200_000                  # everything seen in the walk (files, folders, links and the rest), so a folder of millions of links stops too
MAX_DEPTH = 64
MAX_LEFT_OUT_SHOWN = 500
CHUNK = 1024 * 1024
ID_SHAPE = np.FOLDER_REPOSITORY
DOT_GIT = ".git"
GIT_LOOKALIKE = re.compile(r"^(?:\.git[ .]*|git~[0-9]+)$", re.IGNORECASE)      # (names Git itself refuses to keep in a tree on some systems)
SECRET_FILE_PATTERNS = (".env*", "*.pem", "*.key", "id_rsa*", "id_ed25519*", ".netrc", "credentials*")
SECRET_FOLDERS = (".ssh", ".aws", ".gnupg")
COMMIT_MESSAGE = "Import the folder"
COMMIT_MESSAGE_AGAIN = "Import the folder again"
_GIT_TIMEOUT = 300
_ATTRIBUTES = "* -text -eol -ident -filter -working-tree-encoding -export-subst\n"       # (no conversion of any kind, whatever a tracked .gitattributes says)
_TEMP_REF = "refs/forgecommand/import"
KEPT_PREFIX = "refs/forgecommand/before-history/"          # (FC-37.13e2: the managed copy keeps the old ``main`` here when an administrator accepts a folder's moved history; nothing deletes it)

PRIVATE_FOLDER_WORDS = ("{project} cannot be shared, given another owner or put in a group, because it holds one person's own folder and only that person (and the workstation) may use it.")
HOLDS_GIT_DIRECTORY = ("{path} holds a .git folder, which the reader of folders without Git does not read, so nothing was imported. Nothing in the folder was touched. Describe the work again so that the folder is read again.")
TEMP_NAME = re.compile(r"^\.forgecommand-write-[0-9a-f]{32}-r?[0-9]+$")      # (what a write to a folder, or the restore of one, names its temporary files: ``folder_swap`` makes them, a test holds the two together)
TEMP_WORDS = "it is a temporary file from a write to this folder, which is never imported"
_NEWEST = "(SELECT e.event FROM folder_write_events e WHERE e.write_id=w.write_id ORDER BY e.event_id DESC LIMIT 1)"
_UNFINISHED = f"{_NEWEST} IN ('STARTED','RESTORE_STARTED')"     # (a write, as ``w``, that is running or was cut short: DONE, FAILED, RESTORE_DONE and RESTORE_FAILED are recorded ends)
CHANGED_WORDS = ("The folder changed since the plan was made ({why}), so nothing was imported. Nothing in the folder was touched. Describe the work again so that the folder is read again.")
WRITE_DURING_READ_WORDS = "A write to this folder started while it was being read, so what was read cannot be trusted and nothing was imported. Wait for the write to finish, then describe the work again so that the folder is read again."

NOT_CHECKED_WORDS = ("The files in the folder are not the files you checked before choosing cloud: the list of files differs now. Nothing was imported and nothing in the folder was touched. "
                     "Check the folder again, read the new list, and send the request again, choosing cloud if you still want it.")


def require_checked(facts: dict[str, Any], expected_digest: str | None) -> None:
    """FC-37.13c2b: a plan or an import made for a request that chose cloud must be of exactly the list of files the person checked; raises ``FolderChanged`` in plain words when it is not.  No digest, no condition."""
    if expected_digest is not None and facts.get("digest") != expected_digest:
        raise FolderChanged(NOT_CHECKED_WORDS)


class FolderImportError(ConductorError):
    """The import was refused or stopped; the text says what failed, why it matters and what to do."""


class FolderChanged(FolderImportError):
    """The folder is not what the plan was made against."""


class FolderTooLarge(FolderImportError):
    """The walk went over a limit (``what`` is ``"files"``, ``"bytes"`` or ``"entries"``; ``limit`` is the number).  Folder import says it in its own words, which this class carries; a caller with other limits (setting up Git, ``project_init``) catches it and says its own."""

    def __init__(self, message: str, what: str, limit: int) -> None:
        super().__init__(message)
        self.what, self.limit = what, limit


def is_folder_repository(value: Any) -> bool:
    """True when ``value`` is the id of a managed repository made from a person's own folder (by its shape alone: no database, no registry)."""
    return isinstance(value, str) and ID_SHAPE.fullmatch(value) is not None


def folder_name(path: str) -> str:
    return "folder-" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]


def folder_repository_id(path: str) -> str:
    return np.REPOSITORY_PREFIX + folder_name(path)


# ====================================================================================================== reading the folder
@dataclass(frozen=True)
class ScannedFile:
    path: str                 # relative, with "/" between names
    executable: bool
    size: int
    sha256: str
    oid: str                  # the Git blob id these bytes will have (kept to compare with the repository; not part of the digest)

    @property
    def mode(self) -> str:
        return "100755" if self.executable else "100644"

    def to_fact(self) -> dict[str, Any]:
        return {"path": self.path, "executable": self.executable, "size": self.size, "sha256": self.sha256}


@dataclass(frozen=True)
class LeftOut:
    name: str
    reason: str

    def to_fact(self) -> dict[str, str]:
        return {"name": self.name, "reason": self.reason}


@dataclass(frozen=True)
class Scan:
    files: tuple[ScannedFile, ...]
    left_out: tuple[LeftOut, ...]
    left_out_more: int
    count: int
    bytes: int
    digest: str
    device: int
    inode: int


# A hook for tests: called with (relative path, "file" or "folder") after an entry was looked at and before it is opened.
BEFORE_OPEN: Callable[[str, str], None] | None = None


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _show(name: str) -> str:
    """A name for the words shown to a person: characters that cannot be encoded and control characters (a new line, say) are written out as escapes."""
    text = name.encode("utf-8", "backslashreplace").decode("utf-8")
    return _CONTROL.sub(lambda found: "\\x%02x" % ord(found.group()), text)


def secret_reason(name: str, *, folder: bool) -> str | None:
    """Why a name is not imported, or ``None``.  The list is a help, not a proof; matching ignores case."""
    folded = name.casefold()
    if folded in SECRET_FOLDERS:
        return f"the name {name!r} often holds secrets"
    if not folder:
        for pattern in SECRET_FILE_PATTERNS:
            if fnmatchcase(folded, pattern):
                return f"a name like {pattern} often holds secrets"
    return None


def _digest(files: Iterable[ScannedFile]) -> str:
    records = [json.dumps([item.path, item.mode, item.size, item.sha256], separators=(",", ":")) for item in files]
    return hashlib.sha256(("folder-import-1\n" + "\n".join(records)).encode("utf-8")).hexdigest()


class _Walker:
    """The walk.  The keyword parameters default to folder import's own rules (512 MiB, 20,000 files, every secret-looking name left out, no single-file limit); ``project_init`` passes its own: ``keep_secret_files`` scans a
    secret-looking *file* and records it in ``secret_files`` (with its reason) instead of leaving it out (secret-looking folders are always left out), ``max_file_bytes`` leaves a larger file out, and ``skip_names`` leaves
    out names that match (with ``skip_reason``).  ``left_names`` keeps every name left out as the walk saw it (``left_out`` is only the text shown)."""

    def __init__(self, device: int, *, max_files: int | None = None, max_bytes: int | None = None, max_file_bytes: int | None = None, keep_secret_files: bool = False,
                 skip_names: "re.Pattern[str] | None" = None, skip_reason: str = "") -> None:
        self.device = device
        self.files: list[ScannedFile] = []
        self.secret_files: list[tuple[ScannedFile, str]] = []
        self.left_out: list[LeftOut] = []
        self.left_names: list[str] = []
        self.total = 0
        self.entries = 0
        self.max_files, self.max_bytes, self.max_file_bytes = (MAX_FILES if max_files is None else max_files), (MAX_BYTES if max_bytes is None else max_bytes), max_file_bytes      # (read at call time: tests lower the module's limits)
        self.keep_secret_files, self.skip_names, self.skip_reason = keep_secret_files, skip_names, skip_reason

    def leave(self, relative: str, reason: str) -> None:
        self.left_out.append(LeftOut(_show(relative), reason))
        self.left_names.append(relative)

    def walk(self, directory: int, prefix: str, depth: int) -> None:
        names = sorted(os.listdir(directory), key=os.fsencode)
        for name in names:
            self.entries += 1
            if self.entries > MAX_ENTRIES:
                raise FolderTooLarge(f"The folder holds more than {MAX_ENTRIES:,} items (files, folders and links together), which is more than ForgeCommand will import, so nothing was imported. "
                                     "Give a smaller folder, or move the bulk (archives, build output, caches) out of it.", "entries", MAX_ENTRIES)
            relative = prefix + name
            try:
                name.encode("utf-8")
            except UnicodeEncodeError:
                self.leave(relative, "the name is not valid UTF-8")
                continue
            if TEMP_NAME.fullmatch(name):
                self.leave(relative, TEMP_WORDS)      # (before any stat or open, in any state: a failed write keeps a version under such a name, and a killed restore leaves one)
                continue
            if self.skip_names is not None and self.skip_names.fullmatch(name):
                self.leave(relative, self.skip_reason)
                continue
            if GIT_LOOKALIKE.fullmatch(name):
                self.leave(relative, "the name looks like Git's own folder, which Git will not keep in a project")
                continue
            try:
                details = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except OSError:
                self.leave(relative, "it changed while the folder was being read")
                continue
            kind = "folder" if stat.S_ISDIR(details.st_mode) else "file"
            reason = secret_reason(name, folder=kind == "folder")
            if reason is not None:
                if self.keep_secret_files and stat.S_ISREG(details.st_mode):
                    self.file(directory, name, relative, secret=reason)      # (scanned and recorded as a candidate: the caller decides whether it is included)
                else:
                    self.leave(relative, reason)
                continue
            if stat.S_ISLNK(details.st_mode):
                self.leave(relative, "a symbolic link (links are never followed)")
            elif stat.S_ISDIR(details.st_mode):
                self.folder(directory, name, relative, depth)
            elif stat.S_ISREG(details.st_mode):
                self.file(directory, name, relative)
            else:
                self.leave(relative, "a special file (a pipe, socket or device)")

    def folder(self, directory: int, name: str, relative: str, depth: int) -> None:
        if depth + 1 > MAX_DEPTH:
            self.leave(relative + "/", f"folders nested more than {MAX_DEPTH} deep")
            return
        if BEFORE_OPEN is not None:
            BEFORE_OPEN(relative, "folder")
        try:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        except OSError:
            self.leave(relative + "/", "it changed while the folder was being read")
            return
        try:
            details = os.fstat(child)
            if not stat.S_ISDIR(details.st_mode):
                self.leave(relative + "/", "it changed while the folder was being read")
            elif details.st_dev != self.device:
                self.leave(relative + "/", "it is on another file system")
            elif any(item.casefold() == DOT_GIT for item in os.listdir(child)):
                self.leave(relative + "/", "it holds its own Git repository (.git), which is not imported")
            else:
                self.walk(child, relative + "/", depth + 1)
        finally:
            os.close(child)

    def file(self, directory: int, name: str, relative: str, secret: str | None = None) -> None:
        if BEFORE_OPEN is not None:
            BEFORE_OPEN(relative, "file")
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        except OSError:
            self.leave(relative, "it changed while the folder was being read")
            return
        try:
            details = os.fstat(descriptor)
            if not stat.S_ISREG(details.st_mode):
                self.leave(relative, "it changed kind while the folder was being read")
                return
            if details.st_nlink != 1:
                self.leave(relative, "it has more than one name, so it may really be a file from outside the folder")
                return
            size = details.st_size
            if self.max_file_bytes is not None and size > self.max_file_bytes:
                limit = f"{self.max_file_bytes // (1024 * 1024)} MiB" if self.max_file_bytes % (1024 * 1024) == 0 else f"{self.max_file_bytes:,} bytes"
                self.leave(relative, f"it is over {limit}")
                return
            if len(self.files) + len(self.secret_files) + 1 > self.max_files:
                raise FolderTooLarge(f"The folder holds more than {self.max_files:,} files, which is more than ForgeCommand will import, so nothing was imported. "
                                     "Give a smaller folder, or move the bulk (archives, build output, caches) out of it.", "files", self.max_files)
            if self.total + size > self.max_bytes:
                raise FolderTooLarge(f"The folder holds more than {self.max_bytes // (1024 * 1024)} MiB of files, which is more than ForgeCommand will import, so nothing was imported. "
                                     "Give a smaller folder, or move the large files out of it.", "bytes", self.max_bytes)
            sha, blob = hashlib.sha256(), hashlib.sha1(f"blob {size}\0".encode("ascii"), usedforsecurity=False)
            read = 0
            while read <= size:
                chunk = os.read(descriptor, min(CHUNK, size - read + 1))
                if not chunk:
                    break
                read += len(chunk)
                if read > size:
                    break
                sha.update(chunk)
                blob.update(chunk)
            if read != size:
                self.leave(relative, "it changed while the folder was being read")
                return
        except OSError:
            self.leave(relative, "it could not be read")
            return
        finally:
            os.close(descriptor)
        self.total += size
        item = ScannedFile(relative, bool(details.st_mode & stat.S_IXUSR), size, sha.hexdigest(), blob.hexdigest())
        if secret is None:
            self.files.append(item)
        else:
            self.secret_files.append((item, secret))


def scan(path: str) -> Scan:
    """Read the folder at ``path`` as described above.  Raises ``FolderImportError`` (too much, or the folder is a Git working copy) or ``DirectoryGrantError`` (the path cannot be opened without a link)."""
    root = dg.open_directory(path)
    try:
        device, inode = dg.identity_of(root)
        try:
            held = os.lstat(DOT_GIT, dir_fd=root)
        except FileNotFoundError:
            held = None
        except OSError:
            raise FolderImportError(wf.UNREADABLE.format(path=path)) from None
        if held is not None:                            # (a folder with Git is read by ``_look``, never here)
            raise FolderImportError(HOLDS_GIT_DIRECTORY.format(path=path) if stat.S_ISDIR(held.st_mode) else wf.GIT_FILE.format(path=path))
        walker = _Walker(device)
        walker.walk(root, "", 0)
    finally:
        os.close(root)
    files = tuple(sorted(walker.files, key=lambda item: item.path.encode("utf-8")))
    left = tuple(sorted(walker.left_out, key=lambda item: (item.name.encode("utf-8", "replace"), item.reason)))
    return Scan(files, left[:MAX_LEFT_OUT_SHOWN], max(0, len(left) - MAX_LEFT_OUT_SHOWN), len(files), sum(item.size for item in files), _digest(files), device, inode)


def open_file(root: int, relative: str, size: int) -> int:
    """The descriptor of one scanned file, reached again component by component without a link; ``FolderChanged`` unless it is still a regular file of that size."""
    parts = relative.split("/")
    held = os.dup(root)
    try:
        for part in parts[:-1]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held)
            os.close(held)
            held = following
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=held)
    except OSError:
        raise FolderChanged(CHANGED_WORDS.format(why=f"{_show(relative)} is gone or was replaced")) from None
    finally:
        os.close(held)
    details = os.fstat(descriptor)
    if not stat.S_ISREG(details.st_mode) or details.st_size != size or details.st_nlink != 1:
        os.close(descriptor)
        raise FolderChanged(CHANGED_WORDS.format(why=f"{_show(relative)} is different now"))
    return descriptor


# ====================================================================================================== a folder that holds Git
GIT_REFUSED = ("The Git repository in {path} cannot be imported safely: {why}. Nothing was imported and nothing in the folder was touched. "
               "Ask an administrator, or give a folder whose Git repository is a plain, complete one.")
NO_COMMITS_WORDS = ("The Git repository in {path} has no commits yet, so there is nothing to import from it. Nothing was imported and nothing in the folder was touched. "
                    "Make a first commit in it, or give a folder without Git, then describe the work again.")
UNREADABLE_HEAD_WORDS = ("ForgeCommand could not read the commit that {path} is on now ({detail}). It may be a partial clone, or use the SHA-256 or reftable format, none of which are supported. "
                         "Nothing was imported and nothing in the folder was touched. Ask an administrator, or give a folder whose Git repository is a plain, complete one.")
HISTORY_REWRITTEN_WORDS = ("The commit that the Git repository in {path} is on now does not contain what was imported from it before (commit {commit}). Usually that means the folder is on a different branch; "
                           "it can also mean its history was rewritten, or that Git was started in the folder after a first import without it. Nothing was imported and nothing was changed. "
                           "To continue, switch the folder to a branch that contains commit {commit}, or ask an administrator to run `forgecommand folder history {path}` on this machine, which shows the way forward when the history was rewritten.")
GIT_DID_NOT_RUN_WORDS = ("Git could not run or did not finish while reading the Git repository in {path}, so nothing was imported. Nothing in the folder was touched. "
                         "Check that git is installed, then try again, or ask an administrator.")
LOCK_WORDS = ("A write to this folder, a restore of one, or a move of its history is running now, or the place where ForgeCommand keeps its copies cannot be used, so {nothing}. Nothing in the folder was touched. "
              "Wait for it to finish and try again; if it keeps happening, ask an administrator.")
UNCOMMITTED_WORDS = "it has changes that are not committed"
UNTRACKED_WORDS = "Git does not track it"
SUBMODULE_WORDS = "a submodule, whose contents are not imported"
LINK_REASON = "a symbolic link, imported as committed; it is not followed"
_RECORD_LIMIT = 64 * 1024
_GIT_REFUSE_TOP = ("commondir", "gitdir", "shallow", "reftable")           # (a repository that lives elsewhere, is partial or uses a format that is not supported)
_GIT_ALTERNATES = ("alternates", "http-alternates")
_GIT_CONFIG = "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"            # (the only configuration the copy has: nothing of the person's is ever read)
_TREE_MODES_FILE = ("100644", "100755", "120000")


class GitCopyRefused(FolderImportError):
    """``.git`` could not be copied safely; ``why`` is the reason alone, so another reader of the same copy (``folder_bundle``) can say it in its own words."""

    def __init__(self, path: str, why: str) -> None:
        super().__init__(GIT_REFUSED.format(path=path, why=why))
        self.why = why


def _refused(path: str, why: str) -> FolderImportError:
    return GitCopyRefused(path, why)


class _GitCopy:
    """Copies the allow-listed parts of a ``.git`` (``HEAD``, ``packed-refs``, ``refs/`` and ``objects/``) by descriptor into a folder of the controller's own.  ``config``, ``hooks``, ``info`` and everything else
    are never opened, so nothing in them can run or be read."""

    def __init__(self, path: str, device: int) -> None:
        self.path, self.device = path, device
        self.files = self.size = self.entries = 0

    def refuse(self, why: str) -> FolderImportError:
        return _refused(self.path, why)

    def directory(self, source: int, target: Path, relative: str, depth: int) -> None:
        for name in sorted(os.listdir(source), key=os.fsencode):
            self.entries += 1
            if self.entries > MAX_ENTRIES:
                raise self.refuse(f"it holds more than {MAX_ENTRIES:,} items")
            shown = ".git/" + relative + _show(name)
            if relative == "objects/" and name == "info":
                self.check_info(source, name, shown)
                continue
            try:
                details = os.stat(name, dir_fd=source, follow_symlinks=False)
            except OSError:
                raise self.refuse(f"{shown} changed while it was being copied") from None
            if stat.S_ISDIR(details.st_mode):
                if depth + 1 > MAX_DEPTH:
                    raise self.refuse(f"it nests folders more than {MAX_DEPTH} deep")
                child = self.open_directory(source, name, shown)
                try:
                    (target / name).mkdir(mode=0o700)
                    self.directory(child, target / name, relative + name + "/", depth + 1)
                finally:
                    os.close(child)
            elif stat.S_ISREG(details.st_mode):
                self.file(source, name, target / name, shown, inside_objects=relative.startswith("objects/"))
            else:
                raise self.refuse(f"{shown} is a link or a special file")

    def open_directory(self, parent: int, name: str, shown: str) -> int:
        try:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        except OSError:
            raise self.refuse(f"{shown} is a link, or could not be opened") from None
        if os.fstat(child).st_dev != self.device:
            os.close(child)
            raise self.refuse(f"{shown} is on another file system")
        return child

    def check_info(self, objects: int, name: str, shown: str) -> None:
        info = self.open_directory(objects, name, shown)
        try:
            if any(item.casefold() in _GIT_ALTERNATES for item in os.listdir(info)):
                raise self.refuse("it borrows objects from another folder (alternates)")
        finally:
            os.close(info)

    def file(self, source: int, name: str, target: Path, shown: str, *, inside_objects: bool) -> None:
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=source)
        except OSError:
            raise self.refuse(f"{shown} is a link, or could not be opened") from None
        try:
            details = os.fstat(descriptor)
            if not stat.S_ISREG(details.st_mode):
                raise self.refuse(f"{shown} is not an ordinary file")
            if details.st_dev != self.device:
                raise self.refuse(f"{shown} is on another file system")
            if details.st_nlink != 1 and not inside_objects:
                raise self.refuse(f"{shown} has more than one name, so it may really be a file from outside the folder")
            self.files += 1
            if self.files > MAX_FILES:
                raise self.refuse(f"it holds more than {MAX_FILES:,} files (a repository with that many loose objects needs packing first)")
            out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                while True:
                    chunk = os.read(descriptor, CHUNK)
                    if not chunk:
                        break
                    self.size += len(chunk)
                    if self.size > MAX_BYTES:
                        raise self.refuse(f"it holds more than {MAX_BYTES // (1024 * 1024)} MiB")
                    _write_all(out, chunk)
            finally:
                os.close(out)
        except OSError:
            raise self.refuse(f"{shown} could not be read while it was being copied") from None
        finally:
            os.close(descriptor)


def _write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(descriptor, view):]


def holds_git_directory(path: str) -> bool:
    """True when the folder at ``path`` has a ``.git`` directory; False when it has none.  A ``.git`` that is a file or a link refuses (``wf.GIT_FILE``); any other error refuses as unreadable."""
    root = dg.open_directory(path)
    try:
        try:
            held = os.lstat(DOT_GIT, dir_fd=root)
        except FileNotFoundError:
            return False
        except OSError:
            raise FolderImportError(wf.UNREADABLE.format(path=path)) from None
    finally:
        os.close(root)
    if not stat.S_ISDIR(held.st_mode):
        raise FolderImportError(wf.GIT_FILE.format(path=path))
    return True


def _copy_git(root: int, scratch: Path, path: str, device: int) -> Path:
    """Copy the allow-listed parts of the folder's ``.git`` into ``scratch`` and give the copy a configuration of the controller's own; return the copy.  The allow-list is ``HEAD``, ``packed-refs``, ``refs/`` and ``objects/``:
    ``.git/forgecommand`` (the bundles ``folder_bundle`` hands over, D-146) is not in it, so an import never reads one."""
    try:
        return _copy_git_parts(root, scratch, path, device)
    except OSError:                                              # (the refusals, ``FolderChanged`` included, are not OSErrors and pass through)
        raise _refused(path, "it could not be copied") from None


def _copy_git_parts(root: int, scratch: Path, path: str, device: int) -> Path:
    theirs = scratch / "theirs"
    theirs.mkdir(mode=0o700)
    copier = _GitCopy(path, device)
    try:
        git_fd = os.open(DOT_GIT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
    except OSError:
        raise FolderChanged(CHANGED_WORDS.format(why="its .git is gone or was replaced")) from None
    try:
        if os.fstat(git_fd).st_dev != device:
            raise copier.refuse(".git is on another file system")
        names = set(os.listdir(git_fd))
        for name in _GIT_REFUSE_TOP:
            if name in names:
                raise copier.refuse({"commondir": "its history lives in another folder (commondir)", "gitdir": "its history lives in another folder (gitdir)",
                                     "shallow": "it is a shallow copy, with part of its history missing", "reftable": "it uses the reftable format"}[name])
        if not {"HEAD", "objects", "refs"} <= names:
            raise copier.refuse("it is not a complete repository (HEAD, objects or refs is missing)")
        for name in ("HEAD", "packed-refs"):
            if name in names:
                copier.file(git_fd, name, theirs / name, ".git/" + name, inside_objects=False)
        for name in ("refs", "objects"):
            child = copier.open_directory(git_fd, name, ".git/" + name)
            try:
                (theirs / name).mkdir(mode=0o700)
                copier.directory(child, theirs / name, name + "/", 1)
            finally:
                os.close(child)
    finally:
        os.close(git_fd)
    descriptor = os.open(theirs / "config", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        _write_all(descriptor, _GIT_CONFIG.encode("ascii"))
    finally:
        os.close(descriptor)
    return theirs


def _head_is_unborn(theirs: Path) -> bool:
    """True when the copy's ``HEAD`` names a branch that has no commit (read from the copied files, so a SHA-256 repository is not mistaken for an empty one)."""
    head = (theirs / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    if not head.startswith("ref:"):
        return False
    ref = head[4:].strip()
    parts = ref.split("/")
    if not ref.startswith("refs/") or ".." in parts or "" in parts:
        return False
    if (theirs / ref).is_file():
        return False
    packed = theirs / "packed-refs"
    return not (packed.is_file() and any(line.rstrip().endswith(" " + ref) for line in packed.read_text(encoding="utf-8", errors="replace").splitlines()))


def _head_of(theirs: Path, path: str) -> str:
    done = _git_call(theirs, path, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    head = done.stdout.decode("ascii", errors="replace").strip()
    if done.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", head):
        return head
    if _head_is_unborn(theirs):
        raise FolderImportError(NO_COMMITS_WORDS.format(path=path))
    raise FolderImportError(UNREADABLE_HEAD_WORDS.format(path=path, detail=(done.stderr.decode("utf-8", errors="replace").strip().splitlines() or ["no detail"])[-1][:160]))


def _git_digest(head: str) -> str:
    return hashlib.sha256(b"git\0" + head.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Tracked:
    mode: str
    oid: str
    size: int


def _head_tree(repo: Path, commit: str, path: str) -> tuple[dict[str, Tracked], tuple[str, ...]]:
    """The files (and links) of ``commit`` with their sizes, and its submodule paths.  Git's listing is read as a stream and judged record by record, because trees that share subtrees can list a vast number of
    paths from a tiny repository; the caps (files and submodules together, bytes, depth, record size, time) apply here, before anything is checked out, and a refusal stops Git at once."""
    command = ["git", "-C", str(repo), *sum((["-c", item] for item in _CONFIG), []), "ls-tree", "-r", "-l", "-z", "--full-tree", commit]
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=dict(_ENV))
    except OSError as exc:
        raise FolderImportError("Git could not run, so nothing was imported. Check that git is installed and the workspace folder is writable.") from exc
    timer = threading.Timer(_GIT_TIMEOUT, process.kill)
    timer.daemon = True
    timer.start()
    files: dict[str, Tracked] = {}
    submodules: list[str] = []
    total = 0

    def take(record: bytes) -> None:
        nonlocal total
        meta, _, name = record.partition(b"\t")
        try:
            mode, _kind, oid, size = meta.decode("ascii").split()
            amount = 0 if mode == "160000" else int(size)
        except ValueError:
            raise _refused(path, "Git gave a listing line that could not be read") from None
        try:
            relative = name.decode("utf-8")
        except UnicodeDecodeError:
            raise _refused(path, f"the committed name {_show_bytes(name)} is not valid UTF-8") from None
        parts = relative.split("/")
        if any(GIT_LOOKALIKE.fullmatch(part) for part in parts):
            raise _refused(path, f"the committed path {relative!r} uses a name that Git itself will not keep in a project")
        if len(parts) - 1 > MAX_DEPTH:
            raise _refused(path, f"it nests folders more than {MAX_DEPTH} deep")
        if mode == "160000":
            submodules.append(relative)
        else:
            if mode not in _TREE_MODES_FILE:
                raise _refused(path, f"the committed file {relative!r} has a mode that is not supported")
            files[relative] = Tracked(mode, oid, amount)
            total += amount
        if len(files) + len(submodules) > MAX_FILES:
            raise FolderImportError(f"The Git repository in {path} holds more than {MAX_FILES:,} files at its current commit, which is more than ForgeCommand will import, so nothing was imported. "
                                    "Nothing in the folder was touched. Give a smaller folder.")
        if total > MAX_BYTES:
            raise FolderImportError(f"The Git repository in {path} holds more than {MAX_BYTES // (1024 * 1024)} MiB of files at its current commit, which is more than ForgeCommand will import, so nothing was imported. "
                                    "Nothing in the folder was touched. Give a smaller folder.")

    try:
        assert process.stdout is not None
        descriptor = process.stdout.fileno()
        pending = b""
        while True:
            chunk = os.read(descriptor, CHUNK)
            if not chunk:
                break
            *records, pending = (pending + chunk).split(b"\0")
            for record in records:
                if len(record) > _RECORD_LIMIT:
                    raise _refused(path, "it has a committed path that is far too long")
                take(record)
            if len(pending) > _RECORD_LIMIT:
                raise _refused(path, "it has a committed path that is far too long")
        code = process.wait()
        if code != 0 or pending:
            raise FolderImportError(f"Git stopped or ran out of time while reading the files of the commit in {path}, so nothing was imported. Nothing in the folder was touched. Try again, or ask an administrator.")
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
        process.wait()
        if process.stdout is not None:
            process.stdout.close()
    return files, tuple(submodules)


def _show_bytes(name: bytes) -> str:
    return _show(name.decode("utf-8", "surrogateescape"))


class _Changes:
    """Finds what differs between the folder and its Git commit without running Git: a walk by descriptor.  A tracked file is read only when its size equals the commit's, so the reading is bounded by the commit's bytes."""

    def __init__(self, device: int, tracked: dict[str, Tracked], submodules: Sequence[str]) -> None:
        self.device, self.tracked, self.submodules = device, tracked, set(submodules)
        self.folders = {"/".join(parts[:index]) for relative in (*tracked, *submodules) for parts in [relative.split("/")] for index in range(1, len(parts))}
        self.seen: set[str] = set()
        self.found: list[LeftOut] = []
        self.entries = 0
        self.stopped = False

    def differs(self, relative: str) -> None:
        self.found.append(LeftOut(_show(relative), UNCOMMITTED_WORDS))

    def untracked(self, relative: str) -> None:
        self.found.append(LeftOut(_show(relative), UNTRACKED_WORDS))

    def walk(self, directory: int, prefix: str, depth: int) -> None:
        for name in sorted(os.listdir(directory), key=os.fsencode):
            if self.stopped:
                return
            if prefix == "" and name == DOT_GIT:
                continue
            self.entries += 1
            if self.entries > MAX_ENTRIES:
                self.stopped = True
                return
            relative = prefix + name
            try:
                name.encode("utf-8")
            except UnicodeEncodeError:
                self.untracked(relative)
                continue
            try:
                details = os.stat(name, dir_fd=directory, follow_symlinks=False)
            except OSError:
                if relative in self.tracked:
                    self.differs(relative)
                else:
                    self.untracked(relative)
                continue
            if relative in self.submodules:
                self.seen.add(relative)
            elif stat.S_ISDIR(details.st_mode):
                self.folder(directory, name, relative, depth)
            elif relative not in self.tracked:
                self.untracked(relative)
            else:
                self.seen.add(relative)
                if not self.same(directory, name, relative, details):
                    self.differs(relative)

    def folder(self, directory: int, name: str, relative: str, depth: int) -> None:
        if relative not in self.folders:
            self.untracked(relative + "/")                  # (named once: nothing in it is tracked, so nothing in it is opened)
            return
        if depth + 1 > MAX_DEPTH:
            return
        try:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        except OSError:
            return
        try:
            if os.fstat(child).st_dev == self.device and not any(item.casefold() == DOT_GIT for item in os.listdir(child)):
                self.walk(child, relative + "/", depth + 1)
        finally:
            os.close(child)

    def same(self, directory: int, name: str, relative: str, details: os.stat_result) -> bool:
        wanted = self.tracked[relative]
        if stat.S_ISLNK(details.st_mode):
            if wanted.mode != "120000":
                return False
            try:
                target = os.readlink(os.fsencode(name), dir_fd=directory)
            except OSError:
                return False
            return hashlib.sha1(b"blob %d\0" % len(target) + target, usedforsecurity=False).hexdigest() == wanted.oid
        if not stat.S_ISREG(details.st_mode) or wanted.mode == "120000" or details.st_size != wanted.size:
            return False
        if bool(details.st_mode & stat.S_IXUSR) != (wanted.mode == "100755"):
            return False
        try:
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        except OSError:
            return False
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return False
            blob, read = hashlib.sha1(f"blob {wanted.size}\0".encode("ascii"), usedforsecurity=False), 0
            while read <= wanted.size:
                chunk = os.read(descriptor, min(CHUNK, wanted.size - read + 1))
                if not chunk:
                    break
                read += len(chunk)
                if read > wanted.size:
                    return False
                blob.update(chunk)
            return read == wanted.size and blob.hexdigest() == wanted.oid
        except OSError:
            return False
        finally:
            os.close(descriptor)


def _git_scan(looked: "Looked", tracked: dict[str, Tracked], submodules: Sequence[str]) -> Scan:
    """What the import of a folder with Git is: the commit's own files, and the folder's other things named as left out (never opened, except tracked files that may have changed)."""
    changes = _Changes(looked.device, tracked, submodules)
    changes.walk(looked.root, "", 0)
    found = changes.found
    if changes.stopped:
        unchecked = sum(1 for relative in tracked if relative not in changes.seen)
        found.append(LeftOut("(the rest of the folder)", f"the folder holds more than {MAX_ENTRIES:,} items, so ForgeCommand stopped looking: {unchecked} tracked files were not checked for changes "
                                                         "and anything else in the rest of the folder is not listed"))
    else:
        for relative in tracked:
            if relative not in changes.seen:
                changes.differs(relative)
    found.extend(LeftOut(_show(relative), SUBMODULE_WORDS) for relative in submodules)
    left = tuple(sorted(found, key=lambda item: (item.name.encode("utf-8", "replace"), item.reason)))
    return Scan((), left[:MAX_LEFT_OUT_SHOWN], max(0, len(left) - MAX_LEFT_OUT_SHOWN), len(tracked), sum(item.size for item in tracked.values()), _git_digest(looked.head or ""), looked.device, looked.inode)


def _links_named(tracked: dict[str, Tracked]) -> tuple[list[dict[str, str]], int]:
    """Committed symbolic links.  They stay in the commit, which is the person's own (the route without Git leaves links out), so they are named."""
    found = [{"name": relative, "reason": LINK_REASON} for relative in sorted((r for r, item in tracked.items() if item.mode == "120000"), key=lambda item: item.encode("utf-8"))]
    return found[:MAX_LEFT_OUT_SHOWN], max(0, len(found) - MAX_LEFT_OUT_SHOWN)


def _secret_named(tracked: dict[str, Tracked]) -> tuple[list[dict[str, str]], int]:
    """Tracked paths whose names often hold secrets.  They are imported as committed, so they are named."""
    found: list[dict[str, str]] = []
    for relative in sorted(tracked, key=lambda item: item.encode("utf-8")):
        parts = relative.split("/")
        reason = next((r for r in (*(secret_reason(part, folder=True) for part in parts[:-1]), secret_reason(parts[-1], folder=False)) if r), None)
        if reason is not None:
            found.append({"name": relative, "reason": reason + "; it is imported as committed"})
    return found[:MAX_LEFT_OUT_SHOWN], max(0, len(found) - MAX_LEFT_OUT_SHOWN)


@dataclass
class Looked:
    """What reading the folder gave: for a folder without Git, the scan; for one with Git, the controller's copy of ``.git`` (in the scratch folder) and the commit ``HEAD`` names there."""
    root: int
    device: int
    inode: int
    scanned: Scan | None = None
    head: str | None = None
    theirs: Path | None = None

    @property
    def git(self) -> bool:
        return self.head is not None


def _look(path: str, identity: tuple[int, int], scratch: Path) -> Looked:
    """Read the folder; the caller closes ``root``.  A ``.git`` directory is copied (allow-listed) into ``scratch`` and its ``HEAD`` read there; otherwise the folder is scanned."""
    if not holds_git_directory(path):
        scanned = scan(path)
        if (scanned.device, scanned.inode) != identity:
            raise FolderChanged(CHANGED_WORDS.format(why="it was replaced by another folder"))
        return Looked(dg.open_directory(path), scanned.device, scanned.inode, scanned)
    root = dg.open_directory(path)
    try:
        device, inode = dg.identity_of(root)
        if (device, inode) != identity:
            raise FolderChanged(CHANGED_WORDS.format(why="it was replaced by another folder"))
        theirs = _copy_git(root, scratch, path, device)
        return Looked(root, device, inode, None, _head_of(theirs, path), theirs)
    except BaseException:
        os.close(root)
        raise


def _fetch_head(repo: Path, looked: Looked, path: str) -> None:
    """Bring the copy's ``HEAD`` history into the scratch repository (nothing else of the person's repository comes across)."""
    assert looked.theirs is not None and looked.head is not None
    done = _git_call(repo, path, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", str(looked.theirs), "+HEAD:" + _TEMP_REF)
    if done.returncode != 0:
        detail = (done.stderr.decode("utf-8", errors="replace").strip().splitlines() or ["no detail"])[-1][:160]
        raise FolderImportError(f"ForgeCommand could not take the history at HEAD out of the Git repository in {path} ({detail}). It may be a partial clone (some of its objects live elsewhere), damaged, "
                                "or use the SHA-256 or reftable format, none of which are supported. Nothing was imported and nothing in the folder was touched. Ask an administrator, or give a folder whose Git repository is a plain, complete one.")
    if _resolve_ref(repo, _TEMP_REF) != looked.head:
        raise FolderChanged(CHANGED_WORDS.format(why="its Git history moved while it was being read"))


def _take_head(looked: Looked, scratch: Path, managed: Path, later: bool, parent: str | None, path: str) -> tuple[Path | None, dict[str, Tracked], tuple[str, ...]]:
    """The scratch repository now holding HEAD's history (``None`` when HEAD is already the managed ``main``), with the tracked files and submodules of HEAD.  A later import must descend from the managed ``main``."""
    assert looked.head is not None
    if later and looked.head == parent:
        return None, *_head_tree(managed, looked.head, path)
    repo, parent_seen = _scratch_repository(scratch, managed if later else None)
    _object_format_ok(repo)
    if parent_seen != parent:
        raise FolderChanged(CHANGED_WORDS.format(why="the managed copy moved while the plan was being made"))
    _fetch_head(repo, looked, path)
    if later:
        assert parent is not None
        ancestor = _git_call(repo, path, "merge-base", "--is-ancestor", parent, looked.head)
        if ancestor.returncode == 1:
            raise FolderImportError(HISTORY_REWRITTEN_WORDS.format(path=path, commit=parent[:12]))
        if ancestor.returncode != 0:
            raise _git_stopped(ancestor)
    return repo, *_head_tree(repo, looked.head, path)


# ====================================================================================================== the commit
_GIT = GitCoordinator()
_HARDENED = _GIT._run_hardened                                      # (the one entry point for controller Git: no hooks, system or global config, prompts or attribute files)
_CONFIG = GitCoordinator._FINALIZATION_CONFIG
_ENV = GitCoordinator._FINALIZATION_ENV


def _git_call(repo: Path, path: str, *args: str) -> "subprocess.CompletedProcess[bytes]":
    """One hardened Git call with a time limit; a failure to run or to finish is turned into plain words (the return code is the caller's to read)."""
    try:
        return _HARDENED(repo, *args, check=False, timeout=_GIT_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        raise FolderImportError(GIT_DID_NOT_RUN_WORDS.format(path=path)) from exc


def _git_stopped(done: "subprocess.CompletedProcess[bytes]") -> FolderImportError:
    detail = done.stderr.decode("utf-8", errors="replace").strip().splitlines()[-1:] or ["no detail"]
    return FolderImportError(f"Git stopped while importing the folder ({detail[0][:200]}), so nothing was imported. Nothing in the folder was touched.")


def _run(repo: Path, *args: str, timeout: float = _GIT_TIMEOUT) -> bytes:
    try:
        done = _HARDENED(repo, *args, check=False, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise FolderImportError("Git could not run, so nothing was imported. Check that git is installed and the workspace folder is writable.") from exc
    if done.returncode != 0:
        raise _git_stopped(done)
    return done.stdout


def _quote(path: str) -> bytes:
    out = bytearray(b'"')
    for byte in path.encode("utf-8"):
        if byte in (0x22, 0x5C):
            out += b"\\" + bytes([byte])
        elif byte < 0x20 or byte == 0x7F:
            out += b"\\%03o" % byte
        else:
            out.append(byte)
    return bytes(out) + b'"'


def _epoch(created_at: Any) -> int:
    try:
        moment = datetime.fromisoformat(str(created_at).replace("Z", "+00:00"))
    except ValueError:
        moment = None
    if moment is None or moment.tzinfo is None:
        raise FolderImportError("The import has no valid time to stamp its commit with, so nothing was imported.")
    return int(moment.astimezone(UTC).timestamp())


def _write_attributes(git_dir: Path) -> None:
    (git_dir / "info").mkdir(exist_ok=True)
    target = git_dir / "info" / "attributes"
    if not target.exists():
        target.write_text(_ATTRIBUTES, encoding="utf-8")


def tree_listing(repo: Path, commit: str) -> dict[str, tuple[str, str]]:
    return parse_tree_listing(_run(repo, "ls-tree", "-r", "-z", "--full-tree", commit))


def parse_tree_listing(raw: bytes) -> dict[str, tuple[str, str]]:
    """``{path: (mode, oid)}`` from the output of ``git ls-tree -r -z --full-tree``."""
    listing: dict[str, tuple[str, str]] = {}
    for record in raw.split(b"\0"):
        if record:
            meta, _, name = record.partition(b"\t")
            mode, _kind, oid = meta.decode("ascii").split(" ")
            listing[name.decode("utf-8")] = (mode, oid)
    return listing


def _expected(scanned: Scan) -> dict[str, tuple[str, str]]:
    return {item.path: (item.mode, item.oid) for item in scanned.files}


def _resolve_main(repo: Path) -> str | None:
    done = _HARDENED(repo, "rev-parse", "--verify", "--quiet", "refs/heads/main^{commit}", check=False)
    return done.stdout.decode("ascii", errors="replace").strip() or None if done.returncode == 0 else None


def _build(repo: Path, scanned: Scan, root: int, parent: str | None, created_at: Any) -> str:
    """Make one commit with the scanned files on a private ref of ``repo`` (a scratch repository), streaming each file from its descriptor, and return it.  The tree is then listed and compared with the scan."""
    message = (COMMIT_MESSAGE_AGAIN if parent else COMMIT_MESSAGE).encode("utf-8")
    ident = f"{np.GIT_IDENTITY[0]} <{np.GIT_IDENTITY[1]}> {_epoch(created_at)} +0000".encode("utf-8")
    command = ["git", "-C", str(repo), *sum((["-c", item] for item in _CONFIG), []), "fast-import", "--quiet", "--done", "--date-format=raw"]
    stream_commit(command, scanned.files, root, ref=_TEMP_REF, committer=ident, message=message, parent=parent)
    commit = _run(repo, "rev-parse", "--verify", _TEMP_REF + "^{commit}").decode("ascii").strip()
    if tree_listing(repo, commit) != _expected(scanned):
        raise FolderChanged(CHANGED_WORDS.format(why="the stored files are not the files that were read"))
    return commit


def stream_commit(command: Sequence[str], files: Iterable[ScannedFile], root: int, *, ref: str, committer: bytes, message: bytes, parent: str | None = None, author: bytes | None = None,
                  pass_fds: Sequence[int] = (), cwd: str | None = None, nothing_words: str = "nothing was imported") -> None:
    """Run ``command`` (``git fast-import --quiet --done --date-format=raw`` with whatever selects its repository) and stream one commit into it on ``ref``: ``committer`` (and ``author``, by default the same) is a
    ``Name <email> <epoch> +0000`` line, ``files`` are read from ``root`` by descriptor through ``open_file`` and checked against what was scanned, modes are 100644 or 100755 and nothing is converted.  Folder import
    and ``project_init`` both build with this.  ``FolderChanged`` when a file is not what was scanned; ``FolderImportError`` when Git stops.  The caller lists the tree and compares it."""
    log = tempfile.TemporaryFile()
    try:
        process = subprocess.Popen(list(command), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=log, env=dict(_ENV), pass_fds=tuple(pass_fds), cwd=cwd)
    except OSError as exc:
        log.close()
        raise FolderImportError(f"Git could not run, so {nothing_words}. Check that git is installed and the workspace folder is writable.") from exc
    assert process.stdin is not None
    try:
        stream = process.stdin
        stream.write(b"commit " + ref.encode("ascii") + b"\n")
        if author is not None:
            stream.write(b"author " + author + b"\n")
        stream.write(b"committer " + committer + b"\ndata " + str(len(message)).encode("ascii") + b"\n" + message + b"\n")
        if parent:
            stream.write(b"from " + parent.encode("ascii") + b"\n")
        stream.write(b"deleteall\n")
        for item in files:
            stream.write(b"M " + item.mode.encode("ascii") + b" inline " + _quote(item.path) + b"\ndata " + str(item.size).encode("ascii") + b"\n")
            descriptor = open_file(root, item.path, item.size)
            try:
                digest, left = hashlib.sha256(), item.size
                while left:
                    chunk = os.read(descriptor, min(CHUNK, left))
                    if not chunk:
                        raise FolderChanged(CHANGED_WORDS.format(why=f"{_show(item.path)} is shorter now"))
                    digest.update(chunk)
                    stream.write(chunk)
                    left -= len(chunk)
                if os.read(descriptor, 1) or digest.hexdigest() != item.sha256:
                    raise FolderChanged(CHANGED_WORDS.format(why=f"{_show(item.path)} is different now"))
            finally:
                os.close(descriptor)
            stream.write(b"\n")
        stream.write(b"done\n")
        stream.close()
        if process.wait(timeout=_GIT_TIMEOUT) != 0:
            log.seek(0)
            raise FolderImportError("Git could not store the folder's files (" + log.read().decode("utf-8", errors="replace").strip()[-200:] + f"), so {nothing_words}.")
    except BaseException as exc:
        if process.poll() is None:
            process.kill()
        process.wait()
        try:
            process.stdin.close()
        except OSError:
            pass                                    # (the pipe is already broken: the process is gone)
        if isinstance(exc, (OSError, subprocess.TimeoutExpired)):
            raise FolderImportError(f"Git stopped while storing the folder's files, so {nothing_words}. Nothing in the folder was touched.") from exc
        raise
    finally:
        log.close()


def _prepare_scratch(root: Path, label: str) -> Path:
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return Path(tempfile.mkdtemp(prefix=label, dir=root))


def _scratch_repository(scratch: Path, managed: Path | None) -> tuple[Path, str | None]:
    """Create the repository to build in under ``scratch`` and return it with the parent commit (``None`` for a first import)."""
    repo = scratch / "repo"
    if managed is None:
        done = subprocess.run(["git", "init", "--quiet", "-b", "main", "--object-format=sha1", str(repo)], capture_output=True, env=dict(_ENV), timeout=_GIT_TIMEOUT)
        if done.returncode != 0:
            raise FolderImportError("Git could not start the repository for the folder, so nothing was imported. Check that git is installed and the workspace folder is writable.")
        _write_attributes(repo / ".git")
        return repo, None
    _run(scratch, "clone", "--quiet", "--bare", "--no-hardlinks", "--", str(managed), str(repo))
    return repo, _resolve_main(repo)


def _object_format_ok(repo: Path) -> None:
    if _run(repo, "rev-parse", "--show-object-format").decode("ascii").strip() != "sha1":
        raise FolderImportError("The managed repository does not use the object format this import was written for, so nothing was imported.")


def sweep_scratch(workspace: Path) -> int:
    """At controller start, remove the ``.folder-import-*`` folders a crash left directly inside ``workspace`` (the scratch of a confirmation).  Only a real directory is removed: a link, a file or any
    other name is left alone, and a link is never followed.  Returns how many were removed."""
    removed = 0
    try:
        names = sorted(os.listdir(workspace))
    except OSError:
        return 0
    for name in names:
        if not name.startswith(".folder-import-"):
            continue
        candidate = Path(workspace) / name
        try:
            if not stat.S_ISDIR(os.lstat(candidate).st_mode):
                continue
        except OSError:
            continue
        shutil.rmtree(candidate, ignore_errors=True)
        removed += 0 if os.path.lexists(candidate) else 1
    return removed


# ====================================================================================================== the words of a plan
_NAMES_SHOWN = 8


def _size_words(count: int) -> str:
    size = float(count)
    for unit in ("bytes", "KiB", "MiB"):
        if size < 1024 or unit == "MiB":
            return f"{int(size)} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{count} bytes"


def _named(items: Sequence[dict[str, Any]], extra: int) -> str:
    """Up to a few names with the reason for each, then how many more there are (the stored list is itself capped, so ``extra`` counts what was cut there)."""
    shown = [f"{_show(str(item.get('name')))} ({_show(str(item.get('reason')))})" for item in items[:_NAMES_SHOWN]]
    more = max(0, len(items) - _NAMES_SHOWN) + int(extra or 0)
    return "; ".join([*shown, *([f"and {more} more"] if more else [])])


def plan_words(facts: dict[str, Any]) -> str:
    """What confirming a plan for a person's folder does, in plain words: how much is copied, what is left out, names that look secret, links, uncommitted changes, and that the folder itself is not changed."""
    git = bool(facts.get("git"))
    count, size = int(facts.get("count") or 0), _size_words(int(facts.get("bytes") or 0))
    left_out = [item for item in facts.get("left_out") or [] if isinstance(item, dict)]
    secret = [item for item in left_out if "often holds secrets" in str(item.get("reason"))]
    other = [item for item in left_out if item not in secret]
    noun = "file" if count == 1 else "files"
    if git:
        start = (f"Confirming copies the {count} {noun} ({size}) of the commit {str(facts.get('head') or facts.get('commit'))[:12]} that the Git repository in {facts['path']} is on, with its history, "
                 f"into a private working copy that ForgeCommand manages ({facts['repository_id']}). Changes in your folder that are not committed are not included.")
    else:
        start = (f"Confirming copies {count} {noun} ({size}) from {facts['path']} into a private working copy that ForgeCommand manages ({facts['repository_id']}) as one commit. "
                 "Changes made in the folder after you confirm are not included.")
    parts = [start]
    if facts.get("unchanged"):
        parts.append("The folder matches the copy ForgeCommand already holds, so confirming adds no new commit.")
    elif not facts.get("first"):
        parts.append("An earlier request already made a copy; confirming adds the folder's present state to it as a new commit.")
    if secret:
        parts.append("Names that look like they hold secrets were not copied (the list of such names is a help, not a proof, so check the folder yourself): " + _named(secret, 0) + ".")
    if facts.get("secret_named") or facts.get("secret_named_more"):
        parts.append("These names look like they hold secrets, and they are copied because your commit holds them: " + _named(facts.get("secret_named") or [], int(facts.get("secret_named_more") or 0)) + ".")
    if facts.get("links_named") or facts.get("links_named_more"):
        parts.append("Links in your commit are kept as links and never followed: " + _named(facts.get("links_named") or [], int(facts.get("links_named_more") or 0)) + ".")
    if other or facts.get("left_out_more"):
        parts.append("Left out: " + _named(other, int(facts.get("left_out_more") or 0)) + ".")
    elif not secret:
        parts.append("Nothing in the folder was left out.")
    parts.append("No file in your folder is changed by this.")
    return " ".join(parts)


# ====================================================================================================== the read-only check (FC-37.13c2a)
CHECK_LARGEST = 20


def _check_words(git: bool, count: int) -> list[str]:
    """The plain sentences of a check: what would be taken, what would not, and what the check is not."""
    if git:
        words = ["The folder holds a Git repository, so importing it takes the commit that HEAD names together with the whole of HEAD's history, not only the files you see now.",
                 "Changes that are not committed, and files that Git does not track, are not included.",
                 ("Links that are committed are named below. They stay links in the import and hold the path text of their target. That text can reach a cloud planner or reviewer if it appears in a change, "
                  "but what the links point to is not sent: planners and reviewers have no access to files, and the copy an agent works on holds no links.")]
    else:
        words = ["The folder holds no Git repository, so importing it makes one commit from the files it holds now and there is no history.",
                 "Links and special files (such as pipes) are left out, and they are named below."]
    words.append("The list of names that look like they hold secrets is a help, not a proof: look through the folder yourself.")
    words.append(f"Looking changed nothing: importing would take {count} {'file' if count == 1 else 'files'}, and this check imported, registered and stored nothing and touched no file in your folder.")
    return words


def check_folder(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any, *, scratch_root: Path) -> dict[str, Any]:
    """What importing the folder at ``path`` would take, for a person to read before choosing (FC-37.13c2a).  Read only: no commit is built, nothing is registered, bound or written outside a scratch
    folder inside ``scratch_root`` that is always removed.  Rule 2 and the refusals of rule 6 are judged as for a plan, and the digest is the one a plan of the same unchanged folder reports.  The answer holds
    no device, inode or account."""
    try:
        mark = _write_mark(controller, path)
        facts = _check_folder(controller, path, folders, viewer, scratch_root)
        _same_mark(controller, path, mark)
        return facts
    except OSError as exc:
        raise _disk_error(exc, "read the folder or make a scratch copy of it") from exc


def _check_folder(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any, scratch_root: Path) -> dict[str, Any]:
    repository_id, _entry, identity, binding, managed = _situation(controller, path, folders, viewer)
    scratch = _prepare_scratch(scratch_root, "folder-check-")
    looked: Looked | None = None
    try:
        looked = _look(path, identity, scratch)
        later = False      # (what a later import would descend from does not change what the folder holds; the check never reads the managed copy)
        if looked.git:
            assert looked.head is not None
            _repo, tracked, submodules = _take_head(looked, scratch, managed, later, None, path)
            scanned = _git_scan(looked, tracked, submodules)
            sizes = [(relative, item.size) for relative, item in tracked.items()]
            named, named_more = _secret_named(tracked)
            links, links_more = _links_named(tracked)
        else:
            assert looked.scanned is not None
            scanned = looked.scanned
            sizes = [(item.path, item.size) for item in scanned.files]
            named, named_more, links, links_more = [], 0, [], 0
        sizes.sort(key=lambda item: (-item[1], item[0].encode("utf-8", "replace")))
        return {"repository_id": repository_id, "path": path, "git": looked.git, "first": not (binding is not None and repository_id in controller.registry.repositories), "count": scanned.count, "bytes": scanned.bytes, "digest": scanned.digest,
                "largest": [{"name": _show(name), "size": size} for name, size in sizes[:CHECK_LARGEST]],
                "left_out": [item.to_fact() for item in scanned.left_out], "left_out_more": scanned.left_out_more,
                "secret_named": named, "secret_named_more": named_more, "links_named": links, "links_named_more": links_more,
                **({"head": looked.head} if looked.git else {}), "words": _check_words(looked.git, scanned.count)}
    finally:
        if looked is not None:
            os.close(looked.root)
        shutil.rmtree(scratch, ignore_errors=True)


# ====================================================================================================== the database
def binding_of(db: Any, repository_id: str) -> dict[str, Any] | None:
    rows = db.query("SELECT repository_id,path,device,inode,account,created_at FROM folder_bindings WHERE repository_id=?", (repository_id,))
    if not rows:
        return None
    row = rows[0]
    return {"repository_id": row["repository_id"], "path": row["path"], "device": int(row["device"]), "inode": int(row["inode"]), "account": row["account"], "created_at": row["created_at"]}


def _refuse_state(controller: Any, repository_id: str, path: str, entry: wf.WritableFolder, identity: tuple[int, int]) -> dict[str, Any] | None:
    """The refusals of rule 6 that depend on what is already recorded; returns the binding when there is one."""
    db = controller.db
    binding = binding_of(db, repository_id)
    registered = repository_id in controller.registry.repositories
    if binding is None:
        if registered:
            raise FolderImportError(f"A repository named {repository_id!r} is already registered but was not made from this folder, so nothing was imported. It is never used for a folder. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
        if db.query("SELECT 1 FROM project_grants WHERE project_id=? LIMIT 1", (repository_id,)) or db.query("SELECT 1 FROM project_owners WHERE project_id=? LIMIT 1", (repository_id,)):
            raise FolderImportError(f"{repository_id} already has a share or an assigned owner, which a folder's repository must never have, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
        return None
    if binding["path"] != path:
        raise FolderImportError(f"{repository_id} is recorded for a different folder, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
    if (binding["device"], binding["inode"]) != identity:
        raise FolderImportError(f"{path} is not the folder that was first imported under this name: it was replaced by another folder with the same path. It was refused and nothing was imported. "
                                "Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need; the earlier copy is kept.")
    if binding["account"] != entry.account:
        raise FolderImportError(f"{repository_id} belongs to a different person than the one this folder is now listed for, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
    owner = db.query("SELECT account_id FROM project_owners WHERE project_id=?", (repository_id,))
    if db.query("SELECT 1 FROM project_grants WHERE project_id=? LIMIT 1", (repository_id,)) or (owner and owner[0][0] != binding["account"]):
        raise FolderImportError(f"{repository_id} has been shared with, or is owned by, someone other than the person whose folder it is, which must never happen, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
    return binding


def _write_binding(controller: Any, repository_id: str, path: str, entry: wf.WritableFolder, identity: tuple[int, int], created_at: str, *, actor: str) -> None:
    db = controller.db
    with db.transaction() as connection:
        if connection.execute("SELECT 1 FROM folder_bindings WHERE repository_id=?", (repository_id,)).fetchone() is not None:
            return
        connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,?,?)",
                           (repository_id, path, str(identity[0]), str(identity[1]), entry.account, created_at))
        if entry.account is not None:                   # (the owner is the person whose folder it is, fixed here: whoever asks first never becomes the owner)
            connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES(?,?,?,?)", (repository_id, entry.account, created_at, "folder-binding"))
            db.audit(connection, actor=actor, event_type="PROJECT_OWNER_ASSIGNED", reason="the owner of a person's folder is that person", controller_version=__version__,
                     policy_version=POLICY, details={"repository_id": repository_id, "account_id": entry.account, "assigned_by": "folder-binding"})
        db.audit(connection, actor=actor, event_type="FOLDER_BOUND", reason="a person's folder was tied to the repository the controller made from it", controller_version=__version__,
                 policy_version=POLICY, details={"repository_id": repository_id, "path": path, "account": entry.account})


def _audited(controller: Any, repository_id: str, commit: str) -> bool:
    rows = controller.db.query("SELECT 1 FROM audit_events WHERE event_type='FOLDER_IMPORTED' AND commit_sha=? AND json_extract(details_json,'$.repository_id')=? LIMIT 1", (commit, repository_id))
    return bool(rows)


def _ensure_audit(controller: Any, repository_id: str, commit: str, scanned: Scan, *, actor: str) -> None:
    """Write the ``FOLDER_IMPORTED`` row of ``commit`` when a kill came after ``main`` moved and before it was written (the caller holds the folder lock)."""
    if not _audited(controller, repository_id, commit):
        _audit_import(controller, repository_id, commit, scanned, actor=actor)


def _audit_import(controller: Any, repository_id: str, commit: str, scanned: Scan, *, actor: str) -> None:
    db = controller.db
    with db.transaction() as connection:
        db.audit(connection, actor=actor, event_type="FOLDER_IMPORTED", reason="a person's folder was imported as a new commit", controller_version=__version__, policy_version=POLICY,
                 commit_sha=commit, details={"repository_id": repository_id, "files": scanned.count, "bytes": scanned.bytes, "digest": scanned.digest, "left_out": len(scanned.left_out) + scanned.left_out_more})


# ====================================================================================================== plan and confirm
def _managed_path(controller: Any, path: str) -> Path:
    return np.project_path(controller.settings, folder_name(path), internal=True)


def _situation(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any) -> tuple[str, wf.WritableFolder, tuple[int, int], dict[str, Any] | None, Path]:
    entry, checked = wf.check(path, folders, viewer)          # rule 2, judged again at every step
    repository_id = folder_repository_id(path)
    _refuse_unfinished(controller, repository_id)           # (after rule 2: someone it refused learns nothing of a write)
    binding = _refuse_state(controller, repository_id, path, entry, (checked.dev, checked.ino))
    if entry.account is not None and not controller.db.query("SELECT 1 FROM accounts WHERE account_id=?", (entry.account,)):
        raise FolderImportError(f"The folder {path} is listed for an account that does not exist, so nothing was imported. Ask an administrator to correct the list of folders.")
    profile = controller.settings.workspace_policy_profile
    if profile not in (controller.policy_body.get("profiles") or {}):
        raise FolderImportError(f"Folders are registered with the operating-policy profile {profile!r}, which this controller does not define. "
                                "Run: forgecommand setup setting workspace_policy_profile --set PROFILE with a profile the controller defines (forgecommand setup setting list shows them), then try again.")
    return repository_id, entry, (checked.dev, checked.ino), binding, _managed_path(controller, path)


def _refuse_unfinished(controller: Any, repository_id: str) -> None:
    """A folder whose newest write is ``STARTED`` or ``RESTORE_STARTED`` may be partly written throughout, and this cannot tell running from cut short, so it says both."""
    rows = controller.db.query(f"SELECT w.write_id, {_NEWEST}, w.task_id, w.route FROM folder_writes w WHERE w.repository_id=? AND {_UNFINISHED} ORDER BY w.created_at DESC, w.write_id DESC LIMIT 1", (repository_id,))
    if not rows:
        return
    write_id, event, task_id, route = rows[0][0], rows[0][1], rows[0][2], rows[0][3]
    if route == "BUNDLE":      # (a hand-over writes one file inside .git and nothing of the working files, so it says that and not "partly written")
        if event == "RESTORE_STARTED":
            raise FolderImportError(f"A restore of the hand-over {write_id} is recorded as started and not as finished: it may be running now, or it may have been cut short while removing the bundle file it put in the .git. "
                                    f"No working file was changed by it. Nothing was imported, and this did not touch the folder. If it is running, wait for it to finish; if it was cut short, run the restore of {write_id} again "
                                    f"(press \"Put the folder back\" or \"Remove the bundle\", whichever the card shows, on the card of step {task_id}, on its review page; the step is `folder.restore`). Then describe the work again.")
        raise FolderImportError(f"The hand-over {write_id} to this folder is recorded as started and not as finished: it may be running now, or it may have been cut short while putting a bundle file in the .git. "
                                f"No working file was changed by it. Nothing was imported, and this did not touch the folder. If it is running, wait for it to finish; if it was cut short, remove its bundle file with a restore of {write_id} "
                                f"(press \"Put the folder back\" or \"Remove the bundle\", whichever the card shows, on the card of step {task_id}, on its review page; the step is `folder.restore`). Then describe the work again.")
    if event == "RESTORE_STARTED":
        raise FolderImportError(f"A restore of the write {write_id} is recorded as started and not as finished: it may be running now, or it may have been cut short and left the folder partly put back, so the files in it "
                                f"cannot be trusted. Nothing was imported, and this did not touch the folder. If it is running, wait for it to finish; if it was cut short, run the restore of {write_id} again "
                                f"(press \"Put the folder back\" or \"Remove the bundle\", whichever the card shows, on the card of step {task_id}, on its review page; the step is `folder.restore`). Then describe the work again.")
    raise FolderImportError(f"The write {write_id} to this folder is recorded as started and not as finished: it may be running now, or it may have been cut short and left the folder partly written, so the files in it "
                            f"cannot be trusted. Nothing was imported, and this did not touch the folder. If it is running, wait for it to finish; if it was cut short, put the folder back with a restore of {write_id} "
                            f"(press \"Put the folder back\" or \"Remove the bundle\", whichever the card shows, on the card of step {task_id}, on its review page; the step is `folder.restore`). Then describe the work again.")


def folder_copies_root(controller: Any) -> Path:
    return Path(controller.settings.runtime_dir) / "folder-copies"      # (beside the other private stores; the lock of a write, a restore and a move of history lives under it)


def hold_lock(stack: contextlib.ExitStack, controller: Any, repository_id: str, *, nothing: str) -> None:
    """Take the folder's lock (the one a write, a restore and ``folder_history`` hold) for as long as ``stack`` is open; held already, it refuses in plain words.  ``folder_swap`` imports this module, so it is imported here."""
    from .folder_swap import _locked
    from .folder_write import FolderWriteRefused
    try:
        stack.enter_context(_locked(folder_copies_root(controller), repository_id))
    except FolderWriteRefused:
        raise FolderImportError(LOCK_WORDS.format(nothing=nothing)) from None


def _write_mark(controller: Any, path: str) -> Any:
    """The newest event of the writes to this folder, taken before it is read and compared after (a write that starts while it is read changes it)."""
    rows = controller.db.query("SELECT MAX(e.event_id) FROM folder_write_events e JOIN folder_writes w ON w.write_id=e.write_id WHERE w.repository_id=?", (folder_repository_id(path),))
    return rows[0][0] if rows else None


def _same_mark(controller: Any, path: str, mark: Any) -> None:
    if _write_mark(controller, path) != mark:
        raise FolderChanged(WRITE_DURING_READ_WORDS)


def judge(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any) -> str:
    """Rule 2 and the refusals of rule 6, judged now without reading the folder's files: returns the folder's repository id, or raises the plain refusal."""
    return _situation(controller, path, folders, viewer)[0]


def _summary(scanned: Scan) -> dict[str, Any]:
    return {"count": scanned.count, "bytes": scanned.bytes, "digest": scanned.digest, "left_out": [item.to_fact() for item in scanned.left_out], "left_out_more": scanned.left_out_more}


DISK_WORDS = ("The controller could not {doing} ({why}), so nothing was imported. Nothing in the folder was touched. Free some space on the machine the controller runs on, or ask an administrator to look at its workspace folder, then describe the work again.")


def _disk_error(exc: OSError, doing: str) -> FolderImportError:
    why = "there is no space left on the disk" if exc.errno == errno.ENOSPC else (exc.strerror or type(exc).__name__)
    return FolderImportError(DISK_WORDS.format(doing=doing, why=why))


def _leave_checkout(checkout: Path, source: Path, ref: str, commit: str) -> None:
    """Make ``checkout`` a repository whose ``main`` is ``commit`` with its files in place, for the planner to read.  ``source`` holds ``commit`` at ``ref``; only that history comes across."""
    if checkout.exists():
        shutil.rmtree(checkout)
    done = subprocess.run(["git", "init", "--quiet", "-b", "main", "--object-format=sha1", str(checkout)], capture_output=True, env=dict(_ENV), timeout=_GIT_TIMEOUT)
    if done.returncode != 0:
        raise FolderImportError("Git could not start the planning copy of the folder, so nothing was imported. Check that git is installed and the workspace folder is writable.")
    _write_attributes(checkout / ".git")
    incoming = "refs/forgecommand/incoming"
    _run(checkout, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", str(source), f"+{ref}:{incoming}")
    if _resolve_ref(checkout, incoming) != commit:
        raise FolderChanged(CHANGED_WORDS.format(why="the planning copy is not the commit that was planned"))
    _run(checkout, "update-ref", "refs/heads/main", commit)
    _run(checkout, "update-ref", "-d", incoming)
    _run(checkout, "read-tree", "--reset", "-u", "refs/heads/main")


def plan_import(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any, *, created_at: str, scratch_root: Path, checkout: Path | None = None,
                expected_digest: str | None = None) -> dict[str, Any]:
    """What importing the folder at ``path`` would do, made in a scratch folder: nothing is registered, bound or written to the workspace.  Rule 2 and the refusals of rule 6 are judged here.

    With ``checkout`` (a path that does not exist yet, inside a scratch folder of the caller's), the planned commit is also left there as a repository on ``main`` with its files, so a planner can read exactly
    what confirming would import; the caller removes it.

    With ``expected_digest`` (the digest of the list a person checked before choosing cloud, FC-37.13c2b) a folder whose list differs fails with ``FolderChanged``."""
    try:
        mark = _write_mark(controller, path)
        facts = _plan_import(controller, path, folders, viewer, created_at=created_at, scratch_root=scratch_root, checkout=checkout)
        _same_mark(controller, path, mark)
        require_checked(facts, expected_digest)
        return facts
    except OSError as exc:
        raise _disk_error(exc, "read the folder or make a scratch copy of it") from exc


def _plan_import(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any, *, created_at: str, scratch_root: Path, checkout: Path | None) -> dict[str, Any]:
    repository_id, entry, identity, binding, managed = _situation(controller, path, folders, viewer)
    scratch = _prepare_scratch(scratch_root, "folder-plan-")
    looked: Looked | None = None
    try:
        looked = _look(path, identity, scratch)
        scanned = looked.scanned
        parent = None
        later = binding is not None and repository_id in controller.registry.repositories      # (bound but never registered: a first import that stopped, resumed here)
        facts = {"repository_id": repository_id, "path": path, "account": entry.account, "device": identity[0], "inode": identity[1], "git": looked.git, "created_at": created_at}
        if later:
            if not managed.is_dir():
                raise FolderImportError(f"{repository_id} is recorded for this folder but its managed copy {managed} is missing, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
            parent = _resolve_main(managed)
            if parent is None:
                raise FolderImportError(f"The managed copy {managed} has no main branch, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
            if scanned is not None and _expected(scanned) == tree_listing(managed, parent):
                if checkout is not None:
                    _leave_checkout(checkout, managed, "refs/heads/main", parent)
                return {**_summary(scanned), **facts, "first": False, "parent": parent, "commit": parent, "unchanged": True}
        if looked.git:
            assert looked.head is not None
            repo, tracked, submodules = _take_head(looked, scratch, managed, later, parent, path)
            git_scan = _git_scan(looked, tracked, submodules)
            named, named_more = _secret_named(tracked)
            links, links_more = _links_named(tracked)
            if checkout is not None:
                if repo is None:
                    _leave_checkout(checkout, managed, "refs/heads/main", looked.head)
                else:
                    _leave_checkout(checkout, repo, _TEMP_REF, looked.head)
            return {**_summary(git_scan), **facts, "first": not later, "parent": parent, "commit": looked.head, "head": looked.head, "unchanged": repo is None,
                    "secret_named": named, "secret_named_more": named_more, "links_named": links, "links_named_more": links_more}
        assert scanned is not None
        repo, parent_seen = _scratch_repository(scratch, managed if later else None)
        _object_format_ok(repo)
        if parent_seen != parent:
            raise FolderChanged(CHANGED_WORDS.format(why="the managed copy moved while the plan was being made"))
        commit = _build(repo, scanned, looked.root, parent, created_at)
        if checkout is not None:
            _leave_checkout(checkout, repo, _TEMP_REF, commit)
        return {**_summary(scanned), **facts, "first": not later, "parent": parent, "commit": commit, "unchanged": False}
    finally:
        if looked is not None:
            os.close(looked.root)
        shutil.rmtree(scratch, ignore_errors=True)


def confirm_import(controller: Any, plan: dict[str, Any], folders: Sequence[wf.WritableFolder], viewer: Any, *, actor: str, expected_digest: str | None = None) -> dict[str, Any]:
    """Import for real (see ``_confirm_import``).  With ``expected_digest`` the plan must be of the list the person checked, otherwise ``FolderChanged`` and nothing is imported."""
    try:
        require_checked(plan, expected_digest)      # (the import below compares the folder with the plan's digest, so this binds the import to the checked list)
        return _confirm_import(controller, plan, folders, viewer, actor=actor)
    except OSError as exc:
        raise _disk_error(exc, "copy the folder into its managed repository") from exc


def _confirm_import(controller: Any, plan: dict[str, Any], folders: Sequence[wf.WritableFolder], viewer: Any, *, actor: str) -> dict[str, Any]:
    """Import for real and register the repository, reaching exactly the commit the plan was made against (otherwise "the folder changed since the plan").

    Idempotent: when this plan was already carried out (the repository is registered, bound, and its ``main`` is the plan's commit) nothing is redone.  A failure removes only what this call created (a new
    managed folder; for a later import, the moved working tree and branch are put back)."""
    path = str(plan["path"])
    mark = _write_mark(controller, path)
    repository_id, entry, identity, binding, managed = _situation(controller, path, folders, viewer)
    if repository_id != plan.get("repository_id"):
        raise FolderImportError("This plan was made for a different folder than the one named now, so nothing was imported. Describe the work again.")
    registered = repository_id in controller.registry.repositories
    if binding is not None and registered and managed.is_dir():
        main = _resolve_main(managed)
        if main is not None and main == plan["commit"] and _audited(controller, repository_id, main):
            return {"repository_id": repository_id, "path": str(managed), "created": False, "commit": main, "unchanged": True}
    if (plan["device"], plan["inode"]) != identity:
        raise FolderChanged(CHANGED_WORDS.format(why="it was replaced by another folder"))
    workspace = controller.settings.workspace_directory()
    workspace.mkdir(parents=True, exist_ok=True)
    scratch = _prepare_scratch(workspace, ".folder-import-")
    looked: Looked | None = None
    held = contextlib.ExitStack()
    try:
        if binding is not None and registered:      # (a later import takes the lock a move of the folder's history takes, so the two cannot interleave; a first import has no managed copy to move)
            hold_lock(held, controller, repository_id, nothing="nothing was imported")
        looked = _look(path, identity, scratch)
        if bool(plan.get("git", False)) != looked.git:
            raise FolderChanged(CHANGED_WORDS.format(why="it now holds a Git repository" if looked.git else "it no longer holds a Git repository"))
        scanned = looked.scanned
        if looked.git:
            if looked.head != plan["commit"] or _git_digest(looked.head or "") != plan["digest"]:
                raise FolderChanged(CHANGED_WORDS.format(why="the commit its Git repository is on is not the commit the plan listed"))
        elif scanned is None or scanned.digest != plan["digest"]:
            raise FolderChanged(CHANGED_WORDS.format(why="its files are not the files the plan listed"))
        later = binding is not None and registered
        if later:
            if not managed.is_dir():
                raise FolderImportError(f"{repository_id} is registered for this folder but its managed copy {managed} is missing, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
            current = _resolve_main(managed)
            if current is not None and current == plan["commit"] and current != plan["parent"]:      # (this plan was carried out, but a kill came before its audit row was written)
                if looked.git:
                    carried = looked.head == current
                    if carried:
                        scanned = _git_scan(looked, *_head_tree(managed, current, path))
                else:
                    carried = scanned is not None and _expected(scanned) == tree_listing(managed, current)
                if not carried or scanned is None:
                    raise FolderChanged(CHANGED_WORDS.format(why="the managed copy moved"))
                _ensure_audit(controller, repository_id, current, scanned, actor=actor)
                return {"repository_id": repository_id, "path": str(managed), "created": False, "commit": current, "unchanged": True}
            if current != plan["parent"]:
                raise FolderChanged(CHANGED_WORDS.format(why="the managed copy moved"))
            if plan["unchanged"] or current is None:
                if current is not None and (looked.head == current if looked.git else scanned is not None and _expected(scanned) == tree_listing(managed, current)):
                    assert scanned is not None or looked.git
                    if scanned is None:
                        scanned = _git_scan(looked, *_head_tree(managed, current, path))
                    _ensure_audit(controller, repository_id, current, scanned, actor=actor)
                    return {"repository_id": repository_id, "path": str(managed), "created": False, "commit": current, "unchanged": True}
                raise FolderChanged(CHANGED_WORDS.format(why="the managed copy moved"))
        elif plan["parent"] is not None:
            raise FolderChanged(CHANGED_WORDS.format(why="the plan was for a later import"))
        if looked.git:
            repo, tracked, submodules = _take_head(looked, scratch, managed, later, plan["parent"] if later else None, path)
            if repo is None:
                raise FolderChanged(CHANGED_WORDS.format(why="the managed copy moved"))
            scanned = _git_scan(looked, tracked, submodules)
            commit = str(looked.head)
            parent = plan["parent"] if later else None
        else:
            assert scanned is not None
            repo, parent = _scratch_repository(scratch, managed if later else None)
            _object_format_ok(repo)
            commit = _build(repo, scanned, looked.root, parent, plan["created_at"])
            if commit != plan["commit"]:
                raise FolderChanged(CHANGED_WORDS.format(why="the commit made now is not the one planned"))
        _same_mark(controller, path, mark)      # (everything is read and built, and nothing has moved)
        if later:
            assert parent is not None
            _run(repo, "update-ref", "refs/heads/main", commit, parent)
            _advance_existing(managed, repo, parent, commit)
            try:
                _audit_import(controller, repository_id, commit, scanned, actor=actor)
            except BaseException:
                _revert_existing(managed, commit, parent)
                raise
            return {"repository_id": repository_id, "path": str(managed), "created": False, "commit": commit, "unchanged": False, "count": scanned.count}
        _make_first(controller, repository_id, path, entry, identity, managed, repo, commit, scanned, str(plan["created_at"]), actor=actor, resumed=binding is not None)
        return {"repository_id": repository_id, "path": str(managed), "created": True, "commit": commit, "unchanged": False, "count": scanned.count}
    finally:
        held.close()
        if looked is not None:
            os.close(looked.root)
        shutil.rmtree(scratch, ignore_errors=True)


def _populate(repo: Path) -> None:
    """Give the new repository's working tree the files of ``main`` (conversion is off in its ``info/attributes``, so the bytes are the commit's)."""
    _run(repo, "update-ref", "refs/heads/main", _resolve_ref(repo, _TEMP_REF))
    _run(repo, "update-ref", "-d", _TEMP_REF)
    _run(repo, "read-tree", "--reset", "-u", "refs/heads/main")


def _resolve_ref(repo: Path, ref: str) -> str:
    return _run(repo, "rev-parse", "--verify", ref + "^{commit}").decode("ascii").strip()


def _make_first(controller: Any, repository_id: str, path: str, entry: wf.WritableFolder, identity: tuple[int, int], managed: Path, repo: Path, commit: str, scanned: Scan, created_at: str, *, actor: str, resumed: bool = False) -> None:
    """A first import: fill the working tree of the scratch repository, bind the folder, move the repository into place and register it.  The binding stays if a later step fails (it is never removed), and the
    next confirmation resumes from it; the moved folder is removed again, because this call alone made it, unless the repository was registered.  When ``resumed`` (the folder was already bound, so a kill may have
    come after the move) a folder left at the managed path is adopted if it is exactly the planned commit and clean, and removed otherwise: while a folder is bound and not registered only this function makes it."""
    adopt = False
    if os.path.lexists(managed):
        if not resumed or managed.is_symlink() or not managed.is_dir():
            raise FolderImportError(f"{managed} already exists, and ForgeCommand never uses or overwrites an existing folder for a project. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need. Nothing was imported.")
        if _adoptable(managed, commit):
            adopt = True
        else:
            shutil.rmtree(managed, ignore_errors=True)
            if os.path.lexists(managed):
                raise FolderImportError(f"{managed} was left by an import that stopped and could not be removed, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
    if not adopt:
        _populate(repo)
    _write_binding(controller, repository_id, path, entry, identity, created_at, actor=actor)
    moved = False
    registered = False
    try:
        try:
            if not adopt:
                os.rename(repo, managed)                  # (one step: the scratch folder is next to the workspace's projects, on the same file system)
        except FileExistsError:
            raise FolderImportError(f"{managed} already exists, and ForgeCommand never uses or overwrites an existing folder for a project. Nothing was imported.") from None
        moved = not adopt
        controller.register_repository(repository_id, np.registry_entry(controller, folder_name(path), managed), actor=actor, reason=f"a confirmed request imported the folder {path}")
        registered = True                         # (from here the folder is the registered repository's checkout: it is kept, and the next confirmation returns the finished result)
        _audit_import(controller, repository_id, commit, scanned, actor=actor)
    except BaseException:
        if moved and not registered and managed.is_dir() and not managed.is_symlink():
            shutil.rmtree(managed, ignore_errors=True)
        raise


def _adoptable(managed: Path, commit: str) -> bool:
    """True when the folder at the managed path is a plain working copy (a ``.git`` directory) whose ``main`` is ``commit`` and whose tracked files are unchanged."""
    try:
        if not (managed / ".git").is_dir() or (managed / ".git").is_symlink() or _resolve_main(managed) != commit:
            return False
        _HARDENED(managed, "update-index", "-q", "--refresh", check=False)
        return _HARDENED(managed, "diff-index", "--quiet", "HEAD", "--", check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _advance_existing(managed: Path, built: Path, parent: str | None, commit: str) -> None:
    """Bring the new commit into the managed repository, then its working tree, then ``main`` -- and put each back if a later one fails.  ``read-tree -m -u`` refuses only when the commit changes a file that was edited;
    the check below refuses any edit to a tracked file (untracked files are not judged), so a managed checkout that someone changed is never overwritten."""
    assert parent is not None
    git_dir = managed / ".git"
    if not git_dir.is_dir():
        raise FolderImportError(f"The managed copy {managed} is not a working copy, so nothing was imported. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
    _write_attributes(git_dir)
    _object_format_ok(managed)
    incoming = "refs/forgecommand/incoming"
    _run(managed, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", str(built), f"+refs/heads/main:{incoming}")
    moved = False
    try:
        if _resolve_ref(managed, incoming) != commit:
            raise FolderChanged(CHANGED_WORDS.format(why="the commit that arrived is not the one built"))
        _HARDENED(managed, "update-index", "-q", "--refresh", check=False)
        landed = False
        try:
            edited = _HARDENED(managed, "diff-index", "--quiet", "HEAD", "--", check=False).returncode != 0
            if edited:      # (a kill between moving the working tree and moving ``main`` leaves a working tree that is exactly the new commit: only then is it finished, anything else is an edit)
                landed = _HARDENED(managed, "diff-index", "--quiet", commit, "--", check=False).returncode == 0
        except (OSError, subprocess.SubprocessError) as exc:
            raise FolderImportError("Git could not run, so nothing was imported. Check that git is installed and the workspace folder is writable.") from exc
        if edited:
            if not landed:
                raise FolderImportError(f"The managed copy {managed} has files that were edited, so nothing was imported and nothing was changed. Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json` on the controller machine collects what they need.")
            _run(managed, "update-ref", "refs/heads/main", commit, parent)
            return
        _run(managed, "read-tree", "-m", "-u", parent, commit)
        moved = True
        _run(managed, "update-ref", "refs/heads/main", commit, parent)
    except BaseException:
        if moved:
            _run(managed, "read-tree", "-m", "-u", commit, parent)
        raise
    finally:
        _HARDENED(managed, "update-ref", "-d", incoming, check=False)


def _revert_existing(managed: Path, commit: str, parent: str | None) -> None:
    if parent is not None:
        _run(managed, "update-ref", "refs/heads/main", parent, commit)
        _run(managed, "read-tree", "-m", "-u", commit, parent)
