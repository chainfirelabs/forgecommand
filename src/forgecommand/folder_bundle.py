"""Handing an approved result to a person's own folder that has Git, as a bundle and three commands (FC-37.13e, D-146).

A folder whose root holds a ``.git`` is the person's own repository.  ForgeCommand never runs Git in it, never moves a branch, a checkout, the index or a working file, and never reads its configuration or hooks.  Instead the
route is BUNDLE (``folder_write.plan_write``): the result's commits are packed into one Git bundle, the bundle is put in a folder of its own inside the person's ``.git`` (``.git/forgecommand/<write id>.bundle``), and the
person is given the commands to take it in, to run in their own terminal under their own Git settings.

* **Building, in the controller's scratch only.**  Under the folder's lock and before anything is recorded: the allow-listed parts of the person's ``.git`` are copied by descriptor (``folder_import._copy_git``: ``HEAD``,
  ``packed-refs``, ``refs/``, ``objects/``, with a configuration of the controller's own), the copy borrows the managed repository's objects (``objects/info/alternates``), gets the branch ``forgecommand/<task id>`` at the
  candidate, and ``git bundle create <file> <branch> --not --exclude=<branch> --all`` packs whatever the person's repository does not already hold.  So the bundle needs only what the person's repository has today, and
  carries the commits of a step it builds on if they were never fetched.  No reference is made in the managed repository.  A refusal here records nothing: no prerequisite at all (unrelated histories), the candidate already
  in their repository, a bundle over the import's byte cap, a head that is not the candidate.
* **Recording.**  The lock, then the manifest (``route`` ``BUNDLE``, empty ``files`` and ``new_folders``, and ``bundle``: file name, size, SHA-256, prerequisite count, branch and ``commands``), then ``STARTED`` (``folder_swap._start``),
  then the install, then ``DONE`` or ``FAILED``.  ``DONE`` means handed over, never merged.
* **Install, by descriptor.**  Root, ``.git`` (same device, no link followed), ``forgecommand`` (made if absent; a link or a file stops the write), a temporary ``<write id>.bundle.tmp`` created exclusively, its bytes checked against the
  recorded digest, ``fsync``, ``link`` to ``<write id>.bundle`` (never replacing), ``fsync`` of the folder, the temporary unlinked.  Modes and owner come from ``.git``.
* **Restore** removes the bundle file this write made, only when it is as recorded (a different file is left and named), and the temporary name; a fetch or merge the person already ran is not undone and is theirs in Git.
* **Report** of a write that was cut short says whether the bundle file is present, absent or different, and that no working file was changed.

Git runs only through ``folder_import._HARDENED`` and only on the controller's scratch copy or the managed repository.  This module names no model, provider or product.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import shlex
import shutil
import stat
import subprocess
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import directory_grants as dg
from . import folder_import as fi
from . import folder_swap as fs
from . import folder_write as fw
from .folder_swap import FileState, TempState, WriteReport, WriteResult
from .folder_write import FolderWriteRefused, WritePlan

DIRECTORY = "forgecommand"                       # (inside the person's .git)
SCRATCH_LABEL = ".folder-import-bundle-"         # (swept at controller start with the import's scratch)
_FILE_NAME = re.compile(r"^write-[0-9a-f]{32}\.bundle$")
MAX_BUNDLE_BYTES = fi.MAX_BYTES                 # (the import's byte cap: a bundle over it is refused)
_HEADER_LIMIT = 1024 * 1024
_REFS = "refs/heads/"


@dataclass(frozen=True)
class BundleResult(WriteResult):
    """What a finished hand-over returns: the commands the person runs, and the branch they create."""
    commands: tuple[str, ...] = ()
    branch: str = ""


def _line(*arguments: str) -> str:
    return " ".join(shlex.quote(item) for item in arguments)


def commands(path: str, write_id: str, task_id: str) -> list[str]:
    """The three commands that take the bundle in, each argument quoted for a shell.  The fetch has no ``+``, so it never overwrites a branch of theirs (a result that is not a fast forward fails in Git's words and loses nothing)."""
    branch = fw.BRANCH_PREFIX + task_id
    ref = _REFS + branch
    return [_line("cd", "--", path), _line("git", "fetch", f".git/{DIRECTORY}/{write_id}.bundle", f"{ref}:{ref}"), _line("git", "merge", branch)]


def bundle_facts(manifest: dict[str, Any], write_id: str | None = None) -> dict[str, Any]:
    """The ``bundle`` facts of a BUNDLE manifest, or a refusal when they are missing or not of the shape this module writes (a recorded name is used to open a file, so it is checked)."""
    found = manifest.get("bundle")
    bad = FolderWriteRefused("The recorded list of what was handed over does not hold the facts of its bundle in the shape ForgeCommand writes, so it is not trusted.", "Ask an administrator to look at this write.")
    if not isinstance(found, dict):
        raise bad
    name, size, digest, count, branch, listed = (found.get(key) for key in ("file", "size", "sha256", "prerequisites", "branch", "commands"))
    if not (isinstance(name, str) and _FILE_NAME.fullmatch(name) and (write_id is None or name == write_id + ".bundle")):
        raise bad
    if not (type(size) is int and size >= 0 and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) and type(count) is int and count >= 1):
        raise bad
    if not (isinstance(branch, str) and branch.startswith(fw.BRANCH_PREFIX) and isinstance(listed, list) and all(isinstance(item, str) for item in listed)):
        raise bad
    return found


# ====================================================================================================== building the bundle (controller's scratch only)
def _header(path: Path) -> tuple[int, list[tuple[str, str]]]:
    """The prerequisite count and the ``(commit, name)`` of every head in a bundle's header (read by descriptor, at most 1 MiB); ``ValueError`` when it is not a bundle of a format ForgeCommand knows."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        data = b""
        while b"\n\n" not in data and len(data) < _HEADER_LIMIT:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            data += chunk
    finally:
        os.close(descriptor)
    head, found, _rest = data.partition(b"\n\n")
    if not found:
        raise ValueError("no header")
    lines = head.decode("utf-8", errors="strict").split("\n")
    if lines[0] not in ("# v2 git bundle", "# v3 git bundle"):
        raise ValueError("not a bundle")
    prerequisites, heads = 0, []
    for line in lines[1:]:
        if line.startswith("@"):
            if line != "@object-format=sha1":
                raise ValueError("a format that is not supported")
        elif line.startswith("-"):
            prerequisites += 1
        else:
            commit, _, name = line.partition(" ")
            heads.append((commit, name))
    return prerequisites, heads


def _stop_words(done: "subprocess.CompletedProcess[bytes]") -> str:
    last = done.stderr.decode("utf-8", errors="replace").strip().splitlines()[-1:] or ["no detail"]
    return fs._short(last[0])[:200]


def _git(repo: Path, *args: str) -> "subprocess.CompletedProcess[bytes]":
    try:
        return fi._HARDENED(repo, *args, check=False, timeout=fi._GIT_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        raise FolderWriteRefused("Git could not run, so the bundle could not be made.", "Check that git is installed and the workspace folder is writable, then try again.") from None


def _copy_theirs(plan: WritePlan, scratch: Path) -> Path:
    """The allow-listed copy of the person's ``.git`` in ``scratch``; every refusal of the copy is said in the words of a write, not of an import."""
    path = plan.path
    try:
        root = dg.open_directory(path)
    except dg.DirectoryGrantError:
        raise FolderWriteRefused(f"The folder {path} cannot be opened now.", "Check that the folder is in place, then try again.") from None
    try:
        if dg.identity_of(root) != (plan.device, plan.inode):
            raise FolderWriteRefused(f"{path} is not the folder that was planned (it was replaced by another with the same path).", "Ask an administrator to look at it.")
        try:
            return fi._copy_git(root, scratch, path, plan.device)
        except fi.GitCopyRefused as exc:
            raise FolderWriteRefused(f"The Git repository in {path} cannot receive a result safely: {exc.why}.", "Ask an administrator, or give a folder whose Git repository is a plain, complete one.") from None
        except fi.FolderImportError:
            raise FolderWriteRefused(f"The .git of {path} changed while it was being copied.", "Try again.") from None
    finally:
        os.close(root)


def _objects_of(checkout: Path) -> Path:
    done = _git(checkout, "rev-parse", "--absolute-git-dir")
    objects = Path(done.stdout.decode("utf-8", errors="replace").strip()) / "objects"
    if done.returncode != 0 or not objects.is_dir():
        raise FolderWriteRefused("ForgeCommand's copy of this folder could not be read.", "Ask an administrator to look at this step.")
    return objects


def _build(plan: WritePlan, write_id: str, scratch: Path, checkout: Path) -> tuple[Path, dict[str, Any]]:
    """Make the bundle under ``scratch`` and return it with its facts; refuses (``FolderWriteRefused``) before anything is recorded."""
    task_id = plan.task_id
    branch = fw.BRANCH_PREFIX + task_id
    ref = _REFS + branch
    theirs = _copy_theirs(plan, scratch)
    if _git(theirs, "rev-parse", "--show-object-format").stdout.decode("ascii", errors="replace").strip() != "sha1":
        raise FolderWriteRefused(f"The Git repository in {plan.path} does not use the object format ForgeCommand supports.", "Give a folder whose Git repository is a plain, complete one.")
    info = theirs / "objects" / "info"
    info.mkdir(mode=0o700, exist_ok=True)
    descriptor = os.open(info / "alternates", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fi._write_all(descriptor, (str(_objects_of(checkout)) + "\n").encode("utf-8"))
    finally:
        os.close(descriptor)
    head = _git(theirs, "symbolic-ref", "-q", "HEAD")
    if head.returncode == 0 and head.stdout.decode("utf-8", errors="replace").strip() == ref:
        raise FolderWriteRefused(f"The branch {branch} is checked out in {plan.path}, so the result cannot be fetched into it.", "Switch the folder's repository to another branch, then ask again.")
    made = _git(theirs, "update-ref", ref, plan.candidate_sha)
    if made.returncode != 0:
        raise FolderWriteRefused(f"The branch {branch} cannot be made in the folder's repository ({_stop_words(made)}); a branch of theirs may already hold a name that gets in its way.", "Rename or remove that branch in the repository, then try again.")
    counted = _git(theirs, "rev-list", "--count", ref, "--not", f"--exclude={ref}", "--all")
    try:
        new = int(counted.stdout.decode("ascii").strip())
    except ValueError:
        raise FolderWriteRefused("Git could not tell which commits of the result the folder's repository lacks.", "Try again, or ask an administrator.") from None
    if counted.returncode != 0:
        raise FolderWriteRefused(f"Git could not tell which commits of the result the folder's repository lacks ({_stop_words(counted)}).", "Try again, or ask an administrator.")
    if new == 0:
        raise FolderWriteRefused(f"The folder's repository already holds the approved result (its commit {plan.candidate_sha[:12]} is in it), so there is nothing to hand over.", "Nothing needs to be done for this step.")
    file = scratch / f"{write_id}.bundle"
    done = _git(theirs, "bundle", "create", str(file), ref, "--not", f"--exclude={ref}", "--all")
    if done.returncode != 0:
        raise FolderWriteRefused(f"Git could not make the bundle ({_stop_words(done)}).", "Try again, or ask an administrator.")
    try:
        details = os.lstat(file)
        if not stat.S_ISREG(details.st_mode):
            raise ValueError("not an ordinary file")
        if details.st_size > MAX_BUNDLE_BYTES:
            raise FolderWriteRefused(f"The bundle would be larger than {MAX_BUNDLE_BYTES // (1024 * 1024)} MiB, more than ForgeCommand will hand over at once.", "Ask for a smaller piece of work.")
        prerequisites, heads = _header(file)
    except (OSError, ValueError):
        raise FolderWriteRefused("The bundle Git made could not be read back, so it was not handed over.", "Try again, or ask an administrator.") from None
    if heads != [(plan.candidate_sha, ref)]:
        raise FolderWriteRefused("The bundle's head is not the approved result, so it was not handed over.", "Try again, or ask an administrator.")
    if prerequisites == 0:
        raise FolderWriteRefused(f"The history of the approved result and the history of the repository in {plan.path} have nothing in common (for example, Git was added to the folder after it was first imported), so Git could never join them.",
                                 "Import the folder again so that ForgeCommand reads its Git history, then ask for the work again.")
    if _git(theirs, "bundle", "verify", str(file)).returncode != 0:
        raise FolderWriteRefused("Git could not verify the bundle it made, so it was not handed over.", "Try again, or ask an administrator.")
    digest = hashlib.sha256()
    size = 0
    descriptor = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        while True:
            chunk = os.read(descriptor, fi.CHUNK)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    finally:
        os.close(descriptor)
    return file, {"file": file.name, "size": size, "sha256": digest.hexdigest(), "prerequisites": prerequisites, "branch": branch, "commands": commands(plan.path, write_id, task_id)}


# ====================================================================================================== the write
class _Install:
    """The install, step by step, by descriptor.  Every stop raises ``fs._Stop`` or an ``OSError``; nothing it made is rolled back except its own temporary name."""

    def __init__(self, plan: WritePlan, write_id: str, source: Path, facts: dict[str, Any]) -> None:
        self.plan, self.write_id, self.source, self.facts = plan, write_id, source, facts
        self.name = facts["file"]
        self.temp = self.name + ".tmp"
        self.stage = "opening the folder"
        self.final_made = False
        self.directory_made = False
        self.temp_inode: int | None = None
        self.temp_left = False

    def execute(self) -> None:
        try:
            root = dg.open_directory(self.plan.path)
        except dg.DirectoryGrantError as exc:
            raise fs._Stop(f"the folder cannot be opened ({exc})") from None
        try:
            if dg.identity_of(root) != (self.plan.device, self.plan.inode):
                raise fs._Stop(f"{self.plan.path} is no longer the folder that was planned (it was replaced by another with the same path)")
            self.stage = "opening the .git"
            try:
                git = os.open(fi.DOT_GIT, fs._DIRECTORY, dir_fd=root)
            except OSError as exc:
                raise fs._Stop(f"its .git cannot be opened ({exc.strerror})") from None
            try:
                details = os.fstat(git)
                if details.st_dev != self.plan.device:
                    raise fs._Stop(".git is on another file system")
                folder = self.open_folder(git, stat.S_IMODE(details.st_mode) & 0o2777, details)
                try:
                    self.put_in(folder, stat.S_IMODE(details.st_mode) & 0o666, details)
                finally:
                    os.close(folder)
            finally:
                os.close(git)
            self.stage = "checking the folder at the end"
            try:
                same = dg.inspect_directory(self.plan.path) == (self.plan.device, self.plan.inode)
            except dg.DirectoryGrantError:
                same = False
            if not same:
                raise fs._Stop(f"{self.plan.path} was replaced by another folder while the bundle was being handed over")
        finally:
            os.close(root)

    @staticmethod
    def own(descriptor: int, details: os.stat_result) -> None:
        if os.geteuid() == 0:
            os.fchown(descriptor, details.st_uid, details.st_gid)

    def open_folder(self, git: int, mode: int, details: os.stat_result) -> int:
        self.stage = f"making .git/{DIRECTORY}"
        made = False
        try:
            os.mkdir(DIRECTORY, mode, dir_fd=git)
            made = True
        except FileExistsError:
            pass
        try:
            folder = os.open(DIRECTORY, fs._DIRECTORY, dir_fd=git)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise fs._Stop(f".git/{DIRECTORY} is a link or a file, not a folder, so nothing was put in it") from None
            raise
        try:
            if os.fstat(folder).st_dev != self.plan.device:
                raise fs._Stop(f".git/{DIRECTORY} is on another file system")
            if made:
                self.directory_made = True
                os.fchmod(folder, mode)
                self.own(folder, details)
                fs._fsync_dir(git)
        except BaseException:
            os.close(folder)
            raise
        return folder

    def put_in(self, folder: int, mode: int, details: os.stat_result) -> None:
        self.stage = "writing the temporary file"
        source = os.open(self.source, fs._READ)
        try:
            out = os.open(self.temp, fs._CREATE, 0o600, dir_fd=folder)
            self.temp_inode = os.fstat(out).st_ino
            self.temp_left = True
            try:
                os.fchmod(out, mode)
                self.own(out, details)
                digest = hashlib.sha256()
                size = 0
                while True:
                    chunk = os.read(source, fi.CHUNK)
                    if not chunk:
                        break
                    size += len(chunk)
                    digest.update(chunk)
                    fi._write_all(out, chunk)
                if size != self.facts["size"] or digest.hexdigest() != self.facts["sha256"]:
                    raise fs._Stop("the bundle in ForgeCommand's working area is not the one that was made")
                fs._fsync_file(out)
            finally:
                os.close(out)
            self.stage = "putting the bundle in place"
            fs._link_new(folder, self.temp, self.name)
            self.final_made = True
            self.stage = "making the new name durable"
            fs._fsync_dir(folder)
            self.stage = "removing the temporary name"
            fs._unlink(folder, self.temp)
            self.temp_left = False
            fs._fsync_dir(folder)
        except Exception:
            self.discard_temp(folder)
            raise
        finally:
            os.close(source)

    def discard_temp(self, folder: int) -> None:
        """Remove the temporary name only when it is the file this write created."""
        if not self.temp_left or self.temp_inode is None:
            return
        try:
            seen = os.stat(self.temp, dir_fd=folder, follow_symlinks=False)
            if stat.S_ISREG(seen.st_mode) and seen.st_ino == self.temp_inode:
                fs._unlink(folder, self.temp)
                self.temp_left = False
        except FileNotFoundError:
            self.temp_left = False
        except OSError:
            pass

    # ---- the words
    def relative(self, name: str) -> str:
        return f".git/{DIRECTORY}/{name}"

    def lines(self) -> dict[str, Any]:
        facts = self.facts
        return {"bundle": {key: facts[key] for key in ("file", "size", "sha256", "prerequisites")}, "branch": facts["branch"], "commands": facts["commands"], "left": [], "left_more": 0,
                "changed": bool(self.final_made or self.directory_made or self.temp_left), "copies": None, "bundle_present": self.final_made, "temporary_left": self.temp_left}

    def success(self) -> tuple[str, dict[str, Any]]:
        facts = self.facts
        count = facts["prerequisites"]
        text = (f"The result was handed over to {fs._short(self.plan.path)} as a Git bundle: one file, {self.relative(self.name)} ({facts['size']:,} bytes), which needs {count} commit{'s' if count != 1 else ''} your repository already holds. "
                f"No branch, checkout, index or working file of your repository moved, and ForgeCommand ran no Git command in it. To take the result in, run these in your own terminal; they run under your own Git settings and hooks, "
                f"and ForgeCommand has not run them:\n" + "\n".join("  " + item for item in facts["commands"])
                + f"\nThe fetch makes the branch {facts['branch']} and does not overwrite a branch of yours: if it already exists and the new result does not follow it, Git says so and nothing is lost. "
                  "Done here means handed over, not merged: the merge is yours.")[:fs.TEXT_LIMIT]
        detail = self.lines()
        detail["report"] = text
        return text, detail

    def failure(self, error: Exception) -> tuple[str, dict[str, Any]]:
        if isinstance(error, fs._Stop):
            why = str(error)
        elif isinstance(error, OSError):
            why = f"the file system reported: {error.strerror or error.__class__.__name__}" + (f" ({fs._short(str(error.filename))})" if error.filename else "")
        else:
            why = f"an unexpected {error.__class__.__name__} stopped it"
        present = f"The bundle file {self.relative(self.name)} was made and is in place." if self.final_made else "The bundle file was not put in place."
        left = f" A temporary file {self.relative(self.temp)} was left and may be removed by restoring this write." if self.temp_left else ""
        made = f" The folder .git/{DIRECTORY} was made and is left in place." if self.directory_made else ""
        text = (f"The hand-over of the result to {fs._short(self.plan.path)} stopped while {self.stage}: {why}. {present}{left}{made} No branch, checkout, index or working file of your repository was changed, and ForgeCommand ran no Git command in it. "
                "ForgeCommand did not undo anything by itself. Restore this write to remove the bundle file it made, then ask for the write again.")[:fs.TEXT_LIMIT]
        detail = self.lines()
        detail.update({"report": text, "stage": self.stage, "reason": why[:2000]})
        return text, detail


def carry_out(controller: Any, plan: WritePlan, actor: str, copies_root: Path, scratch_root: Path) -> BundleResult:
    """Hand the planned result (route BUNDLE) to the person's folder.  Refuses (``FolderWriteRefused``, nothing recorded) or returns ``DONE`` or ``FAILED``; a crash leaves ``STARTED``.  The folder's lock is taken before anything is built
    or recorded and held to the end; the bundle is built in a scratch folder of the controller's own that is always removed."""
    fs._unfit(plan, ("BUNDLE",))
    write_id = "write-" + uuid.uuid4().hex
    with fs._locked(Path(copies_root), plan.repository_id):
        rows = controller.db.query("SELECT local_checkout FROM repositories WHERE repository_id=?", (plan.repository_id,))
        if not rows or not rows[0][0]:
            raise FolderWriteRefused("ForgeCommand's copy of this folder is not registered, so the result cannot be read.", "Ask an administrator to look at this step.")
        fw.refuse_dropped_history(Path(str(rows[0][0])), plan.task_id, plan.candidate_sha)      # (judged again under the lock: a move of the folder's history takes it too)
        try:
            scratch = fi._prepare_scratch(Path(scratch_root), SCRATCH_LABEL)
        except OSError:
            raise FolderWriteRefused("ForgeCommand's working area cannot be used to make the bundle.", "Check that the workspace folder is writable, then try again.") from None
        try:
            built, facts = _build(plan, write_id, scratch, Path(str(rows[0][0])))
            manifest = {**plan.manifest, "bundle": facts}
            text, digest = fw.encode_manifest(manifest)
            full = replace(plan, manifest=manifest, manifest_json=text, manifest_digest=digest)
            fs._start(controller, full, write_id, actor, ("BUNDLE",))
            row = fs._Row(write_id, plan.repository_id, plan.task_id, plan.attempt_id, plan.candidate_sha, plan.route, 0)
            run = _Install(full, write_id, built, facts)
            try:
                run.execute()
            except Exception as error:      # noqa: BLE001 - any failure ends in FAILED with plain words; only a crash (a BaseException) leaves STARTED
                words, detail = run.failure(error)
                fs._record(controller, row, actor, "FAILED", detail, outcome="FAILED")
                return BundleResult(write_id, "FAILED", words, tuple(facts["commands"]), facts["branch"])
            words, detail = run.success()
            fs._record(controller, row, actor, "DONE", detail, outcome="SUCCEEDED")
            return BundleResult(write_id, "DONE", words, tuple(facts["commands"]), facts["branch"])
        finally:
            shutil.rmtree(scratch, ignore_errors=True)


# ====================================================================================================== looking at the file (read only)
def _look(folder: int, name: str, facts: dict[str, Any], *, final: bool) -> tuple[str, str]:
    """``(state, reason)`` of one name in ``.git/forgecommand``: ``absent``, ``as recorded`` (a final file of the recorded size and digest; a temporary one that is an ordinary file no larger than the bundle), ``different`` or ``unreadable``."""
    try:
        descriptor = os.open(name, fs._READ, dir_fd=folder)
    except FileNotFoundError:
        return "absent", ""
    except OSError as exc:
        return ("different", "it is a link, not a file this write made") if exc.errno == errno.ELOOP else ("unreadable", exc.strerror or "it could not be opened")
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            return "different", "it is not an ordinary file"
        if not final:
            return ("as recorded", "") if details.st_size <= facts["size"] else ("different", "it is larger than the bundle this write made")
        if details.st_size != facts["size"]:
            return "different", "it is not the size of the bundle this write made"
        digest = hashlib.sha256()
        count = 0
        while count <= facts["size"]:
            chunk = os.read(descriptor, min(fi.CHUNK, facts["size"] + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            digest.update(chunk)
        if count == facts["size"] and digest.hexdigest() == facts["sha256"]:
            return "as recorded", ""
        return "different", "its content is not the bundle this write made"
    except OSError as exc:
        return "unreadable", exc.strerror or "it could not be read"
    finally:
        os.close(descriptor)


def _open_forgecommand(root: int, device: int) -> tuple[int | None, str]:
    """``(descriptor, "")`` of ``.git/forgecommand``, or ``(None, reason)``: ``absent`` when ``.git`` or the folder is not there, otherwise why it cannot be looked into.  The caller closes the descriptor."""
    try:
        git = os.open(fi.DOT_GIT, fs._DIRECTORY, dir_fd=root)
    except FileNotFoundError:
        return None, "absent"
    except OSError as exc:
        return None, f"the .git cannot be looked into ({exc.strerror or 'a link or a file'})"
    try:
        if os.fstat(git).st_dev != device:
            return None, ".git is on another file system"
        try:
            folder = os.open(DIRECTORY, fs._DIRECTORY, dir_fd=git)
        except FileNotFoundError:
            return None, "absent"
        except OSError as exc:
            return None, f".git/{DIRECTORY} cannot be looked into ({'it is a link or a file' if exc.errno in (errno.ELOOP, errno.ENOTDIR) else exc.strerror})"
        if os.fstat(folder).st_dev != device:
            os.close(folder)
            return None, f".git/{DIRECTORY} is on another file system"
        return folder, ""
    finally:
        os.close(git)


def compare_bundle(write_id: str, repository_id: str, path: str, device: int, inode: int, manifest: dict[str, Any]) -> WriteReport:
    """Compare a BUNDLE manifest with the folder, reading only, whatever the write's state: the bundle file and the temporary name, each ``absent``, ``as recorded``, ``different`` or ``unreadable``."""
    facts = bundle_facts(manifest, write_id)
    name = facts["file"]
    shown = f".git/{DIRECTORY}/{name}"
    root, same = -1, False
    try:
        root = dg.open_directory(path)
        same = dg.identity_of(root) == (device, inode)
    except dg.DirectoryGrantError:
        pass
    final = FileState(shown, "add", "unreadable", "the folder is gone or is not the one that was planned, so nothing was compared")
    temporary = TempState(0, shown + ".tmp", "unreadable", "the folder is gone or is not the one that was planned, so nothing was compared")
    try:
        if same:
            folder, why = _open_forgecommand(root, device)
            if folder is None:
                state = ("base", "") if why == "absent" else ("unreadable", why)
                final = FileState(shown, "add", *state)
                temporary = TempState(0, shown + ".tmp", "absent" if why == "absent" else "unreadable", "" if why == "absent" else why)
            else:
                try:
                    found, reason = _look(folder, name, facts, final=True)
                    final = FileState(shown, "add", {"absent": "base", "as recorded": "written"}.get(found, found), reason)
                    found, reason = _look(folder, name + ".tmp", facts, final=False)
                    temporary = TempState(0, shown + ".tmp", {"as recorded": "new", "different": "other"}.get(found, found), reason)
                finally:
                    os.close(folder)
    finally:
        if root >= 0:
            os.close(root)
    report = WriteReport(write_id, repository_id, path, same, (final,), (), (temporary,), (), "")
    return replace(report, text=report_text(report, manifest, False))


def report_text(report: WriteReport, manifest: dict[str, Any], restoring: bool) -> str:
    """The plain words of the report of a BUNDLE write that did not finish (or of its restore)."""
    what = "A restore of the hand-over to" if restoring else "A hand-over of a result to"
    where = fs._short(report.path)
    if report.running is True:
        head = f"{what} {where} is running now, so the bundle file may be only partly in place and what follows is one moment of it. Nothing has been changed or retried."
    elif report.running is False:
        head = f"{what} {where} was cut short, so the bundle file may be only partly in place. Nothing has been changed or retried."
    else:
        head = f"{what} {where} has not finished, and whether it is still running could not be told, so the bundle file may be only partly in place. Nothing has been changed or retried."
    lines = [head]
    if not report.folder_same:
        lines.append("The folder is gone or is not the one that was planned, so nothing was compared.")
    meaning = {"base": "is not there", "written": "is there and is the file this write made", "different": "is there and is not the file this write made", "unreadable": "could not be looked at"}
    for item in report.files:
        lines.append(f"The bundle file {item.path} {meaning[item.state]}" + (f" ({item.reason})." if item.state in ("different", "unreadable") and item.reason else "."))
    for temp in report.temporaries:
        if temp.state != "absent":
            lines.append(f"The temporary name {temp.path}: {temp.state}" + (f" ({temp.reason})." if temp.reason else "."))
    lines.append("No working file, branch, HEAD or index of the repository was changed by this write, and no Git command was run in the folder.")
    return "\n".join(lines)[:fs.TEXT_LIMIT]


# ====================================================================================================== the restore
class BundleRestore:
    """The restore of a BUNDLE write: remove the bundle file this write made (only when it is as recorded) and its temporary name.  Anything else is left and named.  Never touches a working file, a branch, HEAD or the index."""

    def __init__(self, write_id: str, path: str, device: int, inode: int, manifest: dict[str, Any]) -> None:
        self.write_id, self.path, self.device, self.inode = write_id, path, device, inode
        self.facts = bundle_facts(manifest, write_id)
        self.names = (self.facts["file"], self.facts["file"] + ".tmp")
        self.outcome: dict[str, str] = {f".git/{DIRECTORY}/{name}": "not reached" for name in self.names}
        self.left: list[str] = []
        self.stage = "opening the folder"
        self.current: str | None = None
        self.changed = False

    def execute(self) -> None:
        try:
            root = dg.open_directory(self.path)
        except dg.DirectoryGrantError as exc:
            raise fs._Stop(f"the folder cannot be opened ({exc})") from None
        try:
            if dg.identity_of(root) != (self.device, self.inode):
                raise fs._Stop(f"{self.path} is no longer the folder that was written (it was replaced by another with the same path)")
            self.stage = f"looking in .git/{DIRECTORY}"
            folder, why = _open_forgecommand(root, self.device)
            if folder is None:
                for shown in self.outcome:
                    if why == "absent":
                        self.outcome[shown] = "absent"
                    else:
                        self.leave(shown, why)
            else:
                try:
                    for name, final in ((self.names[0], True), (self.names[1], False)):
                        self.remove(folder, name, final)
                    if self.changed:
                        self.stage = "making the removal durable"
                        self.current = None
                        fs._fsync_dir(folder)
                finally:
                    os.close(folder)
            self.stage = "checking the folder at the end"
            self.current = None
            try:
                same = dg.inspect_directory(self.path) == (self.device, self.inode)
            except dg.DirectoryGrantError:
                same = False
            if not same:
                raise fs._Stop(f"{self.path} was replaced by another folder while it was being put back")
        finally:
            os.close(root)

    def leave(self, shown: str, why: str) -> None:
        self.outcome[shown] = "left"
        self.left.append(f"{fs._short(shown)}: {why}")

    def remove(self, folder: int, name: str, final: bool) -> None:
        shown = f".git/{DIRECTORY}/{name}"
        self.current = shown
        self.stage = "removing the bundle file" if final else "removing the temporary name"
        state, reason = _look(folder, name, self.facts, final=final)
        if state == "absent":
            self.outcome[shown] = "absent"
        elif state != "as recorded":
            self.leave(shown, f"{reason or 'it could not be looked at'}; it was not touched")
        else:
            seen = os.stat(name, dir_fd=folder, follow_symlinks=False)
            again = _look(folder, name, self.facts, final=final)
            after = os.stat(name, dir_fd=folder, follow_symlinks=False)        # (the file looked at is still the one at the name: a window of a moment remains between this and the unlink)
            if again[0] != "as recorded" or (seen.st_ino, seen.st_dev) != (after.st_ino, after.st_dev):
                self.leave(shown, "it changed while it was being looked at; it was not touched")
            else:
                fs._unlink(folder, name)
                self.changed = True
                self.outcome[shown] = "removed"
        self.current = None

    # ---- the words
    def lines(self) -> dict[str, Any]:
        counts = {state: sum(1 for found in self.outcome.values() if found == state) for state in ("removed", "absent", "left", "stopped here", "not reached")}
        counts["absent"] = 1 if self.outcome[f".git/{DIRECTORY}/{self.names[0]}"] == "absent" else 0      # (the temporary name is normally not there; only the bundle file's own absence is told)
        return {"files": [{"path": fs._short(path), "outcome": state} for path, state in self.outcome.items()], "files_more": 0, "counts": counts,
                "left": self.left[:fs.FILES_SHOWN], "left_more": max(0, len(self.left) - fs.FILES_SHOWN), "changed": self.changed, "copies": None}

    NOT_UNDONE = (" A fetch or merge you already ran from it is not undone: the branch and anything merged are yours in Git, and you remove them with Git if you want them gone."
                  " No working file, branch, HEAD or index was touched by this restore.")

    @staticmethod
    def gone(counts: dict[str, int]) -> str:
        removed, absent = counts["removed"], counts["absent"]
        return f"{removed} file{'' if removed == 1 else 's'} removed, {absent} already not there"

    def success(self) -> tuple[str, dict[str, Any]]:
        detail = self.lines()
        counts = detail["counts"]
        if not self.left:
            head = f"The bundle handed over to {fs._short(self.path)} was taken out of its .git: {self.gone(counts)}."
            tail = ""
        else:
            head = (f"The restore went as far as it could, and {len(self.left)} things were left exactly as they are. {self.gone(counts)}.")
            tail = " Left as they are, and why: " + "; ".join(self.left[:20]) + ". Look at them, then run the restore again: it changes nothing that is already removed."
        text = (head + tail + self.NOT_UNDONE)[:fs.TEXT_LIMIT]
        detail["report"] = text
        return text, detail

    def failure(self, error: Exception) -> tuple[str, dict[str, Any]]:
        if self.current in self.outcome and self.outcome[self.current] == "not reached":
            self.outcome[self.current] = "stopped here"
        if isinstance(error, fs._Stop):
            why = str(error)
        elif isinstance(error, OSError):
            why = f"the file system reported: {error.strerror or error.__class__.__name__}" + (f" ({fs._short(str(error.filename))})" if error.filename else "")
        else:
            why = f"an unexpected {error.__class__.__name__} stopped it"
        detail = self.lines()
        counts = detail["counts"]
        text = (f"The restore stopped while {self.stage}: {why}. {self.gone(counts)}, {counts['left']} left as they are and {counts['not reached']} not reached."
                + (" Left as they are, and why: " + "; ".join(self.left[:20]) + "." if self.left else "")
                + " Nothing was undone by itself; the restore can be run again, and it changes nothing that is already removed." + self.NOT_UNDONE)[:fs.TEXT_LIMIT]
        detail.update({"report": text, "stage": self.stage, "file": fs._short(self.current) if self.current else None, "reason": why[:2000]})
        return text, detail
