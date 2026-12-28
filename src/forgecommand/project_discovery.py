"""FC-M2P2-PX1h-2b-i: read an existing checkout's Git metadata for a folder under an approved location, WITHOUT Git and WITHOUT the controller process opening the person's files.

Contract: F3 (no Git in the person's folder; descriptor-held paths), F7 (rewrites refused), F3r2 (bounded discovery), F3r3 (ref names; no blocking objects), F3r4 (a killable
child process, at most two at once) and F3r5 (a child that cannot be reaped marks its location), all as frozen in the PX-1h contract.

``discover(root_path, relative_parts)`` starts a CHILD process (``python -I -S -c SCRIPT``: the standard library only) and gives it the approved location and the folder's path below it as
a list of names.  The child opens the location, then each name with ``openat`` and ``O_NOFOLLOW`` (a link anywhere is refused; ``..``, ``.``, an empty name and a ``/`` are refused before
anything is opened), then ``.git`` the same way, and reads only ``config``, ``HEAD``, ``refs/remotes/origin/HEAD`` and the branch those name (the loose ref file, else ``packed-refs`` read as a
stream).  Every file is opened ``O_NONBLOCK`` and must be a regular file (a FIFO or a device is refused on the spot).  It lists no folder.  The controller process opens nothing below the
location: it only reads the child's bounded answer, judges the configuration with ``checkout_layout``'s parser (pure text, no input or output) and returns a ``Discovery``.

Why a child.  A file system that has stopped answering (a network mount that went away) blocks ``open`` and ``read`` in a way no timer in the same process can interrupt.  The child is killed
at the deadline (its whole process group, ``SIGKILL``), so no thread of the controller is ever abandoned.  If even the kill cannot take effect (the child is stuck in the kernel waiting for the
file system), the child is "stuck": it leaves the active pool for a stuck set (at most eight; F3r15b), its approved location is marked "not responding" (every later ``discover`` for that location is
refused in words) and ``notices()`` returns the Admin notice that names it.  Admission is per location (one child at a time for a location, two active children controller-wide), so stuck
locations never take the slots of the others; only when the stuck set is full is every location refused.  A background reaper thread waits for the child; when it is finally reaped it leaves the
stuck set and the mark is cleared.  The request thread never waits
for a stuck child and holds no lock while one exists.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import re
import select
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast

from . import model_change as mc
from .checkout_layout import MAX_CONFIG_BYTES, ConfigSyntax, _no, _parse_config, check_remote_scheme, refused_config_names, refused_key, syntax_where

CODE = "CHECKOUT_LAYOUT"                      # the layout code of checkout_layout (a folder or a Git layout that is refused)
TIMEOUT_CODE = "DISCOVERY_TIMEOUT"
BUSY_CODE = "DISCOVERY_BUSY"
NOT_ANSWERING_CODE = "LOCATION_NOT_ANSWERING"
PAUSED_CODE = "DISCOVERY_PAUSED"
REMOTE_NOT_ALLOWED = "REMOTE_NOT_ALLOWED"

DEADLINE_SECONDS = 5.0
SIZE_DEADLINE_SECONDS = 20.0                  # F9r7: the child that also measures the folder
MAX_SIZE_ITEMS = 1_000_000                    # F9r7: more items than this and the size is unknown (refused)
MAX_SIZE_DEPTH = 128                          # F9r7: folders below the checkout
MIB = 1024 * 1024
MAX_CHILDREN = 2                              # F3r4: active children controller-wide (F3r15b: and at most one for each location)
MAX_STUCK = 8                                 # F3r15b: stuck children controller-wide; when the stuck set is full every location is refused
REAP_GRACE_SECONDS = 2.0                      # F3r5: a child not reaped this long after SIGKILL is stuck
REAP_POLL_SECONDS = 1.0                       # how often the reaper looks again for a stuck child
MAX_PARTS = 32
MAX_NAME_BYTES = 255
MAX_REF_FILE_BYTES = 4096                     # F3r2: a loose ref or HEAD
MAX_PACKED_BYTES = 8 * 1024 * 1024            # F3r2: packed-refs, as a stream
MAX_PACKED_LINES = 100_000
MAX_PACKED_LINE_BYTES = 4096                  # a line longer than any ref line can be
MAX_SYMREF_HOPS = 5
MAX_REF_COMPONENTS = 16
MAX_REF_NAME_BYTES = 255
MAX_ANSWER_BYTES = 2 * 1024 * 1024 + 64 * 1024            # the configuration (1 MiB) as base64, plus the rest

# Test seam (deterministic tests only; production leaves both alone).  ``_CHILD_PRELUDE`` is text run in the child before the program (a test makes the child block); ``_wait(process,
# timeout)`` is how the reaper asks whether a killed child has been reaped (a test makes one "stuck" by answering False).
_CHILD_PRELUDE = ""


def _real_wait(process: subprocess.Popen[bytes], timeout: float) -> bool:
    try:
        process.wait(timeout)
    except subprocess.TimeoutExpired:
        return False
    return True


_wait: Callable[[subprocess.Popen[bytes], float], bool] = _real_wait

# The ref-name rules, written once as text because the child (which has only the standard library) and the controller (which judges what the child returned) both use them.
_RULES = r'''
import re as _re
_BAD_REF_CHARS = _re.compile(r"[\x00-\x20\x7f~^:?*\[\\]")


def valid_ref_name(name, prefix="refs/"):
    """The equivalent of ``git check-ref-format`` for a name that must live under ``prefix``: no .., no empty, dot-leading or .lock component, no @{, no control, space or ~^:?*[\\."""
    if not isinstance(name, str) or not name.startswith(prefix):
        return False
    try:
        if len(name.encode("utf-8")) > 255:
            return False
    except UnicodeEncodeError:
        return False
    parts = name.split("/")
    if len(parts) > 16 or name.startswith(("/", "-")) or name == "@":
        return False
    for part in parts:
        if not part or part.startswith(".") or part.endswith(".lock") or part.endswith("."):
            return False
    return ".." not in name and "@{" not in name and _BAD_REF_CHARS.search(name) is None
'''
_RULE_NAMES: dict[str, Any] = {}
exec(compile(_RULES, "<ref-rules>", "exec"), _RULE_NAMES)      # noqa: S102 - our own constant text, the one definition both sides use
valid_ref_name = cast("Callable[..., bool]", _RULE_NAMES["valid_ref_name"])

SCRIPT = _RULES + r'''
import base64, json, os, resource, stat, sys, errno

O_DIR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
O_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
HEX = set("0123456789abcdef")
MAX_SIZE_ITEMS = globals().get("MAX_SIZE_ITEMS", 1000000)       # F9r7 limits; a test seam (the prelude) may lower the items limit
MAX_SIZE_DEPTH = 128


class Refuse(Exception):
    def __init__(self, code, detail=None, at=None):
        Exception.__init__(self, code)
        self.code, self.detail, self.at = code, detail, at


def open_dir(parent, name, optional=False, detail=None, at=None):
    try:
        fd = os.open(name, O_DIR, dir_fd=parent)
    except FileNotFoundError:
        if optional:
            return None
        raise Refuse("missing", detail, at)
    except OSError as exc:
        raise Refuse("not_a_folder" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "unreadable", detail, at)
    if not stat.S_ISDIR(os.fstat(fd).st_mode):
        os.close(fd)
        raise Refuse("not_a_folder", detail, at)
    return fd


def read_file(parent, name, limit, detail, optional=False):
    try:
        fd = os.open(name, O_FILE, dir_fd=parent)
    except FileNotFoundError:
        if optional:
            return None
        raise Refuse("no_file", detail)
    except OSError as exc:
        raise Refuse("special" if exc.errno in (errno.ELOOP, errno.ENXIO, errno.ENOTDIR) else "unreadable", detail)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refuse("special", detail)
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) > limit:
            raise Refuse("too_big", detail)
        return data
    finally:
        os.close(fd)


def walk(base, parts, detail):
    """(descriptor of ``parts`` below ``base``, the descriptors to close), every step openat + O_NOFOLLOW; (None, []) when a step is absent."""
    held = []
    current = base
    try:
        for part in parts:
            nxt = open_dir(current, part, optional=True, detail=detail)
            if nxt is None:
                for fd in held:
                    os.close(fd)
                return None, []
            held.append(nxt)
            current = nxt
    except BaseException:
        for fd in held:
            os.close(fd)
        raise
    return current, held


def ref_text(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refuse("bad_ref")
    text = text[:-1] if text.endswith("\n") else text
    if "\n" in text or "\r" in text or "\x00" in text:
        raise Refuse("bad_ref")
    return text


def is_id(text):
    return len(text) in (40, 64) and set(text) <= HEX


def loose(git, name):
    parts = name.split("/")
    base, held = walk(git, parts[:-1], "ref")
    if base is None:
        return None
    try:
        return read_file(base, parts[-1], 4096, "ref", optional=True)
    finally:
        for fd in held:
            os.close(fd)


def packed(git, name):
    try:
        fd = os.open("packed-refs", O_FILE, dir_fd=git)
    except FileNotFoundError:
        return None
    except OSError:
        raise Refuse("special", "packed-refs")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refuse("special", "packed-refs")
        target, total, lines, pending = name.encode("utf-8"), 0, 0, b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > 8 * 1024 * 1024:
                raise Refuse("packed_big")
            pieces = (pending + chunk).split(b"\n")
            pending = pieces.pop()
            if len(pending) > 4096:
                raise Refuse("packed_big")
            for line in pieces:
                lines += 1
                if lines > 100000:
                    raise Refuse("packed_big")
                if line[:1] in (b"#", b"^"):
                    continue
                pair = line.split(b" ", 1)
                if len(pair) == 2 and pair[1] == target:
                    sha = pair[0].decode("ascii", "replace")
                    if not is_id(sha):
                        raise Refuse("bad_ref")
                    return sha
        if pending:
            pair = pending.split(b" ", 1)
            if len(pair) == 2 and pair[1] == target and is_id(pair[0].decode("ascii", "replace")):
                return pair[0].decode("ascii")
        return None
    finally:
        os.close(fd)


def resolve(git, name, optional):
    """(first symbolic target or None, object id or None, present) for HEAD or a ref, following at most five symbolic hops."""
    hops, first = 0, None
    while True:
        if name == "HEAD":
            data = read_file(git, "HEAD", 4096, "HEAD", optional=False)
        else:
            if not valid_ref_name(name):
                raise Refuse("bad_ref")
            data = loose(git, name)
            if data is None:
                if hops == 0 and optional:
                    return None, None, False
                return first, packed(git, name), True
        text = ref_text(data)
        if text.startswith("ref:"):
            hops += 1
            if hops > 5:
                raise Refuse("chain")
            name = text[4:].lstrip(" ")
            if first is None:
                first = name
            if not valid_ref_name(name):
                raise Refuse("bad_ref")
            continue
        if not is_id(text):
            raise Refuse("bad_ref")
        return first, text, True


def origin_branches(git):
    """The branch names under refs/remotes/origin (loose files and packed-refs), or None when they cannot all be listed.  Nothing is followed; used only for advice."""
    names, prefix = set(), "refs/remotes/origin/"
    base, held = walk(git, ["refs", "remotes", "origin"], "ref")
    stack, items = [] if base is None else [(base, "")], 0
    try:
        while stack:
            folder, above = stack.pop()
            listed = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=folder)
            try:
                for entry in os.scandir(listed):
                    items += 1
                    if items > 1000:
                        return None
                    if entry.is_dir(follow_symlinks=False):
                        child = open_dir(folder, entry.name, detail="ref")
                        held.append(child)
                        stack.append((child, above + entry.name + "/"))
                    elif entry.is_file(follow_symlinks=False):
                        names.add(above + entry.name)
                    else:
                        return None
            finally:
                os.close(listed)
    finally:
        for fd in held:
            os.close(fd)
    try:
        packed_text = read_file(git, "packed-refs", 1024 * 1024, "packed-refs", optional=True)
    except Refuse:
        return None
    for line in (packed_text or b"").decode("utf-8", "replace").split("\n"):
        pair = line.split(" ", 1)
        if line[:1] not in ("#", "^") and len(pair) == 2 and pair[1].startswith(prefix):
            names.add(pair[1][len(prefix):])
    names.discard("HEAD")
    if len(names) > 1000 or not all(valid_ref_name(prefix + name) for name in names):
        return None
    return sorted(names)


def check_part(part):
    if not isinstance(part, str) or part in ("", ".", "..") or "/" in part or "\x00" in part or len(part.encode("utf-8", "replace")) > 255:
        raise Refuse("bad_component")


def identity(fd):
    st = os.fstat(fd)
    return [st.st_dev, st.st_ino]


def measure(top, cap):
    """F9r7: the bytes of every regular file below the open folder ``top`` (``.git`` included), each hard link once, nothing followed; stops at the first byte over ``cap``."""
    device = os.fstat(top).st_dev
    total, items, links = 0, 0, set()
    first = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=top)       # ``top`` is an O_PATH descriptor, which cannot be listed; this is the same folder opened for reading
    if (os.fstat(first).st_dev, os.fstat(first).st_ino) != (os.fstat(top).st_dev, os.fstat(top).st_ino):
        os.close(first)
        raise Refuse("size_unknown", "unreadable")
    stack = [(first, os.scandir(first))]
    try:
        while stack:
            fd, listing = stack[-1]
            try:
                entry = next(listing)
            except StopIteration:
                listing.close()
                os.close(fd)
                stack.pop()
                continue
            items += 1
            if items > MAX_SIZE_ITEMS:
                raise Refuse("size_unknown", "items")
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                if info.st_dev != device:
                    raise Refuse("size_unknown", "mount")
                if len(stack) > MAX_SIZE_DEPTH:
                    raise Refuse("size_unknown", "depth")
                try:
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                except OSError:
                    raise Refuse("size_unknown", "unreadable")
                after = os.fstat(child)
                if (after.st_dev, after.st_ino) != (info.st_dev, info.st_ino):
                    os.close(child)
                    raise Refuse("size_unknown", "unreadable")
                stack.append((child, os.scandir(child)))
            elif stat.S_ISREG(info.st_mode):
                if info.st_nlink > 1:
                    key = (info.st_dev, info.st_ino)
                    if key in links:
                        continue
                    links.add(key)
                total += info.st_size
                if cap is not None and total > cap:
                    return {"bytes": total, "over": True}
    finally:
        for fd, listing in stack:
            listing.close()
            os.close(fd)
    return {"bytes": total, "over": False}


def main():
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))        # a size walk holds a descriptor and a listing for each of up to 128 folder levels
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    except (ValueError, OSError):
        pass
    request = json.loads(sys.argv[1])
    root, parts = request["root"], request["parts"]
    cap = request.get("cap")
    if cap is not None and not (isinstance(cap, int) and not isinstance(cap, bool) and cap >= 0):
        raise Refuse("bad_component")
    if not isinstance(root, str) or not os.path.isabs(root) or not isinstance(parts, list) or len(parts) > 32:
        raise Refuse("bad_component")
    for part in parts:
        check_part(part)
    answer = {"ok": True}
    try:
        current = os.open(root, O_DIR)
    except OSError:
        raise Refuse("root")
    if not stat.S_ISDIR(os.fstat(current).st_mode):
        raise Refuse("root")
    answer["root"] = identity(current)
    for index, part in enumerate(parts):
        current = open_dir(current, part, at=index)
    answer["folder"] = identity(current)
    try:
        git = os.open(".git", O_DIR, dir_fd=current)
    except FileNotFoundError:
        answer["git"] = None
        return answer
    except OSError:
        raise Refuse("git_not_folder")
    if not stat.S_ISDIR(os.fstat(git).st_mode):
        raise Refuse("git_not_folder")
    answer["git"] = identity(git)
    for names, label in ((("commondir",), "commondir"), (("config.worktree",), "config.worktree")):
        try:
            os.stat(names[0], dir_fd=git, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise Refuse("shared", label)
    objects = open_dir(git, "objects", optional=True, detail="objects")
    info = open_dir(objects, "info", optional=True, detail="objects") if objects is not None else None
    if info is not None:
        try:
            os.stat("alternates", dir_fd=info, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refuse("shared", "objects/info/alternates")
    config = read_file(git, "config", 1024 * 1024, "config")
    answer["config_b64"] = base64.b64encode(config).decode("ascii")
    symref, sha, _ = resolve(git, "HEAD", False)
    answer["head"] = {"symref": symref, "sha": sha}
    base, held = walk(git, ["refs", "remotes", "origin"], "ref")
    answer["origin"] = None
    if base is not None:
        for fd in held:
            os.close(fd)
        symref, sha, present = resolve(git, "refs/remotes/origin/HEAD", True)
        if present:
            answer["origin"] = {"symref": symref, "sha": sha}
    if answer["origin"] is None or answer["origin"]["symref"] is None:      # no default branch is recorded: list what there is, so the advice can name it
        try:
            answer["origin_branches"] = origin_branches(git)
        except (Refuse, OSError):
            answer["origin_branches"] = None
    if cap is not None:
        answer["size"] = measure(current, cap)
    return answer


try:
    result = main()
except Refuse as exc:
    result = {"ok": False, "code": exc.code, "detail": exc.detail, "at": exc.at}
except Exception:
    result = {"ok": False, "code": "unreadable", "detail": None, "at": None}
sys.stdout.write(json.dumps(result))
sys.stdout.flush()
'''


@dataclass(frozen=True)
class Discovery:
    """What was read about one folder below an approved location.  ``has_git`` False means the folder has no ``.git`` (nothing else was read).

    ``remotes`` maps each remote's name (as the settings reader spells it: lower case) to every ``url`` and ``pushurl`` value in file order; each has passed ``check_remote_scheme`` (no
    credential, no local path)."""
    root: tuple[int, int]
    folder: tuple[int, int]
    git_dir: tuple[int, int] | None
    has_git: bool
    config_sha256: str | None
    remotes: dict[str, list[str]]
    head_branch: str | None
    head_sha: str | None
    origin_default_branch: str | None
    content_bytes: int | None = None       # F9r7: the folder's bytes (up to the cap) when the caller asked for them; NOT part of ``binding()``
    origin_branches: tuple[str, ...] | None = None       # branches of origin, listed only when no default is recorded (None: not listed); advice only, NOT part of ``binding()``

    def binding(self) -> dict[str, object]:
        """The part of the plan digest that says what was read: the identities, the configuration's hash, HEAD, the origin's default branch and the remotes."""
        return {"root_dev_ino": list(self.root), "checkout_dev_ino": list(self.folder), "git_dir_dev_ino": list(self.git_dir) if self.git_dir is not None else None,
                "git_config_sha256": self.config_sha256, "head_branch": self.head_branch, "head_sha": self.head_sha, "origin_default_branch": self.origin_default_branch,
                "remotes": {name: list(self.remotes[name]) for name in sorted(self.remotes)}}


# ----------------------------------------------------------------------------------------------- child slots and stuck children
@dataclass
class _Slot:
    number: int
    root: str
    process: subprocess.Popen[bytes] | None = None
    stuck: bool = False
    killed: bool = False        # past its deadline and sent SIGKILL: it still holds a pool slot and its location until it is reaped (or becomes stuck)


_LOCK = threading.Lock()
_ACTIVE: dict[int, _Slot] = {}                # F3r15b: the active pool (a child running, or killed and still inside the reap grace); never more than MAX_CHILDREN, one per location
_STUCK_SET: dict[int, _Slot] = {}             # F3r15b: children not reaped past the grace; they have left the active pool and are capped at MAX_STUCK
_NEXT = [0]


def active_children() -> int:
    """How many discovery child processes are alive now (running, killed and not yet reaped, or stuck)."""
    with _LOCK:
        return len(_ACTIVE) + len(_STUCK_SET)


def active_slots() -> int:
    """How many children hold an active slot (stuck children do not)."""
    with _LOCK:
        return len(_ACTIVE)


def stuck_children() -> int:
    """How many children are stuck (not reaped past the grace)."""
    with _LOCK:
        return len(_STUCK_SET)


def stuck_locations() -> list[str]:
    """The approved locations marked "not responding", sorted."""
    with _LOCK:
        return sorted({slot.root for slot in _STUCK_SET.values()})


def notices() -> list[str]:
    """One Admin notice for each location marked "not responding", and one more when the stuck set is full (every location paused); empty when every location answers."""
    found = [f"The folder location {root} is not answering: a read of it could not be stopped. Adding projects from it is paused until it answers again, and ForgeCommand clears this by itself. "
             f"Check the disk or network mount behind {root}; a network mount that waits forever for a lost server (NFS 'hard') should use options that let blocked reads fail ('soft,timeo=...')."
             for root in stuck_locations()]
    if stuck_children() >= MAX_STUCK:
        found.append(f"{MAX_STUCK} folder reads are stuck (locations: {', '.join(stuck_locations())}), so adding projects from every location is paused until some of them answer again. "
                     "ForgeCommand clears this by itself. Check the disks or network mounts behind those locations.")
    return found


def _acquire(root: str) -> _Slot:
    with _LOCK:
        stuck_roots = sorted({slot.root for slot in _STUCK_SET.values()})
        if root in stuck_roots:
            raise _no(f"The folder location {root} is not answering.", "An earlier read of it could not be stopped, so another one would only wait behind it.",
                      "ask an administrator to check it (the disk or network mount); ForgeCommand clears this by itself when it answers.", NOT_ANSWERING_CODE)
        if len(_STUCK_SET) >= MAX_STUCK:
            raise _no(f"Reading folders is paused: {len(_STUCK_SET)} earlier reads could not be stopped (locations: {', '.join(stuck_roots)}).",
                      "Each stuck read keeps a process alive, so more reads are refused until some of them finish, to protect the controller's resources.",
                      "ask an administrator to check those disks or network mounts; ForgeCommand clears this by itself as they answer.", PAUSED_CODE)
        if any(slot.root == root for slot in _ACTIVE.values()):      # F3r17b: a killed child still holds its location until it is reaped or stuck
            raise _no(f"The folder location {root} is already being read for someone else.", "One folder read at a time is allowed for each location, so a slow one cannot crowd out the rest.", "wait a few seconds and try again.", BUSY_CODE)
        if len(_ACTIVE) >= MAX_CHILDREN:
            raise _no("Folders are already being read for other people (two at a time is the most).", "Reading a folder's Git information is limited so one stuck disk cannot take the controller's resources.",
                      "wait a few seconds and try again.", BUSY_CODE)
        _NEXT[0] += 1
        slot = _Slot(_NEXT[0], root)
        _ACTIVE[slot.number] = slot
        return slot


def _release(slot: _Slot) -> None:
    with _LOCK:
        _ACTIVE.pop(slot.number, None)
        _STUCK_SET.pop(slot.number, None)
        slot.stuck = False


def _reap(slot: _Slot) -> None:
    """The reaper thread's whole job: wait for a killed child; past the grace it is stuck (it leaves the active pool for the stuck set and its location is marked) until it is finally reaped."""
    process = slot.process
    assert process is not None
    if not _wait(process, REAP_GRACE_SECONDS):
        with _LOCK:
            if _ACTIVE.pop(slot.number, None) is not None:
                slot.stuck = True
                _STUCK_SET[slot.number] = slot
        while not _wait(process, REAP_POLL_SECONDS):
            pass
    _release(slot)


def _kill_and_hand_over(slot: _Slot) -> None:
    process = slot.process
    assert process is not None
    with _LOCK:
        slot.killed = True
    with contextlib.suppress(OSError):
        os.killpg(process.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        if process.stdout:
            process.stdout.close()
    threading.Thread(target=_reap, args=(slot,), name="discovery-reaper", daemon=True).start()


# ----------------------------------------------------------------------------------------------- running the child
def _too_long() -> mc.ModelChangeRefusal:
    return _no("Reading the folder's Git information took too long.", "A folder that does not answer (a disk or network mount that stopped) would otherwise hold up the controller, so the read was stopped.",
               "check that the folder can be read, then try again.", TIMEOUT_CODE)


def _collect(process: subprocess.Popen[bytes], deadline: float) -> bytes | None:
    """The child's whole answer, or None when it did not finish in time or answered with more than the limit.  Never blocks past the deadline."""
    assert process.stdout is not None
    descriptor = process.stdout.fileno()
    os.set_blocking(descriptor, False)
    poller = select.poll()
    poller.register(descriptor, select.POLLIN | select.POLLHUP | select.POLLERR)
    end = time.monotonic() + deadline
    chunks: list[bytes] = []
    size = 0
    while True:
        remaining = end - time.monotonic()
        if remaining <= 0:
            return None
        if not poller.poll(min(remaining, 1.0) * 1000):
            continue
        try:
            chunk = os.read(descriptor, 65536)
        except BlockingIOError:
            continue
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > MAX_ANSWER_BYTES:
            return None
        chunks.append(chunk)


def _check_parts(root_path: str, relative_parts: list[str]) -> None:
    ok = isinstance(root_path, str) and root_path.startswith("/") and "\0" not in root_path and isinstance(relative_parts, (list, tuple)) and len(relative_parts) <= MAX_PARTS
    if ok:
        for part in relative_parts:
            if not isinstance(part, str) or part in ("", ".", "..") or "/" in part or "\0" in part or len(part.encode("utf-8", "replace")) > MAX_NAME_BYTES:
                ok = False
    if not ok:
        raise _no("The folder's name is not a plain path below an approved location.", "A path with .., a leading slash, an empty or very long name, or more than 32 parts could point outside it.",
                  "choose a folder by its position under the approved location.")


def discover(root_path: str, relative_parts: list[str], *, deadline: float | None = None, size_cap_bytes: int | None = None) -> Discovery:
    """Read the Git metadata of the folder ``relative_parts`` below the approved location ``root_path`` (a plain-words refusal otherwise; see the module text).

    F9r7: with ``size_cap_bytes`` the child also measures a folder that has ``.git`` (a folder without it is not walked) and the folder over the cap is refused ``TOO_LARGE``; the child's deadline is
    then ``SIZE_DEADLINE_SECONDS``."""
    if deadline is None:
        deadline = DEADLINE_SECONDS if size_cap_bytes is None else SIZE_DEADLINE_SECONDS
    if size_cap_bytes is not None and (not isinstance(size_cap_bytes, int) or isinstance(size_cap_bytes, bool) or size_cap_bytes < 0):
        raise _no("The project size limit is not a usable number.", "The folder cannot be checked against it.", "ask an administrator to check the project size limit in Admin > Settings.")
    _check_parts(root_path, list(relative_parts))
    root = os.path.normpath(root_path)
    slot = _acquire(root)
    argv = [sys.executable, "-I", "-S", "-c", _CHILD_PRELUDE + SCRIPT, json.dumps({"root": root, "parts": list(relative_parts), "cap": size_cap_bytes})]
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/", env={"PATH": "/usr/bin:/bin"}, start_new_session=True)
    except OSError:
        _release(slot)
        raise _no("The program that reads a folder's Git information could not be started.", "Without it nothing is read, and nothing is read by the controller itself.",
                  "check the controller's memory and process limits, then try again.") from None
    slot.process = process
    try:
        answer = _collect(process, deadline)
    except BaseException:
        _kill_and_hand_over(slot)
        raise
    if answer is None or not _wait(process, REAP_GRACE_SECONDS):
        _kill_and_hand_over(slot)
        raise _too_long()
    with contextlib.suppress(OSError):
        if process.stdout:
            process.stdout.close()
    _release(slot)
    return _interpret(answer, list(relative_parts), size_cap_bytes)


# ----------------------------------------------------------------------------------------------- judging the answer
_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_FILES = {"config": "the settings file .git/config", "HEAD": ".git/HEAD", "ref": "a branch file under .git/refs", "packed-refs": ".git/packed-refs",
          "commondir": ".git/commondir", "config.worktree": ".git/config.worktree", "objects/info/alternates": ".git/objects/info/alternates", "objects": ".git/objects"}
_SHARED = {"commondir": "shares its metadata with another clone", "objects/info/alternates": "borrows objects from another folder",
           "config.worktree": "keeps a second settings file that Git can read"}
_WHY_METADATA = "Git's own files are read without running Git, and anything that is not a plain file of a sensible size is not trusted."


def _answer_bad() -> mc.ModelChangeRefusal:
    return _no("The Git information of the folder could not be read in the expected form.", "ForgeCommand registers nothing it did not read completely.", "check the folder's .git, then try again.")


def _child_refusal(doc: dict[str, Any], parts: list[str]) -> mc.ModelChangeRefusal:
    code, detail, at = doc.get("code"), doc.get("detail"), doc.get("at")
    label = _FILES.get(detail, "a Git file") if isinstance(detail, str) else "a Git file"
    if code == "root":
        return _no("The approved folder location could not be opened.", "It may have moved, been replaced by a link, or lost its permissions.", "ask an administrator to check the location.")
    if code == "bad_component":
        return _no("The folder's name is not a plain path below an approved location.", "A path with .., a leading slash or an empty name could point outside it.", "choose a folder by its position under the approved location.")
    if code in ("missing", "not_a_folder") and isinstance(at, int) and 0 <= at < len(parts):
        what = "does not exist" if code == "missing" else "is a link or not a folder"
        return _no(f"The folder {parts[at]!r} below the approved location {what}.", "A link could be pointed at another folder after it was checked, so none is followed.",
                   "choose a real folder inside the approved location.")
    if code == "size_unknown":
        reason = _SIZE_REASONS.get(detail, _SIZE_REASONS["unreadable"]) if isinstance(detail, str) else _SIZE_REASONS["unreadable"]
        return _no(f"The folder's size could not be measured: it {reason}.", "The project size limit cannot be checked for a folder whose size is not known.", _SIZE_NEXT + ".", TOO_LARGE_CODE)
    if code == "git_not_folder":
        return _no("The folder's .git is a link or a file (a linked work tree or a separate Git folder).", "Its real metadata lives elsewhere and cannot be judged here.", "register a normal clone whose .git is a real folder.")
    if code == "shared" and isinstance(detail, str) and detail in _SHARED:
        return _no(f"The folder's {_FILES[detail]} exists, so this checkout {_SHARED[detail]}.", "Its history and settings would depend on a folder that is not the one being added.",
                   "add a self-contained clone (git clone without --shared or --reference).")
    if code == "not_a_folder" and detail == "ref":
        return _no("A folder under the folder's .git/refs is a link or not a folder.", "A branch name could be made to point at a file outside the clone, so no link is followed.", "add a normal clone.")
    if code in ("missing", "not_a_folder") and detail == "objects":
        return _no("The folder's .git/objects is a link or not a folder.", _WHY_METADATA, "add a normal clone.")
    if code == "no_file":
        return _no(f"The folder's {label} is missing.", "The folder is not a complete Git clone.", "add a normal clone, or let ForgeCommand start Git in the folder.")
    if code == "special":
        return _no(f"{label[0].upper() + label[1:]} is a link or not a plain file.", _WHY_METADATA, "add a normal clone whose Git files are plain files.")
    if code == "too_big":
        return _no(f"{label[0].upper() + label[1:]} is larger than a normal clone's.", _WHY_METADATA, "inspect it, remove what does not belong, then try again.")
    if code == "bad_ref":
        return _no("The branch information in the folder's .git is not in a form ForgeCommand accepts (a name outside .git/refs, a link, or text that is not a branch name or commit id).",
                   "A branch name could point at a file outside the clone, so only plain names under refs/ are followed.", "add a normal clone.")
    if code == "chain":
        return _no("The folder's .git/HEAD points through more than five branch links.", "A normal clone has one or two.", "add a normal clone.")
    if code == "packed_big":
        return _no("The folder's .git/packed-refs is larger than ForgeCommand reads (8 MiB or 100,000 lines).", "Reading it would take too long before registration.", "add a clone with fewer packed refs, or ask an administrator.")
    return _no("The folder's Git information could not be read.", "ForgeCommand registers nothing it did not read completely.", "check the folder's permissions, then try again.")


def _pair(value: object) -> tuple[int, int]:
    if not (isinstance(value, list) and len(value) == 2 and all(isinstance(item, int) and not isinstance(item, bool) for item in value)):
        raise _answer_bad()
    return int(value[0]), int(value[1])


def _head(value: object, prefix: str) -> tuple[str | None, str | None]:
    if not isinstance(value, dict):
        raise _answer_bad()
    symref, sha = value.get("symref"), value.get("sha")
    if symref is not None and not (isinstance(symref, str) and valid_ref_name(symref, prefix)):
        raise _no("The folder's .git points HEAD or the origin's default branch somewhere other than a branch.", "Only names under refs/heads/ (and refs/remotes/origin/ for the origin) are followed.", "add a normal clone.")
    if sha is not None and not (isinstance(sha, str) and _ID.fullmatch(sha)):
        raise _answer_bad()
    if symref is None and sha is None:
        raise _answer_bad()
    return (symref[len(prefix):] if isinstance(symref, str) else None), sha


TOO_LARGE_CODE = "TOO_LARGE"
_SIZE_REASONS = {"mount": "holds another file system (a mount) below it", "items": f"holds more than {MAX_SIZE_ITEMS:,} files and folders", "depth": f"is nested deeper than {MAX_SIZE_DEPTH} folders",
                 "unreadable": "has a folder that could not be read as it was listed"}
_SIZE_NEXT = "make the folder smaller or simpler, or ask an administrator to raise the project size limit in Admin > Settings"


def _too_large(seen: int, cap: int) -> mc.ModelChangeRefusal:
    return _no(f"The folder holds more than {cap // MIB} MiB (at least {seen / MIB:.1f} MiB found).",
               "The size limit an administrator set for one project; ForgeCommand works on copies of it, so a bigger folder is not added.", _SIZE_NEXT + ".", TOO_LARGE_CODE)


def _size(doc: dict[str, Any], cap: int | None) -> int | None:
    if cap is None:
        return None
    size = doc.get("size")
    seen = size.get("bytes") if isinstance(size, dict) else None
    if not (isinstance(seen, int) and not isinstance(seen, bool) and seen >= 0) or size.get("over") not in (True, False):
        raise _answer_bad()
    if size["over"] is True or seen > cap:
        raise _too_large(seen, cap)
    return seen


def _refuse_query_or_fragment(value: str) -> None:
    """F7r15: a remote address with a query (?) or a fragment (#) can carry a token; it is refused before any plan, digest, audit or registry write, and the address is NOT shown."""
    if "?" in value or "#" in value:
        raise _no("A remote address in the folder's .git/config has a query (?...) or a fragment (#...) part; it is not shown here.", "Such a part can carry a token, and the address is stored in the registry and shown in listings and records.",
                  "set the remote to a plain address without ? or # (git remote set-url origin https://host/path), use an ssh key or a credential profile instead, then try again.", REMOTE_NOT_ALLOWED)


def _interpret(raw: bytes, parts: list[str], cap: int | None = None) -> Discovery:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _answer_bad() from None
    if not isinstance(doc, dict):
        raise _answer_bad()
    if doc.get("ok") is not True:
        raise _child_refusal(doc, parts)
    root, folder = _pair(doc.get("root")), _pair(doc.get("folder"))
    if doc.get("git") is None:
        return Discovery(root, folder, None, False, None, {}, None, None, None)
    git_dir = _pair(doc["git"])
    try:
        data = base64.b64decode(str(doc.get("config_b64")), validate=True)
    except (binascii.Error, ValueError):
        raise _answer_bad() from None
    if len(data) > MAX_CONFIG_BYTES:
        raise _answer_bad()
    try:
        entries = _parse_config(data.decode("utf-8"))
    except (ConfigSyntax, UnicodeDecodeError) as exc:
        raise _no(f"The folder's .git/config could not be read safely ({syntax_where(exc)}).", "ForgeCommand reads it without running Git and registers nothing it does not fully understand.",
                  "inspect the file and remove or fix the line, then try again.", CODE) from None
    keys = [key for key, _value in entries]
    for key in refused_config_names(keys)[:1]:
        reason = refused_key(key)
        if reason is not None:
            raise _no(f"The folder's .git/config is refused: {reason}.", "Git would run that program, or read that file, with the controller's own rights.",
                      "remove the setting from .git/config (git config --unset), or add a clean clone.", CODE)
    if any(key.startswith("url.") for key in keys):          # F7: a rewrite (insteadOf / pushInsteadOf) could point an approved address somewhere else; its value is never echoed
        raise _no("The folder's .git/config rewrites remote addresses (a [url ...] section with insteadOf or pushInsteadOf).", "Git would contact an address other than the one the project shows, and the rewrite may carry a secret.",
                  "remove the [url ...] sections from .git/config, then try again.", CODE)
    remotes: dict[str, list[str]] = {}
    for key, value in entries:
        pieces = key.split(".")
        if pieces[0] == "remote" and len(pieces) > 2 and pieces[-1] in ("url", "pushurl"):
            _refuse_query_or_fragment(value)
            check_remote_scheme(value)
            remotes.setdefault(".".join(pieces[1:-1]), []).append(value)
    head_branch, head_sha = _head(doc.get("head"), "refs/heads/")
    origin = doc.get("origin")
    origin_branch = _head(origin, "refs/remotes/origin/")[0] if origin is not None else None
    listed = doc.get("origin_branches")
    if listed is not None and not (isinstance(listed, list) and len(listed) <= 1000 and all(isinstance(name, str) and valid_ref_name("refs/remotes/origin/" + name, "refs/remotes/origin/") for name in listed)):
        raise _answer_bad()
    return Discovery(root, folder, git_dir, True, hashlib.sha256(data).hexdigest(), remotes, head_branch, head_sha, origin_branch, _size(doc, cap),
                     None if listed is None else tuple(listed))
